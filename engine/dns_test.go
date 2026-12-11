package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

func dnsTestQuery(t *testing.T, ednsSize uint16) []byte {
	t.Helper()
	return dnsNamedTestQuery(t, "example.test.", ednsSize)
}

func dnsNamedTestQuery(t *testing.T, fqdn string, ednsSize uint16) []byte {
	t.Helper()
	name := dnsmessage.MustNewName(fqdn)
	msg := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: 0x7319, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: name, Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET}},
	}
	if ednsSize != 0 {
		msg.Additionals = []dnsmessage.Resource{{
			Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("."), Class: dnsmessage.Class(ednsSize)},
			Body:   &dnsmessage.OPTResource{},
		}}
	}
	wire, err := msg.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

func dnsTestReply(query []byte, truncated bool) ([]byte, error) {
	var msg dnsmessage.Message
	if err := msg.Unpack(query); err != nil {
		return nil, err
	}
	msg.Response = true
	msg.RecursionAvailable = true
	msg.Truncated = truncated
	if !truncated {
		msg.Answers = []dnsmessage.Resource{{
			Header: dnsmessage.ResourceHeader{
				Name: msg.Questions[0].Name, Class: dnsmessage.ClassINET, TTL: 60,
			},
			Body: &dnsmessage.TXTResource{TXT: []string{
				string(bytes.Repeat([]byte{'a'}, 250)),
				string(bytes.Repeat([]byte{'b'}, 250)),
				string(bytes.Repeat([]byte{'c'}, 250)),
			}},
		}}
	}
	return msg.Pack()
}

func checkDNSReply(t *testing.T, response []byte, truncated bool, rcode dnsmessage.RCode) {
	t.Helper()
	var msg dnsmessage.Message
	if err := msg.Unpack(response); err != nil {
		t.Fatal(err)
	}
	if msg.ID != 0x7319 || !msg.Response || msg.Truncated != truncated || msg.RCode != rcode ||
		len(msg.Questions) != 1 || msg.Questions[0].Name.String() == "" {
		t.Fatalf("unexpected DNS response: %v", msg)
	}
	wantAnswers := 0
	if !truncated && rcode == dnsmessage.RCodeSuccess {
		wantAnswers = 1
	}
	if len(msg.Answers) != wantAnswers {
		t.Fatalf("got %d answers, want %d", len(msg.Answers), wantAnswers)
	}
}

func TestWireGuardDNSForwarding(t *testing.T) {
	upstream, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()
	udp, err := net.ListenPacket("udp4", upstream.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	var udpQueries, tcpQueries atomic.Int32
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := udp.ReadFrom(buf)
			if err != nil {
				return
			}
			udpQueries.Add(1)
			if reply, err := dnsTestReply(buf[:n], true); err == nil {
				udp.WriteTo(reply, from)
			}
		}
	}()
	go func() {
		for {
			c, err := upstream.Accept()
			if err != nil {
				return
			}
			tcpQueries.Add(1)
			serveTestDNSStream(c)
		}
	}()

	sp, spub := pair(t)
	cp, cpub := pair(t)
	wgPort := freePort(t, "udp")
	useHostTestEgress(t)
	config := Config{
		PrivateKey: sp, PeerPublicKey: cpub, WireGuardPort: wgPort,
		DNSForwarding: DNSConfig{Mode: "plain", Endpoint: upstream.Addr().String()},
	}
	if err := start(config); err != nil {
		t.Fatal(err)
	}
	defer func() { current.stop(); current = nil }()
	if err := current.configure(config); err != nil {
		t.Fatal(err)
	}
	tun, ns, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.77.0.2"), netip.MustParseAddr("fd77::2")}, nil, 1280)
	if err != nil {
		t.Fatal(err)
	}
	client := device.NewDevice(tun, conn.NewDefaultBind(), device.NewLogger(device.LogLevelError, "test: "))
	defer client.Close()
	priv, _ := keyHex(cp)
	pub, _ := keyHex(spub)
	if err := client.IpcSet(fmt.Sprintf("private_key=%s\npublic_key=%s\nendpoint=127.0.0.1:%d\nallowed_ip=0.0.0.0/0\nallowed_ip=::/0\n", priv, pub, wgPort)); err != nil {
		t.Fatal(err)
	}
	if err := client.Up(); err != nil {
		t.Fatal(err)
	}

	for i, target := range []string{"192.0.2.53:53", "[2001:db8::53]:53"} {
		t.Run(target, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			c, err := ns.DialContext(ctx, "udp", target)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(5 * time.Second))
			for j, edns := range []uint16{0, 1232} {
				qname := fmt.Sprintf("u%d-%d.example.test.", i, j)
				if _, err := c.Write(dnsNamedTestQuery(t, qname, edns)); err != nil {
					t.Fatal(err)
				}
				buf := make([]byte, 1500)
				n, err := c.Read(buf)
				if err != nil {
					t.Fatal(err)
				}
				checkDNSReply(t, buf[:n], edns == 0, dnsmessage.RCodeSuccess)
			}
			tcp, err := ns.DialContext(ctx, "tcp", target)
			if err != nil {
				t.Fatal(err)
			}
			defer tcp.Close()
			tcp.SetDeadline(time.Now().Add(5 * time.Second))
			for j := range 2 {
				qname := fmt.Sprintf("t%d-%d.example.test.", i, j)
				if err := writeDNSFrame(tcp, dnsNamedTestQuery(t, qname, 0)); err != nil {
					t.Fatal(err)
				}
				response, err := readDNSFrame(tcp, nil)
				if err != nil {
					t.Fatal(err)
				}
				checkDNSReply(t, response, false, dnsmessage.RCodeSuccess)
			}
		})
	}
	if udpQueries.Load() != 4 || tcpQueries.Load() != 6 {
		t.Fatalf("upstream received %d UDP and %d TCP queries (want 4 UDP, 6 TCP)", udpQueries.Load(), tcpQueries.Load())
	}

	t.Run("reload on open TCP connection", func(t *testing.T) {
		next, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer next.Close()
		var nextQueries atomic.Int32
		go func() {
			c, err := next.Accept()
			if err == nil {
				nextQueries.Add(1)
				serveTestDNSStream(c)
			}
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		tcp, err := ns.DialContext(ctx, "tcp", "192.0.2.53:53")
		if err != nil {
			t.Fatal(err)
		}
		defer tcp.Close()
		tcp.SetDeadline(time.Now().Add(5 * time.Second))
		query := dnsNamedTestQuery(t, "reload.example.test.", 0)
		ask := func() {
			t.Helper()
			if err := writeDNSFrame(tcp, query); err != nil {
				t.Fatal(err)
			}
			response, err := readDNSFrame(tcp, nil)
			if err != nil {
				t.Fatal(err)
			}
			checkDNSReply(t, response, false, dnsmessage.RCodeSuccess)
		}
		ask()
		changed := config
		changed.DNSForwarding.Endpoint = next.Addr().String()
		if err := current.configure(changed); err != nil {
			t.Fatal(err)
		}
		ask()
		if got := nextQueries.Load(); got != 1 {
			t.Fatalf("new upstream received %d queries, want 1", got)
		}
	})
}

func serveTestDNSStream(c net.Conn) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	query, err := readDNSFrame(c, nil)
	if err != nil {
		return
	}
	if reply, err := dnsTestReply(query, false); err == nil {
		writeDNSFrame(c, reply)
	}
}

func TestDNSForwarderEncrypted(t *testing.T) {
	doh := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "/dns-query", http.StatusTemporaryRedirect)
			return
		}
		if r.Method != "POST" || r.URL.Path != "/dns-query" ||
			r.Header.Get("Accept") != dnsMediaType || r.Header.Get("Content-Type") != dnsMediaType {
			http.Error(w, "unexpected DoH request", http.StatusBadRequest)
			return
		}
		query, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		reply, err := dnsTestReply(query, false)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if r.URL.Query().Has("wrong-id") {
			binary.BigEndian.PutUint16(reply, 0)
		}
		w.Header().Set("Content-Type", dnsMediaType)
		w.Write(reply)
	}))
	defer doh.Close()

	dot, err := tls.Listen("tcp4", "127.0.0.1:0", doh.TLS)
	if err != nil {
		t.Fatal(err)
	}
	defer dot.Close()
	go func() {
		for {
			c, err := dot.Accept()
			if err != nil {
				return
			}
			serveTestDNSStream(c)
		}
	}()

	dialer := &net.Dialer{}
	roots := doh.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	for _, test := range []struct {
		name, mode, endpoint string
		trust                bool
		rcode                dnsmessage.RCode
	}{
		{"DoH", "doh", doh.URL + "/dns-query", true, dnsmessage.RCodeSuccess},
		{"DoH untrusted", "doh", doh.URL + "/dns-query", false, dnsmessage.RCodeServerFailure},
		{"DoH redirect", "doh", doh.URL + "/redirect", true, dnsmessage.RCodeServerFailure},
		{"DoH wrong ID", "doh", doh.URL + "/dns-query?wrong-id", true, dnsmessage.RCodeServerFailure},
		{"DoT", "dot", dot.Addr().String(), true, dnsmessage.RCodeSuccess},
		{"DoT untrusted", "dot", dot.Addr().String(), false, dnsmessage.RCodeServerFailure},
	} {
		t.Run(test.name, func(t *testing.T) {
			f, err := newDNSForwarder(DNSConfig{Mode: test.mode, Endpoint: test.endpoint}, dialer.DialContext)
			if err != nil {
				t.Fatal(err)
			}
			defer f.close()
			if test.trust && f.dohTLS != nil {
				f.dohTLS.RootCAs = roots
			}
			if test.trust && f.tls != nil {
				f.tls.RootCAs = roots
			}
			response := f.answer(context.Background(), dnsTestQuery(t, 1232), false, 1232)
			checkDNSReply(t, response, false, test.rcode)
		})
	}
}

func TestDNSForwardingConfiguration(t *testing.T) {
	for _, tt := range []struct {
		config DNSConfig
		addr   string
	}{
		{DNSConfig{}, ""},
		{DNSConfig{"plain", "192.0.2.1"}, "192.0.2.1:53"},
		{DNSConfig{"plain", "2001:db8::53"}, "[2001:db8::53]:53"},
		{DNSConfig{"plain", "[2001:db8::53]:5353"}, "[2001:db8::53]:5353"},
		{DNSConfig{"dot", "resolver.example"}, "resolver.example:853"},
		{DNSConfig{"doh", "https://resolver.example/dns-query"}, "https://resolver.example/dns-query"},
	} {
		f, err := newDNSForwarder(tt.config, (&net.Dialer{}).DialContext)
		if err != nil || f.addr != tt.addr {
			t.Fatalf("%v: got %v, %v; want address %q", tt.config, f, err, tt.addr)
		}
		if f.intercepts(53) != (tt.config.Mode != "") || f.intercepts(5353) {
			t.Fatalf("unexpected intercepted ports for %v", tt.config)
		}
	}
	for _, config := range []DNSConfig{
		{"doh", "http://resolver.example/dns-query"},
		{"doh", "https://resolver.example/dns-query#x"},
		{"doh", "https://resolver.example:0/dns-query"},
		{"doh", "https://resolver.example:99999/dns-query"},
		{"dot", "resolver.example:0"},
		{"plain", ""},
		{"unknown", "resolver.example"},
	} {
		if _, err := newDNSForwarder(config, nil); err == nil {
			t.Fatalf("accepted invalid config %v", config)
		}
	}
}

func TestDNSForwarderDoTConnectionPooling(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()

	dot, err := tls.Listen("tcp4", "127.0.0.1:0", srv.TLS)
	if err != nil {
		t.Fatal(err)
	}
	defer dot.Close()

	var accepts atomic.Int32
	var closeNext atomic.Bool
	go func() {
		for {
			c, err := dot.Accept()
			if err != nil {
				return
			}
			accepts.Add(1)
			go func(conn net.Conn) {
				defer conn.Close()
				for {
					conn.SetDeadline(time.Now().Add(5 * time.Second))
					query, err := readDNSFrame(conn, nil)
					if err != nil {
						return
					}
					if reply, err := dnsTestReply(query, false); err == nil {
						if err := writeDNSFrame(conn, reply); err != nil {
							return
						}
					}
					if closeNext.Swap(false) {
						return
					}
				}
			}(c)
		}
	}()

	f, err := newDNSForwarder(DNSConfig{Mode: "dot", Endpoint: dot.Addr().String()}, (&net.Dialer{}).DialContext)
	if err != nil {
		t.Fatal(err)
	}
	defer f.close()
	f.tls.RootCAs = srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs

	// Three sequential queries (distinct names to bypass cache) should reuse a single TLS connection.
	for i := range 3 {
		resp := f.answer(context.Background(), dnsNamedTestQuery(t, fmt.Sprintf("pool%d.example.test.", i), 1232), false, 1232)
		checkDNSReply(t, resp, false, dnsmessage.RCodeSuccess)
	}
	if got := accepts.Load(); got != 1 {
		t.Fatalf("DoT server accepted %d connections, want 1 (connection reuse)", got)
	}

	// Force the server to close the pooled connection after the next reply,
	// then verify the following query transparently reconnects and succeeds.
	closeNext.Store(true)
	resp := f.answer(context.Background(), dnsNamedTestQuery(t, "pool-close.example.test.", 1232), false, 1232)
	checkDNSReply(t, resp, false, dnsmessage.RCodeSuccess)
	time.Sleep(20 * time.Millisecond)

	resp = f.answer(context.Background(), dnsNamedTestQuery(t, "pool-reconnect.example.test.", 1232), false, 1232)
	checkDNSReply(t, resp, false, dnsmessage.RCodeSuccess)
	if got := accepts.Load(); got != 2 {
		t.Fatalf("DoT server accepted %d connections after reconnect, want 2", got)
	}
}

func TestDNSValidateEmptyQuestionErrorReplies(t *testing.T) {
	q := dnsmessage.Question{
		Name:  dnsmessage.MustNewName("example.test."),
		Type:  dnsmessage.TypeA,
		Class: dnsmessage.ClassINET,
	}
	qh := dnsmessage.Header{ID: 0x4242, RecursionDesired: true}

	for _, rcode := range []dnsmessage.RCode{
		dnsmessage.RCodeFormatError,
		dnsmessage.RCodeNotImplemented,
		dnsmessage.RCodeRefused,
	} {
		wire, err := (&dnsmessage.Message{
			Header: dnsmessage.Header{ID: qh.ID, Response: true, RCode: rcode},
		}).Pack()
		if err != nil {
			t.Fatal(err)
		}
		got, err := validateDNSReply(wire, qh, []dnsmessage.Question{q})
		if err != nil || got.RCode != rcode {
			t.Fatalf("rcode %v with empty questions: got (%v, %v), want valid", rcode, got.RCode, err)
		}
	}

	// RCodeSuccess with empty questions must still be rejected.
	wire, err := (&dnsmessage.Message{
		Header: dnsmessage.Header{ID: qh.ID, Response: true, RCode: dnsmessage.RCodeSuccess},
	}).Pack()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := validateDNSReply(wire, qh, []dnsmessage.Question{q}); err == nil {
		t.Fatal("accepted RCodeSuccess reply with missing question")
	}
}

func TestWireGuardDNSPipeliningNoHoL(t *testing.T) {
	upstream, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()

	slowID := uint16(0x1111)
	fastID := uint16(0x2222)
	go func() {
		for {
			c, err := upstream.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(5 * time.Second))
				query, err := readDNSFrame(conn, nil)
				if err != nil {
					return
				}
				if binary.BigEndian.Uint16(query[:2]) == slowID {
					time.Sleep(350 * time.Millisecond)
				}
				if reply, err := dnsTestReply(query, false); err == nil {
					writeDNSFrame(conn, reply)
				}
			}(c)
		}
	}()

	sp, spub := pair(t)
	cp, cpub := pair(t)
	wgPort := freePort(t, "udp")
	useHostTestEgress(t)
	if err := start(Config{
		PrivateKey: sp, PeerPublicKey: cpub, WireGuardPort: wgPort,
		DNSForwarding: DNSConfig{Mode: "plain", Endpoint: upstream.Addr().String()},
	}); err != nil {
		t.Fatal(err)
	}
	defer func() { current.stop(); current = nil }()

	tun, ns, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.77.0.2")}, nil, 1280)
	if err != nil {
		t.Fatal(err)
	}
	client := device.NewDevice(tun, conn.NewDefaultBind(), device.NewLogger(device.LogLevelError, "test: "))
	defer client.Close()
	priv, _ := keyHex(cp)
	pub, _ := keyHex(spub)
	if err := client.IpcSet(fmt.Sprintf("private_key=%s\npublic_key=%s\nendpoint=127.0.0.1:%d\nallowed_ip=0.0.0.0/0\n", priv, pub, wgPort)); err != nil {
		t.Fatal(err)
	}
	if err := client.Up(); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	tcp, err := ns.DialContext(ctx, "tcp", "192.0.2.53:53")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	tcp.SetDeadline(time.Now().Add(5 * time.Second))

	qSlow := dnsNamedTestQuery(t, "slow.example.test.", 0)
	binary.BigEndian.PutUint16(qSlow[:2], slowID)
	qFast := dnsNamedTestQuery(t, "fast.example.test.", 0)
	binary.BigEndian.PutUint16(qFast[:2], fastID)

	if err := writeDNSFrame(tcp, qSlow); err != nil {
		t.Fatal(err)
	}
	if err := writeDNSFrame(tcp, qFast); err != nil {
		t.Fatal(err)
	}

	first, err := readDNSFrame(tcp, nil)
	if err != nil {
		t.Fatal(err)
	}
	second, err := readDNSFrame(tcp, nil)
	if err != nil {
		t.Fatal(err)
	}
	firstID := binary.BigEndian.Uint16(first[:2])
	secondID := binary.BigEndian.Uint16(second[:2])
	if firstID != fastID || secondID != slowID {
		t.Fatalf("expected fast query (%#x) before slow query (%#x), got %#x then %#x", fastID, slowID, firstID, secondID)
	}
}

func TestTestDNSFeature(t *testing.T) {
	udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()

	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := udp.ReadFrom(buf)
			if err != nil {
				return
			}
			var msg dnsmessage.Message
			if err := msg.Unpack(buf[:n]); err != nil || len(msg.Questions) == 0 {
				continue
			}
			q := msg.Questions[0]
			msg.Response = true
			msg.RecursionAvailable = true
			switch q.Name.String() {
			case "google.com.":
				msg.Answers = []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 60},
					Body:   &dnsmessage.AResource{A: [4]byte{142, 250, 72, 14}},
				}}
			case "custom.example.":
				msg.Answers = []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 60},
					Body:   &dnsmessage.AResource{A: [4]byte{203, 0, 113, 42}},
				}}
			default:
				msg.RCode = dnsmessage.RCodeNameError
			}
			if wire, err := msg.Pack(); err == nil {
				udp.WriteTo(wire, from)
			}
		}
	}()

	dial := (&net.Dialer{}).DialContext

	// Default domain (empty -> google.com)
	res := testDNSWithDialer(context.Background(), DNSTestRequest{
		Mode:     "plain",
		Endpoint: udp.LocalAddr().String(),
	}, dial)
	if !res.OK || res.Domain != "google.com" || res.RCode != "NOERROR" || len(res.Addresses) != 1 || res.Addresses[0] != "142.250.72.14" {
		t.Fatalf("default domain test failed: %+v", res)
	}

	// Custom domain
	res = testDNSWithDialer(context.Background(), DNSTestRequest{
		Mode:     "plain",
		Endpoint: udp.LocalAddr().String(),
		Domain:   "custom.example",
	}, dial)
	if !res.OK || res.Domain != "custom.example" || res.RCode != "NOERROR" || len(res.Addresses) != 1 || res.Addresses[0] != "203.0.113.42" {
		t.Fatalf("custom domain test failed: %+v", res)
	}

	// NXDOMAIN is still a valid server response
	res = testDNSWithDialer(context.Background(), DNSTestRequest{
		Mode:     "plain",
		Endpoint: udp.LocalAddr().String(),
		Domain:   "missing.example",
	}, dial)
	if !res.OK || res.RCode != "NXDOMAIN" || len(res.Addresses) != 0 {
		t.Fatalf("NXDOMAIN test failed: %+v", res)
	}

	// Invalid domain and invalid mode
	if res := testDNSWithDialer(context.Background(), DNSTestRequest{Mode: "plain", Endpoint: udp.LocalAddr().String(), Domain: "bad domain"}, dial); res.OK || res.Error == "" {
		t.Fatalf("expected invalid domain error, got %+v", res)
	}
	if res := testDNSWithDialer(context.Background(), DNSTestRequest{Mode: "off", Endpoint: "1.1.1.1"}, dial); res.OK || res.Error == "" {
		t.Fatalf("expected off mode error, got %+v", res)
	}
}

func TestDNSCacheHitAndTTLDecrement(t *testing.T) {
	udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()

	var upstreamHits atomic.Int32
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := udp.ReadFrom(buf)
			if err != nil {
				return
			}
			upstreamHits.Add(1)
			var msg dnsmessage.Message
			if err := msg.Unpack(buf[:n]); err != nil {
				continue
			}
			msg.Response = true
			msg.RecursionAvailable = true
			msg.Answers = []dnsmessage.Resource{{
				Header: dnsmessage.ResourceHeader{Name: msg.Questions[0].Name, Class: dnsmessage.ClassINET, TTL: 60},
				Body:   &dnsmessage.AResource{A: [4]byte{198, 51, 100, 7}},
			}}
			if wire, err := msg.Pack(); err == nil {
				udp.WriteTo(wire, from)
			}
		}
	}()

	f, err := newDNSForwarder(DNSConfig{Mode: "plain", Endpoint: udp.LocalAddr().String()}, (&net.Dialer{}).DialContext)
	if err != nil {
		t.Fatal(err)
	}
	defer f.close()

	now := time.Now()
	f.cache.now = func() time.Time { return now }

	q1 := dnsNamedTestQuery(t, "cached.example.", 1232)
	binary.BigEndian.PutUint16(q1[:2], 0x1001)
	r1 := f.answer(context.Background(), q1, false, 1232)
	if len(r1) == 0 || upstreamHits.Load() != 1 {
		t.Fatalf("expected 1 upstream hit, got %d", upstreamHits.Load())
	}

	// Advance 25 seconds; second query with a different ID must hit cache with TTL 35.
	now = now.Add(25 * time.Second)
	q2 := dnsNamedTestQuery(t, "CaChEd.example.", 1232)
	binary.BigEndian.PutUint16(q2[:2], 0x2002)
	r2 := f.answer(context.Background(), q2, false, 1232)
	if upstreamHits.Load() != 1 {
		t.Fatalf("expected cache hit without upstream call, got %d hits", upstreamHits.Load())
	}
	var parsed dnsmessage.Message
	if err := parsed.Unpack(r2); err != nil {
		t.Fatal(err)
	}
	if parsed.ID != 0x2002 || len(parsed.Questions) != 1 || parsed.Questions[0].Name.String() != "CaChEd.example." || len(parsed.Answers) != 1 || parsed.Answers[0].Header.TTL != 35 {
		t.Fatalf("unexpected cached response: ID=%#x TTL=%v", parsed.ID, parsed.Answers)
	}

	st := f.stats()
	if st.Queries != 2 || st.CacheHits != 1 || st.CacheEntries != 1 {
		t.Fatalf("unexpected DNS stats: %+v", st)
	}
	if len(st.RecentQueries) != 2 || st.RecentQueries[0].Domain != "CaChEd.example" || !st.RecentQueries[0].Cached || st.RecentQueries[1].Cached {
		t.Fatalf("unexpected recent DNS queries: %+v", st.RecentQueries)
	}

	// Advance past TTL (60s total) -> serve stale with a short TTL and
	// refresh from upstream in the background.
	beforeExpiry := upstreamHits.Load()
	now = now.Add(40 * time.Second)
	r3 := f.answer(context.Background(), q2, false, 1232)
	if err := parsed.Unpack(r3); err != nil {
		t.Fatal(err)
	}
	if len(parsed.Answers) != 1 || parsed.Answers[0].Header.TTL != dnsCacheStaleTTL {
		t.Fatalf("expected stale answer with TTL %d, got %v", dnsCacheStaleTTL, parsed.Answers)
	}
	waitFor(t, func() bool { return upstreamHits.Load() == beforeExpiry+1 })
	waitFor(t, func() bool {
		_, h, stale, ok := f.cache.get(q2, dnsmessage.Header{ID: 1, RecursionDesired: true}, parsed.Questions)
		return ok && !stale && h.RCode == dnsmessage.RCodeSuccess
	})

	// Beyond the stale window the entry is gone and the query goes upstream.
	before := upstreamHits.Load()
	now = now.Add(dnsCacheStaleWindow + 2*time.Minute)
	_ = f.answer(context.Background(), q2, false, 1232)
	if upstreamHits.Load() != before+1 {
		t.Fatalf("expected synchronous refetch after stale window, got %d hits (before %d)", upstreamHits.Load(), before)
	}

	t.Run("flush", func(t *testing.T) {
		(*dnsForwarder)(nil).flushCache()
		(&dnsForwarder{}).flushCache()
		key, ok := makeDNSCacheKey(q2, dnsmessage.Header{RecursionDesired: true}, parsed.Questions)
		if !ok || f.cache.len() != 1 {
			t.Fatal("expected a cached response before flush")
		}
		f.flightMu.Lock()
		f.staleFailUntil = map[dnsFlightKey]time.Time{{cache: key}: time.Now().Add(time.Minute)}
		f.flightMu.Unlock()

		f.flushCache()
		f.flightMu.Lock()
		backoffs := len(f.staleFailUntil)
		f.flightMu.Unlock()
		if entries := f.cache.len(); entries != 0 || backoffs != 0 {
			t.Fatalf("after flush, got %d cached entries and %d stale backoffs", entries, backoffs)
		}
		before := upstreamHits.Load()
		query := bytes.Clone(q2)
		binary.BigEndian.PutUint16(query[:2], 0x7319)
		reply := f.answer(context.Background(), query, false, 1232)
		checkDNSReply(t, reply, false, dnsmessage.RCodeSuccess)
		if hits := upstreamHits.Load(); hits != before+1 || f.cache.len() != 1 {
			t.Fatalf("expected one upstream refetch and a new cache entry, got %d new hits and %d entries", hits-before, f.cache.len())
		}
	})
}

func TestDNSRecentQueryCapacity(t *testing.T) {
	var f dnsForwarder
	const total = 105
	for i := 1; i <= total; i++ {
		name := dnsmessage.MustNewName(fmt.Sprintf("recent%d.example.", i))
		f.recordQuery([]dnsmessage.Question{{Name: name, Type: dnsmessage.TypeA}}, dnsmessage.RCodeSuccess, false, 0)
	}
	recent := f.stats().RecentQueries
	if len(recent) != 100 {
		t.Fatalf("got %d recent queries, want 100", len(recent))
	}
	for i, query := range recent {
		want := total - i
		if query.ID != uint64(want) || query.Domain != fmt.Sprintf("recent%d.example", want) {
			t.Fatalf("recent query %d = %+v, want ID %d and its domain", i, query, want)
		}
	}
}

func TestDNSHostTableServiceBindingHints(t *testing.T) {
	name := dnsmessage.MustNewName("Hints.Example.")
	ipv4 := []byte{0, 4, 0, 8, 192, 0, 2, 1, 192, 0, 2, 2}
	ipv6 := []byte{0, 6, 0, 32}
	for _, ip := range []string{"2001:db8::1", "2001:db8::2"} {
		addr := netip.MustParseAddr(ip).As16()
		ipv6 = append(ipv6, addr[:]...)
	}
	params := append(bytes.Clone(ipv4), ipv6...)
	pack := func(t *testing.T, typ dnsmessage.Type, ttl uint32, data []byte) []byte {
		t.Helper()
		msg := dnsmessage.Message{
			Header:    dnsmessage.Header{Response: true},
			Questions: []dnsmessage.Question{{Name: name, Type: typ, Class: dnsmessage.ClassINET}},
			Answers: []dnsmessage.Resource{{
				Header: dnsmessage.ResourceHeader{Name: name, Class: dnsmessage.ClassINET, TTL: ttl},
				Body:   &dnsmessage.UnknownResource{Type: typ, Data: data},
			}},
		}
		wire, err := msg.Pack()
		if err != nil {
			t.Fatal(err)
		}
		return wire
	}

	for _, tc := range []struct {
		typ    dnsmessage.Type
		ttl    uint32
		target []byte
		clamp  time.Duration
	}{
		{dnsTypeHTTPS, 1, []byte{0}, dnsHostMapMinTTL},
		{dnsTypeSVCB, 86400, []byte{3, 's', 'v', 'c', 0}, dnsHostMapMaxTTL},
	} {
		t.Run(dnsTypeString(tc.typ), func(t *testing.T) {
			table := newDNSHostTable()
			now := time.Now()
			table.now = func() time.Time { return now }
			rdata := append(append([]byte{0, 1}, tc.target...), params...)
			table.recordResponse("client", pack(t, tc.typ, tc.ttl, rdata))
			if got := table.len(); got != 4 {
				t.Fatalf("got %d host mappings, want 4", got)
			}
			for _, ip := range []string{"192.0.2.1", "192.0.2.2", "2001:db8::1", "2001:db8::2"} {
				if got := table.lookup("client", ip); got != "hints.example" {
					t.Errorf("lookup of %s = %q, want hints.example", ip, got)
				}
				if got := table.entries[dnsHostKey{client: "client", ip: ip}].expiresAt; !got.Equal(now.Add(tc.clamp)) {
					t.Errorf("TTL of %s = %s, want %s", ip, got.Sub(now), tc.clamp)
				}
			}
		})
	}

	for _, tc := range []struct {
		name         string
		data         []byte
		truncateWire bool
	}{
		{name: "AliasMode", data: append([]byte{0, 0, 3, 's', 'v', 'c', 0}, params...)},
		{name: "truncated priority", data: []byte{0}},
		{name: "truncated target", data: []byte{0, 1, 4, 's'}},
		{name: "compressed target", data: append([]byte{0, 1, 0xc0, 0x0c}, params...)},
		{name: "truncated param header", data: []byte{0, 1, 0, 0, 4, 0}},
		{name: "truncated param value after valid hint", data: append([]byte{0, 1, 0}, params[:len(params)-1]...)},
		{name: "invalid IPv4 hint size", data: []byte{0, 1, 0, 0, 4, 0, 3, 192, 0, 2}},
		{name: "invalid IPv6 hint size", data: []byte{0, 1, 0, 0, 6, 0, 1, 0x20}},
		{name: "empty hint", data: []byte{0, 1, 0, 0, 4, 0, 0}},
		{name: "truncated wire", data: append([]byte{0, 1, 0}, params...), truncateWire: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wire := pack(t, dnsTypeHTTPS, 60, tc.data)
			if tc.truncateWire {
				wire = wire[:len(wire)-1]
			}
			table := newDNSHostTable()
			table.recordResponse("client", wire)
			if got := table.len(); got != 0 {
				t.Fatalf("got %d host mappings, want none", got)
			}
		})
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not met before deadline")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestDNSCoalescesConcurrentQueries(t *testing.T) {
	udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	var upstreamHits atomic.Int32
	release := make(chan struct{})
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := udp.ReadFrom(buf)
			if err != nil {
				return
			}
			upstreamHits.Add(1)
			var msg dnsmessage.Message
			if err := msg.Unpack(buf[:n]); err != nil {
				continue
			}
			<-release
			msg.Response = true
			msg.RecursionAvailable = true
			msg.Answers = []dnsmessage.Resource{{
				Header: dnsmessage.ResourceHeader{Name: msg.Questions[0].Name, Class: dnsmessage.ClassINET, TTL: 60},
				Body:   &dnsmessage.AResource{A: [4]byte{198, 51, 100, 9}},
			}}
			if wire, err := msg.Pack(); err == nil {
				udp.WriteTo(wire, from)
			}
		}
	}()
	f, err := newDNSForwarder(DNSConfig{Mode: "plain", Endpoint: udp.LocalAddr().String()}, (&net.Dialer{}).DialContext)
	if err != nil {
		t.Fatal(err)
	}
	defer f.close()

	names := []string{"burst", "Burst", "bUrst", "buRst", "burSt", "bursT", "BURST", "BuRsT"}
	n := len(names)
	results := make(chan []byte, n)
	for i, label := range names {
		go func() {
			q := dnsNamedTestQuery(t, label+".example.", 1232)
			binary.BigEndian.PutUint16(q[:2], uint16(0x3000+i))
			results <- f.answer(context.Background(), q, false, 1232)
		}()
	}
	waitFor(t, func() bool { return upstreamHits.Load() >= 1 })
	time.Sleep(50 * time.Millisecond)
	close(release)
	ids := map[uint16]bool{}
	for range n {
		r := <-results
		var m dnsmessage.Message
		if err := m.Unpack(r); err != nil || len(m.Answers) != 1 {
			t.Fatalf("bad coalesced reply: %v %+v", err, m)
		}
		i := int(m.ID) - 0x3000
		if i < 0 || i >= len(names) {
			t.Fatalf("unexpected response ID %#x", m.ID)
		}
		name := names[i] + ".example."
		if len(m.Questions) != 1 || m.Questions[0].Name.String() != name {
			t.Fatalf("question for ID %#x: got %v, want %s", m.ID, m.Questions, name)
		}
		ids[m.ID] = true
	}
	if len(ids) != n {
		t.Fatalf("expected %d distinct reply IDs, got %d", n, len(ids))
	}
	if got := upstreamHits.Load(); got != 1 {
		t.Fatalf("expected 1 upstream exchange for concurrent identical queries, got %d", got)
	}
}

func TestDNSNegativeAnswerNotServedStale(t *testing.T) {
	c := newDNSCache()
	now := time.Now()
	c.now = func() time.Time { return now }
	q := []dnsmessage.Question{{Name: dnsmessage.MustNewName("gone.example."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}
	h := dnsmessage.Header{ID: 1, RecursionDesired: true}
	msg := dnsmessage.Message{Header: dnsmessage.Header{ID: 1, Response: true, RCode: dnsmessage.RCodeNameError}, Questions: q,
		Authorities: []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q[0].Name, Class: dnsmessage.ClassINET, TTL: 30},
			Body: &dnsmessage.SOAResource{NS: q[0].Name, MBox: q[0].Name, MinTTL: 30}}}}
	wire, err := msg.Pack()
	if err != nil {
		t.Fatal(err)
	}
	query, err := (&dnsmessage.Message{Header: h, Questions: q}).Pack()
	if err != nil {
		t.Fatal(err)
	}
	key, _ := makeDNSCacheKey(query, h, q)
	c.put(key, msg.Header, wire)
	if _, _, stale, ok := c.get(query, h, q); !ok || stale {
		t.Fatalf("expected fresh negative hit")
	}
	now = now.Add(31 * time.Second)
	if _, _, _, ok := c.get(query, h, q); ok {
		t.Fatalf("expired NXDOMAIN must not be served stale")
	}
}

func TestWireGuardTrafficDomainMapping(t *testing.T) {
	// Local TCP echo server on a non-loopback host IP (gVisor drops loopback destinations)
	echoLn, err := net.Listen("tcp4", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	route, err := net.Dial("udp", "192.0.2.1:80")
	if err != nil {
		t.Fatal(err)
	}
	hostIP := route.LocalAddr().(*net.UDPAddr).IP.To4()
	route.Close()
	if hostIP == nil {
		t.Fatal("could not determine local IPv4 address")
	}
	echoAddr := net.JoinHostPort(hostIP.String(), fmt.Sprint(echoLn.Addr().(*net.TCPAddr).Port))
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				io.Copy(conn, conn)
			}(c)
		}
	}()

	// Local DNS server returning hostIP for "echo.example."
	dnsUDP, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer dnsUDP.Close()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := dnsUDP.ReadFrom(buf)
			if err != nil {
				return
			}
			var msg dnsmessage.Message
			if err := msg.Unpack(buf[:n]); err != nil || len(msg.Questions) == 0 {
				continue
			}
			msg.Response = true
			msg.RecursionAvailable = true
			msg.Answers = []dnsmessage.Resource{{
				Header: dnsmessage.ResourceHeader{Name: msg.Questions[0].Name, Class: dnsmessage.ClassINET, TTL: 60},
				Body:   &dnsmessage.AResource{A: [4]byte{hostIP[0], hostIP[1], hostIP[2], hostIP[3]}},
			}}
			if wire, err := msg.Pack(); err == nil {
				dnsUDP.WriteTo(wire, from)
			}
		}
	}()

	sp, spub := pair(t)
	cp, cpub := pair(t)
	wgPort := freePort(t, "udp")
	useHostTestEgress(t)
	if err := start(Config{
		PrivateKey: sp, PeerPublicKey: cpub, WireGuardPort: wgPort,
		DNSForwarding: DNSConfig{Mode: "plain", Endpoint: dnsUDP.LocalAddr().String()},
	}); err != nil {
		t.Fatal(err)
	}
	defer func() { current.stop(); current = nil }()

	tun, ns, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.77.0.2")}, nil, 1280)
	if err != nil {
		t.Fatal(err)
	}
	client := device.NewDevice(tun, conn.NewDefaultBind(), device.NewLogger(device.LogLevelError, "test: "))
	defer client.Close()
	priv, _ := keyHex(cp)
	pub, _ := keyHex(spub)
	if err := client.IpcSet(fmt.Sprintf("private_key=%s\npublic_key=%s\nendpoint=127.0.0.1:%d\nallowed_ip=0.0.0.0/0\n", priv, pub, wgPort)); err != nil {
		t.Fatal(err)
	}
	if err := client.Up(); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// 1. Resolve echo.example. -> 127.0.0.1 via intercepted DNS
	dc, err := ns.DialContext(ctx, "udp", "192.0.2.53:53")
	if err != nil {
		t.Fatal(err)
	}
	q, _ := (&dnsmessage.Message{
		Header:    dnsmessage.Header{ID: 0x5555, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("echo.example."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
	}).Pack()
	dc.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := dc.Write(q); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 1500)
	if _, err := dc.Read(buf); err != nil {
		t.Fatal(err)
	}
	dc.Close()

	// 2. Connect to hostIP:<echoPort> through WireGuard and exchange payload
	tc, err := ns.DialContext(ctx, "tcp", echoAddr)
	if err != nil {
		t.Fatal(err)
	}
	tc.SetDeadline(time.Now().Add(5 * time.Second))
	payload := []byte("hello domain traffic")
	if _, err := tc.Write(payload); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(tc, got); err != nil {
		t.Fatal(err)
	}
	tc.Close()

	// 3. Verify traffic history recorded the domain name "echo.example"
	records := current.history.snapshot()
	foundDomain := false
	for _, r := range records {
		if r.Host == "echo.example" && r.Uploaded > 0 && r.Downloaded > 0 {
			foundDomain = true
		}
	}
	if !foundDomain {
		t.Fatalf("expected traffic record for echo.example, got %+v", records)
	}
	if st := current.tun.dns.stats(); st.HostMappings < 1 || st.Queries < 1 {
		t.Fatalf("unexpected DNS runtime stats: %+v", st)
	}
}

// A DoH connection that stops answering (cellular congestion, a dead NAT
// binding) must not fail every lookup: the hedge on the second connection
// answers, and later lookups prefer the connection that worked.
func TestDoHHedgesStalledConnection(t *testing.T) {
	var stalled sync.Map // remote addr of the connection that never answers
	var first atomic.Bool
	doh := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if first.CompareAndSwap(false, true) {
			stalled.Store(r.RemoteAddr, true)
		}
		if _, ok := stalled.Load(r.RemoteAddr); ok {
			<-r.Context().Done()
			return
		}
		query, _ := io.ReadAll(r.Body)
		reply, err := dnsTestReply(query, false)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", dnsMediaType)
		w.Write(reply)
	}))
	doh.EnableHTTP2 = true
	doh.StartTLS()
	defer doh.Close()

	f, err := newDNSForwarder(DNSConfig{Mode: "doh", Endpoint: doh.URL + "/dns-query"}, (&net.Dialer{}).DialContext)
	if err != nil {
		t.Fatal(err)
	}
	defer f.close()
	f.dohTLS.RootCAs = doh.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs

	start := time.Now()
	checkDNSReply(t, f.answer(context.Background(), dnsTestQuery(t, 1232), false, 1232), false, dnsmessage.RCodeSuccess)
	if elapsed := time.Since(start); elapsed > dnsDoHHedgeDelay+time.Second {
		t.Fatalf("hedged answer took %v", elapsed)
	}
	// The cache would answer a repeat; ask a different name so it goes upstream.
	start = time.Now()
	checkDNSReply(t, f.answer(context.Background(), dnsNamedTestQuery(t, "second.example.", 1232), false, 1232), false, dnsmessage.RCodeSuccess)
	if elapsed := time.Since(start); elapsed > dnsDoHHedgeDelay/2 {
		t.Fatalf("second lookup did not prefer the healthy connection: %v", elapsed)
	}
}

func TestDNSCacheEDNSAndMinimumTTL(t *testing.T) {
	c := newDNSCache()
	now := time.Now()
	c.now = func() time.Time { return now }
	plain := dnsTestQuery(t, 0)
	edns := dnsTestQuery(t, 1232)
	do := bytes.Clone(edns)
	do[len(do)-4] = 0x80 // DO in the final empty OPT record.
	queries := [][]byte{plain, edns, do}
	for i, query := range queries {
		var m dnsmessage.Message
		if err := m.Unpack(query); err != nil {
			t.Fatal(err)
		}
		key, ok := makeDNSCacheKey(query, m.Header, m.Questions)
		if !ok || key.edns != (i > 0) || key.dnssecOK != (i == 2) {
			t.Fatalf("unexpected key for query %d: %+v", i, key)
		}
		m.Response = true
		m.Answers = []dnsmessage.Resource{{
			Header: dnsmessage.ResourceHeader{Name: m.Questions[0].Name, Class: dnsmessage.ClassINET, TTL: 1},
			Body:   &dnsmessage.AResource{A: [4]byte{192, 0, 2, byte(i + 1)}},
		}}
		wire, err := m.Pack()
		if err != nil {
			t.Fatal(err)
		}
		c.put(key, m.Header, wire)
	}
	now = now.Add(dnsCacheMinTTL - time.Second)
	for i, query := range queries {
		var m dnsmessage.Message
		if err := m.Unpack(query); err != nil {
			t.Fatal(err)
		}
		wire, _, stale, ok := c.get(query, m.Header, m.Questions)
		if !ok || stale {
			t.Fatalf("query %d missed fresh cache", i)
		}
		if err := m.Unpack(wire); err != nil {
			t.Fatal(err)
		}
		if a := m.Answers[0]; a.Header.TTL != 1 || a.Body.(*dnsmessage.AResource).A[3] != byte(i+1) {
			t.Fatalf("query %d returned incorrect answer: %+v", i, a)
		}
	}
}

func TestDNSStaleRefreshDeduplicationAndBackoff(t *testing.T) {
	var calls atomic.Int32
	release := make(chan struct{})
	f, err := newDNSForwarder(DNSConfig{Mode: "plain", Endpoint: "127.0.0.1:53"}, func(ctx context.Context, _, _ string) (net.Conn, error) {
		calls.Add(1)
		select {
		case <-release:
		case <-ctx.Done():
		}
		return nil, fmt.Errorf("test upstream unavailable")
	})
	if err != nil {
		t.Fatal(err)
	}
	defer f.close()
	query := dnsTestQuery(t, 1232)
	var m dnsmessage.Message
	if err := m.Unpack(query); err != nil {
		t.Fatal(err)
	}
	refresh := func() { f.refreshStale(query, false, 1232, m.Header, m.Questions) }
	refresh()
	waitFor(t, func() bool { return calls.Load() > 0 })
	for range 20 {
		refresh()
	}
	close(release)
	f.bg.Wait()
	for range 20 {
		refresh()
	}
	f.bg.Wait()
	if got := calls.Load(); got != 1 {
		t.Fatalf("got %d upstream calls, want 1", got)
	}
	cacheKey, _ := makeDNSCacheKey(query, m.Header, m.Questions)
	key := dnsFlightKey{cache: cacheKey}
	f.flightMu.Lock()
	until := f.staleFailUntil[key]
	f.staleFailUntil[key] = time.Now().Add(-time.Second)
	f.flightMu.Unlock()
	if !until.After(time.Now()) {
		t.Fatal("missing active failure backoff")
	}
	refresh()
	f.bg.Wait()
	if got := calls.Load(); got != 2 {
		t.Fatalf("got %d upstream calls after backoff expired, want 2", got)
	}
}

type stubAddrConn struct {
	net.Conn
	remote net.Addr
}

func (c stubAddrConn) RemoteAddr() net.Addr { return c.remote }
func (c stubAddrConn) Close() error         { return nil }

func TestDoHCachedDialerCachesAndFallsBack(t *testing.T) {
	var dialed []string
	failCached := false
	resolved := &net.TCPAddr{IP: net.ParseIP("2606:4700:4700::1111"), Port: 443}
	d := newDoHCachedDialer(func(_ context.Context, _, addr string) (net.Conn, error) {
		dialed = append(dialed, addr)
		if failCached && addr == "[2606:4700:4700::1111]:443" {
			return nil, errors.New("cached IP unreachable")
		}
		return stubAddrConn{remote: resolved}, nil
	})
	now := time.Now()
	d.now = func() time.Time { return now }

	// First dial resolves hostname and caches the global IPv6 remote address.
	c, err := d.dial(context.Background(), "tcp", "cloudflare-dns.com:443")
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	// Second dial uses the cached IP directly.
	c, err = d.dial(context.Background(), "tcp", "cloudflare-dns.com:443")
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	// Third dial fails on cached IP and falls back to hostname.
	failCached = true
	c, err = d.dial(context.Background(), "tcp", "cloudflare-dns.com:443")
	if err != nil {
		t.Fatal(err)
	}
	c.Close()

	want := []string{
		"cloudflare-dns.com:443",
		"[2606:4700:4700::1111]:443",
		"[2606:4700:4700::1111]:443",
		"cloudflare-dns.com:443",
	}
	if len(dialed) != len(want) {
		t.Fatalf("dialed = %v, want %v", dialed, want)
	}
	for i := range want {
		if dialed[i] != want[i] {
			t.Fatalf("dialed[%d] = %q, want %q (all=%v)", i, dialed[i], want[i], dialed)
		}
	}
}

func TestDoHRetriesStaleConnection(t *testing.T) {
	var attempts atomic.Int32
	doh := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if attempts.Add(1) == 1 {
			// Abruptly tear down the first connection to simulate a dead idle stream.
			if hj, ok := w.(http.Hijacker); ok {
				if conn, _, err := hj.Hijack(); err == nil {
					conn.Close()
					return
				}
			}
		}
		query, _ := io.ReadAll(r.Body)
		reply, err := dnsTestReply(query, false)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", dnsMediaType)
		w.Write(reply)
	}))
	doh.StartTLS()
	defer doh.Close()

	f, err := newDNSForwarder(DNSConfig{Mode: "doh", Endpoint: doh.URL + "/dns-query"}, (&net.Dialer{}).DialContext)
	if err != nil {
		t.Fatal(err)
	}
	defer f.close()
	f.dohTLS.RootCAs = doh.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	// Disable lane 2 so recovery is verified on lane 0's single-attempt retry.
	f.doh[1] = nil

	reply := f.answer(context.Background(), dnsTestQuery(t, 1232), false, 1232)
	checkDNSReply(t, reply, false, dnsmessage.RCodeSuccess)
	if got := attempts.Load(); got < 2 {
		t.Fatalf("expected retry after connection drop, got %d attempt(s)", got)
	}
}
