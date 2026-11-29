package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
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
	off := false
	config := Config{
		PrivateKey: sp, PeerPublicKey: cpub, WireGuardPort: wgPort, EnableSOCKS: &off,
		DNSForwarding: DNSConfig{Mode: "plain", Endpoint: upstream.Addr().String()},
	}
	if err := start(config); err != nil {
		t.Fatal(err)
	}
	defer func() { current.stop(); current = nil }()
	if err := current.configure(config); err != nil {
		t.Fatal(err)
	}
	changed := config
	changed.DNSForwarding = DNSConfig{}
	if err := current.configure(changed); err == nil {
		t.Fatal("changed DNS forwarding while WireGuard was active")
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
			if f.http != nil {
				defer f.http.CloseIdleConnections()
			}
			if test.trust && f.http != nil {
				f.http.Transport.(*http.Transport).TLSClientConfig = &tls.Config{RootCAs: roots}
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
	off := false
	if err := start(Config{
		PrivateKey: sp, PeerPublicKey: cpub, WireGuardPort: wgPort, EnableSOCKS: &off,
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
	q2 := dnsNamedTestQuery(t, "cached.example.", 1232)
	binary.BigEndian.PutUint16(q2[:2], 0x2002)
	r2 := f.answer(context.Background(), q2, false, 1232)
	if upstreamHits.Load() != 1 {
		t.Fatalf("expected cache hit without upstream call, got %d hits", upstreamHits.Load())
	}
	var parsed dnsmessage.Message
	if err := parsed.Unpack(r2); err != nil {
		t.Fatal(err)
	}
	if parsed.ID != 0x2002 || len(parsed.Answers) != 1 || parsed.Answers[0].Header.TTL != 35 {
		t.Fatalf("unexpected cached response: ID=%#x TTL=%v", parsed.ID, parsed.Answers)
	}

	st := f.stats()
	if st.Queries != 2 || st.CacheHits != 1 || st.CacheEntries != 1 {
		t.Fatalf("unexpected DNS stats: %+v", st)
	}
	if len(st.RecentQueries) != 2 || st.RecentQueries[0].Domain != "cached.example" || !st.RecentQueries[0].Cached || st.RecentQueries[1].Cached {
		t.Fatalf("unexpected recent DNS queries: %+v", st.RecentQueries)
	}

	// Verify ring buffer caps RecentQueries at 5 entries (newest first).
	for i := range 6 {
		_ = f.answer(context.Background(), dnsNamedTestQuery(t, fmt.Sprintf("recent%d.example.", i), 1232), false, 1232)
	}
	st = f.stats()
	if len(st.RecentQueries) != dnsRecentQueryMax || st.RecentQueries[0].Domain != "recent5.example" {
		t.Fatalf("expected %d recent queries with recent5.example first, got %+v", dnsRecentQueryMax, st.RecentQueries)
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
		_, h, stale, ok := f.cache.get(dnsmessage.Header{ID: 1, RecursionDesired: true}, parsed.Questions)
		return ok && !stale && h.RCode == dnsmessage.RCodeSuccess
	})

	// Beyond the stale window the entry is gone and the query goes upstream.
	before := upstreamHits.Load()
	now = now.Add(dnsCacheStaleWindow + 2*time.Minute)
	_ = f.answer(context.Background(), q2, false, 1232)
	if upstreamHits.Load() != before+1 {
		t.Fatalf("expected synchronous refetch after stale window, got %d hits (before %d)", upstreamHits.Load(), before)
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

	const n = 8
	results := make(chan []byte, n)
	for i := range n {
		go func() {
			q := dnsNamedTestQuery(t, "burst.example.", 1232)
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
	c.put(h, q, msg.Header, wire)
	if _, _, stale, ok := c.get(h, q); !ok || stale {
		t.Fatalf("expected fresh negative hit")
	}
	now = now.Add(31 * time.Second)
	if _, _, _, ok := c.get(h, q); ok {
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
	off := false
	if err := start(Config{
		PrivateKey: sp, PeerPublicKey: cpub, WireGuardPort: wgPort, EnableSOCKS: &off,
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
