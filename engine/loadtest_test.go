package main

// Traffic test environment: runs the real engine (WireGuard server, gateway,
// DNS forwarder) with its egress routed through an emulated cellular link,
// saturates the downlink with bulk downloads from a WireGuard client, and
// measures what other traffic experiences meanwhile.
//
//	scripts/traffic-test.sh                  # defaults below
//	LP_DOWN_MBPS=10 LP_BUFFER_MS=1000 scripts/traffic-test.sh
//
// Knobs (environment):
//
//	LP_DOWN_MBPS / LP_UP_MBPS  cellular rates            (20 / 5)
//	LP_RTT_MS                  base round trip            (40)
//	LP_BUFFER_MS               carrier queue, in ms of downlink at full rate (500)
//	LP_BULK                    concurrent bulk downloads  (4)
//	LP_IDLE_S / LP_LOAD_S      phase lengths in seconds   (5 / 20)
//	LP_DNS                     doh | plain | off          (doh)
//	LP_CHURN                   background new connections per second, like
//	                           apps and browsers opening sockets (0)
//	LP_OUTAGE_S                blackhole the cellular link this many seconds
//	                           halfway through the load phase (0 = none), then
//	                           report how long new connections take to recover
//	LP_LOADTEST_OUT            also write the report as JSON to this path

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

const (
	loadBulkAddr  = "198.51.100.10:80"
	loadSmallAddr = "198.51.100.20:80"
	loadDNSHost   = "198.51.100.53"
)

func envFloat(key string, def float64) float64 {
	if v, err := strconv.ParseFloat(os.Getenv(key), 64); err == nil && v > 0 {
		return v
	}
	return def
}

func envInt(key string, def int) int { return int(envFloat(key, float64(def))) }

type loadSample struct {
	phase string
	start time.Time
	ms    float64
	err   bool
}

type loadRecorder struct {
	mu      sync.Mutex
	samples map[string][]loadSample
}

func (r *loadRecorder) add(kind, phase string, d time.Duration, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.samples == nil {
		r.samples = map[string][]loadSample{}
	}
	r.samples[kind] = append(r.samples[kind], loadSample{phase, time.Now().Add(-d), float64(d.Microseconds()) / 1000, err != nil})
}

// recovery is how long after the link came back the first probe of kind
// that started after the restore succeeded, and how many failed first.
func (r *loadRecorder) recovery(kind string, restored time.Time) (time.Duration, int, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	failed := 0
	var best time.Time
	for _, s := range r.samples[kind] {
		if s.start.Before(restored) {
			continue
		}
		if s.err {
			failed++
			continue
		}
		done := s.start.Add(time.Duration(s.ms * float64(time.Millisecond)))
		if best.IsZero() || done.Before(best) {
			best = done
		}
	}
	if best.IsZero() {
		return 0, failed, false
	}
	return best.Sub(restored), failed, true
}

type LoadStat struct {
	Count    int     `json:"count"`
	Failures int     `json:"failures"`
	P50      float64 `json:"p50Ms"`
	P95      float64 `json:"p95Ms"`
	P99      float64 `json:"p99Ms"`
	Max      float64 `json:"maxMs"`
}

func (r *loadRecorder) stat(kind, phase string) LoadStat {
	r.mu.Lock()
	defer r.mu.Unlock()
	var ok []float64
	st := LoadStat{}
	for _, s := range r.samples[kind] {
		if s.phase != phase {
			continue
		}
		st.Count++
		if s.err {
			st.Failures++
			continue
		}
		ok = append(ok, s.ms)
	}
	if len(ok) == 0 {
		return st
	}
	sort.Float64s(ok)
	pick := func(p float64) float64 { return ok[min(len(ok)-1, int(float64(len(ok))*p))] }
	st.P50, st.P95, st.P99, st.Max = pick(0.50), pick(0.95), pick(0.99), ok[len(ok)-1]
	return st
}

type LoadReport struct {
	Config struct {
		DownMbps, UpMbps float64
		RTTms, BufferMs  int
		Bulk             int
		DNS              string
		IdleS, LoadS     int
		OutageS          int
		Churn            int
	} `json:"config"`
	Recovery map[string]float64             `json:"recoveryMs,omitempty"`
	Phases   map[string]map[string]LoadStat `json:"phases"`
	Bulk     struct {
		Mbps        float64 `json:"mbps"`
		Utilisation float64 `json:"utilisation"`
	} `json:"bulk"`
	Link struct {
		DownDrops, UpDrops int64
		DownMaxQueueMs     float64
		TunQueueMax        int64
	} `json:"link"`
}

func selfSignedTLS(t *testing.T, ip string) (*tls.Config, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "loadtest DoH"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IPAddresses:           []net.IP{net.ParseIP(ip)},
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		NextProtos:   []string{"h2", "http/1.1"},
	}, pool
}

// startLoadServers runs the "internet": a bulk source, a small-object server
// for connect/TTFB probes, and an authoritative-looking DNS server over UDP
// and DoH.
func startLoadServers(t *testing.T, n *netemNetwork) *x509.CertPool {
	t.Helper()
	serve := func(addr string, h http.Handler, tlsConfig *tls.Config) {
		l, err := n.ListenTCP(addr)
		if err != nil {
			t.Fatal(err)
		}
		if tlsConfig != nil {
			l = tls.NewListener(l, tlsConfig)
		}
		srv := &http.Server{Handler: h, TLSConfig: tlsConfig}
		go srv.Serve(l)
		t.Cleanup(func() { srv.Close() })
	}
	chunk := make([]byte, 64*1024)
	serve(loadBulkAddr, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		for {
			if _, err := w.Write(chunk); err != nil {
				return
			}
		}
	}), nil)
	small := strings.Repeat("s", 4096)
	serve(loadSmallAddr, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, small)
	}), nil)

	tlsConfig, roots := selfSignedTLS(t, loadDNSHost)
	serve(loadDNSHost+":443", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q, _ := io.ReadAll(r.Body)
		reply, err := dnsTestReply(q, false)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", dnsMediaType)
		w.Write(reply)
	}), tlsConfig)

	udp, err := n.ListenUDP(loadDNSHost + ":53")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { udp.Close() })
	go func() {
		b := make([]byte, 4096)
		for {
			k, from, err := udp.ReadFrom(b)
			if err != nil {
				return
			}
			if reply, err := dnsTestReply(b[:k], false); err == nil {
				udp.WriteTo(reply, from)
			}
		}
	}()
	return roots
}

func TestTrafficLoad(t *testing.T) {
	if os.Getenv("LP_LOADTEST") == "" {
		t.Skip("set LP_LOADTEST=1 (or run scripts/traffic-test.sh)")
	}
	var report LoadReport
	cfg := &report.Config
	cfg.DownMbps, cfg.UpMbps = envFloat("LP_DOWN_MBPS", 20), envFloat("LP_UP_MBPS", 5)
	cfg.RTTms, cfg.BufferMs = envInt("LP_RTT_MS", 40), envInt("LP_BUFFER_MS", 500)
	cfg.Bulk = envInt("LP_BULK", 4)
	cfg.IdleS, cfg.LoadS = envInt("LP_IDLE_S", 5), envInt("LP_LOAD_S", 20)
	cfg.OutageS = int(envFloat("LP_OUTAGE_S", 0))
	cfg.Churn = int(envFloat("LP_CHURN", 0))
	cfg.DNS = os.Getenv("LP_DNS")
	if cfg.DNS == "" {
		cfg.DNS = "doh"
	}

	network, err := newNetemNetwork(netemConfig{DownMbps: cfg.DownMbps, UpMbps: cfg.UpMbps, RTTms: cfg.RTTms, BufferMs: cfg.BufferMs})
	if err != nil {
		t.Fatal(err)
	}
	defer network.Close()
	roots := startLoadServers(t, network)

	dns := DNSConfig{}
	switch cfg.DNS {
	case "doh":
		dns = DNSConfig{Mode: "doh", Endpoint: "https://" + loadDNSHost + "/dns-query"}
	case "plain":
		dns = DNSConfig{Mode: "plain", Endpoint: loadDNSHost}
	case "off":
	default:
		t.Fatalf("LP_DNS=%q: want doh, plain or off", cfg.DNS)
	}

	testDialHook = network.Dial
	defer func() { testDialHook = nil }()
	sp, spub := pair(t)
	cp, cpub := pair(t)
	const mtu = 1420
	wgport := freePort(t, "udp")
	if err := start(Config{PrivateKey: sp, PeerPublicKey: cpub, WireGuardPort: wgport, WireGuardMTU: mtu, DNSForwarding: dns, IngressQoS: os.Getenv("LP_QOS") == "1"}); err != nil {
		t.Fatal(err)
	}
	defer func() { current.stop(); current = nil }()
	if f := current.tun.dns; f != nil && f.dohTLS != nil {
		f.dohTLS.RootCAs = roots
	}

	tun, ns, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.77.0.2")}, nil, mtu)
	if err != nil {
		t.Fatal(err)
	}
	client := device.NewDevice(tun, conn.NewDefaultBind(), device.NewLogger(device.LogLevelError, "loadtest: "))
	defer client.Close()
	priv, _ := keyHex(cp)
	pub, _ := keyHex(spub)
	if err := client.IpcSet(fmt.Sprintf("private_key=%s\npublic_key=%s\nendpoint=127.0.0.1:%d\nallowed_ip=0.0.0.0/0\n", priv, pub, wgport)); err != nil {
		t.Fatal(err)
	}
	if err := client.Up(); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var phase atomic.Value
	phase.Store("idle")
	rec := &loadRecorder{}
	var probes sync.WaitGroup
	var dnsSeq atomic.Int64

	probeDNS := func() {
		defer probes.Done()
		p := phase.Load().(string)
		name := fmt.Sprintf("q%d.loadtest.example.", dnsSeq.Add(1))
		msg := dnsmessage.Message{
			Header:    dnsmessage.Header{ID: uint16(dnsSeq.Load()), RecursionDesired: true},
			Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
		}
		q, _ := msg.Pack()
		t0 := time.Now()
		err := func() error {
			c, err := ns.DialContext(ctx, "udp", loadDNSHost+":53")
			if err != nil {
				return err
			}
			defer c.Close()
			// Like a stub resolver: 5 s budget, no retries, so a timeout here
			// is what an app would see.
			c.SetDeadline(t0.Add(5 * time.Second))
			if _, err := c.Write(q); err != nil {
				return err
			}
			b := make([]byte, 4096)
			k, err := c.Read(b)
			if err != nil {
				return err
			}
			var reply dnsmessage.Message
			if err := reply.Unpack(b[:k]); err != nil {
				return err
			}
			if reply.RCode != dnsmessage.RCodeSuccess {
				return fmt.Errorf("rcode %v", reply.RCode)
			}
			return nil
		}()
		rec.add("dns", p, time.Since(t0), err)
	}

	probeHTTP := func() {
		defer probes.Done()
		p := phase.Load().(string)
		t0 := time.Now()
		dctx, dcancel := context.WithTimeout(ctx, 15*time.Second)
		defer dcancel()
		c, err := ns.DialContext(dctx, "tcp", loadSmallAddr)
		rec.add("connect", p, time.Since(t0), err)
		if err != nil {
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(15 * time.Second))
		t1 := time.Now()
		fmt.Fprint(c, "GET /small HTTP/1.1\r\nHost: small\r\nConnection: close\r\n\r\n")
		br := bufio.NewReader(c)
		_, err = br.Peek(1)
		rec.add("ttfb", p, time.Since(t1), err)
		if err == nil {
			_, err = io.Copy(io.Discard, br)
		}
		rec.add("small_total", p, time.Since(t0), err)
	}

	// Probes keep ctx (their own deadlines bound them); stopping the tickers
	// must not cancel probes in flight and count them as failures.
	tickCtx, stopTicks := context.WithCancel(ctx)
	ticker := func(every time.Duration, f func()) {
		go func() {
			tk := time.NewTicker(every)
			defer tk.Stop()
			for {
				select {
				case <-tickCtx.Done():
					return
				case <-tk.C:
					probes.Add(1)
					go f()
				}
			}
		}()
	}
	ticker(250*time.Millisecond, probeDNS)
	ticker(500*time.Millisecond, probeHTTP)
	if cfg.Churn > 0 {
		// Background sockets behave like app traffic: a 20 s connect budget
		// (roughly where URLSession/browsers give up), then a small request.
		ticker(time.Second/time.Duration(cfg.Churn), func() {
			defer probes.Done()
			p := phase.Load().(string)
			t0 := time.Now()
			dctx, dcancel := context.WithTimeout(ctx, 20*time.Second)
			defer dcancel()
			c, err := ns.DialContext(dctx, "tcp", loadSmallAddr)
			if err == nil {
				c.SetDeadline(time.Now().Add(20 * time.Second))
				fmt.Fprint(c, "GET /small HTTP/1.1\r\nHost: small\r\nConnection: close\r\n\r\n")
				_, err = io.Copy(io.Discard, c)
				c.Close()
			}
			rec.add("churn", p, time.Since(t0), err)
		})
	}

	// Idle phase: baseline latency on an empty link.
	time.Sleep(time.Duration(cfg.IdleS) * time.Second)

	phase.Store("load")
	var bulkBytes atomic.Int64
	bulkCtx, bulkCancel := context.WithCancel(ctx)
	var bulk sync.WaitGroup
	for i := 0; i < cfg.Bulk; i++ {
		bulk.Add(1)
		go func() {
			defer bulk.Done()
			for bulkCtx.Err() == nil {
				c, err := ns.DialContext(bulkCtx, "tcp", loadBulkAddr)
				if err != nil {
					time.Sleep(100 * time.Millisecond)
					continue
				}
				stop := context.AfterFunc(bulkCtx, func() { c.Close() })
				fmt.Fprint(c, "GET /bulk HTTP/1.1\r\nHost: bulk\r\n\r\n")
				b := make([]byte, 64*1024)
				for {
					k, err := c.Read(b)
					bulkBytes.Add(int64(k))
					if err != nil {
						break
					}
				}
				stop()
				c.Close()
			}
		}()
	}
	loadStart := time.Now()
	var maxQueue time.Duration
	outageAt := time.Duration(cfg.LoadS) * time.Second / 2
	var restored time.Time
	for time.Since(loadStart) < time.Duration(cfg.LoadS)*time.Second {
		time.Sleep(100 * time.Millisecond)
		maxQueue = max(maxQueue, network.Down.QueueDelay())
		if cfg.OutageS > 0 && restored.IsZero() && time.Since(loadStart) >= outageAt {
			phase.Store("outage")
			network.Down.Blackhole.Store(true)
			network.Up.Blackhole.Store(true)
			time.Sleep(time.Duration(cfg.OutageS) * time.Second)
			network.Down.Blackhole.Store(false)
			network.Up.Blackhole.Store(false)
			restored = time.Now()
			phase.Store("after")
			// Give recovery its own full window regardless of LP_LOAD_S.
			loadStart = loadStart.Add(time.Duration(cfg.OutageS) * time.Second)
		}
	}
	elapsed := time.Since(loadStart)
	received := bulkBytes.Load()
	phase.Store("drain")
	stopTicks()
	bulkCancel()
	bulk.Wait()
	probes.Wait()

	phases := []string{"idle", "load"}
	if cfg.OutageS > 0 {
		phases = append(phases, "outage", "after")
		report.Recovery = map[string]float64{}
	}
	report.Phases = map[string]map[string]LoadStat{}
	for _, p := range phases {
		report.Phases[p] = map[string]LoadStat{}
		for _, k := range []string{"dns", "connect", "ttfb", "small_total", "churn"} {
			report.Phases[p][k] = rec.stat(k, p)
		}
	}
	report.Bulk.Mbps = float64(received) * 8 / elapsed.Seconds() / 1e6
	report.Bulk.Utilisation = report.Bulk.Mbps / cfg.DownMbps
	report.Link.DownDrops, report.Link.UpDrops = network.Down.Dropped.Load(), network.Up.Dropped.Load()
	report.Link.DownMaxQueueMs = float64(maxQueue.Microseconds()) / 1000
	report.Link.TunQueueMax = current.profiler.tunQueueMax.Load()

	var out strings.Builder
	fmt.Fprintf(&out, "\nlink: down %.0f Mbps, up %.0f Mbps, RTT %d ms, carrier buffer %d ms | %d bulk downloads | DNS %s | churn %d conn/s\n",
		cfg.DownMbps, cfg.UpMbps, cfg.RTTms, cfg.BufferMs, cfg.Bulk, cfg.DNS, cfg.Churn)
	snap := current.profiler.snapshot()
	td := snap.Stages["tcp_dial"]
	fmt.Fprintf(&out, "engine: outbound dials in flight max %d | tcp dial %+v | p99 %.0f ms max %.0f ms\n",
		snap.ActiveDialsMax, snap.TCPDialOutcomes, td.P99Ms, td.MaxMs)
	fmt.Fprintf(&out, "bulk: %.1f Mbps (%.0f%% of link) | carrier queue max %.0f ms, drops down %d up %d | tunnel queue max %d pkts\n\n",
		report.Bulk.Mbps, report.Bulk.Utilisation*100, report.Link.DownMaxQueueMs, report.Link.DownDrops, report.Link.UpDrops, report.Link.TunQueueMax)
	if cfg.OutageS > 0 {
		fmt.Fprintf(&out, "outage: %d s blackhole mid-load; recovery after restore (first success / failures first):\n", cfg.OutageS)
		for _, k := range []string{"dns", "connect", "small_total"} {
			d, failed, ok := rec.recovery(k, restored)
			if ok {
				report.Recovery[k] = float64(d.Milliseconds())
				fmt.Fprintf(&out, "  %-12s %7.0f ms  (%d failed first)\n", k, float64(d.Milliseconds()), failed)
			} else {
				report.Recovery[k] = -1
				fmt.Fprintf(&out, "  %-12s  never   (%d failed)\n", k, failed)
			}
		}
		fmt.Fprintln(&out)
	}
	fmt.Fprintf(&out, "%-6s %-12s %6s %6s %9s %9s %9s %9s\n", "phase", "probe", "n", "fail", "p50 ms", "p95 ms", "p99 ms", "max ms")
	for _, p := range phases {
		for _, k := range []string{"dns", "connect", "ttfb", "small_total", "churn"} {
			s := report.Phases[p][k]
			if s.Count == 0 {
				continue
			}
			fmt.Fprintf(&out, "%-6s %-12s %6d %6d %9.1f %9.1f %9.1f %9.1f\n", p, k, s.Count, s.Failures, s.P50, s.P95, s.P99, s.Max)
		}
	}
	t.Log(out.String())
	if path := os.Getenv("LP_LOADTEST_OUT"); path != "" {
		b, _ := json.MarshalIndent(report, "", "  ")
		if err := os.WriteFile(path, b, 0o644); err != nil {
			t.Error(err)
		}
	}
	if s := report.Phases["idle"]["connect"]; s.Count == 0 || s.Failures == s.Count {
		t.Fatal("harness broken: no successful idle probes")
	}
}
