package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/net/http2"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

const (
	dnsMediaType        = "application/dns-message"
	dnsHeaderSize       = 12
	dnsMessageMax       = 65535
	dnsUDPQueryMax      = 4096
	dnsTimeout          = 5 * time.Second
	dnsUDPIdle          = dnsTimeout + time.Second
	dnsTCPIdle          = 60 * time.Second
	dnsPerConnInFlight  = 16
	dnsDoTMaxIdleConns  = 4
	dnsDoTIdleTimeout   = 30 * time.Second
	dnsErrorLogInterval = 2 * time.Second
	dnsRecentQueryMax   = 100

	// Send the same DoH query on the second connection if the first has not
	// answered by then. Cellular lookups normally finish well under this.
	dnsDoHHedgeDelay = 500 * time.Millisecond
	// HTTP/2 health check: ping a connection that has received nothing for
	// dnsDoHReadIdle and drop it if the ping is unanswered, instead of
	// queueing every later query on a dead connection. 10s avoids killing
	// healthy connections during brief cellular radio idle transitions.
	dnsDoHReadIdle        = 10 * time.Second
	dnsDoHPingTimeout     = 2 * time.Second
	dnsDoHResolvedAddrTTL = 5 * time.Minute
	dnsDoHCachedDialMax   = 2 * time.Second
)

var dnsUDPBuffers = sync.Pool{New: func() any { b := make([]byte, dnsUDPQueryMax); return &b }}

type DNSConfig struct {
	Mode     string
	Endpoint string
}

type dotIdleConn struct {
	conn     *tls.Conn
	lastUsed time.Time
}

type DNSQueryLog struct {
	ID        uint64 `json:"id"`
	Domain    string `json:"domain"`
	Type      string `json:"type"`
	RCode     string `json:"rcode"`
	Cached    bool   `json:"cached"`
	LatencyMs int64  `json:"latencyMs"`
	Timestamp int64  `json:"timestamp"`
}

type DNSStatus struct {
	Mode          string        `json:"mode"`
	Endpoint      string        `json:"endpoint"`
	Queries       int64         `json:"queries"`
	CacheHits     int64         `json:"cacheHits"`
	Errors        int64         `json:"errors"`
	CacheEntries  int           `json:"cacheEntries"`
	HostMappings  int           `json:"hostMappings"`
	RecentQueries []DNSQueryLog `json:"recentQueries,omitempty"`
}

type dnsForwarder struct {
	config         DNSConfig
	dial           func(context.Context, string, string) (net.Conn, error)
	addr           string
	tls            *tls.Config
	http           *http.Client
	pending        chan struct{}
	cache          *dnsCache
	hosts          *dnsHostTable
	queries        atomic.Int64
	cacheHits      atomic.Int64
	errCount       atomic.Int64
	recentMu       sync.Mutex
	recent         []DNSQueryLog
	nextQueryID    uint64
	dotMu          sync.Mutex
	dotIdle        []dotIdleConn
	dotClosed      bool
	lastErrLog     atomic.Int64
	flightMu       sync.Mutex
	flights        map[dnsFlightKey]*dnsFlight
	staleFailUntil map[dnsFlightKey]time.Time
	// Background stale refreshes live until close.
	bgMu     sync.Mutex
	bgCtx    context.Context
	bgCancel context.CancelFunc
	bg       sync.WaitGroup
	// Two DoH clients own separate HTTP/2 connections. A query that is still
	// unanswered after dnsDoHHedgeDelay is repeated on the other one, so a
	// connection stalled behind cellular congestion or loss does not fail
	// every multiplexed lookup until the timeout.
	doh     [2]*http.Client
	dohTLS  *tls.Config
	dohLane atomic.Uint32
	profiler *latencyProfiler
}

func (f *dnsForwarder) stats() DNSStatus {
	f.recentMu.Lock()
	recent := append([]DNSQueryLog(nil), f.recent...)
	f.recentMu.Unlock()
	return DNSStatus{
		Mode:          f.config.Mode,
		Endpoint:      f.addr,
		Queries:       f.queries.Load(),
		CacheHits:     f.cacheHits.Load(),
		Errors:        f.errCount.Load(),
		CacheEntries:  f.cache.len(),
		HostMappings:  f.hosts.len(),
		RecentQueries: recent,
	}
}

func (f *dnsForwarder) recordQuery(questions []dnsmessage.Question, rcode dnsmessage.RCode, cached bool, latencyMs int64) {
	if len(questions) == 0 {
		return
	}
	q := questions[0]
	domain := strings.TrimSuffix(q.Name.String(), ".")
	if domain == "" {
		domain = "."
	}
	f.recentMu.Lock()
	f.nextQueryID++
	entry := DNSQueryLog{
		ID:        f.nextQueryID,
		Domain:    domain,
		Type:      dnsTypeString(q.Type),
		RCode:     dnsRCodeString(rcode),
		Cached:    cached,
		LatencyMs: latencyMs,
		Timestamp: time.Now().Unix(),
	}
	if f.recent == nil {
		f.recent = make([]DNSQueryLog, 0, dnsRecentQueryMax)
	}
	if len(f.recent) < dnsRecentQueryMax {
		f.recent = f.recent[:len(f.recent)+1]
	}
	copy(f.recent[1:], f.recent)
	f.recent[0] = entry
	f.recentMu.Unlock()
}

func dnsTypeString(t dnsmessage.Type) string {
	switch t {
	case dnsmessage.TypeA:
		return "A"
	case dnsmessage.TypeAAAA:
		return "AAAA"
	case dnsmessage.TypeCNAME:
		return "CNAME"
	case dnsmessage.TypeMX:
		return "MX"
	case dnsmessage.TypeNS:
		return "NS"
	case dnsmessage.TypePTR:
		return "PTR"
	case dnsmessage.TypeSOA:
		return "SOA"
	case dnsmessage.TypeSRV:
		return "SRV"
	case dnsmessage.TypeTXT:
		return "TXT"
	case dnsTypeHTTPS:
		return "HTTPS"
	case dnsTypeSVCB:
		return "SVCB"
	default:
		return fmt.Sprintf("TYPE(%d)", t)
	}
}

func newDNSForwarder(config DNSConfig, dial func(context.Context, string, string) (net.Conn, error)) (*dnsForwarder, error) {
	f := &dnsForwarder{config: config, dial: dial}
	endpoint := strings.TrimSpace(config.Endpoint)
	switch config.Mode {
	case "":
		return f, nil
	case "doh":
		u, err := url.Parse(endpoint)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || strings.Contains(endpoint, "#") {
			return nil, errors.New("DoH requires an HTTPS DNS endpoint URL")
		}
		if portStr := u.Port(); portStr != "" {
			p, err := strconv.Atoi(portStr)
			if err != nil || p < 1 || p > 65535 {
				return nil, errors.New("invalid DoH URL port")
			}
		}
		f.addr = u.String()
		f.dohTLS = &tls.Config{MinVersion: tls.VersionTLS12}
		cached := newDoHCachedDialer(dial)
		cached.getProfiler = func() *latencyProfiler { return f.profiler }
		dohDial := cached.dial
		for i := range f.doh {
			client, err := newDoHClient(dohDial, f.dohTLS)
			if err != nil {
				return nil, err
			}
			f.doh[i] = client
		}
		f.http = f.doh[0]
	case "plain", "dot":
		port := "53"
		if config.Mode == "dot" {
			port = "853"
		}
		host, address, err := dnsServerAddress(endpoint, port)
		if err != nil {
			return nil, err
		}
		f.addr = address
		if config.Mode == "dot" {
			f.tls = &tls.Config{ServerName: strings.TrimSuffix(host, "."), MinVersion: tls.VersionTLS12}
		}
	default:
		return nil, errors.New("unknown DNS forwarding mode")
	}
	f.pending = make(chan struct{}, 128)
	f.bgCtx, f.bgCancel = context.WithCancel(context.Background())
	f.cache = newDNSCache()
	f.hosts = newDNSHostTable()
	return f, nil
}

func (f *dnsForwarder) flushCache() {
	if f == nil {
		return
	}
	f.flightMu.Lock()
	f.cache.clear()
	clear(f.staleFailUntil)
	// Existing callers can finish waiting, but a new query starts a new exchange.
	clear(f.flights)
	f.flightMu.Unlock()
	if f.config.Mode != "" {
		logf("DNS cache flushed")
	}
}

func (f *dnsForwarder) close() {
	if f == nil {
		return
	}
	f.bgMu.Lock()
	if f.bgCancel != nil {
		f.bgCancel()
	}
	f.bgMu.Unlock()
	f.bg.Wait()
	for _, client := range f.doh {
		if client != nil {
			client.CloseIdleConnections()
		}
	}
	f.dotMu.Lock()
	f.dotClosed = true
	idle := f.dotIdle
	f.dotIdle = nil
	f.dotMu.Unlock()
	for _, entry := range idle {
		entry.conn.Close()
	}
}

func (f *dnsForwarder) logError(err error) {
	if err == nil || errors.Is(err, context.Canceled) {
		return
	}
	now := time.Now().UnixNano()
	prev := f.lastErrLog.Load()
	if now-prev < dnsErrorLogInterval.Nanoseconds() {
		return
	}
	if f.lastErrLog.CompareAndSwap(prev, now) {
		logf("DNS (%s): %v", f.config.Mode, err)
	}
}

func dnsServerAddress(endpoint, port string) (string, string, error) {
	host := endpoint
	if ip, err := netip.ParseAddr(endpoint); err == nil {
		host = ip.String()
	} else if strings.ContainsAny(endpoint, ":[]") {
		var err error
		host, port, err = net.SplitHostPort(endpoint)
		if err != nil {
			return "", "", errors.New("enter a DNS hostname or IP, with [IPv6]:port for an IPv6 custom port")
		}
	}
	p, err := strconv.Atoi(port)
	if host == "" || strings.ContainsAny(host, " /?#@[]\t\r\n") || err != nil || p < 1 || p > 65535 {
		return "", "", errors.New("invalid DNS server address or port")
	}
	return host, net.JoinHostPort(host, strconv.Itoa(p)), nil
}

func (f *dnsForwarder) intercepts(port uint16) bool {
	return port == 53 && f.config.Mode != ""
}

func (g *gateway) serveDNS(s *service, c net.Conn, id stack.TransportEndpointID, network string) {
	stop := context.AfterFunc(g.ctx, func() { c.Close() })
	defer stop()
	peer, target := id.RemoteAddress.String(), net.JoinHostPort(id.LocalAddress.String(), "53")
	clientKey := s.peerIdentity(peer)
	endFlow := s.beginFlow(peer, target, network)
	defer endFlow()
	meter, release := s.meter(peer, target)
	defer release()

	isTCP := network == "TCP"
	idle := dnsUDPIdle
	frameOverhead := 0
	var buf []byte
	if isTCP {
		idle = dnsTCPIdle
		frameOverhead = 2
	} else {
		pooled := dnsUDPBuffers.Get().(*[]byte)
		defer dnsUDPBuffers.Put(pooled)
		buf = *pooled
	}

	var writeMu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, dnsPerConnInFlight)
	defer wg.Wait()

	for g.ctx.Err() == nil {
		c.SetReadDeadline(time.Now().Add(idle))
		var query []byte
		if isTCP {
			var err error
			query, err = readDNSFrame(c, nil)
			if err != nil {
				return
			}
		} else {
			n, err := c.Read(buf)
			if err != nil {
				return
			}
			query = bytes.Clone(buf[:n])
		}
		meter(int64(len(query)+frameOverhead), 0)

		select {
		case sem <- struct{}{}:
		case <-g.done:
			return
		}
		dns := g.currentDNS()
		if dns == nil || dns.config.Mode == "" {
			<-sem
			return
		}
		wg.Add(1)
		go func(q []byte) {
			defer wg.Done()
			defer func() { <-sem }()
			reply := dns.answer(g.ctx, q, isTCP, g.mtu-48)
			if len(reply) == 0 {
				return
			}
			dns.hosts.recordResponse(clientKey, reply)
			writeMu.Lock()
			c.SetWriteDeadline(time.Now().Add(dnsTimeout))
			var err error
			if isTCP {
				err = writeDNSFrame(c, reply)
			} else {
				_, err = c.Write(reply)
			}
			writeMu.Unlock()
			if err != nil {
				c.Close()
				return
			}
			meter(0, int64(len(reply)+frameOverhead))
		}(query)
	}
}

func (f *dnsForwarder) answer(ctx context.Context, query []byte, isTCP bool, mtuPayload int) []byte {
	var parser dnsmessage.Parser
	header, err := parser.Start(query)
	if err != nil || header.Response {
		return nil
	}
	questions, err := parser.AllQuestions()
	if err != nil {
		return nil
	}
	udpLimit := 0
	if !isTCP {
		udpLimit = min(dnsUDPSize(&parser), mtuPayload)
	}

	f.queries.Add(1)
	t0 := time.Now()
	cached := false
	var response []byte
	var responseHeader dnsmessage.Header
	if hit, hitHeader, stale, ok := f.cache.get(query, header, questions); ok {
		f.cacheHits.Add(1)
		cached = true
		response, responseHeader, err = hit, hitHeader, nil
		if stale {
			f.refreshStale(query, isTCP, udpLimit, header, questions)
		}
	} else {
		response, responseHeader, err = f.resolve(ctx, query, isTCP, udpLimit, header, questions)
	}
	elapsed := time.Since(t0)
	elapsedMs := elapsed.Milliseconds()
	if f.profiler != nil {
		domain := ""
		if len(questions) > 0 {
			domain = strings.TrimSuffix(questions[0].Name.String(), ".")
		}
		f.profiler.recordDNSLookup(domain, cached, elapsed, err)
	}
	if err != nil {
		f.errCount.Add(1)
		f.recordQuery(questions, dnsmessage.RCodeServerFailure, false, elapsedMs)
		if ctx.Err() == nil {
			f.logError(err)
		}
		header.Response = true
		header.Authoritative = false
		header.Truncated = false
		header.RecursionAvailable = true
		header.AuthenticData = false
		header.RCode = dnsmessage.RCodeServerFailure
		responseHeader = header
	} else {
		f.recordQuery(questions, responseHeader.RCode, cached, elapsedMs)
		if isTCP || len(response) <= udpLimit {
			return response
		}
		responseHeader.Truncated = true
		responseHeader.AuthenticData = false
	}

	msg := dnsmessage.Message{Header: responseHeader, Questions: questions}
	response, _ = msg.Pack()
	if !isTCP && len(response) > udpLimit {
		msg.Questions = nil
		msg.Truncated = true
		response, _ = msg.Pack()
	}
	return response
}

func dnsUDPSize(p *dnsmessage.Parser) int {
	const defaultSize = 512
	if p.SkipAllAnswers() != nil || p.SkipAllAuthorities() != nil {
		return defaultSize
	}
	for {
		h, err := p.AdditionalHeader()
		if err != nil {
			return defaultSize
		}
		if h.Type == dnsmessage.TypeOPT {
			return max(defaultSize, int(h.Class))
		}
		if p.SkipAdditional() != nil {
			return defaultSize
		}
	}
}

func (f *dnsForwarder) exchange(ctx context.Context, query []byte, isTCP bool, udpLimit int, header dnsmessage.Header, questions []dnsmessage.Question) ([]byte, dnsmessage.Header, error) {
	select {
	case f.pending <- struct{}{}:
		defer func() { <-f.pending }()
	default:
		return nil, dnsmessage.Header{}, errors.New("DNS forwarding capacity reached")
	}
	ctx, cancel := context.WithTimeout(ctx, dnsTimeout)
	defer cancel()

	var response []byte
	var err error
	switch f.config.Mode {
	case "doh":
		response, err = f.exchangeHTTPS(ctx, query)
	case "dot":
		response, err = f.exchangeDoT(ctx, query)
	case "plain":
		network := "udp"
		if isTCP {
			network = "tcp"
		}
		response, err = f.exchangeSocket(ctx, network, query)
	}
	if err != nil {
		return nil, dnsmessage.Header{}, err
	}
	responseHeader, err := validateDNSReply(response, header, questions)
	if err == nil && f.config.Mode == "plain" && !isTCP && responseHeader.Truncated && udpLimit > 512 {
		full, retryErr := f.exchangeSocket(ctx, "tcp", query)
		if retryErr == nil {
			fullHeader, retryErr := validateDNSReply(full, header, questions)
			if retryErr == nil {
				return full, fullHeader, nil
			}
		}
	}
	return response, responseHeader, err
}

func validateDNSReply(response []byte, query dnsmessage.Header, questions []dnsmessage.Question) (dnsmessage.Header, error) {
	var p dnsmessage.Parser
	header, err := p.Start(response)
	if err != nil || !header.Response || header.ID != query.ID || header.OpCode != query.OpCode {
		return header, errors.New("DNS response header does not match query")
	}
	first, err := p.Question()
	if err == dnsmessage.ErrSectionDone {
		if len(questions) == 0 ||
			header.RCode == dnsmessage.RCodeFormatError ||
			header.RCode == dnsmessage.RCodeNotImplemented ||
			header.RCode == dnsmessage.RCodeRefused {
			return header, nil
		}
		return header, errors.New("DNS response question does not match query")
	}
	if err != nil || len(questions) == 0 {
		return header, errors.New("DNS response question does not match query")
	}
	if !dnsQuestionEqual(questions[0], first) {
		return header, errors.New("DNS response question does not match query")
	}
	for _, q := range questions[1:] {
		got, err := p.Question()
		if err != nil || !dnsQuestionEqual(q, got) {
			return header, errors.New("DNS response question does not match query")
		}
	}
	if _, err := p.Question(); err != dnsmessage.ErrSectionDone {
		return header, errors.New("unexpected DNS response question")
	}
	return header, nil
}

func dnsQuestionEqual(a, b dnsmessage.Question) bool {
	return a.Type == b.Type && a.Class == b.Class && strings.EqualFold(a.Name.String(), b.Name.String())
}

func newDoHClient(dial func(context.Context, string, string) (net.Conn, error), tlsConfig *tls.Config) (*http.Client, error) {
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			ctx, cancel := context.WithTimeout(ctx, dnsTimeout)
			defer cancel()
			return dial(ctx, network, address)
		},
		TLSClientConfig:     tlsConfig,
		ForceAttemptHTTP2:   true,
		DisableCompression:  true,
		TLSHandshakeTimeout: dnsTimeout,
		IdleConnTimeout:     30 * time.Second,
		MaxIdleConns:        1,
		MaxIdleConnsPerHost: 1,
	}
	h2, err := http2.ConfigureTransports(transport)
	if err != nil {
		return nil, fmt.Errorf("DoH HTTP/2: %w", err)
	}
	h2.ReadIdleTimeout = dnsDoHReadIdle
	h2.PingTimeout = dnsDoHPingTimeout
	return &http.Client{
		Transport:     transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}

type dohResult struct {
	lane     uint32
	response []byte
	err      error
}

// exchangeHTTPS sends on the lane that last answered first and hedges on the
// other lane after dnsDoHHedgeDelay or an early failure. The first valid
// reply wins; the loser is cancelled.
func (f *dnsForwarder) exchangeHTTPS(ctx context.Context, query []byte) ([]byte, error) {
	if f.doh[1] == nil {
		return f.exchangeHTTPSOn(ctx, f.http, query)
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	results := make(chan dohResult, len(f.doh))
	primary := f.dohLane.Load() % uint32(len(f.doh))
	send := func(lane uint32) {
		go func() {
			response, err := f.exchangeHTTPSOn(ctx, f.doh[lane], query)
			results <- dohResult{lane, response, err}
		}()
	}
	send(primary)
	hedge := time.NewTimer(dnsDoHHedgeDelay)
	defer hedge.Stop()
	sent, failed := 1, 0
	var lastErr error
	for {
		select {
		case r := <-results:
			if r.err == nil {
				f.dohLane.Store(r.lane)
				return r.response, nil
			}
			lastErr = r.err
			failed++
			if failed == sent {
				if sent == len(f.doh) || ctx.Err() != nil {
					return nil, lastErr
				}
				// Fail fast to the other connection instead of waiting out
				// the hedge delay.
				hedge.Stop()
				send(1 - primary)
				sent++
			}
		case <-hedge.C:
			if sent < len(f.doh) {
				f.profiler.observeDoHHedge()
				send(1 - primary)
				sent++
			}
		case <-ctx.Done():
			if lastErr == nil {
				lastErr = ctx.Err()
			}
			return nil, lastErr
		}
	}
}

// dohCachedDialer remembers the last global IP resolved for a DoH hostname so
// subsequent cellular dials and reconnects can take the faster BSD bound-socket
// path instead of re-resolving via Network.framework every time. TLS SNI and
// certificate verification remain tied to the original URL hostname.
type dohCachedDialer struct {
	base        func(context.Context, string, string) (net.Conn, error)
	now         func() time.Time
	getProfiler func() *latencyProfiler

	mu        sync.Mutex
	host      string
	addr      netip.Addr
	expiresAt time.Time
}

func newDoHCachedDialer(base func(context.Context, string, string) (net.Conn, error)) *dohCachedDialer {
	return &dohCachedDialer{base: base, now: time.Now}
}

func (d *dohCachedDialer) profiler() *latencyProfiler {
	if d.getProfiler != nil {
		return d.getProfiler()
	}
	return nil
}

func (d *dohCachedDialer) dial(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return d.base(ctx, network, address)
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return d.base(ctx, network, address)
	}

	d.mu.Lock()
	cached := d.addr
	valid := d.host == host && cached.IsValid() && d.now().Before(d.expiresAt)
	d.mu.Unlock()

	if valid {
		fastCtx, cancel := context.WithTimeout(ctx, dnsDoHCachedDialMax)
		conn, err := d.base(fastCtx, network, net.JoinHostPort(cached.String(), port))
		cancel()
		if err == nil {
			d.profiler().observeDoHCachedHit()
			return conn, nil
		}
		d.profiler().observeDoHCachedFallback()
		// Drop the cached IP on failure (e.g. cellular IPv6/NAT64 change) and
		// fall back to full hostname resolution within the caller's context.
		d.mu.Lock()
		if d.host == host && d.addr == cached {
			d.addr = netip.Addr{}
			d.expiresAt = time.Time{}
		}
		d.mu.Unlock()
		if ctx.Err() != nil {
			return nil, err
		}
	}

	conn, err := d.base(ctx, network, address)
	if err != nil {
		return nil, err
	}
	if ta, ok := conn.RemoteAddr().(*net.TCPAddr); ok && ta != nil {
		if ip, ok := netip.AddrFromSlice(ta.IP); ok {
			ip = ip.Unmap()
			if ip.IsGlobalUnicast() && !ip.IsPrivate() {
				d.mu.Lock()
				d.host = host
				d.addr = ip
				d.expiresAt = d.now().Add(dnsDoHResolvedAddrTTL)
				d.mu.Unlock()
			}
		}
	}
	return conn, nil
}

var errDoHNonRetryable = errors.New("non-retryable DoH error")

func isDoHRetryableError(err error) bool {
	if err == nil || errors.Is(err, errDoHNonRetryable) ||
		errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, http.ErrUseLastResponse) {
		return false
	}
	var unknownAuth x509.UnknownAuthorityError
	var hostnameErr x509.HostnameError
	var certInvalid x509.CertificateInvalidError
	var recordErr tls.RecordHeaderError
	if errors.As(err, &unknownAuth) || errors.As(err, &hostnameErr) || errors.As(err, &certInvalid) || errors.As(err, &recordErr) {
		return false
	}
	var alertErr tls.AlertError
	return !errors.As(err, &alertErr)
}

func (f *dnsForwarder) exchangeHTTPSOn(ctx context.Context, client *http.Client, query []byte) ([]byte, error) {
	// DoH POST queries are idempotent, so retry once on a fresh connection when
	// an idle HTTP/2 stream breaks (e.g. "http2: client connection lost" or
	// connection reset after cellular radio sleep/handoff).
	for attempt := range 2 {
		b, err := f.doHTTPSOnce(ctx, client, query)
		if err == nil || attempt == 1 || ctx.Err() != nil || !isDoHRetryableError(err) {
			return b, err
		}
		f.profiler.observeDoHRetry()
		client.CloseIdleConnections()
	}
	return nil, ctx.Err()
}

func (f *dnsForwarder) doHTTPSOnce(ctx context.Context, client *http.Client, query []byte) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, f.addr, bytes.NewReader(query))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", dnsMediaType)
	req.Header.Set("Content-Type", dnsMediaType)
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	mediaType, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if resp.StatusCode != http.StatusOK || mediaType != dnsMediaType {
		return nil, fmt.Errorf("%w: invalid DoH response (HTTP %d)", errDoHNonRetryable, resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, dnsMessageMax+1))
	if len(b) > dnsMessageMax {
		return nil, fmt.Errorf("%w: DoH response exceeds DNS message size", errDoHNonRetryable)
	}
	return b, err
}

func (f *dnsForwarder) getDoTConn() *tls.Conn {
	f.dotMu.Lock()
	defer f.dotMu.Unlock()
	now := time.Now()
	for len(f.dotIdle) > 0 {
		last := f.dotIdle[len(f.dotIdle)-1]
		f.dotIdle = f.dotIdle[:len(f.dotIdle)-1]
		if now.Sub(last.lastUsed) < dnsDoTIdleTimeout {
			return last.conn
		}
		last.conn.Close()
	}
	return nil
}

func (f *dnsForwarder) putDoTConn(conn *tls.Conn) {
	f.dotMu.Lock()
	if f.dotClosed || len(f.dotIdle) >= dnsDoTMaxIdleConns {
		f.dotMu.Unlock()
		conn.Close()
		return
	}
	f.dotIdle = append(f.dotIdle, dotIdleConn{conn: conn, lastUsed: time.Now()})
	f.dotMu.Unlock()
}

func (f *dnsForwarder) exchangeDoT(ctx context.Context, query []byte) ([]byte, error) {
	if conn := f.getDoTConn(); conn != nil {
		reply, err := f.exchangeDoTConn(ctx, conn, query)
		if err == nil {
			return reply, nil
		}
		if ctx.Err() != nil {
			return nil, err
		}
	}
	c, err := f.dial(ctx, "tcp", f.addr)
	if err != nil {
		return nil, err
	}
	secure := tls.Client(c, f.tls)
	stop := context.AfterFunc(ctx, func() { secure.Close() })
	if err := secure.HandshakeContext(ctx); err != nil {
		stop()
		secure.Close()
		return nil, err
	}
	if !stop() {
		secure.Close()
		return nil, ctx.Err()
	}
	return f.exchangeDoTConn(ctx, secure, query)
}

func (f *dnsForwarder) exchangeDoTConn(ctx context.Context, conn *tls.Conn, query []byte) ([]byte, error) {
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		stop()
		conn.Close()
		return nil, err
	}
	if err := writeDNSFrame(conn, query); err != nil {
		stop()
		conn.Close()
		return nil, err
	}
	reply, err := readDNSFrame(conn, nil)
	if err != nil {
		stop()
		conn.Close()
		return nil, err
	}
	if !stop() {
		conn.Close()
		return reply, nil
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		conn.Close()
		return reply, nil
	}
	f.putDoTConn(conn)
	return reply, nil
}

func (f *dnsForwarder) exchangeSocket(ctx context.Context, network string, query []byte) ([]byte, error) {
	c, err := f.dial(ctx, network, f.addr)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	if err := c.SetDeadline(deadline); err != nil {
		return nil, err
	}

	if network == "udp" {
		if _, err := c.Write(query); err != nil {
			return nil, err
		}
		pooled := udpBuffers.Get().(*[]byte)
		defer udpBuffers.Put(pooled)
		n, err := c.Read(*pooled)
		return bytes.Clone((*pooled)[:n]), err
	}
	if err := writeDNSFrame(c, query); err != nil {
		return nil, err
	}
	return readDNSFrame(c, nil)
}

func readDNSFrame(r io.Reader, scratch []byte) ([]byte, error) {
	var size [2]byte
	if _, err := io.ReadFull(r, size[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(size[:]))
	if n < dnsHeaderSize {
		return nil, errors.New("invalid DNS frame size")
	}
	if len(scratch) < n {
		scratch = make([]byte, n)
	}
	_, err := io.ReadFull(r, scratch[:n])
	return scratch[:n], err
}

func writeDNSFrame(w io.Writer, message []byte) error {
	if len(message) > dnsMessageMax {
		return errors.New("DNS message exceeds maximum frame size")
	}
	frame := make([]byte, 2+len(message))
	binary.BigEndian.PutUint16(frame, uint16(len(message)))
	copy(frame[2:], message)
	n, err := w.Write(frame)
	if err == nil && n != len(frame) {
		return io.ErrShortWrite
	}
	return err
}

const defaultDNSTestDomain = "google.com"

type DNSTestRequest struct {
	Mode     string
	Endpoint string
	Domain   string
}

type DNSTestResult struct {
	OK        bool     `json:"ok"`
	Domain    string   `json:"domain"`
	RCode     string   `json:"rcode,omitempty"`
	Addresses []string `json:"addresses,omitempty"`
	LatencyMs int64    `json:"latencyMs"`
	Error     string   `json:"error,omitempty"`
}

func normalizeTestDomain(raw string) (string, dnsmessage.Name, error) {
	domain := strings.TrimSpace(raw)
	if domain == "" {
		domain = defaultDNSTestDomain
	}
	display := strings.TrimSuffix(domain, ".")
	if display == "" || strings.ContainsAny(display, " /?#@:\t\r\n") {
		return display, dnsmessage.Name{}, errors.New("invalid test domain name")
	}
	name, err := dnsmessage.NewName(display + ".")
	if err != nil {
		return display, dnsmessage.Name{}, fmt.Errorf("invalid test domain: %w", err)
	}
	return display, name, nil
}

func dnsRCodeString(code dnsmessage.RCode) string {
	switch code {
	case dnsmessage.RCodeSuccess:
		return "NOERROR"
	case dnsmessage.RCodeFormatError:
		return "FORMERR"
	case dnsmessage.RCodeServerFailure:
		return "SERVFAIL"
	case dnsmessage.RCodeNameError:
		return "NXDOMAIN"
	case dnsmessage.RCodeNotImplemented:
		return "NOTIMP"
	case dnsmessage.RCodeRefused:
		return "REFUSED"
	default:
		return fmt.Sprintf("RCODE(%d)", code)
	}
}

func testDNS(ctx context.Context, req DNSTestRequest) DNSTestResult {
	s := &service{profiler: newLatencyProfiler()}
	return testDNSWithDialer(ctx, req, s.dialContext)
}

func testDNSWithDialer(ctx context.Context, req DNSTestRequest, dial func(context.Context, string, string) (net.Conn, error)) DNSTestResult {
	domain, name, err := normalizeTestDomain(req.Domain)
	if err != nil {
		return DNSTestResult{Domain: domain, Error: err.Error()}
	}
	if req.Mode == "" || req.Mode == "off" {
		return DNSTestResult{Domain: domain, Error: "select a DNS forwarding mode"}
	}
	f, err := newDNSForwarder(DNSConfig{Mode: req.Mode, Endpoint: req.Endpoint}, dial)
	if err != nil {
		return DNSTestResult{Domain: domain, Error: err.Error()}
	}
	defer f.close()
	return testDNSForwarder(ctx, f, domain, name)
}

func testDNSForwarder(ctx context.Context, f *dnsForwarder, domain string, name dnsmessage.Name) DNSTestResult {
	var idBytes [2]byte
	_, _ = rand.Read(idBytes[:])
	header := dnsmessage.Header{
		ID:               binary.BigEndian.Uint16(idBytes[:]),
		RecursionDesired: true,
	}
	questions := []dnsmessage.Question{{
		Name:  name,
		Type:  dnsmessage.TypeA,
		Class: dnsmessage.ClassINET,
	}}
	msg := dnsmessage.Message{
		Header:    header,
		Questions: questions,
		Additionals: []dnsmessage.Resource{{
			Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("."), Class: dnsmessage.Class(1232)},
			Body:   &dnsmessage.OPTResource{},
		}},
	}
	query, err := msg.Pack()
	if err != nil {
		return DNSTestResult{Domain: domain, Error: err.Error()}
	}

	t0 := time.Now()
	response, respHeader, err := f.exchange(ctx, query, false, 1232, header, questions)
	elapsed := time.Since(t0).Milliseconds()
	if err != nil {
		return DNSTestResult{Domain: domain, LatencyMs: elapsed, Error: err.Error()}
	}

	var p dnsmessage.Parser
	if _, err := p.Start(response); err != nil {
		return DNSTestResult{Domain: domain, LatencyMs: elapsed, Error: err.Error()}
	}
	_ = p.SkipAllQuestions()
	var addrs []string
	var cnames []string
answerLoop:
	for {
		ah, err := p.AnswerHeader()
		if err != nil {
			break
		}
		switch ah.Type {
		case dnsmessage.TypeA:
			if r, err := p.AResource(); err == nil {
				addrs = append(addrs, netip.AddrFrom4(r.A).String())
			}
		case dnsmessage.TypeAAAA:
			if r, err := p.AAAAResource(); err == nil {
				addrs = append(addrs, netip.AddrFrom16(r.AAAA).String())
			}
		case dnsmessage.TypeCNAME:
			if r, err := p.CNAMEResource(); err == nil {
				cnames = append(cnames, strings.TrimSuffix(r.CNAME.String(), "."))
			}
		default:
			if p.SkipAnswer() != nil {
				break answerLoop
			}
		}
	}
	if len(addrs) == 0 && len(cnames) > 0 {
		addrs = cnames
	}
	return DNSTestResult{
		OK:        true,
		Domain:    domain,
		RCode:     dnsRCodeString(respHeader.RCode),
		Addresses: addrs,
		LatencyMs: elapsed,
	}
}
