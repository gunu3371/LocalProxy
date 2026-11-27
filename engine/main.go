package main

/*
#include <stdlib.h>
*/
import "C"
import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"golang.zx2c4.com/wireguard/device"
	"io"
	"net"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"
)

type Config struct {
	HistoryPath     string
	CellularOnly    bool
	PrivateKey      string
	PeerPublicKey   string
	Peers           []PeerConfig
	WireGuardPort   int
	WireGuardMTU    int
	DNSForwarding   DNSConfig
	SOCKSPort       int
	EnableWireGuard *bool
	EnableSOCKS     *bool
	DebugMode       bool
	DebugPort       int
}
type service struct {
	history        *trafficStore
	peerIdentities map[string]string
	dialer         net.Dialer
	cellularOnly   bool
	wg             *device.Device
	tun            *gateway
	listener       net.Listener
	mu             sync.Mutex
	connections    map[net.Conn]bool
	closed         bool
	kinds          map[net.Conn]string
	disabledKinds  map[string]bool
	session        string
	flowMu         sync.Mutex
	flows          map[uint64]FlowInfo
	nextFlow       uint64
	debug          *debugServer
	debugVerbose   atomic.Bool
	profiler       *latencyProfiler
	workers        sync.WaitGroup
	ctx            context.Context
	cancel         context.CancelFunc
}

var lifecycle sync.Mutex
var lock sync.Mutex
var current *service
var logs []string

func logf(f string, a ...any) {
	lock.Lock()
	defer lock.Unlock()
	logs = append(logs, time.Now().Format("15:04:05")+" "+fmt.Sprintf(f, a...))
	if len(logs) > 200 {
		logs = logs[len(logs)-200:]
	}
}
func keyHex(s string) (string, error) {
	b, e := base64.StdEncoding.DecodeString(s)
	if e != nil || len(b) != 32 {
		return "", fmt.Errorf("invalid 32-byte key")
	}
	return hex.EncodeToString(b), nil
}
func (s *service) track(c net.Conn) bool { return s.trackKind(c, "") }
func (s *service) trackKind(c net.Conn, kind string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.disabledKinds[kind] {
		c.Close()
		return false
	}
	s.connections[c] = true
	if s.kinds == nil {
		s.kinds = make(map[net.Conn]string)
	}
	s.kinds[c] = kind
	return true
}
func (s *service) untrack(c net.Conn) {
	s.mu.Lock()
	delete(s.connections, c)
	delete(s.kinds, c)
	s.mu.Unlock()
	c.Close()
}
func (s *service) stop() {
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
	if s.cancel != nil {
		s.cancel()
	}
	s.stopDebug()
	s.stopSOCKS()
	s.stopWireGuard()
	s.workers.Wait()
	if e := s.history.close(); e != nil {
		logf("Traffic save: %v", e)
	}
	s.mu.Lock()
	for c := range s.connections {
		c.Close()
	}
	s.mu.Unlock()
}
func start(cfg Config) error {
	history, e := openTraffic(cfg.HistoryPath)
	if e != nil {
		return e
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &service{connections: make(map[net.Conn]bool), history: history, ctx: ctx, cancel: cancel, cellularOnly: cfg.CellularOnly, profiler: newLatencyProfiler()}
	history.startSaving()
	s.dialer.Timeout = 15 * time.Second
	if cfg.CellularOnly {
		logf("Egress: cellular only (TCP/UDP)")
	} else {
		logf("Egress: iOS/system default routing")
	}
	if e := s.configure(cfg); e != nil {
		s.stop()
		return e
	}
	current = s
	return nil
}
func (s *service) relay(a, b net.Conn) { s.relayMetered(a, b, nil) }
func (s *service) relayMetered(a, b net.Conn, meter func(int64, int64)) {
	s.mu.Lock()
	kind := s.kinds[a]
	alive := s.connections[a]
	s.mu.Unlock()
	if !alive {
		b.Close()
		return
	}
	if !s.trackKind(b, kind) {
		return
	}
	defer s.untrack(b)
	target := ""
	if b.RemoteAddr() != nil {
		target = b.RemoteAddr().String()
	}
	started := time.Now()
	var firstDown atomic.Bool
	done := make(chan struct{})
	go func() {
		copyStream(meterWriter{Writer: b, meter: meter, upload: true, profiler: s.profiler, target: target}, a)
		if c, ok := b.(interface{ CloseWrite() error }); ok {
			c.CloseWrite()
		}
		close(done)
	}()
	copyStream(meterWriter{Writer: a, meter: meter, upload: false, profiler: s.profiler, target: target, started: started, firstByte: &firstDown}, b)
	if c, ok := a.(interface{ CloseWrite() error }); ok {
		c.CloseWrite()
	}
	a.SetDeadline(time.Now())
	b.SetDeadline(time.Now())
	<-done
}
func (s *service) dial(network, address string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(s.context(), 15*time.Second)
	defer cancel()
	return s.dialContext(ctx, network, address)
}

func (s *service) context() context.Context {
	if s.ctx != nil {
		return s.ctx
	}
	return context.Background()
}
func (s *service) socks(c net.Conn) {
	defer s.untrack(c)
	c.SetDeadline(time.Now().Add(15 * time.Second))
	h := make([]byte, 2)
	if _, e := io.ReadFull(c, h); e != nil || h[0] != 5 {
		return
	}
	m := make([]byte, int(h[1]))
	if _, e := io.ReadFull(c, m); e != nil {
		return
	}
	ok := false
	for _, v := range m {
		if v == 0 {
			ok = true
		}
	}
	if !ok {
		c.Write([]byte{5, 255})
		return
	}
	c.Write([]byte{5, 0})
	h = make([]byte, 4)
	if _, e := io.ReadFull(c, h); e != nil || h[0] != 5 || h[2] != 0 {
		return
	}
	if h[1] != 1 && h[1] != 3 {
		c.Write([]byte{5, 7, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	var host string
	switch h[3] {
	case 1:
		b := make([]byte, 4)
		if _, e := io.ReadFull(c, b); e != nil {
			return
		}
		host = net.IP(b).String()
	case 4:
		b := make([]byte, 16)
		if _, e := io.ReadFull(c, b); e != nil {
			return
		}
		host = net.IP(b).String()
	case 3:
		b := make([]byte, 1)
		if _, e := io.ReadFull(c, b); e != nil {
			return
		}
		d := make([]byte, int(b[0]))
		if _, e := io.ReadFull(c, d); e != nil {
			return
		}
		host = string(d)
	default:
		c.Write([]byte{5, 8, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	p := make([]byte, 2)
	if _, e := io.ReadFull(c, p); e != nil {
		return
	}
	port := int(p[0])<<8 | int(p[1])
	if h[1] == 3 {
		s.udpAssociate(c, host, port)
		return
	}
	address := net.JoinHostPort(host, strconv.Itoa(port))
	out, e := s.dial("tcp", address)
	// The handshake deadline may have elapsed while waiting for the outbound path.
	c.SetWriteDeadline(time.Now().Add(2 * time.Second))
	if e != nil {
		c.Write([]byte{5, socksReply(e), 0, 1, 0, 0, 0, 0, 0, 0})
		logf("SOCKS connect: %v", e)
		return
	}
	c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
	c.SetDeadline(time.Time{})
	s.relay(c, out)
}

//export LPStart
func LPStart(raw *C.char) *C.char {
	lifecycle.Lock()
	defer lifecycle.Unlock()
	if current != nil {
		return C.CString("server already running")
	}
	var cfg Config
	if e := json.Unmarshal([]byte(C.GoString(raw)), &cfg); e != nil {
		return C.CString(e.Error())
	}
	if e := start(cfg); e != nil {
		return C.CString(e.Error())
	}
	return C.CString("")
}

//export LPConfigure
func LPConfigure(raw *C.char) *C.char {
	lifecycle.Lock()
	defer lifecycle.Unlock()
	var cfg Config
	if e := json.Unmarshal([]byte(C.GoString(raw)), &cfg); e != nil {
		return C.CString(e.Error())
	}
	var e error
	if current == nil {
		e = start(cfg)
	} else {
		e = current.configure(cfg)
	}
	if e != nil {
		return C.CString(e.Error())
	}
	return C.CString("")
}

//export LPStop
func LPStop() {
	lifecycle.Lock()
	defer lifecycle.Unlock()
	if current != nil {
		current.stop()
		current = nil
		logf("Stopped")
		// Stopping a server does not exit the host app. Return unused Go heap
		// pages now instead of waiting for the idle runtime's scavenger.
		debug.FreeOSMemory()
	}
}

//export LPStatus
func LPStatus() *C.char {
	return C.CString(statusJSON(true))
}

//export LPLiveStatus
func LPLiveStatus() *C.char {
	return C.CString(statusJSON(false))
}

func statusJSON(includeTraffic bool) string {
	lifecycle.Lock()
	status := statusSnapshot(includeTraffic)
	lifecycle.Unlock()
	b, _ := json.Marshal(status)
	return string(b)
}

// Caller holds lifecycle; all returned data is owned by this snapshot.
func statusSnapshot(includeTraffic bool) map[string]any {
	lock.Lock()
	l := append([]string(nil), logs...)
	lock.Unlock()
	var ipc string
	if current != nil && current.wg != nil {
		ipc, _ = current.wg.IpcGet()
	}
	wg, socks, session := false, false, ""
	flows := make([]FlowInfo, 0)
	if current != nil {
		wg = current.wg != nil
		socks = current.listener != nil
		session = current.session
		flows = current.flowSnapshot()
	}
	status := map[string]any{"running": wg || socks, "wireguardRunning": wg, "socksRunning": socks, "session": session, "connections": flows, "logs": l, "wireguard": redact(ipc)}
	if current != nil {
		status["cellularOnly"] = current.cellularOnly
	}
	if current != nil && current.debug != nil {
		status["debug"] = map[string]any{"port": current.debug.port, "token": current.debug.token}
	}
	if current != nil && current.tun != nil && current.tun.dns != nil && current.tun.dns.config.Mode != "" {
		status["dns"] = current.tun.dns.stats()
	}
	if includeTraffic {
		traffic := make([]TrafficRecord, 0)
		if current != nil {
			traffic = current.history.snapshot()
		}
		status["traffic"] = traffic
	}
	return status
}
func redact(v string) string {
	var out []string
	for _, l := range strings.Split(v, "\n") {
		if !strings.HasPrefix(l, "private_key=") && !strings.HasPrefix(l, "preshared_key=") {
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}

//export LPKeys
func LPKeys() *C.char {
	k, e := ecdh.X25519().GenerateKey(rand.Reader)
	if e != nil {
		return C.CString("{}")
	}
	b, _ := json.Marshal(map[string]string{"private": base64.StdEncoding.EncodeToString(k.Bytes()), "public": base64.StdEncoding.EncodeToString(k.PublicKey().Bytes())})
	return C.CString(string(b))
}

//export LPTraffic
func LPTraffic(path *C.char) *C.char {
	lifecycle.Lock()
	defer lifecycle.Unlock()
	store, e := trafficForPath(C.GoString(path))
	if e != nil {
		b, _ := json.Marshal(map[string]string{"error": e.Error()})
		return C.CString(string(b))
	}
	b, _ := json.Marshal(store.snapshot())
	return C.CString(string(b))
}

//export LPTestDNS
func LPTestDNS(raw *C.char) *C.char {
	var req DNSTestRequest
	if e := json.Unmarshal([]byte(C.GoString(raw)), &req); e != nil {
		b, _ := json.Marshal(DNSTestResult{Error: e.Error()})
		return C.CString(string(b))
	}
	ctx, cancel := context.WithTimeout(context.Background(), dnsTimeout+time.Second)
	defer cancel()
	b, _ := json.Marshal(testDNS(ctx, req))
	return C.CString(string(b))
}

// Caller holds lifecycle. Reuse live counters without pinning an offline store.
func trafficForPath(path string) (*trafficStore, error) {
	if current != nil && current.history != nil && current.history.path == path {
		return current.history, nil
	}
	return openTraffic(path)
}

//export LPFree
func LPFree(p *C.char) { C.free(unsafe.Pointer(p)) }
func main()            {}

type meterWriter struct {
	io.Writer
	meter     func(int64, int64)
	upload    bool
	profiler  *latencyProfiler
	target    string
	started   time.Time
	firstByte *atomic.Bool
}

func (w meterWriter) Write(b []byte) (int, error) {
	if w.profiler != nil && !w.upload && w.firstByte != nil && !w.firstByte.Load() && len(b) > 0 {
		if w.firstByte.CompareAndSwap(false, true) {
			w.profiler.recordTTFB(w.target, time.Since(w.started))
		}
	}
	var t0 time.Time
	if w.profiler != nil {
		t0 = time.Now()
	}
	n, e := w.Writer.Write(b)
	if w.profiler != nil {
		w.profiler.recordRelayWrite(w.upload, w.target, time.Since(t0))
	}
	if w.meter != nil {
		if w.upload {
			w.meter(int64(n), 0)
		} else {
			w.meter(0, int64(n))
		}
	}
	return n, e
}
