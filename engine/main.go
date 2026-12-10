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
	"io"
	"net"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.zx2c4.com/wireguard/device"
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
	EnableWireGuard *bool
	DataCapBytes    uint64 `json:",omitempty"`
	DebugMode       bool
	DebugPort       int
	// IngressQoS paces bulk TCP downloads using dial RTT as a congestion
	// signal. Off by default: on the real internet, dial RTT differs per
	// destination, so a far server looks like congestion and throttles
	// healthy links. Useful only on bufferbloated links with uniform RTT.
	IngressQoS bool `json:",omitempty"`
}
type service struct {
	history         *trafficStore
	peerIdentities  map[string]string
	bypassQoSPeers  map[string]bool
	configuredPeers map[string]PeerConfig
	qos             *ingressQoS
	bulkCancels     map[net.Conn]context.CancelFunc
	dialer          net.Dialer
	cellularOnly    bool
	wg              *device.Device
	tun             *gateway
	mu              sync.Mutex
	connections     map[net.Conn]bool
	closed          bool
	kinds           map[net.Conn]string
	disabledKinds   map[string]bool
	session         string
	dataCapMu       sync.Mutex
	dataCapBytes    atomic.Uint64
	sessionBytes    atomic.Uint64
	dataCapReached  atomic.Bool
	flowMu          sync.Mutex
	flows           map[uint64]FlowInfo
	nextFlow        uint64
	debug           *debugServer
	debugVerbose    atomic.Bool
	profiler        *latencyProfiler
	ctx             context.Context
	cancel          context.CancelFunc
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
	s.stopWireGuard()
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
	if cfg.IngressQoS {
		s.qos = &ingressQoS{}
		logf("Ingress QoS: bulk download pacing enabled")
	}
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

const relayHalfCloseTimeout = 30 * time.Second

func (s *service) isBypassQoSPeer(clientIP string) bool {
	if s == nil || clientIP == "" {
		return false
	}
	s.mu.Lock()
	bypass := s.bypassQoSPeers[clientIP]
	s.mu.Unlock()
	return bypass
}

func (s *service) relayMetered(a, b net.Conn, meter func(int64, int64)) {
	s.relayMeteredForPeer("", a, b, meter)
}

func (s *service) relayMeteredForPeer(peer string, a, b net.Conn, meter func(int64, int64)) {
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
	remoteAddr := b.RemoteAddr()
	if remoteAddr != nil {
		target = remoteAddr.String()
	}
	started := time.Now()
	var firstDown atomic.Bool
	type copyResult struct {
		written int64
		err     error
	}
	results := make(chan copyResult, 2)
	done := make(chan struct{}, 2)
	copyDirection := func(dst net.Conn, src io.Reader, writer meterWriter) {
		written, err := copyStream(writer, src)
		if reader, ok := src.(*bulkReader); ok {
			reader.close()
		}
		results <- copyResult{written, err}
		if err == nil {
			if c, ok := dst.(interface{ CloseWrite() error }); ok {
				c.CloseWrite()
			}
		}
		done <- struct{}{}
	}
	go copyDirection(b, a, meterWriter{Writer: b, meter: meter, upload: true, profiler: s.profiler, target: target})
	down := meterWriter{Writer: a, meter: meter, profiler: s.profiler, target: target, started: started, firstByte: &firstDown}
	var stopPacing chan struct{}
	if s.shouldPaceDownload(remoteAddr) && !s.isBypassQoSPeer(peer) {
		stopPacing = make(chan struct{})
		go func() {
			reader := &bulkReader{service: s, client: a, remote: b, stopped: stopPacing}
			copyDirection(a, reader, down)
		}()
	} else {
		go copyDirection(a, b, down)
	}

	canceled := s.context().Done()
	var timeout <-chan time.Time
	completed := 0
wait:
	for completed < 2 {
		select {
		case result := <-results:
			if result.err != nil {
				break wait
			}
			if timeout == nil {
				timer := time.NewTimer(relayHalfCloseTimeout)
				defer timer.Stop()
				timeout = timer.C
			}
		case <-done:
			completed++
		case <-timeout:
			break wait
		case <-canceled:
			break wait
		}
	}
	if completed < 2 {
		if stopPacing != nil {
			close(stopPacing)
		}
		now := time.Now()
		a.SetDeadline(now)
		b.SetDeadline(now)
		for ; completed < 2; completed++ {
			<-done
		}
	}
}
func (s *service) context() context.Context {
	if s.ctx != nil {
		return s.ctx
	}
	return context.Background()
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
	wg, session := false, ""
	flows := make([]FlowInfo, 0)
	if current != nil {
		wg = current.wg != nil
		session = current.session
		flows = current.flowSnapshot()
	}
	status := map[string]any{
		"running": wg, "wireguardRunning": wg, "session": session,
		"connections": flows, "logs": l, "wireguard": redact(ipc),
		"sessionBytes": uint64(0), "dataCapReached": false,
	}
	if current != nil {
		status["cellularOnly"] = current.cellularOnly
		status["dataCapReached"] = current.dataCapReached.Load()
		status["sessionBytes"] = current.sessionBytes.Load()
		if capBytes := current.dataCapBytes.Load(); capBytes > 0 {
			status["dataCapBytes"] = capBytes
		}
	}
	if current != nil && current.debug != nil {
		status["debug"] = map[string]any{"port": current.debug.port, "token": current.debug.token}
	}
	var history *trafficStore
	if current != nil {
		history = current.history
		if d := current.tun.currentDNS(); d != nil && d.config.Mode != "" {
			status["dns"] = d.stats()
		}
	}
	if includeTraffic {
		traffic, version := history.snapshotWithVersion()
		status["traffic"] = traffic
		status["trafficVersion"] = version
	} else {
		status["trafficVersion"] = history.versionNum()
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

//export LPClearTraffic
func LPClearTraffic(path *C.char, clientKey *C.char) *C.char {
	lifecycle.Lock()
	defer lifecycle.Unlock()
	store, err := trafficForPath(C.GoString(path))
	if err == nil {
		err = store.clear(C.GoString(clientKey))
	}
	if err != nil {
		return C.CString(err.Error())
	}
	return C.CString("")
}

//export LPPruneTraffic
func LPPruneTraffic(path *C.char, keepKeysJSON *C.char) *C.char {
	var keys []string
	if err := json.Unmarshal([]byte(C.GoString(keepKeysJSON)), &keys); err != nil {
		return C.CString(err.Error())
	}
	if keys == nil {
		return C.CString("expected an array of client keys")
	}
	keep := make(map[string]bool, len(keys))
	for _, key := range keys {
		keep[key] = true
	}
	lifecycle.Lock()
	defer lifecycle.Unlock()
	store, err := trafficForPath(C.GoString(path))
	if err == nil {
		err = store.prune(keep)
	}
	if err != nil {
		return C.CString(err.Error())
	}
	return C.CString("")
}

//export LPFlushDNS
func LPFlushDNS() {
	lifecycle.Lock()
	defer lifecycle.Unlock()
	if current != nil {
		if d := current.tun.currentDNS(); d != nil {
			d.flushCache()
		}
	}
}

//export LPSetMemoryLimit
func LPSetMemoryLimit(bytes C.longlong) { setMemoryLimit(int64(bytes)) }

func setMemoryLimit(bytes int64) {
	if bytes > 0 {
		debug.SetMemoryLimit(bytes)
	}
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
