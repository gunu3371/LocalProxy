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
	"strconv"
	"strings"
	"sync"
	"time"
	"unsafe"
)

type Config struct {
	HistoryPath     string
	EgressInterface string
	PrivateKey      string
	PeerPublicKey   string
	Peers           []PeerConfig
	WireGuardPort   int
	SOCKSPort       int
	EnableWireGuard *bool
	EnableSOCKS     *bool
}
type service struct {
	history        *trafficStore
	peerIdentities map[string]string
	dialer         net.Dialer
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
	s.stopSOCKS()
	s.stopWireGuard()
	if e := s.history.flush(); e != nil {
		logf("Traffic save: %v", e)
	}
	s.mu.Lock()
	s.closed = true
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
	s := &service{connections: make(map[net.Conn]bool), history: history}
	s.dialer.Timeout = 15 * time.Second
	logf("Egress: iOS/system default routing")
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
	done := make(chan struct{})
	go func() {
		copyStream(meterWriter{b, meter, true}, a)
		if c, ok := b.(interface{ CloseWrite() error }); ok {
			c.CloseWrite()
		}
		close(done)
	}()
	copyStream(meterWriter{a, meter, false}, b)
	if c, ok := a.(interface{ CloseWrite() error }); ok {
		c.CloseWrite()
	}
	a.SetDeadline(time.Now())
	b.SetDeadline(time.Now())
	<-done
}
func (s *service) dial(network, address string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	return s.dialContext(ctx, network, address)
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
	}
}

//export LPStatus
func LPStatus() *C.char {
	lifecycle.Lock()
	defer lifecycle.Unlock()
	lock.Lock()
	l := append([]string(nil), logs...)
	lock.Unlock()
	var ipc string
	if current != nil && current.wg != nil {
		ipc, _ = current.wg.IpcGet()
	}
	wg, socks, session := false, false, ""
	flows := make([]FlowInfo, 0)
	traffic := make([]TrafficRecord, 0)
	if current != nil {
		wg = current.wg != nil
		socks = current.listener != nil
		session = current.session
		flows = current.flowSnapshot()
		traffic = current.history.snapshot()
	}
	b, _ := json.Marshal(map[string]any{"running": wg || socks, "wireguardRunning": wg, "socksRunning": socks, "session": session, "connections": flows, "traffic": traffic, "logs": l, "wireguard": redact(ipc)})
	return C.CString(string(b))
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
	store, e := openTraffic(C.GoString(path))
	if e != nil {
		b, _ := json.Marshal(map[string]string{"error": e.Error()})
		return C.CString(string(b))
	}
	b, _ := json.Marshal(store.snapshot())
	return C.CString(string(b))
}

//export LPFree
func LPFree(p *C.char) { C.free(unsafe.Pointer(p)) }
func main()            {}

type meterWriter struct {
	io.Writer
	meter  func(int64, int64)
	upload bool
}

func (w meterWriter) Write(b []byte) (int, error) {
	n, e := w.Writer.Write(b)
	if w.meter != nil {
		if w.upload {
			w.meter(int64(n), 0)
		} else {
			w.meter(0, int64(n))
		}
	}
	return n, e
}
