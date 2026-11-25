package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"golang.org/x/net/icmp"
	"net"
	"sync"
	"testing"
	"time"
)

type echoDatagram struct {
	b []byte
	a net.Addr
}
type fakeEchoSocket struct {
	sent     chan echoDatagram
	incoming chan echoDatagram
	done     chan struct{}
	once     sync.Once
	deadline chan time.Time
}

func newFakeEcho() *fakeEchoSocket {
	return &fakeEchoSocket{sent: make(chan echoDatagram, 256), incoming: make(chan echoDatagram, 8), done: make(chan struct{}), deadline: make(chan time.Time, 256)}
}
func (f *fakeEchoSocket) ReadFrom(b []byte) (int, net.Addr, error) {
	select {
	case p := <-f.incoming:
		return copy(b, p.b), p.a, nil
	case <-f.done:
		return 0, nil, net.ErrClosed
	}
}
func (f *fakeEchoSocket) WriteTo(b []byte, a net.Addr) (int, error) {
	f.sent <- echoDatagram{append([]byte(nil), b...), a}
	return len(b), nil
}
func (f *fakeEchoSocket) Close() error                      { f.once.Do(func() { close(f.done) }); return nil }
func (f *fakeEchoSocket) LocalAddr() net.Addr               { return &net.UDPAddr{} }
func (f *fakeEchoSocket) SetDeadline(t time.Time) error     { return f.SetReadDeadline(t) }
func (f *fakeEchoSocket) SetReadDeadline(t time.Time) error { f.deadline <- t; return nil }
func (f *fakeEchoSocket) SetWriteDeadline(time.Time) error  { return nil }
func echoRequest(source byte) []byte {
	b := make([]byte, 32)
	b[0] = 0x45
	binary.BigEndian.PutUint16(b[2:4], uint16(len(b)))
	b[8] = 64
	b[9] = 1
	copy(b[12:16], []byte{10, 77, 0, source})
	copy(b[16:20], []byte{1, 1, 1, 1})
	b[20] = 8
	binary.BigEndian.PutUint16(b[24:26], 42)
	binary.BigEndian.PutUint16(b[26:28], 7)
	copy(b[28:], "ping")
	fixEcho(b)
	return b
}
func fixEcho(b []byte) {
	b[10] = 0
	b[11] = 0
	binary.BigEndian.PutUint16(b[10:12], internetChecksum(b[:20]))
	b[22] = 0
	b[23] = 0
	binary.BigEndian.PutUint16(b[22:24], internetChecksum(b[20:]))
}
func echoReply(b []byte) []byte {
	b = append([]byte(nil), b...)
	b[0] = 0
	b[2] = 0
	b[3] = 0
	binary.BigEndian.PutUint16(b[2:4], internetChecksum(b))
	return b
}
func TestEchoRelayRoundTripAndIsolation(t *testing.T) {
	out := make(chan []byte, 4)
	r := newEchoRelay(&service{}, func(b []byte) { out <- b })
	defer r.close()
	var sockets []*fakeEchoSocket
	r.open = func() (net.PacketConn, error) { f := newFakeEcho(); sockets = append(sockets, f); return f, nil }
	for _, src := range []byte{2, 3} {
		if !r.handle(echoRequest(src)) {
			t.Fatal("not consumed")
		}
	}
	a := <-sockets[0].sent
	b := <-sockets[1].sent
	if bytes.Equal(a.b[4:6], b.b[4:6]) {
		t.Fatal("shared external ID")
	}
	for i, p := range []echoDatagram{a, b} {
		sockets[i].incoming <- echoDatagram{echoReply(p.b), &net.UDPAddr{IP: net.IPv4(1, 1, 1, 1)}}
	}
	for i := 0; i < 2; i++ {
		select {
		case p := <-out:
			if internetChecksum(p[:20]) != 0 || internetChecksum(p[20:]) != 0 || binary.BigEndian.Uint16(p[24:26]) != 42 || !bytes.Equal(p[28:], []byte("ping")) {
				t.Fatalf("bad reply %x", p)
			}
		case <-time.After(time.Second):
			t.Fatal("missing reply")
		}
	}
	for _, f := range sockets {
		if d := <-f.deadline; time.Until(d) < 29*time.Second || time.Until(d) > 31*time.Second {
			t.Fatal("idle deadline")
		}
	}
}
func TestEchoRejectsMalformed(t *testing.T) {
	r := newEchoRelay(&service{}, func([]byte) { t.Error("unexpected reply") })
	defer r.close()
	r.open = func() (net.PacketConn, error) { t.Error("unexpected socket"); return nil, errors.New("unexpected") }
	for _, mutate := range []func([]byte){func(b []byte) { b[0] = 0x44 }, func(b []byte) { b[2] = 255 }, func(b []byte) { b[6] = 0x20; fixEcho(b) }, func(b []byte) { b[10] ^= 1 }, func(b []byte) { b[31] ^= 1 }, func(b []byte) { b[20] = 0; fixEcho(b) }, func(b []byte) { b[21] = 1; fixEcho(b) }} {
		b := echoRequest(2)
		mutate(b)
		if !r.handle(b) {
			t.Fatal("ICMP escaped")
		}
	}
	if !r.handle([]byte{0x45, 0, 0, 0, 0, 0, 0, 0, 0, 1}) {
		t.Fatal("short ICMP escaped")
	}
}
func TestEchoRejectsUnmatchedResponses(t *testing.T) {
	out := make(chan []byte, 2)
	r := newEchoRelay(&service{}, func(b []byte) { out <- b })
	defer r.close()
	f := newFakeEcho()
	r.open = func() (net.PacketConn, error) { return f, nil }
	r.handle(echoRequest(2))
	p := <-f.sent
	wrong := echoReply(p.b)
	wrong[7]++
	wrong[2] = 0
	wrong[3] = 0
	binary.BigEndian.PutUint16(wrong[2:4], internetChecksum(wrong))
	f.incoming <- echoDatagram{echoReply(p.b), &net.IPAddr{IP: net.IPv4(8, 8, 8, 8)}}
	f.incoming <- echoDatagram{wrong, &net.IPAddr{IP: net.IPv4(1, 1, 1, 1)}}
	f.incoming <- echoDatagram{echoReply(p.b), &net.IPAddr{IP: net.IPv4(1, 1, 1, 1)}}
	select {
	case <-out:
	case <-time.After(time.Second):
		t.Fatal("no valid response")
	}
	r.close()
	if len(out) != 0 {
		t.Fatal("accepted invalid response")
	}
}
func TestEchoSessionLimitAndClose(t *testing.T) {
	r := newEchoRelay(&service{}, func([]byte) {})
	var sockets []*fakeEchoSocket
	r.open = func() (net.PacketConn, error) { f := newFakeEcho(); sockets = append(sockets, f); return f, nil }
	for i := 0; i < 129; i++ {
		r.handle(echoRequest(byte(i)))
	}
	if len(sockets) != 128 {
		t.Fatalf("sockets=%d", len(sockets))
	}
	r.close()
	for _, f := range sockets {
		select {
		case <-f.done:
		default:
			t.Fatal("open socket")
		}
	}
	r.handle(echoRequest(200))
	if len(sockets) != 128 {
		t.Fatal("opened after close")
	}
}
func TestEchoSocketFailure(t *testing.T) {
	r := newEchoRelay(&service{}, func([]byte) { t.Fatal("fake success") })
	defer r.close()
	r.open = func() (net.PacketConn, error) { return nil, errors.New("permission denied") }
	r.handle(echoRequest(2))
	if len(r.sessions) != 0 {
		t.Fatal("failed session retained")
	}
}

func TestEchoLoopbackSocket(t *testing.T) {
	c, err := icmp.ListenPacket("udp4", "0.0.0.0")
	if err != nil {
		t.Skipf("non-privileged ICMP unavailable: %v", err)
	}
	checkEchoLoopbackRoundTrip(t, c)
}

func checkEchoLoopbackRoundTrip(t *testing.T, c net.PacketConn) {
	t.Helper()
	t.Cleanup(func() { c.Close() })
	out := make(chan []byte, 1)
	r := newEchoRelay(&service{}, func(b []byte) { out <- b })
	defer r.close()
	r.open = func() (net.PacketConn, error) { return c, nil }
	b := echoRequest(2)
	copy(b[16:20], []byte{127, 0, 0, 1})
	fixEcho(b)
	r.handle(b)
	select {
	case p := <-out:
		if binary.BigEndian.Uint16(p[24:26]) != 42 {
			t.Fatal("original ID not restored")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no loopback ICMP reply")
	}
}

func TestEchoReadFailureRemovesSession(t *testing.T) {
	r := newEchoRelay(&service{}, func([]byte) {})
	defer r.close()
	f := newFakeEcho()
	r.open = func() (net.PacketConn, error) { return f, nil }
	r.handle(echoRequest(2))
	f.Close()
	// A read deadline expires through the same error/cleanup path.
	finished := make(chan struct{})
	go func() { r.wg.Wait(); close(finished) }()
	select {
	case <-finished:
	case <-time.After(time.Second):
		t.Fatal("reader did not exit")
	}
	r.mu.Lock()
	n := len(r.sessions)
	r.mu.Unlock()
	if n != 0 {
		t.Fatal("expired session retained")
	}
}
