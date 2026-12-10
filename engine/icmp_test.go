package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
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

func TestEchoGatewayPacketHeadersAndRead(t *testing.T) {
	for _, tt := range []struct {
		name      string
		ipv4      bool
		network   tcpip.NetworkProtocolNumber
		transport tcpip.TransportProtocolNumber
		headerLen int
	}{
		{"IPv4", true, header.IPv4ProtocolNumber, header.ICMPv4ProtocolNumber, header.IPv4MinimumSize},
		{"IPv6", false, header.IPv6ProtocolNumber, header.ICMPv6ProtocolNumber, header.IPv6MinimumSize},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			g := &gateway{ep: newFairEndpoint(16, 1420), ctx: ctx}
			defer g.ep.Close()
			var keys []uint64
			base := echoKey6{source: [16]byte{12: 10, 15: 1}, destination: [16]byte{12: 1, 15: 1}, id: 42}
			for _, k := range []echoKey6{
				base,
				{source: [16]byte{12: 10, 15: 2}, destination: base.destination, id: 42},
				{source: base.source, destination: [16]byte{12: 1, 15: 2}, id: 42},
			} {
				msg := []byte{0, 0, 0, 0, 0, 0, 0, 7, 'p', 'i', 'n', 'g'}
				if !tt.ipv4 {
					msg[0] = 129
				}
				reply := echoResponse(k, msg, tt.ipv4)
				g.emitEcho(reply)
				p := g.ep.Read()
				if p == nil {
					t.Fatal("echo reply missing from the queue")
				}
				defer p.DecRef()
				if p.NetworkProtocolNumber != tt.network || p.TransportProtocolNumber != tt.transport ||
					!bytes.Equal(p.NetworkHeader().Slice(), reply[:tt.headerLen]) {
					t.Fatalf("unexpected echo metadata or network header: %v %v %x", p.NetworkProtocolNumber, p.TransportProtocolNumber, p.NetworkHeader().Slice())
				}
				keys = append(keys, g.ep.flowKey(p))
				g.emitEcho(reply)
				out, sizes := make([]byte, len(reply)+4), []int{0}
				n, err := g.Read([][]byte{out}, sizes, 4)
				if n != 1 || err != nil || sizes[0] != len(reply) || !bytes.Equal(out[4:], reply) {
					t.Fatalf("gateway read = %d, %v, size %d, bytes %x, want %x", n, err, sizes[0], out[4:], reply)
				}
			}
			if keys[0] == keys[1] || keys[0] == keys[2] {
				t.Fatalf("echo flows share a key: %x", keys)
			}
		})
	}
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
	r.open6 = r.open
	for i := 0; i < icmpSessionLimit/2; i++ {
		r.handle(echoRequest(byte(i)))
		b := echoRequest6("2001:db8::1", byte(i))
		r.handle(b)
	}
	r.handle(echoRequest(200))
	r.handle(echoRequest6("2001:db8::1", 200))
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
	r.handle(echoRequest6("2001:db8::1", 200))
	if len(sockets) != icmpSessionLimit {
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

func TestEchoConsumesOnlyIPv6EchoRequests(t *testing.T) {
	r := &echoRelay{}
	b := make([]byte, 48)
	b[0], b[6] = 0x60, 58
	for _, typ := range []byte{1, 2, 128, 129} {
		b[40] = typ
		if got := r.handle(b); got != (typ == 128) {
			t.Errorf("ICMPv6 type %d consumed = %t", typ, got)
		}
	}
	b[6], b[40] = 17, 128
	if r.handle(b) {
		t.Fatal("IPv6 UDP was consumed")
	}
}

func TestEchoCellularDropsPrivateIPv4(t *testing.T) {
	sock := newFakeEcho()
	r := newEchoRelay(&service{cellularOnly: true}, func([]byte) {})
	defer r.close()
	opens := 0
	r.open = func() (net.PacketConn, error) {
		opens++
		return sock, nil
	}
	b := echoRequest(2)
	copy(b[16:20], []byte{192, 168, 1, 1})
	fixEcho(b)
	if !r.handle(b) || opens != 0 {
		t.Fatal("private IPv4 echo should be consumed without opening a socket")
	}
	if !r.handle(echoRequest(2)) || opens != 1 || len(sock.sent) != 1 {
		t.Fatal("public IPv4 echo should be sent")
	}
}

func echoRequest6(destination string, sourceByte byte) []byte {
	header := make([]byte, 40)
	header[0], header[6], header[7] = 0x60, 58, 64
	copy(header[8:24], net.ParseIP("fd00::"))
	header[23] = sourceByte
	copy(header[24:40], net.ParseIP(destination))
	msg := icmp.Message{
		Type: ipv6.ICMPTypeEchoRequest,
		Body: &icmp.Echo{ID: 42, Seq: 7, Data: []byte("ping6")},
	}
	wire, err := msg.Marshal(icmp.IPv6PseudoHeader(header[8:24], header[24:40]))
	if err != nil {
		panic(err)
	}
	binary.BigEndian.PutUint16(header[4:6], uint16(len(wire)))
	return append(header, wire...)
}

func TestEchoIPv6RoundTrip(t *testing.T) {
	out := make(chan []byte, 8)
	r := newEchoRelay(&service{}, func(b []byte) { out <- b })
	defer r.close()
	sock := newFakeEcho()
	r.open6 = func() (net.PacketConn, error) { return sock, nil }

	request := echoRequest6("2001:db8::1", 2)
	if !r.handle(request) || len(sock.sent) != 1 {
		t.Fatal("IPv6 request was not relayed")
	}
	sent := <-sock.sent
	if sent.a.String() != "[2001:db8::1]:0" || sent.b[0] != 128 || sent.b[1] != 0 ||
		binary.BigEndian.Uint16(sent.b[2:4]) != 0 || binary.BigEndian.Uint16(sent.b[4:6]) == 42 ||
		!bytes.Equal(sent.b[6:], request[46:]) {
		t.Fatalf("bad forwarded request %x to %v", sent.b, sent.a)
	}
	reply := append([]byte(nil), sent.b...)
	reply[0] = 129
	for _, pos := range []int{0, 1, 5, 7, 8} {
		wrong := append([]byte(nil), reply...)
		wrong[pos] ^= 1
		sock.incoming <- echoDatagram{wrong, sent.a}
	}
	sock.incoming <- echoDatagram{reply, &net.IPAddr{IP: net.ParseIP("2001:db8::2")}}
	sock.incoming <- echoDatagram{reply, sent.a}

	select {
	case p := <-out:
		if len(p) != len(request) || p[0] != 0x60 || p[6] != 58 || p[7] != 64 ||
			binary.BigEndian.Uint16(p[4:6]) != uint16(len(reply)) ||
			!bytes.Equal(p[8:24], request[24:40]) || !bytes.Equal(p[24:40], request[8:24]) ||
			p[40] != 129 || p[41] != 0 || binary.BigEndian.Uint16(p[44:46]) != 42 ||
			!bytes.Equal(p[46:], request[46:]) {
			t.Fatalf("bad IPv6 reply %x", p)
		}
		expected := icmp.Message{Type: ipv6.ICMPTypeEchoReply, Body: &icmp.Echo{ID: 42, Seq: 7, Data: []byte("ping6")}}
		wire, err := expected.Marshal(icmp.IPv6PseudoHeader(p[8:24], p[24:40]))
		if err != nil || !bytes.Equal(p[40:], wire) {
			t.Fatalf("bad ICMPv6 checksum: %x, want %x (%v)", p[40:], wire, err)
		}
	case <-time.After(time.Second):
		t.Fatal("missing IPv6 reply")
	}
	r.close()
	if len(out) != 0 {
		t.Fatal("unexpected extra IPv6 reply")
	}
}

func TestEchoIPv6RejectsInvalidRequests(t *testing.T) {
	r := newEchoRelay(&service{}, func([]byte) {})
	defer r.close()
	r.open6 = func() (net.PacketConn, error) {
		t.Error("unexpected socket")
		return nil, errors.New("unexpected socket")
	}
	for _, destination := range []string{"::", "::1", "fe80::1", "ff02::1", "::ffff:192.168.1.1"} {
		if !r.handle(echoRequest6(destination, 2)) {
			t.Errorf("ICMPv6 for %s escaped", destination)
		}
	}
	b := echoRequest6("2001:db8::1", 2)
	if !r.handle(b[:41]) {
		t.Fatal("truncated ICMPv6 echo escaped")
	}
	for _, pos := range []int{5, 23, 39, 42, 48} {
		packet := append([]byte(nil), b...)
		packet[pos] ^= 1
		if !r.handle(packet) {
			t.Errorf("invalid ICMPv6 request escaped after changing byte %d", pos)
		}
	}
	b[41], b[42], b[43] = 1, 0, 0
	binary.BigEndian.PutUint16(b[42:44], icmpv6Checksum(b[8:24], b[24:40], b[40:]))
	if !r.handle(b) {
		t.Fatal("nonzero ICMPv6 code escaped")
	}
}

func TestEchoIPv6CellularRejectsPrivateDestination(t *testing.T) {
	for _, cellularOnly := range []bool{false, true} {
		r := newEchoRelay(&service{cellularOnly: cellularOnly}, func([]byte) {})
		sock := newFakeEcho()
		r.open6 = func() (net.PacketConn, error) { return sock, nil }
		r.handle(echoRequest6("fd00::1", 2))
		r.close()
		if sent := len(sock.sent) == 1; sent == cellularOnly {
			t.Errorf("private IPv6 request forwarded = %t in cellular-only mode %t", sent, cellularOnly)
		}
	}
}

func TestEchoIPv6PendingLimit(t *testing.T) {
	r := newEchoRelay(&service{}, func([]byte) {})
	defer r.close()
	sock := newFakeEcho()
	r.open6 = func() (net.PacketConn, error) { return sock, nil }
	b := echoRequest6("2001:db8::1", 2)
	for seq := uint16(0); seq <= 128; seq++ {
		binary.BigEndian.PutUint16(b[46:48], seq)
		b[42], b[43] = 0, 0
		binary.BigEndian.PutUint16(b[42:44], icmpv6Checksum(b[8:24], b[24:40], b[40:]))
		r.handle(b)
	}
	if n := len(sock.sent); n != 128 {
		t.Fatalf("forwarded %d outstanding requests, want 128", n)
	}
}
