package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"time"

	"golang.org/x/net/icmp"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

const icmpSessionLimit = 128
const icmpIdleTimeout = 30 * time.Second

// IPv4 sessions use IPv4-mapped addresses.
type echoKey6 struct {
	source, destination [16]byte
	id                  uint16
}
type echoSession struct {
	conn    net.PacketConn
	id      uint16
	pending map[uint16][]byte
	meter   func(int64, int64)
	release func()
}
type echoRelay struct {
	mu       sync.Mutex
	sessions map[echoKey6]*echoSession
	closed   bool
	nextID   uint16
	lastLog  time.Time
	wg       sync.WaitGroup
	open     func() (net.PacketConn, error)
	open6    func() (net.PacketConn, error)
	emit     func([]byte)
	service  *service
}

func newEchoRelay(s *service, emit func([]byte)) *echoRelay {
	open := func() (net.PacketConn, error) { return icmp.ListenPacket("udp4", "0.0.0.0") }
	open6 := func() (net.PacketConn, error) { return icmp.ListenPacket("udp6", "::") }
	if s.cellularOnly {
		open = cellularICMPOpener()
		open6 = cellularICMPv6Opener()
	}
	return &echoRelay{service: s, emit: emit, sessions: make(map[echoKey6]*echoSession), open: open, open6: open6}
}
func internetChecksum(b []byte) uint16 {
	return checksumWithSum(b, 0)
}

func icmpv6Checksum(source, destination []byte, msg []byte) uint16 {
	// The 32-bit upper-layer length is at most 65535 for these packets.
	sum := uint32(len(msg)) + 58
	for i := 0; i < 16; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(source[i:])) + uint32(binary.BigEndian.Uint16(destination[i:]))
	}
	return checksumWithSum(msg, sum)
}

func checksumWithSum(b []byte, sum uint32) uint16 {
	for len(b) >= 2 {
		sum += uint32(binary.BigEndian.Uint16(b))
		b = b[2:]
	}
	if len(b) > 0 {
		sum += uint32(b[0]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 65535) + (sum >> 16)
	}
	return ^uint16(sum)
}

// Consume all IPv4 ICMP, including unsupported or malformed messages, so
// gVisor cannot generate a local success response for an external target.
func (r *echoRelay) handle(b []byte) bool {
	if len(b) >= 40 && b[0]>>4 == 6 && b[6] == 58 {
		return r.handle6(b)
	}
	if len(b) < 10 || b[0]>>4 != 4 || b[9] != 1 {
		return false
	}
	if len(b) < 20 {
		return true
	}
	h := int(b[0]&15) * 4
	total := int(binary.BigEndian.Uint16(b[2:4]))
	if h < 20 || total < h+8 || total > len(b) || binary.BigEndian.Uint16(b[6:8])&0xbfff != 0 {
		return true
	}
	if internetChecksum(b[:h]) != 0 {
		return true
	}
	msg := b[h:total]
	if msg[0] != 8 || msg[1] != 0 || internetChecksum(msg) != 0 {
		return true
	}
	source := netip.AddrFrom4([4]byte(b[12:16]))
	dst := netip.AddrFrom4([4]byte(b[16:20]))
	// Never relay unspecified, multicast, or broadcast destinations.
	if dst.IsUnspecified() || dst.IsMulticast() || dst == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return true
	}
	r.send(source, dst, msg)
	return true
}

func (r *echoRelay) handle6(b []byte) bool {
	if len(b) > 40 && b[40] != 128 {
		return false
	}
	payloadLen := int(binary.BigEndian.Uint16(b[4:6]))
	if payloadLen < 8 || len(b) != 40+payloadLen {
		return true
	}
	msg := b[40:]
	source := netip.AddrFrom16([16]byte(b[8:24]))
	dst := netip.AddrFrom16([16]byte(b[24:40]))
	if msg[1] != 0 || icmpv6Checksum(b[8:24], b[24:40], msg) != 0 {
		return true
	}
	if dst.Is4In6() || dst.IsUnspecified() || dst.IsMulticast() || dst.IsLinkLocalUnicast() || dst.IsLoopback() {
		return true
	}
	r.send(source, dst, msg)
	return true
}

func (r *echoRelay) send(source, dst netip.Addr, msg []byte) {
	if r.service != nil && r.service.cellularOnly && (!dst.IsGlobalUnicast() || dst.IsPrivate()) {
		return
	}
	k := echoKey6{source.As16(), dst.As16(), binary.BigEndian.Uint16(msg[4:6])}
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return
	}
	session := r.sessions[k]
	if session == nil {
		if len(r.sessions) >= icmpSessionLimit {
			r.report(fmt.Errorf("session limit reached"))
			r.mu.Unlock()
			return
		}
		open := r.open
		if dst.Is6() {
			open = r.open6
		}
		c, e := open()
		if e != nil {
			r.report(e)
			r.mu.Unlock()
			return
		}
		r.nextID++
		if r.nextID == 0 {
			r.nextID++
		}
		id := r.nextID
		// Linux ping sockets rewrite the identifier to the bound port.
		if a, ok := c.LocalAddr().(*net.UDPAddr); ok && a.Port != 0 {
			id = uint16(a.Port)
		}
		meter, release := r.service.meter(source.String(), dst.String())
		session = &echoSession{conn: c, id: id, pending: make(map[uint16][]byte), meter: meter, release: release}
		r.sessions[k] = session
		r.wg.Add(1)
		go r.read(k, session)
	}
	seq := binary.BigEndian.Uint16(msg[6:8])
	// Bound outstanding payload memory as well as the socket count.
	if _, ok := session.pending[seq]; !ok && len(session.pending) >= 128 {
		r.mu.Unlock()
		return
	}
	out := append([]byte(nil), msg...)
	binary.BigEndian.PutUint16(out[4:6], session.id)
	out[2] = 0
	out[3] = 0
	if dst.Is4() {
		binary.BigEndian.PutUint16(out[2:4], internetChecksum(out))
	}
	session.pending[seq] = append([]byte(nil), msg[8:]...)
	r.mu.Unlock()
	session.conn.SetReadDeadline(time.Now().Add(icmpIdleTimeout))
	session.conn.SetWriteDeadline(time.Now().Add(time.Second))
	n, e := session.conn.WriteTo(out, &net.UDPAddr{IP: dst.AsSlice()})
	r.mu.Lock()
	defer r.mu.Unlock()
	if e != nil || n != len(out) {
		r.report(fmt.Errorf("send: %v (%d/%d bytes)", e, n, len(out)))
		if r.sessions[k] == session {
			delete(r.sessions, k)
			session.conn.Close()
		}
		return
	}
	if r.sessions[k] == session {
		session.meter(int64(n), 0)
	}
}

// Caller holds mu.
func (r *echoRelay) report(e error) {
	if time.Since(r.lastLog) >= 5*time.Second {
		r.lastLog = time.Now()
		logf("ICMP: %v", e)
	}
}
func (r *echoRelay) read(k echoKey6, s *echoSession) {
	defer r.wg.Done()
	defer s.release()
	defer func() {
		r.mu.Lock()
		if r.sessions[k] == s {
			delete(r.sessions, k)
		}
		r.mu.Unlock()
		s.conn.Close()
	}()
	pooled := udpBuffers.Get().(*[]byte)
	defer udpBuffers.Put(pooled)
	b := *pooled
	ipv4 := netip.AddrFrom16(k.destination).Is4In6()
	maxLen, replyType := 65535, byte(129)
	if ipv4 {
		maxLen, replyType = 65515, 0
	}
	for {
		n, addr, e := s.conn.ReadFrom(b)
		if e != nil {
			return
		}
		var ip net.IP
		switch a := addr.(type) {
		case *net.UDPAddr:
			ip = a.IP
		case *net.IPAddr:
			ip = a.IP
		}
		if !ip.Equal(net.IP(k.destination[:])) || n < 8 || n > maxLen {
			continue
		}
		msg := b[:n]
		if msg[0] != replyType || msg[1] != 0 || (ipv4 && internetChecksum(msg) != 0) || binary.BigEndian.Uint16(msg[4:6]) != s.id {
			continue
		}
		seq := binary.BigEndian.Uint16(msg[6:8])
		r.mu.Lock()
		payload, ok := s.pending[seq]
		if r.closed || r.sessions[k] != s || !ok || !bytes.Equal(payload, msg[8:]) {
			r.mu.Unlock()
			continue
		}
		delete(s.pending, seq)
		s.meter(0, int64(n))
		r.emit(echoResponse(k, msg, ipv4))
		r.mu.Unlock()
	}
}

func echoResponse(k echoKey6, msg []byte, ipv4 bool) []byte {
	if !ipv4 {
		out := make([]byte, 40+len(msg))
		out[0], out[6], out[7] = 0x60, 58, 64
		binary.BigEndian.PutUint16(out[4:6], uint16(len(msg)))
		copy(out[8:24], k.destination[:])
		copy(out[24:40], k.source[:])
		copy(out[40:], msg)
		binary.BigEndian.PutUint16(out[44:46], k.id)
		out[42], out[43] = 0, 0
		binary.BigEndian.PutUint16(out[42:44], icmpv6Checksum(out[8:24], out[24:40], out[40:]))
		return out
	}
	out := make([]byte, 20+len(msg))
	out[0], out[8], out[9] = 0x45, 64, 1
	binary.BigEndian.PutUint16(out[2:4], uint16(len(out)))
	copy(out[12:16], k.destination[12:])
	copy(out[16:20], k.source[12:])
	binary.BigEndian.PutUint16(out[10:12], internetChecksum(out[:20]))
	copy(out[20:], msg)
	binary.BigEndian.PutUint16(out[24:26], k.id)
	out[22], out[23] = 0, 0
	binary.BigEndian.PutUint16(out[22:24], internetChecksum(out[20:]))
	return out
}

func (r *echoRelay) close() {
	r.mu.Lock()
	r.closed = true
	for _, s := range r.sessions {
		s.conn.Close()
	}
	r.mu.Unlock()
	r.wg.Wait()
}
func (g *gateway) emitEcho(b []byte) {
	var network tcpip.NetworkProtocolNumber
	var transport tcpip.TransportProtocolNumber
	var headerLen int
	switch header.IPVersion(b) {
	case 4:
		network, transport = header.IPv4ProtocolNumber, header.ICMPv4ProtocolNumber
		headerLen = int(header.IPv4(b).HeaderLength())
		if headerLen < header.IPv4MinimumSize || headerLen > len(b) {
			return
		}
	case 6:
		network, transport = header.IPv6ProtocolNumber, header.ICMPv6ProtocolNumber
		headerLen = header.IPv6MinimumSize
		if len(b) < headerLen {
			return
		}
	default:
		return
	}
	p := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(b)})
	defer p.DecRef()
	p.NetworkProtocolNumber = network
	p.TransportProtocolNumber = transport
	p.NetworkHeader().Consume(headerLen)
	var packets stack.PacketBufferList
	packets.PushBack(p)
	g.ep.WritePackets(packets)
}
