package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

const udpNATMaxMetersPerSession = 32

// udpNATKey identifies one Full-Cone NAT (Endpoint-Independent Mapping) UDP
// session: every destination reached from the same WireGuard peer IP, source
// port, and address family reuses the same outbound socket and local port.
type udpNATKey struct {
	peer    netip.Addr
	srcPort uint16
	ipv6    bool
}

type udpHostMeter struct {
	add     func(int64, int64)
	release func()
}

type udpNATSession struct {
	key          udpNATKey
	conn         net.PacketConn
	lastActivity atomic.Int64
	idleNanos    atomic.Int64
	endFlow      func()

	meterMu  sync.Mutex
	meters   map[netip.Addr]udpHostMeter
	fallback udpHostMeter
	released bool
}

func (s *udpNATSession) touch(dstPort uint16) {
	now := time.Now().UnixNano()
	for prev := s.lastActivity.Load(); now > prev; prev = s.lastActivity.Load() {
		if s.lastActivity.CompareAndSwap(prev, now) {
			break
		}
	}
	if dstPort != 53 {
		want := gatewayUDPIdle.Nanoseconds()
		if s.idleNanos.Load() < want {
			s.idleNanos.Store(want)
		}
	}
}

func (s *udpNATSession) recordTraffic(r *udpNAT, remote netip.Addr, tx, rx int64) {
	if r.service == nil || (tx <= 0 && rx <= 0) {
		return
	}
	s.meterMu.Lock()
	if s.released {
		s.meterMu.Unlock()
		return
	}
	m, ok := s.meters[remote]
	if !ok {
		if len(s.meters) < udpNATMaxMetersPerSession {
			peerStr := s.key.peer.String()
			ipStr := remote.String()
			_, meterHost := r.gw.resolveDestination(r.service, peerStr, ipStr, ipStr)
			add, release := r.service.meterHost(peerStr, meterHost)
			m = udpHostMeter{add: add, release: release}
			if s.meters == nil {
				s.meters = make(map[netip.Addr]udpHostMeter)
			}
			s.meters[remote] = m
		} else {
			if s.fallback.add == nil {
				add, release := r.service.meterHost(s.key.peer.String(), "udp-other")
				s.fallback = udpHostMeter{add: add, release: release}
			}
			m = s.fallback
		}
	}
	s.meterMu.Unlock()
	if m.add != nil {
		m.add(tx, rx)
	}
}

func (s *udpNATSession) releaseMeters() {
	s.meterMu.Lock()
	if s.released {
		s.meterMu.Unlock()
		return
	}
	s.released = true
	meters := s.meters
	s.meters = nil
	fallback := s.fallback
	s.fallback = udpHostMeter{}
	s.meterMu.Unlock()
	for _, m := range meters {
		if m.release != nil {
			m.release()
		}
	}
	if fallback.release != nil {
		fallback.release()
	}
}

// udpNAT relays WireGuard UDP traffic with Endpoint-Independent Mapping and
// Endpoint-Independent Filtering (Full-Cone NAT) so STUN, ICE, and Tailscale
// direct hole punching observe a stable external port across destinations.
type udpNAT struct {
	service    *service
	gw         *gateway
	open       func(ctx context.Context, ipv6 bool) (net.PacketConn, error)
	emit       func([]byte, bool)
	mtu        int
	nextFragID atomic.Uint32

	mu               sync.Mutex
	sessions         map[udpNATKey]*udpNATSession
	closed           bool
	wg               sync.WaitGroup
	lastLimitLog     atomic.Int64
	lastOpenErrorLog atomic.Int64
}

// testOpenUDPHook, when set by a test, replaces cellular UDP socket creation so
// host tests without a cellular interface can test the UDP NAT end to end.
// Never set in production.
var testOpenUDPHook func(ctx context.Context, ipv6 bool) (net.PacketConn, error)

func newUDPNAT(s *service, g *gateway, mtu int) *udpNAT {
	open := listenCellularUDP
	if testOpenUDPHook != nil {
		open = testOpenUDPHook
	}
	return &udpNAT{
		service:  s,
		gw:       g,
		open:     open,
		emit:     g.emitUDP,
		mtu:      mtu,
		sessions: make(map[udpNATKey]*udpNATSession),
	}
}

func udpChecksum4(src, dst, udpSeg []byte) uint16 {
	sum := uint32(17) + uint32(len(udpSeg))
	sum += uint32(binary.BigEndian.Uint16(src[0:2])) + uint32(binary.BigEndian.Uint16(src[2:4]))
	sum += uint32(binary.BigEndian.Uint16(dst[0:2])) + uint32(binary.BigEndian.Uint16(dst[2:4]))
	return checksumWithSum(udpSeg, sum)
}

func udpChecksum6(src, dst, udpSeg []byte) uint16 {
	sum := uint32(len(udpSeg)) + 17
	for i := 0; i < 16; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(src[i:])) + uint32(binary.BigEndian.Uint16(dst[i:]))
	}
	return checksumWithSum(udpSeg, sum)
}

// handle intercepts non-DNS UDP packets from the WireGuard tunnel.
// Returns true when the packet was consumed (relayed or dropped as invalid/policy-blocked).
// Returns false to fall through to gVisor (non-UDP, intercepted DNS port 53, or test hook).
func (r *udpNAT) handle(b []byte) bool {
	if testDialHook != nil {
		return false
	}
	if len(b) < 20 {
		return false
	}
	var (
		src, dst netip.Addr
		srcPort  uint16
		dstPort  uint16
		payload  []byte
		ipv6     bool
	)
	switch b[0] >> 4 {
	case 4:
		if b[9] != 17 {
			return false
		}
		ihl := int(b[0]&0x0f) * 4
		total := int(binary.BigEndian.Uint16(b[2:4]))
		if ihl < 20 || total < ihl+8 || total > len(b) {
			return true
		}
		// Reject fragmented IPv4 packets (MF flag or non-zero fragment offset).
		if binary.BigEndian.Uint16(b[6:8])&0x3fff != 0 {
			return true
		}
		if internetChecksum(b[:ihl]) != 0 {
			return true
		}
		udpSeg := b[ihl:total]
		udpLen := int(binary.BigEndian.Uint16(udpSeg[4:6]))
		if udpLen < 8 || udpLen > len(udpSeg) {
			return true
		}
		udpSeg = udpSeg[:udpLen]
		if binary.BigEndian.Uint16(udpSeg[6:8]) != 0 && udpChecksum4(b[12:16], b[16:20], udpSeg) != 0 {
			return true
		}
		src = netip.AddrFrom4([4]byte(b[12:16]))
		dst = netip.AddrFrom4([4]byte(b[16:20]))
		srcPort = binary.BigEndian.Uint16(udpSeg[0:2])
		dstPort = binary.BigEndian.Uint16(udpSeg[2:4])
		payload = udpSeg[8:]
	case 6:
		if len(b) < 40 || b[6] != 17 {
			return false
		}
		payloadLen := int(binary.BigEndian.Uint16(b[4:6]))
		if payloadLen < 8 || 40+payloadLen > len(b) {
			return true
		}
		udpSeg := b[40 : 40+payloadLen]
		udpLen := int(binary.BigEndian.Uint16(udpSeg[4:6]))
		if udpLen < 8 || udpLen > len(udpSeg) {
			return true
		}
		udpSeg = udpSeg[:udpLen]
		// RFC 8200: IPv6 UDP checksum must be non-zero and valid.
		if binary.BigEndian.Uint16(udpSeg[6:8]) == 0 || udpChecksum6(b[8:24], b[24:40], udpSeg) != 0 {
			return true
		}
		src = netip.AddrFrom16([16]byte(b[8:24]))
		dst = netip.AddrFrom16([16]byte(b[24:40]))
		srcPort = binary.BigEndian.Uint16(udpSeg[0:2])
		dstPort = binary.BigEndian.Uint16(udpSeg[2:4])
		payload = udpSeg[8:]
		ipv6 = true
	default:
		return false
	}

	// Let gVisor + dnsForwarder handle intercepted DNS traffic (DoH/DoT/plain).
	if r.gw != nil {
		if d := r.gw.currentDNS(); d != nil && d.intercepts(dstPort) {
			return false
		}
	}
	if srcPort == 0 || dstPort == 0 {
		return true
	}
	if !r.allowDestination(dst) {
		return true
	}

	r.send(udpNATKey{peer: src.Unmap(), srcPort: srcPort, ipv6: ipv6}, dst.Unmap(), dstPort, payload)
	return true
}

func (r *udpNAT) allowDestination(dst netip.Addr) bool {
	if !dst.IsValid() || dst.Is4In6() || dst.IsUnspecified() || dst.IsMulticast() {
		return false
	}
	if dst.Is4() && dst == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return false
	}
	if dst.Is6() && dst.IsLinkLocalUnicast() {
		return false
	}
	if testOpenUDPHook == nil && (!dst.IsGlobalUnicast() || dst.IsPrivate()) {
		return false
	}
	return true
}

func (r *udpNAT) send(key udpNATKey, dst netip.Addr, dstPort uint16, payload []byte) {
	session := r.getOrCreateSession(key, dst, dstPort)
	if session == nil {
		return
	}
	session.touch(dstPort)
	_ = session.conn.SetWriteDeadline(time.Now().Add(time.Second))
	var t0 time.Time
	var prof *latencyProfiler
	if r.gw != nil {
		prof = r.gw.profiler
	}
	if prof != nil {
		t0 = time.Now()
	}
	n, err := session.conn.WriteTo(payload, &net.UDPAddr{IP: dst.AsSlice(), Port: int(dstPort)})
	if prof != nil {
		prof.recordUDPNATWrite(net.JoinHostPort(dst.String(), fmt.Sprint(dstPort)), time.Since(t0), err)
	}
	if err != nil {
		if errors.Is(err, syscall.ENETDOWN) || errors.Is(err, net.ErrClosed) {
			r.dropSession(key, session)
		}
		return
	}
	if n > 0 {
		session.recordTraffic(r, dst, int64(n), 0)
	}
}

func (r *udpNAT) getOrCreateSession(key udpNATKey, dst netip.Addr, dstPort uint16) *udpNATSession {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil
	}
	if s := r.sessions[key]; s != nil {
		r.mu.Unlock()
		return s
	}
	if r.gw != nil && r.gw.udpFlows.Add(1) > gatewayUDPFlowLimit {
		r.gw.udpFlows.Add(-1)
		r.gw.profiler.observeUDPFlowDrop()
		now := time.Now().Unix()
		if last := r.lastLimitLog.Load(); now-last >= 5 && r.lastLimitLog.CompareAndSwap(last, now) {
			logf("WireGuard UDP: flow limit reached (%d)", gatewayUDPFlowLimit)
		}
		r.mu.Unlock()
		return nil
	}
	r.mu.Unlock()

	ctx := context.Background()
	if r.gw != nil && r.gw.ctx != nil {
		ctx = r.gw.ctx
	}
	conn, err := r.open(ctx, key.ipv6)
	if err != nil {
		if r.gw != nil {
			r.gw.udpFlows.Add(-1)
			r.gw.profiler.observeUDPNATOpenError()
		}
		now := time.Now().Unix()
		if last := r.lastOpenErrorLog.Load(); now-last >= 5 && r.lastOpenErrorLog.CompareAndSwap(last, now) {
			logf("WireGuard UDP: %v", err)
		}
		return nil
	}

	s := &udpNATSession{
		key:  key,
		conn: conn,
	}
	s.lastActivity.Store(time.Now().UnixNano())
	s.idleNanos.Store(gatewayUDPIdleTimeout(dstPort).Nanoseconds())

	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		conn.Close()
		if r.gw != nil {
			r.gw.udpFlows.Add(-1)
		}
		return nil
	}
	if existing := r.sessions[key]; existing != nil {
		r.mu.Unlock()
		conn.Close()
		if r.gw != nil {
			r.gw.udpFlows.Add(-1)
		}
		return existing
	}
	if r.service != nil {
		peerStr := key.peer.String()
		ipStr := dst.String()
		target := net.JoinHostPort(ipStr, fmt.Sprint(dstPort))
		flowDest, _ := r.gw.resolveDestination(r.service, peerStr, ipStr, target)
		s.endFlow = r.service.beginFlow(peerStr, flowDest, "UDP")
	}
	r.sessions[key] = s
	active := len(r.sessions)
	r.wg.Add(1)
	r.mu.Unlock()
	if r.gw != nil {
		r.gw.profiler.observeUDPNATSessions(active)
	}

	go r.readLoop(s)
	return s
}

func (r *udpNAT) dropSession(key udpNATKey, s *udpNATSession) {
	r.mu.Lock()
	if r.sessions[key] == s {
		delete(r.sessions, key)
	}
	active := len(r.sessions)
	r.mu.Unlock()
	if r.gw != nil {
		r.gw.profiler.observeUDPNATSessions(active)
	}
	s.conn.Close()
}

func (r *udpNAT) readLoop(s *udpNATSession) {
	defer r.wg.Done()
	defer func() {
		r.mu.Lock()
		if r.sessions[s.key] == s {
			delete(r.sessions, s.key)
		}
		active := len(r.sessions)
		r.mu.Unlock()
		if r.gw != nil {
			r.gw.profiler.observeUDPNATSessions(active)
		}
		s.conn.Close()
		if s.endFlow != nil {
			s.endFlow()
		}
		s.releaseMeters()
		if r.gw != nil {
			r.gw.udpFlows.Add(-1)
		}
	}()

	pooled := udpBuffers.Get().(*[]byte)
	defer udpBuffers.Put(pooled)
	buf := *pooled

	for {
		idle := time.Duration(s.idleNanos.Load())
		last := time.Unix(0, s.lastActivity.Load())
		if err := s.conn.SetReadDeadline(last.Add(idle)); err != nil {
			return
		}
		n, addr, err := s.conn.ReadFrom(buf)
		if err != nil {
			var timeout net.Error
			if errors.As(err, &timeout) && timeout.Timeout() &&
				time.Since(time.Unix(0, s.lastActivity.Load())) < time.Duration(s.idleNanos.Load()) {
				continue
			}
			return
		}
		ua, ok := addr.(*net.UDPAddr)
		if !ok || ua == nil || ua.Port <= 0 || ua.Port > 65535 {
			continue
		}
		srcIP, ok := netip.AddrFromSlice(ua.IP)
		if !ok {
			continue
		}
		srcIP = srcIP.Unmap()
		if s.key.ipv6 {
			if !srcIP.Is6() {
				continue
			}
		} else {
			if !srcIP.Is4() {
				continue
			}
		}
		if srcIP.IsUnspecified() || srcIP.IsMulticast() {
			continue
		}
		s.lastActivity.Store(time.Now().UnixNano())
		if n > 0 {
			s.recordTraffic(r, srcIP, 0, int64(n))
		}
		r.emitDatagram(srcIP, uint16(ua.Port), s.key.peer, s.key.srcPort, buf[:n])
	}
}

func (r *udpNAT) emitDatagram(srcIP netip.Addr, srcPort uint16, dstIP netip.Addr, dstPort uint16, payload []byte) {
	if r.emit == nil {
		return
	}
	mtu := r.mtu
	if mtu < 68 {
		mtu = 1280
	}
	if srcIP.Is4() {
		r.emitIPv4(srcIP.As4(), dstIP.As4(), srcPort, dstPort, payload, mtu)
	} else {
		r.emitIPv6(srcIP.As16(), dstIP.As16(), srcPort, dstPort, payload, mtu)
	}
}

func (r *udpNAT) emitIPv4(src, dst [4]byte, srcPort, dstPort uint16, payload []byte, mtu int) {
	udpTotal := header.UDPMinimumSize + len(payload)
	if header.IPv4MinimumSize+udpTotal > 65535 {
		return
	}
	ipID := uint16(r.nextFragID.Add(1))
	if header.IPv4MinimumSize+udpTotal <= mtu {
		out := make([]byte, header.IPv4MinimumSize+udpTotal)
		out[0] = 0x45
		binary.BigEndian.PutUint16(out[2:4], uint16(len(out)))
		binary.BigEndian.PutUint16(out[4:6], ipID)
		out[8] = 64
		out[9] = 17
		copy(out[12:16], src[:])
		copy(out[16:20], dst[:])
		binary.BigEndian.PutUint16(out[10:12], internetChecksum(out[:20]))

		udpSeg := out[20:]
		binary.BigEndian.PutUint16(udpSeg[0:2], srcPort)
		binary.BigEndian.PutUint16(udpSeg[2:4], dstPort)
		binary.BigEndian.PutUint16(udpSeg[4:6], uint16(udpTotal))
		copy(udpSeg[8:], payload)
		csum := udpChecksum4(src[:], dst[:], udpSeg)
		if csum == 0 {
			csum = 0xffff
		}
		binary.BigEndian.PutUint16(udpSeg[6:8], csum)
		r.emit(out, false)
		return
	}

	// Build complete UDP segment first so checksum covers the whole datagram,
	// then fragment into <= mtu IPv4 packets aligned to 8-byte boundaries.
	udpSeg := make([]byte, udpTotal)
	binary.BigEndian.PutUint16(udpSeg[0:2], srcPort)
	binary.BigEndian.PutUint16(udpSeg[2:4], dstPort)
	binary.BigEndian.PutUint16(udpSeg[4:6], uint16(udpTotal))
	copy(udpSeg[8:], payload)
	csum := udpChecksum4(src[:], dst[:], udpSeg)
	if csum == 0 {
		csum = 0xffff
	}
	binary.BigEndian.PutUint16(udpSeg[6:8], csum)

	maxFrag := ((mtu - header.IPv4MinimumSize) / 8) * 8
	if maxFrag < 8 {
		return
	}
	for off := 0; off < len(udpSeg); off += maxFrag {
		end := min(off+maxFrag, len(udpSeg))
		chunk := udpSeg[off:end]
		frag := make([]byte, header.IPv4MinimumSize+len(chunk))
		frag[0] = 0x45
		binary.BigEndian.PutUint16(frag[2:4], uint16(len(frag)))
		binary.BigEndian.PutUint16(frag[4:6], ipID)
		flagsOff := uint16(off / 8)
		if end < len(udpSeg) {
			flagsOff |= 0x2000 // More Fragments
		}
		binary.BigEndian.PutUint16(frag[6:8], flagsOff)
		frag[8] = 64
		frag[9] = 17
		copy(frag[12:16], src[:])
		copy(frag[16:20], dst[:])
		binary.BigEndian.PutUint16(frag[10:12], internetChecksum(frag[:20]))
		copy(frag[20:], chunk)
		r.emit(frag, true)
	}
}

func (r *udpNAT) emitIPv6(src, dst [16]byte, srcPort, dstPort uint16, payload []byte, mtu int) {
	udpTotal := header.UDPMinimumSize + len(payload)
	if udpTotal > 65535 {
		return
	}
	if header.IPv6MinimumSize+udpTotal <= mtu {
		out := make([]byte, header.IPv6MinimumSize+udpTotal)
		out[0] = 0x60
		binary.BigEndian.PutUint16(out[4:6], uint16(udpTotal))
		out[6] = 17
		out[7] = 64
		copy(out[8:24], src[:])
		copy(out[24:40], dst[:])

		udpSeg := out[40:]
		binary.BigEndian.PutUint16(udpSeg[0:2], srcPort)
		binary.BigEndian.PutUint16(udpSeg[2:4], dstPort)
		binary.BigEndian.PutUint16(udpSeg[4:6], uint16(udpTotal))
		copy(udpSeg[8:], payload)
		csum := udpChecksum6(src[:], dst[:], udpSeg)
		if csum == 0 {
			csum = 0xffff
		}
		binary.BigEndian.PutUint16(udpSeg[6:8], csum)
		r.emit(out, false)
		return
	}

	// IPv6 Fragment Extension Header (Next Header = 44, 8 bytes).
	const fragHeaderSize = 8
	maxFrag := ((mtu - header.IPv6MinimumSize - fragHeaderSize) / 8) * 8
	if maxFrag < 8 {
		return
	}
	udpSeg := make([]byte, udpTotal)
	binary.BigEndian.PutUint16(udpSeg[0:2], srcPort)
	binary.BigEndian.PutUint16(udpSeg[2:4], dstPort)
	binary.BigEndian.PutUint16(udpSeg[4:6], uint16(udpTotal))
	copy(udpSeg[8:], payload)
	csum := udpChecksum6(src[:], dst[:], udpSeg)
	if csum == 0 {
		csum = 0xffff
	}
	binary.BigEndian.PutUint16(udpSeg[6:8], csum)

	fragID := r.nextFragID.Add(1)
	for off := 0; off < len(udpSeg); off += maxFrag {
		end := min(off+maxFrag, len(udpSeg))
		chunk := udpSeg[off:end]
		frag := make([]byte, header.IPv6MinimumSize+fragHeaderSize+len(chunk))
		frag[0] = 0x60
		binary.BigEndian.PutUint16(frag[4:6], uint16(fragHeaderSize+len(chunk)))
		frag[6] = 44 // Fragment Header
		frag[7] = 64
		copy(frag[8:24], src[:])
		copy(frag[24:40], dst[:])

		frag[40] = 17 // Next Header: UDP
		frag[41] = 0
		offField := uint16(off) & 0xfff8
		if end < len(udpSeg) {
			offField |= 1 // M flag
		}
		binary.BigEndian.PutUint16(frag[42:44], offField)
		binary.BigEndian.PutUint32(frag[44:48], fragID)
		copy(frag[48:], chunk)
		r.emit(frag, true)
	}
}

func (r *udpNAT) close() {
	r.mu.Lock()
	r.closed = true
	for _, s := range r.sessions {
		s.conn.Close()
	}
	r.mu.Unlock()
	r.wg.Wait()
}

func (g *gateway) emitUDP(b []byte, fragmented bool) {
	p := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(b)})
	defer p.DecRef()
	if !fragmented {
		switch header.IPVersion(b) {
		case 4:
			headerLen := int(header.IPv4(b).HeaderLength())
			if headerLen < header.IPv4MinimumSize || headerLen+header.UDPMinimumSize > len(b) {
				return
			}
			p.NetworkProtocolNumber = header.IPv4ProtocolNumber
			p.TransportProtocolNumber = header.UDPProtocolNumber
			p.NetworkHeader().Consume(headerLen)
			p.TransportHeader().Consume(header.UDPMinimumSize)
		case 6:
			if len(b) < header.IPv6MinimumSize+header.UDPMinimumSize {
				return
			}
			p.NetworkProtocolNumber = header.IPv6ProtocolNumber
			p.TransportProtocolNumber = header.UDPProtocolNumber
			p.NetworkHeader().Consume(header.IPv6MinimumSize)
			p.TransportHeader().Consume(header.UDPMinimumSize)
		default:
			return
		}
	}
	var packets stack.PacketBufferList
	packets.PushBack(p)
	g.ep.WritePackets(packets)
}
