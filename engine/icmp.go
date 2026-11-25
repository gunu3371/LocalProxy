package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"sync"
	"time"

	"golang.org/x/net/icmp"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

const icmpSessionLimit = 128
const icmpIdleTimeout = 30 * time.Second

type echoKey struct {
	source, destination [4]byte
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
	sessions map[echoKey]*echoSession
	closed   bool
	nextID   uint16
	lastLog  time.Time
	wg       sync.WaitGroup
	open     func() (net.PacketConn, error)
	emit     func([]byte)
	service  *service
}

func newEchoRelay(s *service, emit func([]byte)) *echoRelay {
	open := func() (net.PacketConn, error) { return icmp.ListenPacket("udp4", "0.0.0.0") }
	if s.cellularOnly {
		open = cellularICMPOpener()
	}
	return &echoRelay{service: s, emit: emit, sessions: make(map[echoKey]*echoSession), open: open}
}
func internetChecksum(b []byte) uint16 {
	var sum uint32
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
	var k echoKey
	copy(k.source[:], b[12:16])
	copy(k.destination[:], b[16:20])
	k.id = binary.BigEndian.Uint16(msg[4:6])
	// Never relay unspecified, multicast, or broadcast destinations.
	dst := net.IP(k.destination[:])
	if dst.IsUnspecified() || dst.IsMulticast() || dst.Equal(net.IPv4bcast) {
		return true
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return true
	}
	session := r.sessions[k]
	if session == nil {
		if len(r.sessions) >= icmpSessionLimit {
			r.report(fmt.Errorf("session limit reached"))
			return true
		}
		c, e := r.open()
		if e != nil {
			r.report(e)
			return true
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
		meter, release := r.service.meter(net.IP(k.source[:]).String(), dst.String())
		session = &echoSession{conn: c, id: id, pending: make(map[uint16][]byte), meter: meter, release: release}
		r.sessions[k] = session
		r.wg.Add(1)
		go r.read(k, session)
	}
	seq := binary.BigEndian.Uint16(msg[6:8])
	// Bound outstanding payload memory as well as the socket count.
	if _, ok := session.pending[seq]; !ok && len(session.pending) >= 128 {
		return true
	}
	out := append([]byte(nil), msg...)
	binary.BigEndian.PutUint16(out[4:6], session.id)
	out[2] = 0
	out[3] = 0
	binary.BigEndian.PutUint16(out[2:4], internetChecksum(out))
	session.conn.SetReadDeadline(time.Now().Add(icmpIdleTimeout))
	session.conn.SetWriteDeadline(time.Now().Add(time.Second))
	n, e := session.conn.WriteTo(out, &net.UDPAddr{IP: dst})
	if e != nil || n != len(out) {
		r.report(fmt.Errorf("send: %v (%d/%d bytes)", e, n, len(out)))
		delete(r.sessions, k)
		session.conn.Close()
		return true
	}
	session.pending[seq] = append([]byte(nil), msg[8:]...)
	session.meter(int64(n), 0)
	return true
}

// Caller holds mu.
func (r *echoRelay) report(e error) {
	if time.Since(r.lastLog) >= 5*time.Second {
		r.lastLog = time.Now()
		logf("ICMP: %v", e)
	}
}
func (r *echoRelay) read(k echoKey, s *echoSession) {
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
	b := make([]byte, 65535)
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
		if !ip.Equal(net.IP(k.destination[:])) || n < 8 || n > 65515 {
			continue
		}
		msg := b[:n]
		if msg[0] != 0 || msg[1] != 0 || internetChecksum(msg) != 0 || binary.BigEndian.Uint16(msg[4:6]) != s.id {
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
		out := make([]byte, 20+n)
		out[0] = 0x45
		binary.BigEndian.PutUint16(out[2:4], uint16(len(out)))
		out[8] = 64
		out[9] = 1
		copy(out[12:16], k.destination[:])
		copy(out[16:20], k.source[:])
		binary.BigEndian.PutUint16(out[10:12], internetChecksum(out[:20]))
		copy(out[20:], msg)
		binary.BigEndian.PutUint16(out[24:26], k.id)
		out[22] = 0
		out[23] = 0
		binary.BigEndian.PutUint16(out[22:24], internetChecksum(out[20:]))
		s.meter(0, int64(n))
		r.emit(out)
		r.mu.Unlock()
	}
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
	p := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(b)})
	defer p.DecRef()
	var packets stack.PacketBufferList
	packets.PushBack(p)
	g.ep.WritePackets(packets)
}
