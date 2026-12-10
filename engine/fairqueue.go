package main

import (
	"context"
	"hash/maphash"
	"net/netip"
	"sync"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// Packets leaving the netstack toward WireGuard used to share one FIFO. A
// bulk download filled it, so every other flow's SYN-ACKs, ACKs and DNS
// replies waited behind (or were dropped after) a megabyte of one transfer's
// data. fairEndpoint keeps one queue per flow and serves them with deficit
// round robin, giving newly active (sparse) flows priority the way fq_codel
// does. A flow that exceeds its share loses its own packets, so only the bulk
// sender's congestion window backs off.
const (
	fairQueueFlowLimit = 256 // packets one flow may hold
	fairQueueQuantum   = 1514
)

type fairPacket struct {
	pkt      *stack.PacketBuffer
	enqueued time.Time
}

type fairFlow struct {
	key        uint64
	pkts       []fairPacket
	head       int
	deficit    int
	listed     bool // on the new or old list
	isNew      bool
	prev, next *fairFlow
}

func (f *fairFlow) len() int { return len(f.pkts) - f.head }

func (f *fairFlow) pop() fairPacket {
	fp := f.pkts[f.head]
	f.pkts[f.head] = fairPacket{}
	f.head++
	if f.head == len(f.pkts) {
		f.pkts, f.head = f.pkts[:0], 0
	} else if f.head >= 64 && f.head*2 >= len(f.pkts) {
		n := copy(f.pkts, f.pkts[f.head:])
		clear(f.pkts[n:])
		f.pkts, f.head = f.pkts[:n], 0
	}
	return fp
}

type fairFlowList struct {
	head, tail *fairFlow
}

func (l *fairFlowList) empty() bool { return l.head == nil }

func (l *fairFlowList) pushBack(f *fairFlow) {
	f.prev = l.tail
	if l.tail == nil {
		l.head = f
	} else {
		l.tail.next = f
	}
	l.tail = f
}

func (l *fairFlowList) popFront() *fairFlow {
	f := l.head
	l.head = f.next
	if l.head == nil {
		l.tail = nil
	} else {
		l.head.prev = nil
	}
	f.prev, f.next = nil, nil
	return f
}

type fairEndpoint struct {
	*channel.Endpoint
	capacity int
	seed     maphash.Seed
	now      func() time.Time
	profiler *latencyProfiler

	mu          sync.Mutex
	flows       map[uint64]*fairFlow
	newFlows    fairFlowList
	oldFlows    fairFlowList
	bypassPeers map[netip.Addr]struct{}
	bypass      []fairPacket
	bypassHead  int
	bypassTurn  bool
	queued      int
	closed      bool
	ready       chan struct{}
}

func (e *fairEndpoint) setBypassPeers(addrs []netip.Addr) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(addrs) == 0 {
		e.bypassPeers = nil
		return
	}
	next := make(map[netip.Addr]struct{}, len(addrs))
	for _, addr := range addrs {
		if addr.IsValid() {
			next[addr.Unmap()] = struct{}{}
		}
	}
	e.bypassPeers = next
}

func (e *fairEndpoint) bypassLen() int { return len(e.bypass) - e.bypassHead }

func (e *fairEndpoint) popBypass() fairPacket {
	fp := e.bypass[e.bypassHead]
	e.bypass[e.bypassHead] = fairPacket{}
	e.bypassHead++
	if e.bypassHead == len(e.bypass) {
		e.bypass, e.bypassHead = e.bypass[:0], 0
	} else if e.bypassHead >= 64 && e.bypassHead*2 >= len(e.bypass) {
		n := copy(e.bypass, e.bypass[e.bypassHead:])
		clear(e.bypass[n:])
		e.bypass, e.bypassHead = e.bypass[:n], 0
	}
	return fp
}

var _ stack.LinkEndpoint = (*fairEndpoint)(nil)

func newFairEndpoint(capacity int, mtu uint32) *fairEndpoint {
	return &fairEndpoint{
		// The embedded channel endpoint supplies attach/inject/MTU plumbing;
		// its own queue is never written.
		Endpoint: channel.New(1, mtu, ""),
		capacity: capacity,
		seed:     maphash.MakeSeed(),
		now:      time.Now,
		flows:    make(map[uint64]*fairFlow),
		ready:    make(chan struct{}, 1),
	}
}

func (e *fairEndpoint) WritePackets(pkts stack.PacketBufferList) (int, tcpip.Error) {
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return 0, &tcpip.ErrClosedForSend{}
	}
	n := 0
	for _, pkt := range pkts.AsSlice() {
		if e.enqueueLocked(pkt) {
			n++
		}
	}
	e.mu.Unlock()
	if n > 0 {
		select {
		case e.ready <- struct{}{}:
		default:
		}
	}
	return n, nil
}

func (e *fairEndpoint) enqueueLocked(pkt *stack.PacketBuffer) bool {
	if len(e.bypassPeers) > 0 {
		if dst, ok := fairDstAddr(pkt); ok {
			if _, bypass := e.bypassPeers[dst]; bypass {
				if e.queued >= e.capacity {
					if e.profiler != nil {
						e.profiler.tunDropsCapacity.Add(1)
					}
					if !e.dropFromLongestLocked(nil) {
						return false
					}
				}
				e.bypass = append(e.bypass, fairPacket{pkt: pkt.IncRef(), enqueued: e.now()})
				e.queued++
				return true
			}
		}
	}
	key := e.flowKey(pkt)
	f := e.flows[key]
	if f == nil {
		f = &fairFlow{key: key}
		e.flows[key] = f
	}
	if f.len() >= fairQueueFlowLimit {
		if e.profiler != nil {
			e.profiler.tunDropsPerFlow.Add(1)
		}
		return false
	}
	if e.queued >= e.capacity {
		if e.profiler != nil {
			e.profiler.tunDropsCapacity.Add(1)
		}
		if !e.dropFromLongestLocked(f) {
			if !f.listed {
				delete(e.flows, key)
			}
			return false
		}
	}
	f.pkts = append(f.pkts, fairPacket{pkt: pkt.IncRef(), enqueued: e.now()})
	e.queued++
	if !f.listed {
		f.listed, f.isNew, f.deficit = true, true, fairQueueQuantum
		e.newFlows.pushBack(f)
	}
	return true
}

// dropFromLongestLocked frees one slot by discarding the head of the fattest
// queue, unless that queue belongs to the flow trying to enqueue (then the
// caller tail-drops its own packet instead).
func (e *fairEndpoint) dropFromLongestLocked(incoming *fairFlow) bool {
	var longest *fairFlow
	for _, f := range e.flows {
		if longest == nil || f.len() > longest.len() {
			longest = f
		}
	}
	if longest == nil || longest.len() == 0 || longest == incoming || (incoming != nil && longest.len() <= incoming.len()) {
		return false
	}
	longest.pop().pkt.DecRef()
	e.queued--
	return true
}

func (e *fairEndpoint) dequeueLocked() *stack.PacketBuffer {
	for e.queued > 0 {
		if e.newFlows.empty() && e.bypassLen() > 0 && (e.oldFlows.empty() || e.bypassTurn) {
			e.bypassTurn = false
			fp := e.popBypass()
			e.queued--
			if e.profiler != nil {
				e.profiler.tunQueueSojourn.record(e.now().Sub(fp.enqueued))
			}
			return fp.pkt
		}
		list := &e.newFlows
		if list.empty() {
			list = &e.oldFlows
			e.bypassTurn = true
		}
		if list.empty() {
			continue
		}
		f := list.head
		if f.deficit <= 0 {
			f.deficit += fairQueueQuantum
			list.popFront()
			f.isNew = false
			e.oldFlows.pushBack(f)
			continue
		}
		if f.len() == 0 {
			list.popFront()
			if f.isNew {
				// A sparse flow that emptied rejoins as old so it cannot
				// starve others by flickering on and off.
				f.isNew = false
				e.oldFlows.pushBack(f)
			} else {
				f.listed = false
				delete(e.flows, f.key)
			}
			continue
		}
		fp := f.pop()
		e.queued--
		if e.profiler != nil {
			e.profiler.tunQueueSojourn.record(e.now().Sub(fp.enqueued))
		}
		f.deficit -= fp.pkt.Size()
		return fp.pkt
	}
	// Nothing queued: forget idle flows so the map stays small.
	for _, list := range []*fairFlowList{&e.newFlows, &e.oldFlows} {
		for !list.empty() {
			f := list.popFront()
			f.listed = false
			delete(e.flows, f.key)
		}
	}
	return nil
}

func (e *fairEndpoint) Read() *stack.PacketBuffer {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.dequeueLocked()
}

func (e *fairEndpoint) ReadContext(ctx context.Context) *stack.PacketBuffer {
	for {
		e.mu.Lock()
		p := e.dequeueLocked()
		closed := e.closed
		e.mu.Unlock()
		if p != nil || closed {
			return p
		}
		select {
		case <-e.ready:
		case <-ctx.Done():
			return nil
		}
	}
}

func (e *fairEndpoint) NumQueued() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.queued
}

func (e *fairEndpoint) Drain() int {
	c := 0
	for p := e.Read(); p != nil; p = e.Read() {
		p.DecRef()
		c++
	}
	return c
}

func (e *fairEndpoint) Close() {
	e.mu.Lock()
	e.closed = true
	e.mu.Unlock()
	select {
	case e.ready <- struct{}{}:
	default:
	}
	e.Drain()
	e.Endpoint.Close()
}

// fairDstAddr extracts the destination IP of an outbound packet (the WireGuard peer address).
func fairDstAddr(pkt *stack.PacketBuffer) (netip.Addr, bool) {
	ip := pkt.NetworkHeader().Slice()
	network := pkt.NetworkProtocolNumber
	var rawIP [header.IPv6MinimumSize]byte
	var rawPorts [4]byte
	if len(ip) == 0 {
		network, _, ip, _ = fairRawHeaders(pkt, &rawIP, &rawPorts)
	}
	switch {
	case network == header.IPv4ProtocolNumber && len(ip) >= header.IPv4MinimumSize:
		return netip.AddrFrom4([4]byte(ip[16:20])), true
	case network == header.IPv6ProtocolNumber && len(ip) >= header.IPv6MinimumSize:
		return netip.AddrFrom16([16]byte(ip[24:40])).Unmap(), true
	default:
		return netip.Addr{}, false
	}
}

// flowKey hashes the IP 5-tuple (or 3-tuple for non-TCP/UDP), so each
// connection gets its own queue.
func (e *fairEndpoint) flowKey(pkt *stack.PacketBuffer) uint64 {
	var h maphash.Hash
	h.SetSeed(e.seed)
	ip := pkt.NetworkHeader().Slice()
	network, transport := pkt.NetworkProtocolNumber, pkt.TransportProtocolNumber
	ports := pkt.TransportHeader().Slice()
	var rawIP [header.IPv6MinimumSize]byte
	var rawPorts [4]byte
	if len(ip) == 0 {
		network, transport, ip, ports = fairRawHeaders(pkt, &rawIP, &rawPorts)
	}
	switch {
	case network == header.IPv4ProtocolNumber && len(ip) >= header.IPv4MinimumSize:
		h.Write(ip[12:20])
	case network == header.IPv6ProtocolNumber && len(ip) >= header.IPv6MinimumSize:
		h.Write(ip[8:40])
	}
	h.WriteByte(byte(transport))
	if len(ports) >= 4 && (transport == header.TCPProtocolNumber || transport == header.UDPProtocolNumber) {
		h.Write(ports[:4])
	}
	return h.Sum64()
}

// fairRawHeaders reads unparsed IP packets without changing their buffer views.
func fairRawHeaders(pkt *stack.PacketBuffer, ip *[header.IPv6MinimumSize]byte, ports *[4]byte) (tcpip.NetworkProtocolNumber, tcpip.TransportProtocolNumber, []byte, []byte) {
	// Copy only the headers we need. PullUp can modify the backing view list
	// when a header spans multiple views, even when used for a read.
	views, skip := pkt.AsViewList()
	size := pkt.Data().Size()
	start := skip + pkt.Size() - size
	view, viewStart := views.Front(), 0
	// All header reads advance, so resume in the last view we visited.
	copyAt := func(dst []byte, offset int) bool {
		if offset > size-len(dst) {
			return false
		}
		offset += start
		for view != nil {
			src := view.AsSlice()
			viewEnd := viewStart + len(src)
			if offset < viewEnd {
				n := copy(dst, src[offset-viewStart:])
				dst = dst[n:]
				if len(dst) == 0 {
					return true
				}
				offset += n
			}
			view, viewStart = view.Next(), viewEnd
		}
		return false
	}
	v4 := ip[:header.IPv4MinimumSize]
	if !copyAt(v4, 0) {
		return 0, 0, nil, nil
	}
	switch header.IPVersion(v4) {
	case 4:
		h := header.IPv4(v4)
		offset := int(h.HeaderLength())
		proto := h.TransportProtocol()
		if (proto == header.TCPProtocolNumber || proto == header.UDPProtocolNumber) &&
			h.FragmentOffset() == 0 && offset >= len(v4) && offset+len(ports) <= int(h.TotalLength()) &&
			copyAt(ports[:], offset) {
			return header.IPv4ProtocolNumber, proto, v4, ports[:]
		}
		return header.IPv4ProtocolNumber, proto, v4, nil
	case 6:
		if !copyAt(ip[len(v4):], len(v4)) {
			return 0, 0, nil, nil
		}
		h := header.IPv6(ip[:])
		proto := h.TransportProtocol()
		offset, end := header.IPv6MinimumSize, header.IPv6MinimumSize+int(h.PayloadLength())
		for offset+len(ports) <= end && copyAt(ports[:], offset) {
			switch proto {
			case header.TCPProtocolNumber, header.UDPProtocolNumber:
				return header.IPv6ProtocolNumber, proto, ip[:], ports[:]
			case 0, 43, 60: // Hop-by-Hop, Routing, Destination Options.
				offset += (int(ports[1]) + 1) * 8
			case 44: // Fragment. Later fragments do not carry transport ports.
				if ports[2] != 0 || ports[3]&0xf8 != 0 {
					return header.IPv6ProtocolNumber, tcpip.TransportProtocolNumber(ports[0]), ip[:], nil
				}
				offset += 8
			case 51: // Authentication Header.
				offset += (int(ports[1]) + 2) * 4
			default:
				return header.IPv6ProtocolNumber, proto, ip[:], nil
			}
			proto = tcpip.TransportProtocolNumber(ports[0])
		}
		return header.IPv6ProtocolNumber, proto, ip[:], nil
	default:
		return 0, 0, nil, nil
	}
}
