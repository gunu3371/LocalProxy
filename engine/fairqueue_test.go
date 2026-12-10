package main

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// fairTestPacketTo builds an IPv4/TCP packet addressed to dst with parsed headers for port.
func fairTestPacketTo(t *testing.T, dst [4]byte, port uint16, payload int) *stack.PacketBuffer {
	t.Helper()
	b := make([]byte, header.IPv4MinimumSize+header.TCPMinimumSize+payload)
	ip := header.IPv4(b)
	ip.Encode(&header.IPv4Fields{TotalLength: uint16(len(b)), TTL: 64, Protocol: uint8(header.TCPProtocolNumber)})
	copy(b[12:16], []byte{1, 1, 1, 1})
	copy(b[16:20], dst[:])
	tcp := header.TCP(b[header.IPv4MinimumSize:])
	tcp.Encode(&header.TCPFields{SrcPort: port, DstPort: 50000, DataOffset: header.TCPMinimumSize})
	p := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(b)})
	p.NetworkProtocolNumber = header.IPv4ProtocolNumber
	p.TransportProtocolNumber = header.TCPProtocolNumber
	if _, ok := p.NetworkHeader().Consume(header.IPv4MinimumSize); !ok {
		t.Fatal("network header")
	}
	if _, ok := p.TransportHeader().Consume(header.TCPMinimumSize); !ok {
		t.Fatal("transport header")
	}
	return p
}

// fairTestPacket builds an IPv4/TCP packet with parsed headers for port.
func fairTestPacket(t *testing.T, port uint16, payload int) *stack.PacketBuffer {
	t.Helper()
	return fairTestPacketTo(t, [4]byte{10, 7, 0, 2}, port, payload)
}

func fairWrite(t *testing.T, e *fairEndpoint, p *stack.PacketBuffer) int {
	t.Helper()
	var list stack.PacketBufferList
	list.PushBack(p)
	n, err := e.WritePackets(list)
	p.DecRef()
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func srcPort(p *stack.PacketBuffer) uint16 {
	return header.TCP(p.TransportHeader().Slice()).SourcePort()
}

func TestFairEndpointSparseFlowSkipsBulkBacklog(t *testing.T) {
	e := newFairEndpoint(1024, 1420)
	defer e.Close()
	for i := 0; i < 200; i++ {
		if fairWrite(t, e, fairTestPacket(t, 443, 1400)) != 1 {
			t.Fatalf("bulk packet %d rejected", i)
		}
	}
	// Drain a few so the bulk flow is established as old.
	for i := 0; i < 3; i++ {
		e.Read().DecRef()
	}
	if fairWrite(t, e, fairTestPacket(t, 53, 60)) != 1 {
		t.Fatal("sparse packet rejected")
	}
	for i := 0; i < 3; i++ {
		p := e.Read()
		port := srcPort(p)
		p.DecRef()
		if port == 53 {
			return
		}
	}
	t.Fatal("sparse flow waited behind the bulk backlog")
}

func TestFairEndpointPerFlowLimitLeavesRoomForOthers(t *testing.T) {
	e := newFairEndpoint(1024, 1420)
	defer e.Close()
	e.profiler = newLatencyProfiler()
	for i := 0; i < fairQueueFlowLimit; i++ {
		if fairWrite(t, e, fairTestPacket(t, 443, 1400)) != 1 {
			t.Fatalf("bulk packet %d rejected early", i)
		}
	}
	var batch stack.PacketBufferList
	for _, port := range []uint16{443, 8443, 443, 53} {
		p := fairTestPacket(t, port, 100)
		defer p.DecRef()
		batch.PushBack(p)
	}
	if n, err := e.WritePackets(batch); n != 2 || err != nil {
		t.Fatalf("mixed batch accepted %d packets, want 2 (%v)", n, err)
	}
	for i, want := range []int{fairQueueFlowLimit, 1, fairQueueFlowLimit, 1} {
		key := e.flowKey(batch.AsSlice()[i])
		if f := e.flows[key]; f == nil || f.len() != want {
			t.Fatalf("flow for packet %d: want %d queued packets", i, want)
		}
	}
	if got := e.profiler.snapshot().TunQueueDropsPerFlow; got != 2 {
		t.Fatalf("per-flow drops = %d, want 2", got)
	}
}

func TestFairEndpointFullQueueDropsFromLongest(t *testing.T) {
	e := newFairEndpoint(8, 1420)
	defer e.Close()
	e.profiler = newLatencyProfiler()
	for i := 0; i < 8; i++ {
		fairWrite(t, e, fairTestPacket(t, 443, 1400))
	}
	if fairWrite(t, e, fairTestPacket(t, 53, 60)) != 1 {
		t.Fatal("new flow rejected when the queue was full of one bulk flow")
	}
	if e.NumQueued() != 8 {
		t.Fatalf("queued = %d, want 8", e.NumQueued())
	}
	if fairWrite(t, e, fairTestPacket(t, 443, 1400)) != 0 {
		t.Fatal("longest flow should tail-drop its own packet when full")
	}
	if got := e.profiler.snapshot().TunQueueDropsCapacity; got != 2 {
		t.Fatalf("capacity drops = %d, want 2", got)
	}
}

func TestFairEndpointRecordsSojournWithoutDroppingBursts(t *testing.T) {
	e := newFairEndpoint(32, 1420)
	defer e.Close()
	e.profiler = newLatencyProfiler()
	now := time.Unix(100, 0)
	e.now = func() time.Time { return now }
	const count = 12
	for range count {
		if fairWrite(t, e, fairTestPacket(t, 443, 40)) != 1 {
			t.Fatal("packet rejected")
		}
	}
	// Even with high sojourn (e.g. Wi-Fi burst drain), healthy flows must not be dropped.
	now = now.Add(250 * time.Millisecond)
	for i := range count {
		p := e.Read()
		if p == nil {
			t.Fatalf("packet %d dropped unexpectedly", i)
		}
		p.DecRef()
	}
	snap := e.profiler.snapshot()
	if snap.TunQueueDropsCoDel != 0 || snap.Stages["tun_queue_sojourn"].Count != count || e.NumQueued() != 0 {
		t.Fatalf("drops=%d, sojourn=%+v, queued=%d", snap.TunQueueDropsCoDel, snap.Stages["tun_queue_sojourn"], e.NumQueued())
	}
}

func TestFairEndpointBypassPeerUsesDirectFIFO(t *testing.T) {
	e := newFairEndpoint(512, 1420)
	defer e.Close()
	router := [4]byte{10, 77, 0, 2}
	laptop := [4]byte{10, 77, 0, 3}
	e.setBypassPeers([]netip.Addr{netip.AddrFrom4(router)})

	// Router peer bypasses per-flow fairQueueFlowLimit (256) and keeps strict FIFO order.
	const total = fairQueueFlowLimit + 40
	for i := range total {
		port := uint16(1000 + i)
		if fairWrite(t, e, fairTestPacketTo(t, router, port, 100)) != 1 {
			t.Fatalf("router bypass packet %d rejected before global capacity", i)
		}
	}
	if len(e.flows) != 0 {
		t.Fatalf("bypass packets created DRR flow queues: %d", len(e.flows))
	}
	// A sparse packet for a non-bypass peer still gets priority over router backlog.
	if fairWrite(t, e, fairTestPacketTo(t, laptop, 53, 60)) != 1 {
		t.Fatal("laptop sparse packet rejected")
	}
	first := e.Read()
	if first == nil || srcPort(first) != 53 {
		t.Fatalf("sparse non-bypass packet did not preempt router backlog")
	}
	first.DecRef()
	// Remaining router packets drain in exact FIFO order.
	for i := range total {
		p := e.Read()
		if p == nil {
			t.Fatalf("missing router packet %d", i)
		}
		got := srcPort(p)
		p.DecRef()
		if got != uint16(1000+i) {
			t.Fatalf("router packet %d out of FIFO order: port=%d, want %d", i, got, 1000+i)
		}
	}
}

func TestFairEndpointRawFlowKey(t *testing.T) {
	e := newFairEndpoint(16, 1420)
	defer e.Close()
	for _, version := range []int{4, 6} {
		for _, transport := range []tcpip.TransportProtocolNumber{header.TCPProtocolNumber, header.UDPProtocolNumber} {
			ipLen := header.IPv4MinimumSize + 4 // Exercise the IPv4 IHL.
			if version == 6 {
				ipLen = header.IPv6MinimumSize + 8 // Hop-by-Hop extension.
			}
			wire := make([]byte, ipLen+20)
			if version == 4 {
				ip := header.IPv4(wire)
				ip.Encode(&header.IPv4Fields{TotalLength: uint16(len(wire)), Protocol: uint8(transport)})
				ip.SetHeaderLength(uint8(ipLen))
				wire[12], wire[16] = 1, 2
			} else {
				ip := header.IPv6(wire)
				ip.SetPayloadLength(uint16(len(wire) - header.IPv6MinimumSize))
				wire[0], wire[8], wire[24], wire[header.IPv6MinimumSize] = 0x60, 1, 2, byte(transport)
			}
			portOffset := ipLen
			wire[portOffset+1], wire[portOffset+3] = 53, 44
			parsed := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(wire)})
			defer parsed.DecRef()
			parsed.NetworkProtocolNumber = header.IPv4ProtocolNumber
			if version == 6 {
				parsed.NetworkProtocolNumber = header.IPv6ProtocolNumber
			}
			parsed.TransportProtocolNumber = transport
			parsed.NetworkHeader().Consume(ipLen)
			parsed.TransportHeader().Consume(4)
			key := e.flowKey(parsed)
			for _, change := range []int{-1, portOffset + 1, portOffset + 3} {
				if change >= 0 {
					wire[change]++
				}
				raw := hotpathPacket(8, 0, wire[:13], wire[13:portOffset+2], wire[portOffset+2:])
				got := e.flowKey(raw)
				raw.DecRef()
				if change >= 0 {
					wire[change]--
				}
				if (got == key) != (change == -1) {
					t.Fatalf("IPv%d protocol %d raw flow key for changed byte %d = %x, parsed key = %x", version, transport, change, got, key)
				}
			}
		}
	}
}

func TestFairEndpointRoundRobinsBulkFlows(t *testing.T) {
	e := newFairEndpoint(1024, 1420)
	defer e.Close()
	for i := 0; i < 50; i++ {
		fairWrite(t, e, fairTestPacket(t, 1000, 1400))
		fairWrite(t, e, fairTestPacket(t, 2000, 1400))
	}
	counts := map[uint16]int{}
	for i := 0; i < 40; i++ {
		p := e.Read()
		counts[srcPort(p)]++
		p.DecRef()
	}
	if d := counts[1000] - counts[2000]; d < -2 || d > 2 {
		t.Fatalf("unfair service: %v", counts)
	}
}

func TestFairEndpointReadContextWakesAndCloses(t *testing.T) {
	e := newFairEndpoint(16, 1420)
	got := make(chan *stack.PacketBuffer)
	go func() { got <- e.ReadContext(context.Background()) }()
	time.Sleep(10 * time.Millisecond)
	fairWrite(t, e, fairTestPacket(t, 443, 10))
	select {
	case p := <-got:
		if p == nil {
			t.Fatal("nil packet")
		}
		p.DecRef()
	case <-time.After(time.Second):
		t.Fatal("reader not woken")
	}
	go func() { got <- e.ReadContext(context.Background()) }()
	time.Sleep(10 * time.Millisecond)
	e.Close()
	select {
	case p := <-got:
		if p != nil {
			t.Fatal("packet after close")
		}
	case <-time.After(time.Second):
		t.Fatal("reader not released by Close")
	}
	if len(e.flows) != 0 {
		t.Fatalf("flows leaked: %d", len(e.flows))
	}
}

func TestFairEndpointSteadyStateAllocations(t *testing.T) {
	e := newFairEndpoint(16, 1420)
	defer e.Close()
	e.profiler = newLatencyProfiler()
	packets := map[uint16]*stack.PacketBuffer{
		1000: fairTestPacket(t, 1000, 1400),
		2000: fairTestPacket(t, 2000, 1400),
	}
	for _, p := range packets {
		defer p.DecRef()
		e.enqueueLocked(p)
		e.enqueueLocked(p)
	}
	rotate := func() {
		p := e.dequeueLocked()
		port := srcPort(p)
		p.DecRef()
		if !e.enqueueLocked(packets[port]) {
			t.Fatal("steady-state enqueue rejected")
		}
	}
	for range 512 {
		rotate()
	}
	if allocs := testing.AllocsPerRun(1000, rotate); allocs != 0 {
		t.Fatalf("allocated %g times per rotation, want zero", allocs)
	}
}
