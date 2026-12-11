package main

import (
	"context"
	"fmt"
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
	singleLimit := e.flowLimitLocked()
	if singleLimit != fairQueueFlowLimitMax {
		t.Fatalf("single-flow limit = %d, want %d", singleLimit, fairQueueFlowLimitMax)
	}
	for i := 0; i < singleLimit; i++ {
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
	for i, want := range []int{singleLimit, 1, singleLimit, 1} {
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

	// Router peer bypasses per-flow DRR limit (384 for capacity=512) and keeps strict FIFO order.
	const total = 420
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

func fairTestPacketECN(t *testing.T, v6 bool, ecn byte, port uint16) *stack.PacketBuffer {
	t.Helper()
	if !v6 {
		b := make([]byte, header.IPv4MinimumSize+header.TCPMinimumSize+100)
		ip := header.IPv4(b)
		ip.Encode(&header.IPv4Fields{
			TOS:         0x28 | (ecn & 0x03),
			TotalLength: uint16(len(b)),
			TTL:         64,
			Protocol:    uint8(header.TCPProtocolNumber),
		})
		copy(b[12:16], []byte{1, 0, 0, 1})
		copy(b[16:20], []byte{10, 77, 0, 2})
		ip.SetChecksum(0)
		ip.SetChecksum(^ip.CalculateChecksum())
		tcp := header.TCP(b[header.IPv4MinimumSize:])
		tcp.Encode(&header.TCPFields{SrcPort: port, DstPort: 50000, DataOffset: header.TCPMinimumSize})
		p := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(b)})
		p.NetworkProtocolNumber = header.IPv4ProtocolNumber
		p.TransportProtocolNumber = header.TCPProtocolNumber
		if _, ok := p.NetworkHeader().Consume(header.IPv4MinimumSize); !ok {
			t.Fatal("v4 network header")
		}
		if _, ok := p.TransportHeader().Consume(header.TCPMinimumSize); !ok {
			t.Fatal("v4 transport header")
		}
		return p
	}
	b := make([]byte, header.IPv6MinimumSize+header.TCPMinimumSize+100)
	ip := header.IPv6(b)
	ip.Encode(&header.IPv6Fields{
		TrafficClass:      0x28 | (ecn & 0x03),
		PayloadLength:     uint16(header.TCPMinimumSize + 100),
		TransportProtocol: header.TCPProtocolNumber,
		HopLimit:          64,
	})
	copy(b[8:24], netip.MustParseAddr("2606:4700:4700::1111").AsSlice())
	copy(b[24:40], netip.MustParseAddr("fd77::2").AsSlice())
	tcp := header.TCP(b[header.IPv6MinimumSize:])
	tcp.Encode(&header.TCPFields{SrcPort: port, DstPort: 50000, DataOffset: header.TCPMinimumSize})
	p := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(b)})
	p.NetworkProtocolNumber = header.IPv6ProtocolNumber
	p.TransportProtocolNumber = header.TCPProtocolNumber
	if _, ok := p.NetworkHeader().Consume(header.IPv6MinimumSize); !ok {
		t.Fatal("v6 network header")
	}
	if _, ok := p.TransportHeader().Consume(header.TCPMinimumSize); !ok {
		t.Fatal("v6 transport header")
	}
	return p
}

func TestFairEndpointCoDelDropsStandingQueue(t *testing.T) {
	e := newFairEndpoint(64, 1420)
	defer e.Close()
	e.profiler = newLatencyProfiler()
	now := time.Unix(200, 0)
	e.now = func() time.Time { return now }

	for range 8 {
		if fairWrite(t, e, fairTestPacket(t, 443, 1200)) != 1 {
			t.Fatal("enqueue failed")
		}
	}
	// First dequeue at +10ms starts the CoDel interval timer without dropping.
	now = now.Add(10 * time.Millisecond)
	p := e.Read()
	if p == nil {
		t.Fatal("first packet dropped prematurely")
	}
	p.DecRef()
	if got := e.profiler.snapshot().TunQueueDropsCoDel; got != 0 {
		t.Fatalf("premature CoDel drops = %d", got)
	}

	// Standing queue persists across the full 100ms interval -> CoDel drops head packet.
	now = now.Add(codelInterval)
	p = e.Read()
	if p == nil {
		t.Fatal("expected replacement packet after CoDel head drop")
	}
	p.DecRef()
	if got := e.profiler.snapshot().TunQueueDropsCoDel; got != 1 {
		t.Fatalf("CoDel drops = %d, want 1", got)
	}

	// Drain remaining packets and verify fresh low-sojourn packets exit drop state cleanly.
	for e.NumQueued() > 0 {
		if rem := e.Read(); rem != nil {
			rem.DecRef()
		}
	}
	dropsBefore := e.profiler.snapshot().TunQueueDropsCoDel
	now = now.Add(time.Second)
	fairWrite(t, e, fairTestPacket(t, 443, 1200))
	fairWrite(t, e, fairTestPacket(t, 443, 1200))
	now = now.Add(time.Millisecond)
	for range 2 {
		if got := e.Read(); got == nil {
			t.Fatal("healthy low-sojourn packet dropped")
		} else {
			got.DecRef()
		}
	}
	if got := e.profiler.snapshot().TunQueueDropsCoDel; got != dropsBefore {
		t.Fatalf("low-sojourn packets increased CoDel drops: %d -> %d", dropsBefore, got)
	}
}

func TestFairEndpointCoDelMarksECNInsteadOfDropping(t *testing.T) {
	for _, tc := range []struct {
		name string
		v6   bool
		ecn  byte
	}{
		{"ipv4_ect0", false, 0x02},
		{"ipv4_ect1", false, 0x01},
		{"ipv6_ect0", true, 0x02},
		{"ipv6_ect1", true, 0x01},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newFairEndpoint(32, 1420)
			defer e.Close()
			e.profiler = newLatencyProfiler()
			now := time.Unix(300, 0)
			e.now = func() time.Time { return now }

			for range 4 {
				if fairWrite(t, e, fairTestPacketECN(t, tc.v6, tc.ecn, 443)) != 1 {
					t.Fatal("enqueue failed")
				}
			}
			now = now.Add(10 * time.Millisecond)
			e.Read().DecRef()

			now = now.Add(codelInterval)
			p := e.Read()
			if p == nil {
				t.Fatal("ECN-capable packet was dropped instead of marked")
			}
			defer p.DecRef()
			if got := e.profiler.snapshot().TunQueueDropsCoDel; got != 0 {
				t.Fatalf("ECN-capable flow had %d CoDel drops, want 0", got)
			}
			ip := p.NetworkHeader().Slice()
			if !tc.v6 {
				if got := ip[1] & 0x03; got != 0x03 {
					t.Fatalf("IPv4 ECN bits = %02b, want 11 (CE)", got)
				}
				if got := ip[1] & 0xfc; got != 0x28 {
					t.Fatalf("IPv4 DSCP clobbered: 0x%x, want 0x28", got)
				}
				if internetChecksum(ip[:header.IPv4MinimumSize]) != 0 {
					t.Fatal("IPv4 header checksum invalid after ECN CE marking")
				}
			} else {
				if got := (ip[1] >> 4) & 0x03; got != 0x03 {
					t.Fatalf("IPv6 ECN bits = %02b, want 11 (CE)", got)
				}
			}
		})
	}
}

func TestFairEndpointCoDelProtectsBypassQueue(t *testing.T) {
	e := newFairEndpoint(64, 1420)
	defer e.Close()
	e.profiler = newLatencyProfiler()
	router := [4]byte{10, 77, 0, 3}
	e.setBypassPeers([]netip.Addr{netip.AddrFrom4(router)})
	now := time.Unix(400, 0)
	e.now = func() time.Time { return now }

	for i := range 6 {
		if fairWrite(t, e, fairTestPacketTo(t, router, uint16(1000+i), 1200)) != 1 {
			t.Fatal("bypass enqueue failed")
		}
	}
	now = now.Add(10 * time.Millisecond)
	e.Read().DecRef()
	now = now.Add(codelInterval)
	p := e.Read()
	if p == nil {
		t.Fatal("expected packet after bypass CoDel drop")
	}
	p.DecRef()
	if got := e.profiler.snapshot().TunQueueDropsCoDel; got != 1 {
		t.Fatalf("bypass CoDel drops = %d, want 1", got)
	}
}

func TestFairEndpointReadBatchContext(t *testing.T) {
	e := newFairEndpoint(64, 1420)
	defer e.Close()
	for i := range 10 {
		if fairWrite(t, e, fairTestPacket(t, uint16(2000+i), 100)) != 1 {
			t.Fatal("enqueue failed")
		}
	}
	var batch [16]*stack.PacketBuffer
	n := e.ReadBatchContext(context.Background(), batch[:])
	if n != 10 {
		t.Fatalf("ReadBatchContext = %d, want 10", n)
	}
	for i := range n {
		batch[i].DecRef()
	}
	if e.NumQueued() != 0 {
		t.Fatalf("remaining queued = %d, want 0", e.NumQueued())
	}
}

func TestFairEndpointDynamicFlowLimitAndQuantum(t *testing.T) {
	e := newFairEndpoint(1024, 1420)
	defer e.Close()

	// Base quantum tracks MTU.
	if e.baseQuantum != 1420 {
		t.Fatalf("baseQuantum = %d, want 1420", e.baseQuantum)
	}
	eSmall := newFairEndpoint(1024, 1280)
	defer eSmall.Close()
	if eSmall.baseQuantum != 1280 {
		t.Fatalf("baseQuantum(1280) = %d, want 1280", eSmall.baseQuantum)
	}

	// 1 active flow: limit=768, quantum=4*MTU.
	fairWrite(t, e, fairTestPacket(t, 1001, 100))
	if got := e.flowLimitLocked(); got != 768 {
		t.Fatalf("1-flow limit = %d, want 768", got)
	}
	if got := e.quantumLocked(); got != 1420*4 {
		t.Fatalf("1-flow quantum = %d, want %d", got, 1420*4)
	}

	// 2 active flows: limit=384, quantum=2*MTU.
	fairWrite(t, e, fairTestPacket(t, 1002, 100))
	if got := e.flowLimitLocked(); got != 384 {
		t.Fatalf("2-flow limit = %d, want 384", got)
	}
	if got := e.quantumLocked(); got != 1420*2 {
		t.Fatalf("2-flow quantum = %d, want %d", got, 1420*2)
	}

	// 4 active flows: limit=192, quantum=1*MTU.
	fairWrite(t, e, fairTestPacket(t, 1003, 100))
	fairWrite(t, e, fairTestPacket(t, 1004, 100))
	if got := e.flowLimitLocked(); got != 192 {
		t.Fatalf("4-flow limit = %d, want 192", got)
	}
	if got := e.quantumLocked(); got != 1420 {
		t.Fatalf("4-flow quantum = %d, want 1420", got)
	}

	// 16 active flows: limit clamps to floor 64, quantum stays 1*MTU.
	for port := uint16(1005); port <= 1016; port++ {
		fairWrite(t, e, fairTestPacket(t, port, 100))
	}
	if got := e.flowLimitLocked(); got != fairQueueFlowLimitMin {
		t.Fatalf("16-flow limit = %d, want %d", got, fairQueueFlowLimitMin)
	}
	if got := e.quantumLocked(); got != 1420 {
		t.Fatalf("16-flow quantum = %d, want 1420", got)
	}

	// Draining all flows restores nonEmptyFlows to 0 and limits back to single-flow ceiling.
	e.Drain()
	if e.nonEmptyFlows != 0 {
		t.Fatalf("nonEmptyFlows after Drain = %d, want 0", e.nonEmptyFlows)
	}
	if got := e.flowLimitLocked(); got != 768 {
		t.Fatalf("post-drain limit = %d, want 768", got)
	}
	if got := e.quantumLocked(); got != 1420*4 {
		t.Fatalf("post-drain quantum = %d, want %d", got, 1420*4)
	}
}

func fairBenchPacket(b *testing.B, port uint16, payload int) *stack.PacketBuffer {
	b.Helper()
	raw := make([]byte, header.IPv4MinimumSize+header.TCPMinimumSize+payload)
	ip := header.IPv4(raw)
	ip.Encode(&header.IPv4Fields{TotalLength: uint16(len(raw)), TTL: 64, Protocol: uint8(header.TCPProtocolNumber)})
	copy(raw[12:16], []byte{1, 0, 0, 1})
	copy(raw[16:20], []byte{10, 77, 0, 3})
	tcp := header.TCP(raw[header.IPv4MinimumSize:])
	tcp.Encode(&header.TCPFields{SrcPort: port, DstPort: 50000, DataOffset: header.TCPMinimumSize})
	p := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(raw)})
	p.NetworkProtocolNumber = header.IPv4ProtocolNumber
	p.TransportProtocolNumber = header.TCPProtocolNumber
	if _, ok := p.NetworkHeader().Consume(header.IPv4MinimumSize); !ok {
		b.Fatal("network header")
	}
	if _, ok := p.TransportHeader().Consume(header.TCPMinimumSize); !ok {
		b.Fatal("transport header")
	}
	return p
}

func BenchmarkFairEndpointBatch64(b *testing.B) {
	const batchSize = 64
	const payloadSize = 1380 // 20 IP + 20 TCP + 1380 = 1420B WireGuard MTU packet
	ctx := context.Background()

	for _, numFlows := range []int{1, 2, 8, 32} {
		b.Run(fmt.Sprintf("flows=%d", numFlows), func(b *testing.B) {
			e := newFairEndpoint(tunQueueCapacity, 1420)
			defer e.Close()
			e.profiler = newLatencyProfiler()

			pkts := make([]*stack.PacketBuffer, numFlows)
			for i := range numFlows {
				pkts[i] = fairBenchPacket(b, uint16(10000+i), payloadSize)
				defer pkts[i].DecRef()
			}
			// Pre-populate so all flows are active in steady state.
			for i := range numFlows {
				for range 4 {
					e.enqueueLocked(pkts[i])
				}
			}
			var out [batchSize]*stack.PacketBuffer
			var in stack.PacketBufferList
			defer in.Reset()
			pktBytes := int64(pkts[0].Size())
			b.SetBytes(pktBytes * batchSize)
			b.ReportAllocs()
			b.ResetTimer()

			for i := range b.N {
				in.Reset()
				for j := range batchSize {
					in.PushBack(pkts[(i*batchSize+j)%numFlows].IncRef())
				}
				if _, err := e.WritePackets(in); err != nil {
					b.Fatal(err)
				}
				n := e.ReadBatchContext(ctx, out[:])
				for j := range n {
					out[j].DecRef()
				}
			}
		})
	}
}

func BenchmarkFairEndpointBurst(b *testing.B) {
	const batchSize = 64
	const payloadSize = 1380
	ctx := context.Background()

	cases := []struct {
		name        string
		numFlows    int
		pktsPerFlow int
		withSparse  bool
	}{
		// Single high-speed flow absorbing a 512-packet Wi-Fi burst (~727 KB, ~35ms @ 165 Mbps).
		{name: "1flow_512pkts", numFlows: 1, pktsPerFlow: 512},
		// Two parallel speedtest streams bursting 384 packets each (768 total < 1024 capacity).
		{name: "2flows_384pkts", numFlows: 2, pktsPerFlow: 384},
		// 16 concurrent bulk flows + sparse DNS packet arriving during saturation.
		{name: "16flows_80pkts_sparse", numFlows: 16, pktsPerFlow: 80, withSparse: true},
	}

	for _, tc := range cases {
		b.Run(tc.name, func(b *testing.B) {
			e := newFairEndpoint(tunQueueCapacity, 1420)
			defer e.Close()
			e.profiler = newLatencyProfiler()

			pkts := make([]*stack.PacketBuffer, tc.numFlows)
			for i := range tc.numFlows {
				pkts[i] = fairBenchPacket(b, uint16(20000+i), payloadSize)
				defer pkts[i].DecRef()
			}
			sparsePkt := fairBenchPacket(b, 53, 60)
			defer sparsePkt.DecRef()

			var out [batchSize]*stack.PacketBuffer
			var in stack.PacketBufferList
			defer in.Reset()
			totalAttempted := 0
			totalAccepted := 0
			sparseDropped := 0
			sparseRankSum := 0
			sparseCount := 0

			b.ReportAllocs()
			b.ResetTimer()

			for range b.N {
				// Enqueue burst across all bulk flows.
				for round := range tc.pktsPerFlow {
					_ = round
					in.Reset()
					for f := range tc.numFlows {
						in.PushBack(pkts[f].IncRef())
					}
					n, err := e.WritePackets(in)
					if err != nil {
						b.Fatal(err)
					}
					totalAttempted += tc.numFlows
					totalAccepted += n
				}
				if tc.withSparse {
					in.Reset()
					in.PushBack(sparsePkt.IncRef())
					n, err := e.WritePackets(in)
					if err != nil {
						b.Fatal(err)
					}
					if n == 0 {
						sparseDropped++
					}
					sparseCount++
				}
				// Drain entire burst in WireGuard batches of 64.
				seen := 0
				for e.NumQueued() > 0 {
					n := e.ReadBatchContext(ctx, out[:])
					for j := range n {
						seen++
						if tc.withSparse && srcPort(out[j]) == 53 {
							sparseRankSum += seen
						}
						out[j].DecRef()
					}
				}
			}
			b.StopTimer()
			snap := e.profiler.snapshot()
			dropPct := 0.0
			if totalAttempted > 0 {
				dropPct = float64(totalAttempted-totalAccepted) * 100.0 / float64(totalAttempted)
			}
			b.ReportMetric(dropPct, "drop_%")
			b.ReportMetric(float64(snap.TunQueueDropsPerFlow)/float64(b.N), "perflow_drops/op")
			b.ReportMetric(float64(snap.TunQueueDropsCapacity)/float64(b.N), "cap_drops/op")
			if tc.withSparse && sparseCount > 0 {
				b.ReportMetric(float64(sparseDropped)/float64(sparseCount)*100.0, "sparse_drop_%")
				b.ReportMetric(float64(sparseRankSum)/float64(sparseCount), "sparse_rank")
			}
		})
	}
}
