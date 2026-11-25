package main

import (
	"context"
	"syscall"
	"testing"
	"time"
)

func TestLatencyProfilerPercentilesAndReset(t *testing.T) {
	p := newLatencyProfiler()
	samples := []time.Duration{
		50 * time.Microsecond,
		500 * time.Microsecond,
		2 * time.Millisecond,
		10 * time.Millisecond,
		45 * time.Millisecond,
		120 * time.Millisecond,
		400 * time.Millisecond,
	}
	for _, d := range samples {
		p.beginDial()
		p.endDial("tcp", "1.1.1.1:443", d, nil)
	}
	p.beginDial()
	p.endDial("udp", "8.8.8.8:53", 3*time.Second, context.DeadlineExceeded)
	p.beginDial()
	p.endDial("udp", "192.168.1.1:53", time.Microsecond, errNonPublicCellular)
	p.beginDial()
	p.endDial("tcp", "1.1.1.1:443", 3*time.Second, syscall.ENETUNREACH)

	p.recordTTFB("1.1.1.1:443", 600*time.Millisecond)
	p.recordRelayWrite(true, "1.1.1.1:443", 5*time.Millisecond)
	p.recordRelayWrite(false, "1.1.1.1:443", 300*time.Millisecond)
	p.observeTunQueue(42, 1024)
	p.observeTunQueue(10, 1024)

	snap := p.snapshot()
	if snap.ActiveDials != 0 || snap.ActiveDialsMax != 1 {
		t.Fatalf("active dials = %d / max %d", snap.ActiveDials, snap.ActiveDialsMax)
	}
	if snap.TunQueueDepth != 10 || snap.TunQueueMax != 42 || snap.TunQueueCapacity != 1024 {
		t.Fatalf("tun queue = %d/%d/%d", snap.TunQueueDepth, snap.TunQueueMax, snap.TunQueueCapacity)
	}
	if snap.TCPDialOutcomes.OK != 7 || snap.TCPDialOutcomes.WaitingTimeout != 1 {
		t.Fatalf("tcp outcomes = %+v", snap.TCPDialOutcomes)
	}
	if snap.UDPDialOutcomes.Timeout != 1 || snap.UDPDialOutcomes.NonPublic != 1 {
		t.Fatalf("udp outcomes = %+v", snap.UDPDialOutcomes)
	}
	tcpStats := snap.Stages["tcp_dial"]
	if tcpStats.Count != 8 || tcpStats.MaxMs < 2999 || tcpStats.P50Ms <= 0 || tcpStats.P95Ms < tcpStats.P50Ms {
		t.Fatalf("unexpected tcp_dial stats: %+v", tcpStats)
	}
	if len(snap.SlowEvents) < 4 {
		t.Fatalf("expected slow events, got %+v", snap.SlowEvents)
	}

	p.reset()
	after := p.snapshot()
	if after.Stages["tcp_dial"].Count != 0 || len(after.SlowEvents) != 0 || after.TCPDialOutcomes.OK != 0 {
		t.Fatalf("reset did not clear profiler: %+v", after)
	}
}
