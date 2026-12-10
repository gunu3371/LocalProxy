package main

import (
	"context"
	"syscall"
	"testing"
	"time"
)

func TestProfilerPercentilesAndReset(t *testing.T) {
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

func TestProfilerQueueAndUDPDropReset(t *testing.T) {
	p := newLatencyProfiler()
	p.tunDropsPerFlow.Add(1)
	p.tunDropsCapacity.Add(2)
	p.tunDropsCoDel.Add(3)
	p.observeUDPFlowDrop()
	p.tunQueueSojourn.record(4 * time.Millisecond)
	snap := p.snapshot()
	if snap.TunQueueDropsPerFlow != 1 || snap.TunQueueDropsCapacity != 2 || snap.TunQueueDropsCoDel != 3 || snap.UDPFlowDrops != 1 {
		t.Fatalf("unexpected drop counters: %+v", snap)
	}
	if got := snap.Stages["tun_queue_sojourn"]; got.Count != 1 || got.AvgMs != 4 {
		t.Fatalf("unexpected sojourn stats: %+v", got)
	}
	p.reset()
	snap = p.snapshot()
	if snap.TunQueueDropsPerFlow != 0 || snap.TunQueueDropsCapacity != 0 || snap.TunQueueDropsCoDel != 0 || snap.UDPFlowDrops != 0 {
		t.Fatalf("reset did not clear drop counters: %+v", snap)
	}
	if got, ok := snap.Stages["tun_queue_sojourn"]; !ok || got != (StageStats{}) {
		t.Fatalf("reset sojourn stats = %+v (present: %t), want empty stats", got, ok)
	}
}

func TestProfilerDNSUDPNATThroughputAndTimeline(t *testing.T) {
	p := newLatencyProfiler()
	p.recordDNSLookup("example.com", true, 200*time.Microsecond, nil)
	p.recordDNSLookup("slow.example.com", false, 350*time.Millisecond, nil)
	p.recordUDPNATWrite("1.1.1.1:443", 250*time.Millisecond, nil)
	p.observeTCPDialLimitDrop()
	p.observeTunRx(10, 12000)
	p.observeTunTx(8, 9600)

	snap := p.snapshot()
	if snap.Stages["dns_cache"].Count != 1 {
		t.Fatalf("dns_cache = %+v", snap.Stages["dns_cache"])
	}
	if snap.Stages["dns_upstream"].Count != 1 || snap.Stages["dns_upstream"].MaxMs < 349 {
		t.Fatalf("dns_upstream = %+v", snap.Stages["dns_upstream"])
	}
	if snap.Stages["udp_nat_write"].Count != 1 || snap.Stages["udp_nat_write"].MaxMs < 249 {
		t.Fatalf("udp_nat_write = %+v", snap.Stages["udp_nat_write"])
	}
	if snap.TCPDialLimitDrops != 1 {
		t.Fatalf("tcpDialLimitDrops = %d, want 1", snap.TCPDialLimitDrops)
	}
	if snap.Throughput.TunRxPackets != 10 || snap.Throughput.TunRxBytes != 12000 ||
		snap.Throughput.TunTxPackets != 8 || snap.Throughput.TunTxBytes != 9600 {
		t.Fatalf("unexpected throughput: %+v", snap.Throughput)
	}
	if snap.Runtime.Goroutines <= 0 || snap.Runtime.HeapAllocBytes == 0 {
		t.Fatalf("unexpected runtime stats: %+v", snap.Runtime)
	}
	if len(snap.Timeline) != 1 {
		t.Fatalf("expected 1 timeline sample, got %d", len(snap.Timeline))
	}
	if len(snap.SlowEvents) != 2 {
		t.Fatalf("expected 2 slow events (dns_upstream + udp_nat_write), got %+v", snap.SlowEvents)
	}

	p.reset()
	after := p.snapshot()
	if after.TCPDialLimitDrops != 0 || after.Throughput.TunRxPackets != 0 || after.Stages["dns_upstream"].Count != 0 || after.Stages["udp_nat_write"].Count != 0 {
		t.Fatalf("reset did not clear new profiler fields: %+v", after)
	}
	if len(after.Timeline) != 1 {
		t.Fatalf("expected fresh 1 timeline sample after reset+snapshot, got %d", len(after.Timeline))
	}
}

func TestProfilerDiagnostics(t *testing.T) {
	p := newLatencyProfiler()
	healthy := p.snapshot()
	if len(healthy.Findings) == 0 || healthy.Findings[0].Severity != "ok" {
		t.Fatalf("expected healthy finding, got %+v", healthy.Findings)
	}

	p.tunDropsCapacity.Add(3)
	p.observeTCPDialLimitDrop()
	p.observeUDPFlowDrop()
	p.recordDNSLookup("slow.test", false, 600*time.Millisecond, nil)

	snap := p.snapshot()
	cats := map[string]string{}
	for _, f := range snap.Findings {
		cats[f.Category] = f.Severity
	}
	for _, want := range []string{"queue", "cellular", "dials", "dns"} {
		if _, ok := cats[want]; !ok {
			t.Errorf("missing diagnostic category %q in findings: %+v", want, snap.Findings)
		}
	}
	if cats["queue"] != "critical" || cats["cellular"] != "critical" || cats["dns"] != "critical" {
		t.Errorf("unexpected severities: %+v", cats)
	}
}
