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
	p.recordRelayWrite(true, "1.1.1.1:443", 5*time.Millisecond, nil)
	p.recordRelayWrite(false, "1.1.1.1:443", 300*time.Millisecond, nil)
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

func TestProfilerRelayWriteBackpressureAndErrorFiltering(t *testing.T) {
	p := newLatencyProfiler()
	p.observeTunQueue(10, 1024)

	// Failed/aborted writes (e.g. 150s keepalive teardown) must not pollute stats or slow events.
	p.recordRelayWrite(false, "172.67.74.218:443", 150*time.Second, context.DeadlineExceeded)
	if snap := p.snapshot(); snap.Stages["relay_download_write"].Count != 0 || len(snap.SlowEvents) != 0 {
		t.Fatalf("error write leaked into profiler: stages=%+v events=%+v", snap.Stages["relay_download_write"], snap.SlowEvents)
	}

	// Moderate client-paced write (300ms) while TUN queue is uncongested must not raise a Wi-Fi stall event.
	p.recordRelayWrite(false, "17.253.115.136:443", 300*time.Millisecond, nil)
	if snap := p.snapshot(); snap.Stages["relay_download_write"].Count != 1 || len(snap.SlowEvents) != 0 {
		t.Fatalf("uncongested paced write created spurious slow event: %+v", snap.SlowEvents)
	}

	// Long write (>=2s) while TUN queue is uncongested is classified as client TCP backpressure.
	p.recordRelayWrite(false, "172.67.74.218:443", 2500*time.Millisecond, nil)
	snap := p.snapshot()
	if len(snap.SlowEvents) != 1 || snap.SlowEvents[0].Stage != "relay_download_backpressure" {
		t.Fatalf("expected relay_download_backpressure event, got %+v", snap.SlowEvents)
	}

	// Same 300ms write while TUN queue is congested (>=25%) is recorded as a TUN/Wi-Fi write stall.
	p.observeTunQueue(300, 1024)
	p.recordRelayWrite(false, "17.253.115.136:443", 300*time.Millisecond, nil)
	snap = p.snapshot()
	if len(snap.SlowEvents) != 2 || snap.SlowEvents[0].Stage != "relay_download_write" {
		t.Fatalf("expected congested relay_download_write event, got %+v", snap.SlowEvents)
	}
	if snap.RelayBackpressureCount != 1 {
		t.Fatalf("relayBackpressureCount = %d, want 1", snap.RelayBackpressureCount)
	}
}

func TestProfilerExpandedMetricsRecentWindowAndTopFailures(t *testing.T) {
	p := newLatencyProfiler()
	p.observeTunECNMark()
	p.observeTunECNMark()
	p.observeTunDropCoDel()
	p.observeTunReadBatch(16)
	p.observeTunReadBatch(64)
	p.recordWGUDPSend(32, 3*time.Millisecond)
	p.observeWGRecvBatch(12)
	p.observeUDPNATSessions(5)
	p.observeUDPNATSessions(2)
	p.observeUDPNATOpenError()
	p.observeDoHHedge()
	p.observeDoHRetry()
	p.observeDoHCachedHit()
	p.observeDoHCachedFallback()

	for range 3 {
		p.beginDial()
		p.endDial("tcp", "1.1.1.1:443", 4*time.Second, context.DeadlineExceeded)
	}
	p.beginDial()
	p.endDial("tcp", "8.8.8.8:443", 50*time.Millisecond, nil)
	p.recordDNSLookup("example.com", false, 5*time.Second, context.DeadlineExceeded)
	p.recordDNSLookup("ok.example.com", false, 80*time.Millisecond, nil)

	snap := p.snapshot()
	if snap.TunQueueECNMarks != 2 || snap.TunQueueDropsCoDel != 1 {
		t.Fatalf("ecn=%d codel=%d", snap.TunQueueECNMarks, snap.TunQueueDropsCoDel)
	}
	if snap.TunReadBatch.Calls != 2 || snap.TunReadBatch.Max != 64 || snap.TunReadBatch.Avg != 40 {
		t.Fatalf("tunReadBatch = %+v", snap.TunReadBatch)
	}
	if snap.WGSendBatch.Max != 32 || snap.WGRecvBatch.Max != 12 || snap.Stages["wg_udp_send"].Count != 1 {
		t.Fatalf("wg batch/send = send:%+v recv:%+v stage:%+v", snap.WGSendBatch, snap.WGRecvBatch, snap.Stages["wg_udp_send"])
	}
	if snap.UDPNAT.ActiveSessions != 2 || snap.UDPNAT.SessionsMax != 5 || snap.UDPNAT.OpenErrors != 1 {
		t.Fatalf("udpNat = %+v", snap.UDPNAT)
	}
	if snap.DoH.Hedges != 1 || snap.DoH.Retries != 1 || snap.DoH.CachedIPHits != 1 || snap.DoH.CachedIPFallbacks != 1 {
		t.Fatalf("doh = %+v", snap.DoH)
	}
	if len(snap.TCPDialFailTargets) != 1 || snap.TCPDialFailTargets[0].Target != "1.1.1.1:443" || snap.TCPDialFailTargets[0].Count != 3 {
		t.Fatalf("tcpDialFailTargets = %+v", snap.TCPDialFailTargets)
	}
	if len(snap.DNSErrorReasons) != 1 || snap.DNSErrorReasons[0].Count != 1 {
		t.Fatalf("dnsErrorReasons = %+v", snap.DNSErrorReasons)
	}
	if snap.Recent60s.TunDrops != 1 || snap.Recent60s.TunECNMarks != 2 || snap.Recent60s.TCPDialOK != 1 || snap.Recent60s.TCPDialFails != 3 || snap.Recent60s.DNSUpstreamOK != 1 || snap.Recent60s.DNSUpstreamErrors != 1 {
		t.Fatalf("recent60s = %+v", snap.Recent60s)
	}

	// Simulate uptime > 60s with zero recent failures: cumulative findings downgrade from critical to warn ("[과거 누적]").
	p.startedUnix.Store(time.Now().Add(-2 * time.Hour).Unix())
	p.recent.reset()
	histSnap := p.snapshot()
	for _, f := range histSnap.Findings {
		if f.Category == "cellular" || f.Category == "queue" || f.Category == "dns" {
			if f.Severity != "warn" {
				t.Errorf("historical-only finding %q has severity %q, want warn: %+v", f.Category, f.Severity, f)
			}
		}
	}

	p.reset()
	cleared := p.snapshot()
	if cleared.TunQueueECNMarks != 0 || cleared.TunReadBatch.Calls != 0 || cleared.DoH.Hedges != 0 || len(cleared.TCPDialFailTargets) != 0 || cleared.Recent60s.TCPDialFails != 0 {
		t.Fatalf("reset did not clear expanded metrics: %+v", cleared)
	}
}
