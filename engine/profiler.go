package main

import (
	"context"
	"errors"
	"fmt"
	"math"
	"runtime"
	"runtime/debug"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// Upper bounds in microseconds for logarithmic latency histograms.
// Fine steps across 50-500 ms and 1-5 s avoid coarse p50/p95 quantization on
// cellular/DNS latencies.
var latencyBucketBoundsUs = [...]int64{
	100,        // <= 0.1 ms
	250,        // <= 0.25 ms
	500,        // <= 0.5 ms
	1_000,      // <= 1 ms
	2_000,      // <= 2 ms
	5_000,      // <= 5 ms
	10_000,     // <= 10 ms
	25_000,     // <= 25 ms
	50_000,     // <= 50 ms
	75_000,     // <= 75 ms
	100_000,    // <= 100 ms
	150_000,    // <= 150 ms
	200_000,    // <= 200 ms
	250_000,    // <= 250 ms
	350_000,    // <= 350 ms
	500_000,    // <= 500 ms
	750_000,    // <= 750 ms
	1_000_000,  // <= 1 s
	2_000_000,  // <= 2 s
	3_000_000,  // <= 3 s
	5_000_000,  // <= 5 s
	10_000_000, // <= 10 s
}

const latencyBucketCount = len(latencyBucketBoundsUs) + 1

type latencyHist struct {
	buckets [latencyBucketCount]atomic.Int64
	count   atomic.Int64
	sumNs   atomic.Int64
	minNs   atomic.Int64
	maxNs   atomic.Int64
}

func (h *latencyHist) record(d time.Duration) {
	if d < 0 {
		d = 0
	}
	ns := d.Nanoseconds()
	us := ns / 1000
	idx := len(latencyBucketBoundsUs)
	for i, bound := range latencyBucketBoundsUs {
		if us <= bound {
			idx = i
			break
		}
	}
	h.buckets[idx].Add(1)
	h.count.Add(1)
	h.sumNs.Add(ns)
	for {
		cur := h.maxNs.Load()
		if ns <= cur || h.maxNs.CompareAndSwap(cur, ns) {
			break
		}
	}
	for {
		cur := h.minNs.Load()
		if (cur != 0 && ns >= cur) || h.minNs.CompareAndSwap(cur, ns) {
			break
		}
	}
}

func (h *latencyHist) reset() {
	for i := range h.buckets {
		h.buckets[i].Store(0)
	}
	h.count.Store(0)
	h.sumNs.Store(0)
	h.minNs.Store(0)
	h.maxNs.Store(0)
}

type StageStats struct {
	Count int64   `json:"count"`
	AvgMs float64 `json:"avgMs"`
	MinMs float64 `json:"minMs"`
	P50Ms float64 `json:"p50Ms"`
	P95Ms float64 `json:"p95Ms"`
	P99Ms float64 `json:"p99Ms"`
	MaxMs float64 `json:"maxMs"`
}

func roundMs(ms float64) float64 {
	return math.Round(ms*100) / 100
}

func (h *latencyHist) snapshot() StageStats {
	count := h.count.Load()
	if count == 0 {
		return StageStats{}
	}
	var counts [latencyBucketCount]int64
	var total int64
	for i := range counts {
		c := h.buckets[i].Load()
		counts[i] = c
		total += c
	}
	if total == 0 {
		return StageStats{}
	}
	maxMs := float64(h.maxNs.Load()) / 1e6
	minMs := float64(h.minNs.Load()) / 1e6
	avgMs := (float64(h.sumNs.Load()) / float64(count)) / 1e6

	percentile := func(p float64) float64 {
		target := int64(math.Ceil(p * float64(total)))
		if target < 1 {
			target = 1
		}
		var seen int64
		for i, c := range counts {
			seen += c
			if seen >= target {
				if i < len(latencyBucketBoundsUs) {
					v := float64(latencyBucketBoundsUs[i]) / 1000.0
					if v > maxMs {
						return maxMs
					}
					return v
				}
				return maxMs
			}
		}
		return maxMs
	}

	return StageStats{
		Count: count,
		AvgMs: roundMs(avgMs),
		MinMs: roundMs(minMs),
		P50Ms: roundMs(percentile(0.50)),
		P95Ms: roundMs(percentile(0.95)),
		P99Ms: roundMs(percentile(0.99)),
		MaxMs: roundMs(maxMs),
	}
}

type DialOutcomeCounts struct {
	OK             int64 `json:"ok"`
	Timeout        int64 `json:"timeout"`
	WaitingTimeout int64 `json:"waitingTimeout"`
	NonPublic      int64 `json:"nonPublic"`
	Error          int64 `json:"error"`
}

type SlowEvent struct {
	Time       string  `json:"time"`
	Stage      string  `json:"stage"`
	Target     string  `json:"target,omitempty"`
	DurationMs float64 `json:"durationMs"`
	Detail     string  `json:"detail,omitempty"`
}

type RuntimeStats struct {
	Goroutines       int     `json:"goroutines"`
	HeapAllocBytes   uint64  `json:"heapAllocBytes"`
	HeapInuseBytes   uint64  `json:"heapInuseBytes"`
	HeapObjects      uint64  `json:"heapObjects"`
	SysBytes         uint64  `json:"sysBytes"`
	MemoryLimitBytes int64   `json:"memoryLimitBytes"`
	NumGC            uint32  `json:"numGC"`
	LastGCPauseMs    float64 `json:"lastGCPauseMs"`
	MaxGCPauseMs     float64 `json:"maxGCPauseMs"`
	GCPauseTotalMs   float64 `json:"gcPauseTotalMs"`
}

type ThroughputStats struct {
	TunRxPackets   int64   `json:"tunRxPackets"`
	TunRxBytes     int64   `json:"tunRxBytes"`
	TunTxPackets   int64   `json:"tunTxPackets"`
	TunTxBytes     int64   `json:"tunTxBytes"`
	TunRxBytesPerS float64 `json:"tunRxBytesPerSec"`
	TunTxBytesPerS float64 `json:"tunTxBytesPerSec"`
	TunRxPktsPerS  float64 `json:"tunRxPktsPerSec"`
	TunTxPktsPerS  float64 `json:"tunTxPktsPerSec"`
}

type TimelineSample struct {
	UnixSec        int64   `json:"unixSec"`
	RxBytesPerSec  float64 `json:"rxBytesPerSec"`
	TxBytesPerSec  float64 `json:"txBytesPerSec"`
	RxPktsPerSec   float64 `json:"rxPktsPerSec"`
	TxPktsPerSec   float64 `json:"txPktsPerSec"`
	TunQueueDepth  int64   `json:"tunQueueDepth"`
	TunQueuePeak   int64   `json:"tunQueuePeak"`
	DropsDelta     int64   `json:"dropsDelta"`
	DialsDelta     int64   `json:"dialsDelta"`
	SlowDelta      int64   `json:"slowDelta"`
	ActiveDials    int64   `json:"activeDials"`
	Goroutines     int     `json:"goroutines"`
	HeapAllocBytes uint64  `json:"heapAllocBytes"`
}

type DiagnosticFinding struct {
	Severity string `json:"severity"`
	Category string `json:"category"`
	Title    string `json:"title"`
	Detail   string `json:"detail"`
}

type BatchStats struct {
	Calls   int64   `json:"calls"`
	Packets int64   `json:"packets"`
	Avg     float64 `json:"avg"`
	Max     int64   `json:"max"`
}

type DoHStats struct {
	Hedges            int64 `json:"hedges"`
	Retries           int64 `json:"retries"`
	CachedIPHits      int64 `json:"cachedIPHits"`
	CachedIPFallbacks int64 `json:"cachedIPFallbacks"`
}

type UDPNATStats struct {
	ActiveSessions int64 `json:"activeSessions"`
	SessionsMax    int64 `json:"sessionsMax"`
	OpenErrors     int64 `json:"openErrors"`
}

type TargetCount struct {
	Target string `json:"target"`
	Count  int64  `json:"count"`
}

type RecentWindowStats struct {
	WindowSeconds     int64 `json:"windowSeconds"`
	TunDrops          int64 `json:"tunDrops"`
	TunECNMarks       int64 `json:"tunEcnMarks"`
	TCPDialOK         int64 `json:"tcpDialOk"`
	TCPDialFails      int64 `json:"tcpDialFails"`
	DNSUpstreamOK     int64 `json:"dnsUpstreamOk"`
	DNSUpstreamErrors int64 `json:"dnsUpstreamErrors"`
}

type ProfilerSnapshot struct {
	UptimeSeconds          int64                 `json:"uptimeSeconds"`
	Stages                 map[string]StageStats `json:"stages"`
	TCPDialOutcomes        DialOutcomeCounts     `json:"tcpDialOutcomes"`
	UDPDialOutcomes        DialOutcomeCounts     `json:"udpDialOutcomes"`
	TCPDialLimitDrops      int64                 `json:"tcpDialLimitDrops"`
	TCPDialFailTargets     []TargetCount         `json:"tcpDialFailTargets"`
	DNSErrorReasons        []TargetCount         `json:"dnsErrorReasons"`
	TunQueueDepth          int64                 `json:"tunQueueDepth"`
	TunQueueMax            int64                 `json:"tunQueueMax"`
	TunQueueCapacity       int64                 `json:"tunQueueCapacity"`
	TunQueueDropsPerFlow   int64                 `json:"tunQueueDropsPerFlow"`
	TunQueueDropsCapacity  int64                 `json:"tunQueueDropsCapacity"`
	TunQueueDropsCoDel     int64                 `json:"tunQueueDropsCoDel"`
	TunQueueECNMarks       int64                 `json:"tunQueueEcnMarks"`
	RelayBackpressureCount int64                 `json:"relayBackpressureCount"`
	UDPFlowDrops           int64                 `json:"udpFlowDrops"`
	UDPNAT                 UDPNATStats           `json:"udpNat"`
	DoH                    DoHStats              `json:"doh"`
	TunReadBatch           BatchStats            `json:"tunReadBatch"`
	WGSendBatch            BatchStats            `json:"wgSendBatch"`
	WGRecvBatch            BatchStats            `json:"wgRecvBatch"`
	Recent60s              RecentWindowStats     `json:"recent60s"`
	ActiveDials            int64                 `json:"activeDials"`
	ActiveDialsMax         int64                 `json:"activeDialsMax"`
	Runtime                RuntimeStats          `json:"runtime"`
	Throughput             ThroughputStats       `json:"throughput"`
	Timeline               []TimelineSample      `json:"timeline"`
	Findings               []DiagnosticFinding   `json:"findings"`
	SlowEvents             []SlowEvent           `json:"slowEvents"`
}

const (
	maxSlowEvents             = 50
	maxTimelineSamples        = 60
	recentWindowSeconds       = 60
	maxTrackedFailTargets     = 256
	maxTrackedDNSErrors       = 64
	topFailureReportLimit     = 5
	timelineMinInterval       = 500 * time.Millisecond
	slowDialThreshold         = 300 * time.Millisecond
	slowTTFBThreshold         = 500 * time.Millisecond
	slowRelayThreshold        = 200 * time.Millisecond
	slowBackpressureThreshold = 2 * time.Second
	slowDNSThreshold          = 250 * time.Millisecond
	slowRxGapThreshold        = 250 * time.Millisecond
	slowWGUDPSendThreshold    = 20 * time.Millisecond
	maxTrackedRxGap           = 10 * time.Second
)

type batchCounter struct {
	calls   atomic.Int64
	packets atomic.Int64
	max     atomic.Int64
}

func (b *batchCounter) record(n int) {
	if n <= 0 {
		return
	}
	v := int64(n)
	b.calls.Add(1)
	b.packets.Add(v)
	for {
		cur := b.max.Load()
		if v <= cur || b.max.CompareAndSwap(cur, v) {
			break
		}
	}
}

func (b *batchCounter) reset() {
	b.calls.Store(0)
	b.packets.Store(0)
	b.max.Store(0)
}

func (b *batchCounter) snapshot() BatchStats {
	calls := b.calls.Load()
	pkts := b.packets.Load()
	avg := 0.0
	if calls > 0 {
		avg = math.Round(float64(pkts)/float64(calls)*100) / 100
	}
	return BatchStats{Calls: calls, Packets: pkts, Avg: avg, Max: b.max.Load()}
}

type recentBucket struct {
	sec               int64
	tunDrops          int64
	tunECNMarks       int64
	tcpDialOK         int64
	tcpDialFails      int64
	dnsUpstreamOK     int64
	dnsUpstreamErrors int64
}

type recentRing struct {
	mu      sync.Mutex
	buckets [recentWindowSeconds]recentBucket
}

func (r *recentRing) bucketLocked(sec int64) *recentBucket {
	idx := sec % recentWindowSeconds
	if idx < 0 {
		idx += recentWindowSeconds
	}
	b := &r.buckets[idx]
	if b.sec != sec {
		*b = recentBucket{sec: sec}
	}
	return b
}

func (r *recentRing) add(sec int64, fn func(*recentBucket)) {
	r.mu.Lock()
	fn(r.bucketLocked(sec))
	r.mu.Unlock()
}

func (r *recentRing) reset() {
	r.mu.Lock()
	clear(r.buckets[:])
	r.mu.Unlock()
}

func (r *recentRing) snapshot(nowSec int64) RecentWindowStats {
	cutoff := nowSec - recentWindowSeconds + 1
	out := RecentWindowStats{WindowSeconds: recentWindowSeconds}
	r.mu.Lock()
	for i := range r.buckets {
		b := &r.buckets[i]
		if b.sec >= cutoff && b.sec <= nowSec {
			out.TunDrops += b.tunDrops
			out.TunECNMarks += b.tunECNMarks
			out.TCPDialOK += b.tcpDialOK
			out.TCPDialFails += b.tcpDialFails
			out.DNSUpstreamOK += b.dnsUpstreamOK
			out.DNSUpstreamErrors += b.dnsUpstreamErrors
		}
	}
	r.mu.Unlock()
	return out
}

type dialCounters struct {
	ok             atomic.Int64
	timeout        atomic.Int64
	waitingTimeout atomic.Int64
	nonPublic      atomic.Int64
	errCount       atomic.Int64
}

func (c *dialCounters) snapshot() DialOutcomeCounts {
	return DialOutcomeCounts{
		OK:             c.ok.Load(),
		Timeout:        c.timeout.Load(),
		WaitingTimeout: c.waitingTimeout.Load(),
		NonPublic:      c.nonPublic.Load(),
		Error:          c.errCount.Load(),
	}
}

func (c *dialCounters) reset() {
	c.ok.Store(0)
	c.timeout.Store(0)
	c.waitingTimeout.Store(0)
	c.nonPublic.Store(0)
	c.errCount.Store(0)
}

type timelineBaseline struct {
	at        time.Time
	rxBytes   int64
	txBytes   int64
	rxPackets int64
	txPackets int64
	drops     int64
	dials     int64
	slows     int64
}

type latencyProfiler struct {
	startedUnix atomic.Int64

	tcpDial         latencyHist
	udpDial         latencyHist
	tcpTTFB         latencyHist
	relayUpload     latencyHist
	relayDownload   latencyHist
	udpNATWrite     latencyHist
	dnsUpstream     latencyHist
	dnsCache        latencyHist
	tunRead         latencyHist
	tunWrite        latencyHist
	tunQueueSojourn latencyHist
	wgRxGap         latencyHist
	wgUDPSend       latencyHist

	tcpOutcomes       dialCounters
	udpOutcomes       dialCounters
	tcpDialLimitDrops atomic.Int64

	tunQueueDepth          atomic.Int64
	tunQueueMax            atomic.Int64
	intervalTunQueueMax    atomic.Int64
	tunQueueCap            atomic.Int64
	tunDropsPerFlow        atomic.Int64
	tunDropsCapacity       atomic.Int64
	tunDropsCoDel          atomic.Int64
	tunEcnMarks            atomic.Int64
	relayBackpressureCount atomic.Int64
	udpFlowDrops           atomic.Int64

	udpNATSessions    atomic.Int64
	udpNATSessionsMax atomic.Int64
	udpNATOpenErrors  atomic.Int64

	dohHedges            atomic.Int64
	dohRetries           atomic.Int64
	dohCachedIPHits      atomic.Int64
	dohCachedIPFallbacks atomic.Int64

	tunReadBatch batchCounter
	wgSendBatch  batchCounter
	wgRecvBatch  batchCounter

	tunRxPackets atomic.Int64
	tunRxBytes   atomic.Int64
	tunTxPackets atomic.Int64
	tunTxBytes   atomic.Int64

	activeDials    atomic.Int64
	activeDialsMax atomic.Int64
	totalDials     atomic.Int64
	slowEventTotal atomic.Int64

	lastWgRxNs atomic.Int64

	recent recentRing

	failMu             sync.Mutex
	tcpDialFailTargets map[string]int64
	dnsErrorReasons    map[string]int64

	eventMu    sync.Mutex
	slowEvents []SlowEvent

	timelineMu   sync.Mutex
	timeline     []TimelineSample
	timelineBase timelineBaseline
}

func newLatencyProfiler() *latencyProfiler {
	p := &latencyProfiler{}
	now := time.Now()
	p.startedUnix.Store(now.Unix())
	p.timelineBase = timelineBaseline{at: now}
	return p
}

func (p *latencyProfiler) reset() {
	if p == nil {
		return
	}
	now := time.Now()
	p.startedUnix.Store(now.Unix())
	p.tcpDial.reset()
	p.udpDial.reset()
	p.tcpTTFB.reset()
	p.relayUpload.reset()
	p.relayDownload.reset()
	p.udpNATWrite.reset()
	p.dnsUpstream.reset()
	p.dnsCache.reset()
	p.tunRead.reset()
	p.tunWrite.reset()
	p.tunQueueSojourn.reset()
	p.wgRxGap.reset()
	p.wgUDPSend.reset()
	p.tcpOutcomes.reset()
	p.udpOutcomes.reset()
	p.tcpDialLimitDrops.Store(0)
	depth := p.tunQueueDepth.Load()
	p.tunQueueMax.Store(depth)
	p.intervalTunQueueMax.Store(depth)
	p.tunDropsPerFlow.Store(0)
	p.tunDropsCapacity.Store(0)
	p.tunDropsCoDel.Store(0)
	p.tunEcnMarks.Store(0)
	p.relayBackpressureCount.Store(0)
	p.udpFlowDrops.Store(0)
	p.udpNATSessionsMax.Store(p.udpNATSessions.Load())
	p.udpNATOpenErrors.Store(0)
	p.dohHedges.Store(0)
	p.dohRetries.Store(0)
	p.dohCachedIPHits.Store(0)
	p.dohCachedIPFallbacks.Store(0)
	p.tunReadBatch.reset()
	p.wgSendBatch.reset()
	p.wgRecvBatch.reset()
	p.tunRxPackets.Store(0)
	p.tunRxBytes.Store(0)
	p.tunTxPackets.Store(0)
	p.tunTxBytes.Store(0)
	p.activeDialsMax.Store(p.activeDials.Load())
	p.totalDials.Store(0)
	p.slowEventTotal.Store(0)
	p.lastWgRxNs.Store(0)
	p.recent.reset()
	p.failMu.Lock()
	p.tcpDialFailTargets = nil
	p.dnsErrorReasons = nil
	p.failMu.Unlock()
	p.eventMu.Lock()
	p.slowEvents = nil
	p.eventMu.Unlock()
	p.timelineMu.Lock()
	p.timeline = nil
	p.timelineBase = timelineBaseline{at: now}
	p.timelineMu.Unlock()
}

func (p *latencyProfiler) recordSlow(stage, target string, d time.Duration, detail string) {
	if p == nil {
		return
	}
	p.slowEventTotal.Add(1)
	ev := SlowEvent{
		Time:       time.Now().Format("15:04:05.000"),
		Stage:      stage,
		Target:     target,
		DurationMs: roundMs(float64(d.Nanoseconds()) / 1e6),
		Detail:     detail,
	}
	p.eventMu.Lock()
	p.slowEvents = append(p.slowEvents, ev)
	if len(p.slowEvents) > maxSlowEvents {
		p.slowEvents = p.slowEvents[len(p.slowEvents)-maxSlowEvents:]
	}
	p.eventMu.Unlock()
}

func (p *latencyProfiler) beginDial() {
	if p == nil {
		return
	}
	p.totalDials.Add(1)
	cur := p.activeDials.Add(1)
	for {
		mx := p.activeDialsMax.Load()
		if cur <= mx || p.activeDialsMax.CompareAndSwap(mx, cur) {
			break
		}
	}
}

func (p *latencyProfiler) endDial(network, address string, d time.Duration, err error) {
	if p == nil {
		return
	}
	p.activeDials.Add(-1)
	hist := &p.tcpDial
	counters := &p.tcpOutcomes
	stage := "tcp_dial"
	if network == "udp" {
		hist = &p.udpDial
		counters = &p.udpOutcomes
		stage = "udp_dial"
	}
	if errors.Is(err, errNonPublicCellular) {
		counters.nonPublic.Add(1)
		return
	}
	hist.record(d)
	nowSec := time.Now().Unix()
	if err == nil {
		counters.ok.Add(1)
		if stage == "tcp_dial" {
			p.recent.add(nowSec, func(b *recentBucket) { b.tcpDialOK++ })
		}
		if d >= slowDialThreshold {
			p.recordSlow(stage, address, d, "slow dial")
		}
		return
	}
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		counters.timeout.Add(1)
	case errors.Is(err, syscall.ENETUNREACH):
		counters.waitingTimeout.Add(1)
	default:
		counters.errCount.Add(1)
	}
	if stage == "tcp_dial" {
		p.recent.add(nowSec, func(b *recentBucket) { b.tcpDialFails++ })
		p.recordTCPDialFailTarget(address)
	}
	p.recordSlow(stage, address, d, err.Error())
}

func (p *latencyProfiler) recordTCPDialFailTarget(target string) {
	if p == nil || target == "" {
		return
	}
	p.failMu.Lock()
	if p.tcpDialFailTargets == nil {
		p.tcpDialFailTargets = make(map[string]int64, 16)
	}
	if _, ok := p.tcpDialFailTargets[target]; ok || len(p.tcpDialFailTargets) < maxTrackedFailTargets {
		p.tcpDialFailTargets[target]++
	}
	p.failMu.Unlock()
}

func classifyDNSError(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "timeout (context deadline exceeded)"
	}
	msg := err.Error()
	switch {
	case strings.Contains(msg, "http2: client connection lost"):
		return "http2: client connection lost"
	case strings.Contains(msg, "connection reset by peer"):
		return "connection reset by peer"
	case strings.Contains(msg, "EOF"):
		return "EOF"
	case strings.Contains(msg, "i/o timeout"):
		return "i/o timeout"
	case strings.Contains(msg, "capacity reached"):
		return "capacity reached"
	default:
		if len(msg) > 64 {
			return msg[:64]
		}
		return msg
	}
}

func (p *latencyProfiler) recordDNSErrorReason(err error) {
	reason := classifyDNSError(err)
	if p == nil || reason == "" {
		return
	}
	p.failMu.Lock()
	if p.dnsErrorReasons == nil {
		p.dnsErrorReasons = make(map[string]int64, 8)
	}
	if _, ok := p.dnsErrorReasons[reason]; ok || len(p.dnsErrorReasons) < maxTrackedDNSErrors {
		p.dnsErrorReasons[reason]++
	}
	p.failMu.Unlock()
}

func topTargetCounts(m map[string]int64, limit int) []TargetCount {
	if len(m) == 0 {
		return []TargetCount{}
	}
	out := make([]TargetCount, 0, len(m))
	for k, v := range m {
		out = append(out, TargetCount{Target: k, Count: v})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Target < out[j].Target
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

func (p *latencyProfiler) recordTTFB(target string, d time.Duration) {
	if p == nil {
		return
	}
	p.tcpTTFB.record(d)
	if d >= slowTTFBThreshold {
		p.recordSlow("tcp_ttfb", target, d, "slow first byte")
	}
}

func (p *latencyProfiler) recordRelayWrite(upload bool, target string, d time.Duration, err error) {
	if p == nil || err != nil {
		return
	}
	if upload {
		p.relayUpload.record(d)
		if d >= slowRelayThreshold {
			p.recordSlow("relay_upload_write", target, d, "outbound write stall")
		}
		return
	}
	p.relayDownload.record(d)
	qCap := p.tunQueueCap.Load()
	qDepth := p.tunQueueDepth.Load()
	queueCongested := qCap == 0 || qDepth >= qCap/4
	if queueCongested && d >= slowRelayThreshold {
		p.recordSlow("relay_download_write", target, d, "TUN/Wi-Fi write stall")
	} else if !queueCongested && d >= slowBackpressureThreshold {
		p.relayBackpressureCount.Add(1)
		p.recordSlow("relay_download_backpressure", target, d, "client TCP backpressure (receive window)")
	}
}

func (p *latencyProfiler) recordDNSLookup(domain string, cached bool, d time.Duration, err error) {
	if p == nil {
		return
	}
	if cached {
		p.dnsCache.record(d)
		return
	}
	p.dnsUpstream.record(d)
	nowSec := time.Now().Unix()
	if err != nil {
		p.recent.add(nowSec, func(b *recentBucket) { b.dnsUpstreamErrors++ })
		p.recordDNSErrorReason(err)
		p.recordSlow("dns_upstream", domain, d, err.Error())
		return
	}
	p.recent.add(nowSec, func(b *recentBucket) { b.dnsUpstreamOK++ })
	if d >= slowDNSThreshold {
		p.recordSlow("dns_upstream", domain, d, "slow DNS upstream")
	}
}

func (p *latencyProfiler) recordUDPNATWrite(target string, d time.Duration, err error) {
	if p == nil {
		return
	}
	p.udpNATWrite.record(d)
	if err != nil {
		p.recordSlow("udp_nat_write", target, d, err.Error())
		return
	}
	if d >= slowRelayThreshold {
		p.recordSlow("udp_nat_write", target, d, "UDP outbound write stall")
	}
}

func (p *latencyProfiler) observeTCPDialLimitDrop() {
	if p != nil {
		p.tcpDialLimitDrops.Add(1)
	}
}

func (p *latencyProfiler) observeTunDropPerFlow() {
	if p == nil {
		return
	}
	p.tunDropsPerFlow.Add(1)
	p.recent.add(time.Now().Unix(), func(b *recentBucket) { b.tunDrops++ })
}

func (p *latencyProfiler) observeTunDropCapacity() {
	if p == nil {
		return
	}
	p.tunDropsCapacity.Add(1)
	p.recent.add(time.Now().Unix(), func(b *recentBucket) { b.tunDrops++ })
}

func (p *latencyProfiler) observeTunDropCoDel() {
	if p == nil {
		return
	}
	p.tunDropsCoDel.Add(1)
	p.recent.add(time.Now().Unix(), func(b *recentBucket) { b.tunDrops++ })
}

func (p *latencyProfiler) observeTunECNMark() {
	if p == nil {
		return
	}
	p.tunEcnMarks.Add(1)
	p.recent.add(time.Now().Unix(), func(b *recentBucket) { b.tunECNMarks++ })
}

func (p *latencyProfiler) observeTunReadBatch(n int) {
	if p != nil {
		p.tunReadBatch.record(n)
	}
}

func (p *latencyProfiler) recordWGUDPSend(batch int, d time.Duration) {
	if p == nil {
		return
	}
	p.wgSendBatch.record(batch)
	p.wgUDPSend.record(d)
	if d >= slowWGUDPSendThreshold {
		p.recordSlow("wg_udp_send", fmt.Sprintf("batch=%d", batch), d, "Wi-Fi UDP send stall")
	}
}

func (p *latencyProfiler) observeWGRecvBatch(n int) {
	if p != nil {
		p.wgRecvBatch.record(n)
	}
}

func (p *latencyProfiler) observeUDPNATSessions(active int) {
	if p == nil {
		return
	}
	v := int64(active)
	p.udpNATSessions.Store(v)
	for {
		mx := p.udpNATSessionsMax.Load()
		if v <= mx || p.udpNATSessionsMax.CompareAndSwap(mx, v) {
			break
		}
	}
}

func (p *latencyProfiler) observeUDPNATOpenError() {
	if p != nil {
		p.udpNATOpenErrors.Add(1)
	}
}

func (p *latencyProfiler) observeDoHHedge() {
	if p != nil {
		p.dohHedges.Add(1)
	}
}

func (p *latencyProfiler) observeDoHRetry() {
	if p != nil {
		p.dohRetries.Add(1)
	}
}

func (p *latencyProfiler) observeDoHCachedHit() {
	if p != nil {
		p.dohCachedIPHits.Add(1)
	}
}

func (p *latencyProfiler) observeDoHCachedFallback() {
	if p != nil {
		p.dohCachedIPFallbacks.Add(1)
	}
}

func (p *latencyProfiler) observeTunRx(packets, bytes int64) {
	if p == nil {
		return
	}
	if packets > 0 {
		p.tunRxPackets.Add(packets)
	}
	if bytes > 0 {
		p.tunRxBytes.Add(bytes)
	}
}

func (p *latencyProfiler) observeTunTx(packets, bytes int64) {
	if p == nil {
		return
	}
	if packets > 0 {
		p.tunTxPackets.Add(packets)
	}
	if bytes > 0 {
		p.tunTxBytes.Add(bytes)
	}
}

func (p *latencyProfiler) observeTunQueue(depth, capacity int) {
	if p == nil {
		return
	}
	d := int64(depth)
	p.tunQueueDepth.Store(d)
	p.tunQueueCap.Store(int64(capacity))
	for {
		mx := p.tunQueueMax.Load()
		if d <= mx || p.tunQueueMax.CompareAndSwap(mx, d) {
			break
		}
	}
	for {
		mx := p.intervalTunQueueMax.Load()
		if d <= mx || p.intervalTunQueueMax.CompareAndSwap(mx, d) {
			break
		}
	}
}

func (p *latencyProfiler) recordTunRead(d time.Duration) {
	if p == nil {
		return
	}
	p.tunRead.record(d)
}

func (p *latencyProfiler) observeUDPFlowDrop() {
	if p != nil {
		p.udpFlowDrops.Add(1)
	}
}

func (p *latencyProfiler) recordTunWrite(d time.Duration) {
	if p == nil {
		return
	}
	p.tunWrite.record(d)
}

// observeWireGuardRx tracks inter-arrival gaps between consecutive inbound WireGuard
// packets while traffic is active (ignoring idle gaps > 10s).
func (p *latencyProfiler) observeWireGuardRx() {
	if p == nil {
		return
	}
	now := time.Now().UnixNano()
	prev := p.lastWgRxNs.Swap(now)
	if prev == 0 || now <= prev {
		return
	}
	gap := time.Duration(now - prev)
	if gap > maxTrackedRxGap {
		return
	}
	p.wgRxGap.record(gap)
	if gap >= slowRxGapThreshold {
		p.recordSlow("wg_rx_gap", "", gap, "Wi-Fi/client packet gap")
	}
}

func readRuntimeStats() RuntimeStats {
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	var lastPauseNs, maxPauseNs uint64
	if m.NumGC > 0 {
		lastPauseNs = m.PauseNs[(m.NumGC+255)%256]
		limit := int(m.NumGC)
		if limit > len(m.PauseNs) {
			limit = len(m.PauseNs)
		}
		for i := 0; i < limit; i++ {
			if m.PauseNs[i] > maxPauseNs {
				maxPauseNs = m.PauseNs[i]
			}
		}
	}
	memLimit := debug.SetMemoryLimit(-1)
	if memLimit == math.MaxInt64 {
		memLimit = 0
	}
	return RuntimeStats{
		Goroutines:       runtime.NumGoroutine(),
		HeapAllocBytes:   m.HeapAlloc,
		HeapInuseBytes:   m.HeapInuse,
		HeapObjects:      m.HeapObjects,
		SysBytes:         m.Sys,
		MemoryLimitBytes: memLimit,
		NumGC:            m.NumGC,
		LastGCPauseMs:    roundMs(float64(lastPauseNs) / 1e6),
		MaxGCPauseMs:     roundMs(float64(maxPauseNs) / 1e6),
		GCPauseTotalMs:   roundMs(float64(m.PauseTotalNs) / 1e6),
	}
}

func (p *latencyProfiler) sampleTimeline(now time.Time, rt RuntimeStats, totalDrops int64) []TimelineSample {
	p.timelineMu.Lock()
	defer p.timelineMu.Unlock()

	if p.timelineBase.at.IsZero() {
		p.timelineBase.at = now
	}
	elapsed := now.Sub(p.timelineBase.at)
	if len(p.timeline) == 0 || elapsed >= timelineMinInterval {
		rxBytes := p.tunRxBytes.Load()
		txBytes := p.tunTxBytes.Load()
		rxPkts := p.tunRxPackets.Load()
		txPkts := p.tunTxPackets.Load()
		dials := p.totalDials.Load()
		slows := p.slowEventTotal.Load()
		depth := p.tunQueueDepth.Load()
		peak := p.intervalTunQueueMax.Swap(depth)
		if depth > peak {
			peak = depth
		}

		var rxBps, txBps, rxPps, txPps float64
		if sec := elapsed.Seconds(); sec > 0 {
			if d := rxBytes - p.timelineBase.rxBytes; d > 0 {
				rxBps = math.Round(float64(d)/sec*10) / 10
			}
			if d := txBytes - p.timelineBase.txBytes; d > 0 {
				txBps = math.Round(float64(d)/sec*10) / 10
			}
			if d := rxPkts - p.timelineBase.rxPackets; d > 0 {
				rxPps = math.Round(float64(d)/sec*10) / 10
			}
			if d := txPkts - p.timelineBase.txPackets; d > 0 {
				txPps = math.Round(float64(d)/sec*10) / 10
			}
		}
		dropsDelta := max(int64(0), totalDrops-p.timelineBase.drops)
		dialsDelta := max(int64(0), dials-p.timelineBase.dials)
		slowDelta := max(int64(0), slows-p.timelineBase.slows)

		sample := TimelineSample{
			UnixSec:        now.Unix(),
			RxBytesPerSec:  rxBps,
			TxBytesPerSec:  txBps,
			RxPktsPerSec:   rxPps,
			TxPktsPerSec:   txPps,
			TunQueueDepth:  depth,
			TunQueuePeak:   peak,
			DropsDelta:     dropsDelta,
			DialsDelta:     dialsDelta,
			SlowDelta:      slowDelta,
			ActiveDials:    p.activeDials.Load(),
			Goroutines:     rt.Goroutines,
			HeapAllocBytes: rt.HeapAllocBytes,
		}
		p.timeline = append(p.timeline, sample)
		if len(p.timeline) > maxTimelineSamples {
			p.timeline = p.timeline[len(p.timeline)-maxTimelineSamples:]
		}
		p.timelineBase = timelineBaseline{
			at:        now,
			rxBytes:   rxBytes,
			txBytes:   txBytes,
			rxPackets: rxPkts,
			txPackets: txPkts,
			drops:     totalDrops,
			dials:     dials,
			slows:     slows,
		}
	}
	out := make([]TimelineSample, len(p.timeline))
	copy(out, p.timeline)
	return out
}

func diagnoseProfiler(snap ProfilerSnapshot) []DiagnosticFinding {
	findings := make([]DiagnosticFinding, 0, 6)

	// 1. TUN queue drops / congestion (distinguish active last-60s vs historical)
	tunDrops := snap.TunQueueDropsPerFlow + snap.TunQueueDropsCapacity + snap.TunQueueDropsCoDel
	sojourn := snap.Stages["tun_queue_sojourn"]
	qCap := snap.TunQueueCapacity
	if qCap <= 0 {
		qCap = 1024
	}
	historicalOnly := snap.UptimeSeconds >= recentWindowSeconds
	if tunDrops > 0 || sojourn.P95Ms >= 10 {
		active := !historicalOnly || snap.Recent60s.TunDrops > 0 || snap.TunQueueDepth >= qCap/4
		sev := "warn"
		prefix := ""
		if active {
			if snap.TunQueueDropsCapacity > 0 || sojourn.P95Ms >= 25 {
				sev = "critical"
			}
			if historicalOnly {
				prefix = "[현재 진행] "
			}
		} else {
			prefix = "[과거 누적] "
		}
		findings = append(findings, DiagnosticFinding{
			Severity: sev,
			Category: "queue",
			Title:    prefix + "TUN 송신 큐 혼잡/드롭 감지",
			Detail:   fmt.Sprintf("드롭 %d건 (최근60초 %d · 흐름한도 %d · 용량 %d · CoDel %d · ECN %d), 큐 최대 %d/%d, 체류 p95 %.1f ms", tunDrops, snap.Recent60s.TunDrops, snap.TunQueueDropsPerFlow, snap.TunQueueDropsCapacity, snap.TunQueueDropsCoDel, snap.TunQueueECNMarks, snap.TunQueueMax, qCap, sojourn.P95Ms),
		})
	} else if snap.TunQueueMax >= int64(float64(qCap)*0.8) {
		findings = append(findings, DiagnosticFinding{
			Severity: "warn",
			Category: "queue",
			Title:    "TUN 큐 사용률 80% 초과",
			Detail:   fmt.Sprintf("최대 큐 깊이 %d/%d (체류 p95 %.1f ms)", snap.TunQueueMax, qCap, sojourn.P95Ms),
		})
	}

	// 2. Wi-Fi / WireGuard RX stalls
	wgGap := snap.Stages["wg_rx_gap"]
	if wgGap.Count > 0 && (wgGap.P95Ms >= 250 || wgGap.MaxMs >= 1000) {
		sev := "warn"
		if wgGap.P95Ms >= 500 || wgGap.MaxMs >= 2000 {
			sev = "critical"
		}
		findings = append(findings, DiagnosticFinding{
			Severity: sev,
			Category: "wifi",
			Title:    "Wi-Fi / WireGuard 수신 스톨 감지",
			Detail:   fmt.Sprintf("수신 패킷 간격 p95 %.1f ms · 최대 %.1f ms (Wi-Fi 절전·간섭 의심)", wgGap.P95Ms, wgGap.MaxMs),
		})
	}

	// 3. TCP/UDP dial failures, saturation, or high latency
	tcpDial := snap.Stages["tcp_dial"]
	tcpFails := snap.TCPDialOutcomes.Timeout + snap.TCPDialOutcomes.WaitingTimeout + snap.TCPDialOutcomes.Error
	if snap.TCPDialLimitDrops > 0 || tcpFails > 0 || (tcpDial.Count > 0 && tcpDial.P95Ms >= 300) {
		active := !historicalOnly || snap.Recent60s.TCPDialFails > 0 || snap.TCPDialLimitDrops > 0
		sev := "warn"
		prefix := ""
		if active {
			if snap.TCPDialLimitDrops > 0 || snap.TCPDialOutcomes.Timeout > 0 || snap.TCPDialOutcomes.WaitingTimeout > 0 || tcpDial.P95Ms >= 1000 {
				sev = "critical"
			}
			if historicalOnly {
				prefix = "[현재 진행] "
			}
		} else {
			prefix = "[과거 누적] "
		}
		topHint := ""
		if len(snap.TCPDialFailTargets) > 0 {
			topHint = fmt.Sprintf(" · 최다실패 %s (%d회)", snap.TCPDialFailTargets[0].Target, snap.TCPDialFailTargets[0].Count)
		}
		findings = append(findings, DiagnosticFinding{
			Severity: sev,
			Category: "cellular",
			Title:    prefix + "외부 TCP 연결(Dial) 지연 또는 실패",
			Detail:   fmt.Sprintf("p95 %.1f ms · 최대 %.1f ms · 최근60초 실패 %d · 누적 타임아웃 %d · 대기초과 %d · 오류 %d · 슬롯한도 드롭 %d%s", tcpDial.P95Ms, tcpDial.MaxMs, snap.Recent60s.TCPDialFails, snap.TCPDialOutcomes.Timeout, snap.TCPDialOutcomes.WaitingTimeout, snap.TCPDialOutcomes.Error, snap.TCPDialLimitDrops, topHint),
		})
	}

	// 4. UDP flow drops / open errors
	if snap.UDPFlowDrops > 0 || snap.UDPNAT.OpenErrors > 0 {
		findings = append(findings, DiagnosticFinding{
			Severity: "warn",
			Category: "dials",
			Title:    "UDP 흐름 한도 초과 또는 소켓 열기 오류",
			Detail:   fmt.Sprintf("흐름 한도 드롭 %d건 · UDP NAT 소켓 오류 %d건 (활성 세션 %d / 최대 %d)", snap.UDPFlowDrops, snap.UDPNAT.OpenErrors, snap.UDPNAT.ActiveSessions, snap.UDPNAT.SessionsMax),
		})
	}

	// 5. DNS upstream slowness / errors
	dnsUp := snap.Stages["dns_upstream"]
	if (dnsUp.Count > 0 && dnsUp.P95Ms >= 200) || snap.Recent60s.DNSUpstreamErrors > 0 {
		active := !historicalOnly || snap.Recent60s.DNSUpstreamErrors > 0
		sev := "warn"
		prefix := ""
		if active {
			if dnsUp.P95Ms >= 500 || snap.Recent60s.DNSUpstreamErrors > 0 {
				sev = "critical"
			}
			if historicalOnly {
				prefix = "[현재 진행] "
			}
		} else {
			prefix = "[과거 누적] "
		}
		findings = append(findings, DiagnosticFinding{
			Severity: sev,
			Category: "dns",
			Title:    prefix + "DNS 업스트림 응답 지연/오류",
			Detail:   fmt.Sprintf("업스트림 질의 %d건 · 최근60초 오류 %d건 · p50 %.1f ms · p95 %.1f ms · 최대 %.1f ms", dnsUp.Count, snap.Recent60s.DNSUpstreamErrors, dnsUp.P50Ms, dnsUp.P95Ms, dnsUp.MaxMs),
		})
	}

	// 6. Memory / GC pressure (critical for iOS 50 MiB / 32 MiB soft limit)
	if snap.Runtime.MemoryLimitBytes > 0 {
		ratio := float64(snap.Runtime.HeapInuseBytes) / float64(snap.Runtime.MemoryLimitBytes)
		if ratio >= 0.75 {
			sev := "warn"
			if ratio >= 0.90 {
				sev = "critical"
			}
			findings = append(findings, DiagnosticFinding{
				Severity: sev,
				Category: "memory",
				Title:    "Go 힙 메모리 한도 근접",
				Detail:   fmt.Sprintf("HeapInuse %.1f MiB / 한도 %.1f MiB (%.0f%%), 고루틴 %d개", float64(snap.Runtime.HeapInuseBytes)/(1024*1024), float64(snap.Runtime.MemoryLimitBytes)/(1024*1024), ratio*100, snap.Runtime.Goroutines),
			})
		}
	}
	if snap.Runtime.MaxGCPauseMs >= 20 {
		findings = append(findings, DiagnosticFinding{
			Severity: "warn",
			Category: "memory",
			Title:    "GC 일시정지 지연 감지",
			Detail:   fmt.Sprintf("최근 GC 최대 일시정지 %.1f ms (최근 %.1f ms, 누적 %d회)", snap.Runtime.MaxGCPauseMs, snap.Runtime.LastGCPauseMs, snap.Runtime.NumGC),
		})
	}

	if len(findings) == 0 {
		findings = append(findings, DiagnosticFinding{
			Severity: "ok",
			Category: "overall",
			Title:    "주요 병목 징후 없음",
			Detail:   "큐 드롭, Wi-Fi 스톨, Dial 실패 및 메모리 압박 징후가 감지되지 않았습니다.",
		})
	}
	return findings
}

func (p *latencyProfiler) snapshot() ProfilerSnapshot {
	if p == nil {
		return ProfilerSnapshot{
			Stages:     map[string]StageStats{},
			Timeline:   []TimelineSample{},
			Findings:   []DiagnosticFinding{},
			SlowEvents: []SlowEvent{},
		}
	}
	now := time.Now()
	p.eventMu.Lock()
	events := append([]SlowEvent(nil), p.slowEvents...)
	p.eventMu.Unlock()
	if events == nil {
		events = []SlowEvent{}
	}
	// Return newest slow events first for readability.
	for i, j := 0, len(events)-1; i < j; i, j = i+1, j-1 {
		events[i], events[j] = events[j], events[i]
	}
	uptime := now.Unix() - p.startedUnix.Load()
	if uptime < 0 {
		uptime = 0
	}
	rt := readRuntimeStats()

	rxPkts := p.tunRxPackets.Load()
	rxBytes := p.tunRxBytes.Load()
	txPkts := p.tunTxPackets.Load()
	txBytes := p.tunTxBytes.Load()
	tp := ThroughputStats{
		TunRxPackets: rxPkts,
		TunRxBytes:   rxBytes,
		TunTxPackets: txPkts,
		TunTxBytes:   txBytes,
	}
	if uptime > 0 {
		sec := float64(uptime)
		tp.TunRxBytesPerS = math.Round(float64(rxBytes)/sec*10) / 10
		tp.TunTxBytesPerS = math.Round(float64(txBytes)/sec*10) / 10
		tp.TunRxPktsPerS = math.Round(float64(rxPkts)/sec*10) / 10
		tp.TunTxPktsPerS = math.Round(float64(txPkts)/sec*10) / 10
	}

	dropsPerFlow := p.tunDropsPerFlow.Load()
	dropsCap := p.tunDropsCapacity.Load()
	dropsCoDel := p.tunDropsCoDel.Load()
	udpDrops := p.udpFlowDrops.Load()
	tcpDialDrops := p.tcpDialLimitDrops.Load()
	totalDrops := dropsPerFlow + dropsCap + dropsCoDel + udpDrops + tcpDialDrops
	timeline := p.sampleTimeline(now, rt, totalDrops)

	p.failMu.Lock()
	topDialFails := topTargetCounts(p.tcpDialFailTargets, topFailureReportLimit)
	topDNSErrs := topTargetCounts(p.dnsErrorReasons, topFailureReportLimit)
	p.failMu.Unlock()

	snap := ProfilerSnapshot{
		UptimeSeconds: uptime,
		Stages: map[string]StageStats{
			"tcp_dial":             p.tcpDial.snapshot(),
			"udp_dial":             p.udpDial.snapshot(),
			"tcp_ttfb":             p.tcpTTFB.snapshot(),
			"relay_upload_write":   p.relayUpload.snapshot(),
			"relay_download_write": p.relayDownload.snapshot(),
			"udp_nat_write":        p.udpNATWrite.snapshot(),
			"dns_upstream":         p.dnsUpstream.snapshot(),
			"dns_cache":            p.dnsCache.snapshot(),
			"tun_read_copy":        p.tunRead.snapshot(),
			"tun_write_inject":     p.tunWrite.snapshot(),
			"tun_queue_sojourn":    p.tunQueueSojourn.snapshot(),
			"wg_rx_gap":            p.wgRxGap.snapshot(),
			"wg_udp_send":          p.wgUDPSend.snapshot(),
		},
		TCPDialOutcomes:        p.tcpOutcomes.snapshot(),
		UDPDialOutcomes:        p.udpOutcomes.snapshot(),
		TCPDialLimitDrops:      tcpDialDrops,
		TCPDialFailTargets:     topDialFails,
		DNSErrorReasons:        topDNSErrs,
		TunQueueDepth:          p.tunQueueDepth.Load(),
		TunQueueMax:            p.tunQueueMax.Load(),
		TunQueueCapacity:       p.tunQueueCap.Load(),
		TunQueueDropsPerFlow:   dropsPerFlow,
		TunQueueDropsCapacity:  dropsCap,
		TunQueueDropsCoDel:     dropsCoDel,
		TunQueueECNMarks:       p.tunEcnMarks.Load(),
		RelayBackpressureCount: p.relayBackpressureCount.Load(),
		UDPFlowDrops:           udpDrops,
		UDPNAT: UDPNATStats{
			ActiveSessions: p.udpNATSessions.Load(),
			SessionsMax:    p.udpNATSessionsMax.Load(),
			OpenErrors:     p.udpNATOpenErrors.Load(),
		},
		DoH: DoHStats{
			Hedges:            p.dohHedges.Load(),
			Retries:           p.dohRetries.Load(),
			CachedIPHits:      p.dohCachedIPHits.Load(),
			CachedIPFallbacks: p.dohCachedIPFallbacks.Load(),
		},
		TunReadBatch:   p.tunReadBatch.snapshot(),
		WGSendBatch:    p.wgSendBatch.snapshot(),
		WGRecvBatch:    p.wgRecvBatch.snapshot(),
		Recent60s:      p.recent.snapshot(now.Unix()),
		ActiveDials:    p.activeDials.Load(),
		ActiveDialsMax: p.activeDialsMax.Load(),
		Runtime:        rt,
		Throughput:     tp,
		Timeline:       timeline,
		SlowEvents:     events,
	}
	snap.Findings = diagnoseProfiler(snap)
	return snap
}
