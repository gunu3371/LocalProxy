package main

import (
	"context"
	"errors"
	"math"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// Upper bounds in microseconds for logarithmic latency histograms.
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
	100_000,    // <= 100 ms
	250_000,    // <= 250 ms
	500_000,    // <= 500 ms
	1_000_000,  // <= 1 s
	3_000_000,  // <= 3 s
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

type ProfilerSnapshot struct {
	UptimeSeconds    int64                 `json:"uptimeSeconds"`
	Stages           map[string]StageStats `json:"stages"`
	TCPDialOutcomes  DialOutcomeCounts     `json:"tcpDialOutcomes"`
	UDPDialOutcomes  DialOutcomeCounts     `json:"udpDialOutcomes"`
	TunQueueDepth    int64                 `json:"tunQueueDepth"`
	TunQueueMax      int64                 `json:"tunQueueMax"`
	TunQueueCapacity int64                 `json:"tunQueueCapacity"`
	ActiveDials      int64                 `json:"activeDials"`
	ActiveDialsMax   int64                 `json:"activeDialsMax"`
	SlowEvents       []SlowEvent           `json:"slowEvents"`
}

const (
	maxSlowEvents       = 50
	slowDialThreshold   = 300 * time.Millisecond
	slowTTFBThreshold   = 500 * time.Millisecond
	slowRelayThreshold  = 200 * time.Millisecond
	slowRxGapThreshold  = 250 * time.Millisecond
	maxTrackedRxGap     = 10 * time.Second
)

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

type latencyProfiler struct {
	startedUnix atomic.Int64

	tcpDial       latencyHist
	udpDial       latencyHist
	tcpTTFB       latencyHist
	relayUpload   latencyHist
	relayDownload latencyHist
	tunRead       latencyHist
	tunWrite      latencyHist
	wgRxGap       latencyHist

	tcpOutcomes dialCounters
	udpOutcomes dialCounters

	tunQueueDepth atomic.Int64
	tunQueueMax   atomic.Int64
	tunQueueCap   atomic.Int64

	activeDials    atomic.Int64
	activeDialsMax atomic.Int64

	lastWgRxNs atomic.Int64

	eventMu    sync.Mutex
	slowEvents []SlowEvent
}

func newLatencyProfiler() *latencyProfiler {
	p := &latencyProfiler{}
	p.startedUnix.Store(time.Now().Unix())
	return p
}

func (p *latencyProfiler) reset() {
	if p == nil {
		return
	}
	p.startedUnix.Store(time.Now().Unix())
	p.tcpDial.reset()
	p.udpDial.reset()
	p.tcpTTFB.reset()
	p.relayUpload.reset()
	p.relayDownload.reset()
	p.tunRead.reset()
	p.tunWrite.reset()
	p.wgRxGap.reset()
	p.tcpOutcomes.reset()
	p.udpOutcomes.reset()
	p.tunQueueMax.Store(p.tunQueueDepth.Load())
	p.activeDialsMax.Store(p.activeDials.Load())
	p.lastWgRxNs.Store(0)
	p.eventMu.Lock()
	p.slowEvents = nil
	p.eventMu.Unlock()
}

func (p *latencyProfiler) recordSlow(stage, target string, d time.Duration, detail string) {
	if p == nil {
		return
	}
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
	if err == nil {
		counters.ok.Add(1)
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
	p.recordSlow(stage, address, d, err.Error())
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

func (p *latencyProfiler) recordRelayWrite(upload bool, target string, d time.Duration) {
	if p == nil {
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
	if d >= slowRelayThreshold {
		p.recordSlow("relay_download_write", target, d, "client/Wi-Fi write stall")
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
}

func (p *latencyProfiler) recordTunRead(d time.Duration) {
	if p == nil {
		return
	}
	p.tunRead.record(d)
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

func (p *latencyProfiler) snapshot() ProfilerSnapshot {
	if p == nil {
		return ProfilerSnapshot{
			Stages:     map[string]StageStats{},
			SlowEvents: []SlowEvent{},
		}
	}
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
	uptime := time.Now().Unix() - p.startedUnix.Load()
	if uptime < 0 {
		uptime = 0
	}
	return ProfilerSnapshot{
		UptimeSeconds: uptime,
		Stages: map[string]StageStats{
			"tcp_dial":             p.tcpDial.snapshot(),
			"udp_dial":             p.udpDial.snapshot(),
			"tcp_ttfb":             p.tcpTTFB.snapshot(),
			"relay_upload_write":   p.relayUpload.snapshot(),
			"relay_download_write": p.relayDownload.snapshot(),
			"tun_read_copy":        p.tunRead.snapshot(),
			"tun_write_inject":     p.tunWrite.snapshot(),
			"wg_rx_gap":            p.wgRxGap.snapshot(),
		},
		TCPDialOutcomes:  p.tcpOutcomes.snapshot(),
		UDPDialOutcomes:  p.udpOutcomes.snapshot(),
		TunQueueDepth:    p.tunQueueDepth.Load(),
		TunQueueMax:      p.tunQueueMax.Load(),
		TunQueueCapacity: p.tunQueueCap.Load(),
		ActiveDials:      p.activeDials.Load(),
		ActiveDialsMax:   p.activeDialsMax.Load(),
		SlowEvents:       events,
	}
}
