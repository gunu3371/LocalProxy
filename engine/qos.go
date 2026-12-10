package main

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	bulkThreshold  = 128 * 1024
	qosReadSize    = 16 * 1024
	qosBurst       = 2 * qosReadSize
	qosMinRate     = 1_500_000 / 8 // bytes per second
	qosRateStep    = 1_500_000 / 8
	qosRTTWindow   = 2 * time.Minute
	qosSampleIdle  = 10 * time.Second
	qosMaxPrefixes = 256
)

type qosRTTBaseline struct {
	minRTT, lastRTT      time.Duration
	minSince, lastSample time.Time
}

func (b qosRTTBaseline) expired(now time.Time) bool {
	return now.Sub(b.lastSample) >= qosSampleIdle || now.Sub(b.minSince) >= qosRTTWindow
}

type ingressQoS struct {
	activeBulk atomic.Int32

	mu                         sync.Mutex
	baselines                  map[netip.Prefix]qosRTTBaseline
	lastSample, lastAdjustment time.Time
	measuredSince              time.Time
	measuredBytes              int64
	rate                       float64 // bytes per second, zero when uncapped
	tokens                     float64
	refilled                   time.Time
	wake                       chan struct{}
}

func (q *ingressQoS) observeRTT(rtt time.Duration) {
	q.observe(time.Now(), rtt)
}

func (q *ingressQoS) observe(now time.Time, rtt time.Duration) {
	q.observePrefix(now, netip.Prefix{}, rtt)
}

func (q *ingressQoS) observePrefixRTT(ip netip.Addr, rtt time.Duration) {
	ip = ip.Unmap()
	bits := 48
	if ip.Is4() {
		bits = 24
	}
	prefix, _ := ip.Prefix(bits)
	q.observePrefix(time.Now(), prefix, rtt)
}

func (q *ingressQoS) observePrefix(now time.Time, prefix netip.Prefix, rtt time.Duration) {
	if rtt <= 0 {
		return
	}
	prefix = prefix.Masked()
	q.mu.Lock()
	defer q.mu.Unlock()
	if now.Before(q.lastSample) {
		return
	}
	if q.lastSample.IsZero() || now.Sub(q.lastSample) >= qosSampleIdle {
		q.clearRate()
	}
	q.lastSample = now
	entry, ok := q.baselines[prefix]
	if !ok || entry.expired(now) {
		if q.baselines == nil {
			q.baselines = make(map[netip.Prefix]qosRTTBaseline)
		}
		var oldestPrefix netip.Prefix
		var oldestSample time.Time
		var foundOldest bool
		for key, baseline := range q.baselines {
			if baseline.expired(now) {
				delete(q.baselines, key)
			} else if !foundOldest || baseline.lastSample.Before(oldestSample) {
				oldestPrefix, oldestSample = key, baseline.lastSample
				foundOldest = true
			}
		}
		if len(q.baselines) >= qosMaxPrefixes {
			delete(q.baselines, oldestPrefix)
		}
		q.baselines[prefix] = qosRTTBaseline{minRTT: rtt, lastRTT: rtt, minSince: now, lastSample: now}
		// A fresh baseline has no RTT history to inform a rate adjustment.
		return
	}
	if rtt < entry.minRTT {
		entry.minRTT, entry.minSince = rtt, now
	}
	entry.lastRTT += (rtt - entry.lastRTT) / 2
	entry.lastSample = now
	q.baselines[prefix] = entry
	if q.activeBulk.Load() == 0 {
		return
	}
	interval := max(100*time.Millisecond, entry.lastRTT)
	elapsed := now.Sub(q.measuredSince)
	if elapsed < interval || now.Sub(q.lastAdjustment) < interval {
		return
	}
	throughput := float64(q.measuredBytes) / elapsed.Seconds()
	q.measuredSince, q.measuredBytes = now, 0
	q.lastAdjustment = now
	q.refill(now)
	switch excess := entry.lastRTT - entry.minRTT; {
	case excess > 35*time.Millisecond:
		rate := q.rate
		if rate == 0 {
			if throughput == 0 {
				return
			}
			rate = throughput
		}
		factor := 0.75
		if excess > 150*time.Millisecond {
			factor = 0.5
		}
		q.rate = max(qosMinRate, rate*factor)
	case excess < 20*time.Millisecond && q.rate > 0:
		if throughput+qosRateStep < q.rate {
			// Healthy RTT with unused capacity makes the cap unnecessary.
			q.clearRate()
		} else {
			q.rate += qosRateStep
		}
	}
}

func (q *ingressQoS) startBulk() {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.activeBulk.Add(1) == 1 {
		q.measuredSince, q.measuredBytes = time.Now(), 0
	}
}

func (q *ingressQoS) stopBulk() {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.activeBulk.Add(-1) == 0 {
		q.clearRate()
	}
}

// Caller holds mu.
func (q *ingressQoS) clearRate() {
	if q.rate == 0 {
		return
	}
	q.rate = 0
	if q.wake != nil {
		close(q.wake)
	}
	q.wake = make(chan struct{})
}

// Caller holds mu.
func (q *ingressQoS) refill(now time.Time) {
	if q.rate == 0 {
		q.tokens = qosBurst
	} else {
		q.tokens = min(qosBurst, q.tokens+max(0, now.Sub(q.refilled).Seconds())*q.rate)
	}
	if now.After(q.refilled) {
		q.refilled = now
	}
}

func (q *ingressQoS) recordRead(n, charged int) {
	q.mu.Lock()
	q.measuredBytes += int64(n)
	if charged > n {
		q.tokens = min(qosBurst, q.tokens+float64(charged-n))
	}
	q.mu.Unlock()
}

func (s *service) shouldPaceDownload(remoteAddr net.Addr) bool {
	if s.qos == nil || remoteAddr == nil {
		return false
	}
	if addr, ok := remoteAddr.(*net.TCPAddr); ok {
		return addr != nil && addr.Port != 53
	}
	if !strings.HasPrefix(remoteAddr.Network(), "tcp") {
		return false
	}
	_, port, err := net.SplitHostPort(remoteAddr.String())
	return err == nil && port != "" && port != "53"
}

type bulkReader struct {
	service        *service
	client, remote net.Conn
	stopped        <-chan struct{}
	total          int64
	ctx            context.Context
	cancel         context.CancelFunc
	timer          *time.Timer
}

func (r *bulkReader) Read(p []byte) (int, error) {
	if r.ctx == nil {
		n, err := r.remote.Read(p)
		r.total += int64(n)
		if err == nil && r.total > bulkThreshold {
			r.begin()
		}
		return n, err
	}
	size, charged, err := r.acquire(len(p))
	if err != nil {
		return 0, err
	}
	n, err := r.remote.Read(p[:size])
	r.service.qos.recordRead(n, charged)
	return n, err
}

// Reserve a short read against the shared bucket and return the charged bytes.
func (r *bulkReader) acquire(size int) (int, int, error) {
	q := r.service.qos
	for {
		select {
		case <-r.ctx.Done():
			return 0, 0, r.ctx.Err()
		case <-r.stopped:
			return 0, 0, net.ErrClosed
		default:
		}
		q.mu.Lock()
		now := time.Now()
		untilIdle := q.lastSample.Add(qosSampleIdle).Sub(now)
		if untilIdle <= 0 {
			q.clearRate()
		}
		if q.rate == 0 {
			q.mu.Unlock()
			return size, 0, nil
		}
		q.refill(now)
		chunk := min(size, qosReadSize)
		missing := float64(chunk) - q.tokens
		if missing <= 0 {
			q.tokens -= float64(chunk)
			q.mu.Unlock()
			return chunk, chunk, nil
		}
		// Recheck at idle expiry even if there are no new samples or other readers.
		wait := time.Duration(min(missing/q.rate, untilIdle.Seconds()) * float64(time.Second))
		if q.wake == nil {
			q.wake = make(chan struct{})
		}
		wake := q.wake
		q.mu.Unlock()
		if r.timer == nil {
			r.timer = time.NewTimer(wait)
		} else {
			r.timer.Reset(wait)
		}
		select {
		case <-r.ctx.Done():
			r.timer.Stop()
			return 0, 0, r.ctx.Err()
		case <-r.stopped:
			r.timer.Stop()
			return 0, 0, net.ErrClosed
		case <-wake:
			r.timer.Stop()
		case <-r.timer.C:
		}
	}
}

func (r *bulkReader) begin() {
	s := r.service
	s.mu.Lock()
	defer s.mu.Unlock()
	r.ctx, r.cancel = context.WithCancel(s.context())
	if !s.connections[r.client] || s.closed {
		r.cancel()
	}
	if s.bulkCancels == nil {
		s.bulkCancels = make(map[net.Conn]context.CancelFunc)
	}
	s.bulkCancels[r.client] = r.cancel
	s.qos.startBulk()
}

func (r *bulkReader) close() {
	if r.timer != nil {
		r.timer.Stop()
	}
	if r.cancel == nil {
		return
	}
	r.cancel()
	s := r.service
	s.mu.Lock()
	delete(s.bulkCancels, r.client)
	s.mu.Unlock()
	s.qos.stopBulk()
}
