package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"
)

type qosSource struct {
	net.Conn
	io.Reader
}

func (s qosSource) Read(p []byte) (int, error) { return s.Reader.Read(p) }

func TestQoSSmallFlowsStayUnpaced(t *testing.T) {
	q := &ingressQoS{rate: qosMinRate, lastSample: time.Now()}
	for _, size := range []int{4096, bulkThreshold, bulkThreshold + 1} {
		s := &service{qos: q, connections: make(map[net.Conn]bool)}
		client, peer := net.Pipe()
		s.connections[client] = true
		r := &bulkReader{service: s, client: client, remote: qosSource{Reader: bytes.NewReader(make([]byte, size))}}
		buf := make([]byte, size)
		n, err := r.Read(buf)
		wantBulk := int32(0)
		if size > bulkThreshold {
			wantBulk = 1
		}
		if err != nil || n != size || q.activeBulk.Load() != wantBulk {
			t.Fatalf("size %d: read %d, bulk %d, error %v", size, n, q.activeBulk.Load(), err)
		}
		r.close()
		client.Close()
		peer.Close()
	}
}

func TestQoSAIMD(t *testing.T) {
	q := &ingressQoS{}
	q.startBulk()
	now := q.measuredSince
	q.observe(now, 40*time.Millisecond)
	q.recordRead(2_000_000, 0)
	now = now.Add(time.Second)
	q.observe(now, 140*time.Millisecond)
	if q.rate != 1_500_000 {
		t.Fatalf("initial cap = %v bytes/s", q.rate)
	}
	now = now.Add(time.Second)
	q.observe(now, 140*time.Millisecond)
	if want := 1_125_000.0; q.rate != want {
		t.Fatalf("congestion cap = %v, want %v", q.rate, want)
	}
	for i := 0; i < 3; i++ {
		q.recordRead(int(q.rate), 0)
		now = now.Add(time.Second)
		q.observe(now, 40*time.Millisecond)
	}
	if want := 1_125_000.0*0.75 + 2*qosRateStep; q.rate != want {
		t.Fatalf("recovery cap = %v, want %v", q.rate, want)
	}
	now = now.Add(time.Second)
	q.observe(now, 40*time.Millisecond)
	if q.rate != 0 {
		t.Fatalf("healthy underutilized link retained cap: %v", q.rate)
	}
}

func TestQoSPrefixRTTIsolationAndRecovery(t *testing.T) {
	q := &ingressQoS{}
	q.startBulk()
	now := q.measuredSince
	fast := netip.MustParsePrefix("1.1.1.0/24")
	far := netip.MustParsePrefix("8.8.8.0/24")
	congested := netip.MustParsePrefix("2606:4700::/48")
	q.observePrefix(now, fast, 20*time.Millisecond)
	q.observePrefix(now, congested, 40*time.Millisecond)
	q.recordRead(2_000_000, 0)
	now = now.Add(time.Second)
	q.observePrefix(now, far, 180*time.Millisecond)
	if q.rate != 0 || q.measuredBytes != 2_000_000 || !q.lastAdjustment.IsZero() {
		t.Fatalf("first far-prefix sample adjusted pacing: cap %v, bytes %d, last adjustment %v",
			q.rate, q.measuredBytes, q.lastAdjustment)
	}
	q.observePrefix(now, congested, 140*time.Millisecond)
	if q.rate != 1_500_000 {
		t.Fatalf("same-prefix congestion cap = %v, want 1500000", q.rate)
	}
	q.observePrefix(now.Add(time.Second), netip.MustParsePrefix("9.9.9.0/24"), 180*time.Millisecond)
	if q.rate != 1_500_000 {
		t.Fatalf("first sample for a new prefix changed the cap to %v", q.rate)
	}
	q.observePrefix(now.Add(time.Second), congested, 40*time.Millisecond)
	q.observePrefix(now.Add(2*time.Second), congested, 40*time.Millisecond)
	if q.rate != 0 {
		t.Fatalf("recovered prefix retained cap: %v", q.rate)
	}
}

func TestQoSPrefixBaselineEviction(t *testing.T) {
	q := &ingressQoS{}
	now := time.Now()
	prefix := func(i int) netip.Prefix {
		return netip.PrefixFrom(netip.AddrFrom4([4]byte{11, byte(i >> 8), byte(i), 0}), 24)
	}
	for i := 0; i < qosMaxPrefixes; i++ {
		q.observePrefix(now.Add(time.Duration(i)*time.Millisecond), prefix(i), 40*time.Millisecond)
	}
	now = now.Add(time.Second)
	q.observePrefix(now, prefix(0), 40*time.Millisecond)
	q.observePrefix(now, prefix(qosMaxPrefixes), 40*time.Millisecond)
	if got := len(q.baselines); got != qosMaxPrefixes {
		t.Fatalf("prefix table size = %d, want %d", got, qosMaxPrefixes)
	}
	if _, ok := q.baselines[prefix(1)]; ok {
		t.Error("stalest prefix was retained")
	}
	for _, key := range []netip.Prefix{prefix(0), prefix(qosMaxPrefixes)} {
		if _, ok := q.baselines[key]; !ok {
			t.Errorf("recently sampled prefix %s is missing", key)
		}
	}
}

func TestQoSPrefixBaselineExpiry(t *testing.T) {
	for _, tt := range []struct {
		name         string
		keepSampling bool
		expiry       time.Duration
	}{
		{name: "idle", expiry: qosSampleIdle},
		{name: "old minimum", keepSampling: true, expiry: qosRTTWindow},
	} {
		t.Run(tt.name, func(t *testing.T) {
			q := &ingressQoS{}
			q.startBulk()
			now := q.measuredSince
			prefix := netip.MustParsePrefix("1.1.1.0/24")
			other := netip.MustParsePrefix("8.8.8.0/24")
			q.observePrefix(now, prefix, 20*time.Millisecond)
			for elapsed := time.Second; elapsed < tt.expiry; elapsed += time.Second {
				q.observePrefix(now.Add(elapsed), other, 40*time.Millisecond)
				if tt.keepSampling {
					q.observePrefix(now.Add(elapsed), prefix, 20*time.Millisecond)
				}
			}
			q.recordRead(2_000_000, 0)
			now = now.Add(tt.expiry)
			q.observePrefix(now, prefix, 180*time.Millisecond)
			entry := q.baselines[prefix]
			if entry.minRTT != 180*time.Millisecond || entry.lastRTT != entry.minRTT ||
				entry.minSince != now || q.rate != 0 {
				t.Fatalf("expired baseline was reused: %+v, cap %v", entry, q.rate)
			}
		})
	}
}

type qosWaitContext struct {
	context.Context
	waiting chan<- struct{}
	calls   int
}

func (c *qosWaitContext) Done() <-chan struct{} {
	c.calls++
	if c.calls == 2 {
		c.waiting <- struct{}{}
	}
	return c.Context.Done()
}

func TestQoSPacingWakesWhenCapClears(t *testing.T) {
	for _, tt := range []struct {
		name  string
		clear func(*ingressQoS, time.Time)
	}{
		{name: "last bulk transfer stops", clear: func(q *ingressQoS, _ time.Time) { q.stopBulk() }},
		{name: "healthy RTT", clear: func(q *ingressQoS, now time.Time) {
			q.mu.Lock()
			q.rate = qosRateStep + 1
			q.mu.Unlock()
			q.observe(now.Add(time.Second), 40*time.Millisecond)
		}},
		{name: "idle samples", clear: func(q *ingressQoS, now time.Time) {
			q.observe(now.Add(qosSampleIdle), 40*time.Millisecond)
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			q := &ingressQoS{}
			q.startBulk()
			now := q.measuredSince
			q.observe(now, 40*time.Millisecond)
			// Keep the token wait much longer than the assertion timeout.
			q.rate, q.refilled = 1, now
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			const readers = 2
			waiting := make(chan struct{}, readers)
			type read struct {
				size, charged int
				err           error
			}
			done := make(chan read, readers)
			for i := 0; i < readers; i++ {
				go func() {
					r := bulkReader{service: &service{qos: q}, ctx: &qosWaitContext{Context: ctx, waiting: waiting}}
					size, charged, err := r.acquire(bulkThreshold)
					r.close()
					done <- read{size, charged, err}
				}()
			}
			deadline := time.After(time.Second)
			for i := 0; i < readers; i++ {
				select {
				case <-waiting:
				case <-deadline:
					t.Fatal("readers did not reach the pacing wait")
				}
			}
			tt.clear(q, now)
			for i := 0; i < readers; i++ {
				select {
				case result := <-done:
					if result.err != nil || result.size != bulkThreshold || result.charged != 0 {
						t.Errorf("reader did not resume uncapped: %+v", result)
					}
				case <-deadline:
					t.Fatal("clearing the cap did not wake all readers")
				}
			}
		})
	}
}

func TestQoSPacingWakesAtIdleExpiry(t *testing.T) {
	now := time.Now()
	q := &ingressQoS{
		rate:       1,
		lastSample: now.Add(-qosSampleIdle + 50*time.Millisecond),
		refilled:   now,
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	r := bulkReader{service: &service{qos: q}, ctx: ctx}
	defer r.close()
	size, charged, err := r.acquire(bulkThreshold)
	if err != nil || size != bulkThreshold || charged != 0 || q.rate != 0 {
		t.Fatalf("idle samples retained pacing: size %d, charged %d, cap %v, error %v", size, charged, q.rate, err)
	}
}

func TestQoSBulkReaderCloseStopsTimer(t *testing.T) {
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()
	r := bulkReader{timer: timer}
	r.close()
	if timer.Stop() {
		t.Error("closing the reader left its pacing timer running")
	}
}

type qosTestAddr struct {
	network, address string
}

func (a qosTestAddr) Network() string { return a.network }
func (a qosTestAddr) String() string  { return a.address }

func TestQoSShouldPaceDownload(t *testing.T) {
	s := &service{qos: &ingressQoS{}}
	for _, tt := range []struct {
		name string
		addr net.Addr
		want bool
	}{
		{"TCP", &net.TCPAddr{Port: 443}, true},
		{"TCP DNS", &net.TCPAddr{Port: 53}, false},
		{"UDP", &net.UDPAddr{Port: 443}, false},
		{"fallback TCP", qosTestAddr{"tcp4", "example.com:443"}, true},
		{"fallback TCP DNS", qosTestAddr{"tcp6", "[::1]:53"}, false},
		{"fallback UDP", qosTestAddr{"udp", "example.com:443"}, false},
		{"fallback missing port", qosTestAddr{"tcp", "example.com"}, false},
		{"nil address", nil, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := s.shouldPaceDownload(tt.addr); got != tt.want {
				t.Errorf("shouldPaceDownload(%v) = %t, want %t", tt.addr, got, tt.want)
			}
		})
	}
	if (&service{}).shouldPaceDownload(&net.TCPAddr{Port: 443}) {
		t.Error("paced a download with QoS disabled")
	}
}

func TestQoSPacingCancellation(t *testing.T) {
	for _, closeRelay := range []bool{false, true} {
		now := time.Now()
		// This deliberately slow cap gives the next wait many seconds.
		q := &ingressQoS{rate: 1, lastSample: now, refilled: now}
		ctx, cancel := context.WithCancel(context.Background())
		stopped := make(chan struct{})
		done := make(chan error, 1)
		go func() {
			r := bulkReader{service: &service{qos: q}, ctx: ctx, stopped: stopped}
			_, _, err := r.acquire(qosReadSize)
			done <- err
		}()
		select {
		case err := <-done:
			cancel()
			t.Fatalf("pacing returned before cancellation: %v", err)
		case <-time.After(10 * time.Millisecond):
		}
		want := error(context.Canceled)
		if closeRelay {
			close(stopped)
			want = net.ErrClosed
		} else {
			cancel()
		}
		select {
		case err := <-done:
			if !errors.Is(err, want) {
				t.Errorf("pacing returned %v, want %v", err, want)
			}
		case <-time.After(250 * time.Millisecond):
			t.Error("canceling the relay did not unblock pacing")
		}
		cancel()
	}
}

func TestQoSBucketSharedAcrossReaders(t *testing.T) {
	now := time.Now()
	q := &ingressQoS{rate: 1, tokens: qosReadSize, lastSample: now, refilled: now}
	first := bulkReader{service: &service{qos: q}, ctx: context.Background()}
	second := bulkReader{service: first.service, ctx: context.Background()}
	size, charged, err := first.acquire(bulkThreshold)
	if err != nil || size != qosReadSize || charged != qosReadSize {
		t.Fatalf("first reader got %d bytes, charged %d: %v", size, charged, err)
	}
	q.recordRead(0, charged)
	size, charged, err = second.acquire(bulkThreshold)
	if err != nil || size != qosReadSize || charged != qosReadSize {
		t.Fatalf("second reader did not receive the refunded tokens: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	first.ctx = ctx
	if _, _, err := first.acquire(bulkThreshold); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("next reader bypassed the shared cap: %v", err)
	}
}
