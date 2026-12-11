package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
)

func TestGatewayTCPMaxRetransmissionTimeout(t *testing.T) {
	g := hotpathGateway(t, 1280)
	var maxRTO tcpip.TCPMaxRTOOption
	if err := g.stack.TransportProtocolOption(tcp.ProtocolNumber, &maxRTO); err != nil {
		t.Fatal(err)
	}
	if got := time.Duration(maxRTO); got != 30*time.Second {
		t.Fatalf("TCP maximum retransmission timeout = %s, want 30s", got)
	}
}

func hotpathGateway(t testing.TB, mtu int) *gateway {
	t.Helper()
	g, err := newGateway(&service{}, mtu, DNSConfig{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { g.Close() })
	return g
}

// Merge preserves separate backing views, unlike Append, which may coalesce.
func hotpathPacket(reserved, pushed int, chunks ...[]byte) *stack.PacketBuffer {
	var payload buffer.Buffer
	for _, chunk := range chunks {
		part := buffer.MakeWithData(chunk)
		payload.Merge(&part)
	}
	p := stack.NewPacketBuffer(stack.PacketBufferOptions{ReserveHeaderBytes: reserved, Payload: payload})
	if pushed != 0 {
		copy(p.NetworkHeader().Push(pushed), bytes.Repeat([]byte{0x45}, pushed))
	}
	return p
}

func hotpathEnqueue(t testing.TB, g *gateway, p *stack.PacketBuffer) {
	t.Helper()
	var packets stack.PacketBufferList
	packets.PushBack(p)
	if n, err := g.ep.WritePackets(packets); n != 1 || err != nil {
		t.Fatalf("enqueue = %d, %v", n, err)
	}
}

// Done is evaluated by ReadContext's select, so this lets the test wait until
// every reader has entered the blocking endpoint read without using sleeps.
type hotpathReadContext struct {
	context.Context
	entered chan struct{}
}

func (c hotpathReadContext) Done() <-chan struct{} {
	c.entered <- struct{}{}
	return c.Context.Done()
}

func TestGatewayCloseUnblocksReads(t *testing.T) {
	g := hotpathGateway(t, 1280)
	const readers = 8
	entered := make(chan struct{}, readers)
	g.ctx = hotpathReadContext{Context: g.ctx, entered: entered}
	results := make(chan error, readers)
	for i := 0; i < readers; i++ {
		go func() {
			n, err := g.Read([][]byte{make([]byte, 1280)}, make([]int, 1), 0)
			if n != 0 || !errors.Is(err, os.ErrClosed) {
				results <- fmt.Errorf("Read = %d, %v", n, err)
				return
			}
			results <- nil
		}()
	}
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	for i := 0; i < readers; i++ {
		select {
		case <-entered:
		case <-timer.C:
			t.Fatal("readers did not enter endpoint read")
		}
	}
	// Concurrent Close calls must also be safe and idempotent.
	var closers sync.WaitGroup
	for i := 0; i < 4; i++ {
		closers.Add(1)
		go func() { defer closers.Done(); g.Close() }()
	}
	for i := 0; i < readers; i++ {
		select {
		case err := <-results:
			if err != nil {
				t.Error(err)
			}
		case <-timer.C:
			t.Fatal("Close did not unblock Read")
		}
	}
	closers.Wait()
	if n, err := g.Read([][]byte{make([]byte, 1280)}, make([]int, 1), 0); n != 0 || !errors.Is(err, os.ErrClosed) {
		t.Fatalf("Read after Close = %d, %v", n, err)
	}
	if n, err := g.Write([][]byte{{0x45}}, 0); n != 0 || !errors.Is(err, os.ErrClosed) {
		t.Fatalf("Write after Close = %d, %v", n, err)
	}
	for range g.Events() {
	}
}

func TestGatewayReadViews(t *testing.T) {
	for _, h := range []struct{ reserved, pushed int }{{0, 0}, {64, 28}, {64, 64}, {64, 0}} {
		for _, short := range []bool{false, true} {
			t.Run(fmt.Sprintf("reserve%d/push%d/short%v", h.reserved, h.pushed, short), func(t *testing.T) {
				g := hotpathGateway(t, 1420)
				chunks := [][]byte{bytes.Repeat([]byte{1}, 19), bytes.Repeat([]byte{2}, 600), bytes.Repeat([]byte{3}, 600)}
				p := hotpathPacket(h.reserved, h.pushed, chunks...)
				defer p.DecRef()
				views, skip := p.AsViewList()
				if views.Len() < 3 || skip != h.reserved-h.pushed {
					t.Fatalf("fixture views=%d skip=%d", views.Len(), skip)
				}
				want := append(bytes.Repeat([]byte{0x45}, h.pushed), bytes.Join(chunks, nil)...)
				hotpathEnqueue(t, g, p)
				const offset = 16
				capacity := len(want)
				if short {
					capacity--
				}
				dst := bytes.Repeat([]byte{0xa5}, offset+capacity)
				before := bytes.Clone(dst)
				sizes := []int{-1, -2}
				extra := []byte{0xee}
				n, err := g.Read([][]byte{dst, extra}, sizes, offset)
				if short {
					if n != 0 || !errors.Is(err, io.ErrShortBuffer) || sizes[0] != 0 || !bytes.Equal(dst, before) {
						t.Fatalf("short Read = %d, %v, size=%d, modified=%v", n, err, sizes[0], !bytes.Equal(dst, before))
					}
				} else if n != 1 || err != nil || sizes[0] != len(want) || !bytes.Equal(dst[offset:], want) || !bytes.Equal(dst[:offset], before[:offset]) {
					t.Fatalf("Read = %d, %v, size=%d; packet or prefix mismatch", n, err, sizes[0])
				}
				if sizes[1] != -2 || extra[0] != 0xee || g.ep.NumQueued() != 0 {
					t.Fatal("Read modified another batch slot or failed to consume packet")
				}
				// The queued clone shares backing storage with p. Read must neither
				// mutate nor release those borrowed views, even on short buffers.
				v := p.ToView()
				defer v.Release()
				if !bytes.Equal(v.AsSlice(), want) {
					t.Fatal("Read damaged caller-owned packet backing storage")
				}
			})
		}
	}
}

func TestGatewayCloseQueuedPackets(t *testing.T) {
	g := hotpathGateway(t, 1280)
	chunks := [][]byte{bytes.Repeat([]byte{1}, 400), bytes.Repeat([]byte{2}, 400)}
	p := hotpathPacket(64, 28, chunks...)
	defer p.DecRef()
	want := append(bytes.Repeat([]byte{0x45}, 28), bytes.Join(chunks, nil)...)
	for i := 0; i < 64; i++ {
		hotpathEnqueue(t, g, p)
	}
	const readers = 4
	started := make(chan struct{}, readers)
	results := make(chan error, readers)
	for i := 0; i < readers; i++ {
		go func() {
			dst := make([]byte, 1280)
			sizes := make([]int, 1)
			started <- struct{}{}
			for {
				n, err := g.Read([][]byte{dst}, sizes, 0)
				if errors.Is(err, os.ErrClosed) {
					results <- nil
					return
				}
				if err != nil || n != 1 || !bytes.Equal(dst[:sizes[0]], want) {
					results <- fmt.Errorf("Read racing Close = %d, %v, size=%d", n, err, sizes[0])
					return
				}
			}
		}()
	}
	for i := 0; i < readers; i++ {
		<-started
	}
	g.Close()
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	for i := 0; i < readers; i++ {
		select {
		case err := <-results:
			if err != nil {
				t.Error(err)
			}
		case <-timer.C:
			t.Fatal("queued reads did not stop")
		}
	}
	if g.ep.NumQueued() != 0 {
		t.Fatal("Close did not drain queued packet references")
	}
	v := p.ToView()
	defer v.Release()
	if !bytes.Equal(v.AsSlice(), want) {
		t.Fatal("Read/Close damaged caller-owned packet backing storage")
	}
}

func TestGatewayInvalidReadBuffers(t *testing.T) {
	for _, tc := range []struct {
		name   string
		bufs   [][]byte
		sizes  []int
		offset int
	}{
		{"no buffers", nil, []int{0}, 0},
		{"no sizes", [][]byte{{1}}, nil, 0},
		{"negative offset", [][]byte{{1}}, []int{0}, -1},
		{"offset past end", [][]byte{{1}}, []int{0}, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := hotpathGateway(t, 1280)
			p := hotpathPacket(0, 0, []byte{0x45})
			defer p.DecRef()
			hotpathEnqueue(t, g, p)
			if n, err := g.Read(tc.bufs, tc.sizes, tc.offset); n != 0 || !errors.Is(err, os.ErrInvalid) {
				t.Fatalf("Read = %d, %v", n, err)
			}
			if g.ep.NumQueued() != 1 {
				t.Fatal("invalid Read consumed a packet")
			}
		})
	}
}

func TestGatewayReadEmptyDestination(t *testing.T) {
	for _, emptyPacket := range []bool{false, true} {
		g := hotpathGateway(t, 1280)
		data := []byte{0x45}
		if emptyPacket {
			data = nil
		}
		p := hotpathPacket(64, 0, data)
		hotpathEnqueue(t, g, p)
		p.DecRef()
		sizes := []int{-1}
		n, err := g.Read([][]byte{{0xaa}}, sizes, 1)
		if emptyPacket {
			if n != 1 || err != nil || sizes[0] != 0 {
				t.Fatalf("empty packet Read = %d, %v, %v", n, err, sizes)
			}
		} else if n != 0 || !errors.Is(err, io.ErrShortBuffer) || sizes[0] != 0 {
			t.Fatalf("empty destination Read = %d, %v, %v", n, err, sizes)
		}
	}
}

func TestGatewayWriteOffsets(t *testing.T) {
	g := hotpathGateway(t, 1280)
	for _, tc := range []struct {
		bufs   [][]byte
		offset int
	}{
		{nil, -1}, {[][]byte{{0x45}}, -1}, {[][]byte{{0, 0x45}, nil}, 1},
	} {
		if n, err := g.Write(tc.bufs, tc.offset); n != 0 || !errors.Is(err, os.ErrInvalid) {
			t.Fatalf("Write(%v, %d) = %d, %v", tc.bufs, tc.offset, n, err)
		}
	}
	for _, tc := range []struct {
		bufs   [][]byte
		offset int
	}{
		{nil, 0}, {[][]byte{nil, {}}, 0}, {[][]byte{{1}, {2}}, 1}, {[][]byte{{0xf0}}, 0},
	} {
		if n, err := g.Write(tc.bufs, tc.offset); n != len(tc.bufs) || err != nil {
			t.Fatalf("Write(%v, %d) = %d, %v", tc.bufs, tc.offset, n, err)
		}
	}
}

func TestGatewayMTUAndBatchSize(t *testing.T) {
	for _, mtu := range []int{1280, 1360, 1420} {
		g := hotpathGateway(t, mtu)
		if got, err := g.MTU(); got != mtu || err != nil || g.ep.MTU() != uint32(mtu) {
			t.Fatalf("MTU = %d, %v; endpoint=%d, want %d", got, err, g.ep.MTU(), mtu)
		}
		if g.BatchSize() != wireGuardBatchSize {
			t.Fatalf("BatchSize = %d, want %d", g.BatchSize(), wireGuardBatchSize)
		}
	}
}

func TestGatewayReadBatch(t *testing.T) {
	g := hotpathGateway(t, 1420)
	const count = 16
	for i := range count {
		payload := bytes.Repeat([]byte{byte(i + 1)}, 200)
		p := hotpathPacket(64, 28, payload[:100], payload[100:])
		hotpathEnqueue(t, g, p)
		p.DecRef()
	}
	const offset = 16
	bufs := make([][]byte, wireGuardBatchSize)
	sizes := make([]int, wireGuardBatchSize)
	for i := range bufs {
		bufs[i] = make([]byte, offset+1500)
	}
	n, err := g.Read(bufs, sizes, offset)
	if err != nil || n != count {
		t.Fatalf("batch Read = %d, %v; want %d", n, err, count)
	}
	for i := range count {
		if sizes[i] != 228 {
			t.Fatalf("sizes[%d] = %d, want 228", i, sizes[i])
		}
	}
	if g.ep.NumQueued() != 0 {
		t.Fatalf("queued after batch Read = %d, want 0", g.ep.NumQueued())
	}
}

// Preserve the pre-optimization Read implementation for an apples-to-apples
// allocation/time baseline. Only valid, sufficiently large buffers are used.
func hotpathOldRead(g *gateway, b [][]byte, sizes []int, offset int) (int, error) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		select {
		case <-g.done:
			cancel()
		case <-ctx.Done():
		}
	}()
	p := g.ep.ReadContext(ctx)
	if p == nil {
		return 0, os.ErrClosed
	}
	defer p.DecRef()
	v := p.ToView()
	defer v.Release()
	n, err := v.Read(b[0][offset:])
	if err != nil && err != io.EOF {
		return 0, err
	}
	sizes[0] = n
	return 1, nil
}

func BenchmarkGatewayRead(b *testing.B) {
	for _, size := range []int{64, 1280, 1420} {
		for _, mode := range []string{"old", "optimized"} {
			b.Run(fmt.Sprintf("%d/%s", size, mode), func(b *testing.B) {
				g := hotpathGateway(b, 1420)
				payload := bytes.Repeat([]byte{0x5a}, size-28)
				p := hotpathPacket(64, 28, payload[:len(payload)/2], payload[len(payload)/2:])
				defer p.DecRef()
				read := (*gateway).Read
				if mode == "old" {
					read = hotpathOldRead
				}
				bufs := [][]byte{make([]byte, size+16)}
				sizes := make([]int, 1)
				var packets stack.PacketBufferList
				packets.PushBack(p)
				b.ReportAllocs()
				b.SetBytes(int64(size))
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					if n, err := g.ep.WritePackets(packets); n != 1 || err != nil {
						b.Fatalf("enqueue = %d, %v", n, err)
					}
					if n, err := read(g, bufs, sizes, 16); n != 1 || err != nil || sizes[0] != size {
						b.Fatalf("Read = %d, %v, size=%d", n, err, sizes[0])
					}
				}
			})
		}
	}
}

func BenchmarkGatewayReadBatch64(b *testing.B) {
	g := hotpathGateway(b, 1420)
	const size = 1420
	payload := bytes.Repeat([]byte{0x5a}, size-28)
	p := hotpathPacket(64, 28, payload[:len(payload)/2], payload[len(payload)/2:])
	defer p.DecRef()
	bufs := make([][]byte, wireGuardBatchSize)
	sizes := make([]int, wireGuardBatchSize)
	for i := range bufs {
		bufs[i] = make([]byte, size+16)
	}
	b.ReportAllocs()
	b.SetBytes(int64(size * wireGuardBatchSize))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		var packets stack.PacketBufferList
		for range wireGuardBatchSize {
			packets.PushBack(p.IncRef())
		}
		if n, err := g.ep.WritePackets(packets); n != wireGuardBatchSize || err != nil {
			b.Fatalf("enqueue = %d, %v", n, err)
		}
		for _, pkt := range packets.AsSlice() {
			pkt.DecRef()
		}
		if n, err := g.Read(bufs, sizes, 16); n != wireGuardBatchSize || err != nil {
			b.Fatalf("batch Read = %d, %v", n, err)
		}
	}
}
