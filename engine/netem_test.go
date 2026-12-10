package main

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

// netemLink emulates one direction of a cellular radio link: a serialising
// bottleneck of rateBps, a tail-drop FIFO of bufferBytes in front of it (the
// carrier's queue, where bufferbloat lives) and a fixed one-way delay. Every
// flow shares the same FIFO, exactly like a UE's downlink bearer.
type netemLink struct {
	name        string
	rateBps     float64
	bufferBytes int
	delay       time.Duration

	mu       sync.Mutex
	queue    []*stack.PacketBuffer
	queued   int
	wake     chan struct{}
	deliver  func(*stack.PacketBuffer)
	done     chan struct{}
	stopOnce sync.Once

	Sent, Dropped atomic.Int64
	MaxQueued     atomic.Int64
	// Blackhole drops everything, like a radio stall while iOS still
	// reports the cellular path as satisfied.
	Blackhole atomic.Bool
}

func newNetemLink(name string, rateMbps float64, bufferMs, delayMs int, deliver func(*stack.PacketBuffer)) *netemLink {
	rate := rateMbps * 1e6 / 8
	l := &netemLink{
		name:        name,
		rateBps:     rate,
		bufferBytes: max(16*1500, int(rate*float64(bufferMs)/1000)),
		delay:       time.Duration(delayMs) * time.Millisecond,
		wake:        make(chan struct{}, 1),
		deliver:     deliver,
		done:        make(chan struct{}),
	}
	go l.run()
	return l
}

func (l *netemLink) enqueue(p *stack.PacketBuffer) {
	if l.Blackhole.Load() {
		l.Dropped.Add(1)
		p.DecRef()
		return
	}
	size := p.Size()
	l.mu.Lock()
	if l.queued+size > l.bufferBytes {
		l.mu.Unlock()
		l.Dropped.Add(1)
		p.DecRef()
		return
	}
	l.queue = append(l.queue, p)
	l.queued += size
	if int64(l.queued) > l.MaxQueued.Load() {
		l.MaxQueued.Store(int64(l.queued))
	}
	l.mu.Unlock()
	select {
	case l.wake <- struct{}{}:
	default:
	}
}

// QueueDelay is how long a packet arriving now would wait for the radio.
func (l *netemLink) QueueDelay() time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	return time.Duration(float64(l.queued) / l.rateBps * float64(time.Second))
}

func (l *netemLink) run() {
	type inFlight struct {
		p  *stack.PacketBuffer
		at time.Time
	}
	// The delay line runs separately so serialisation and propagation overlap.
	line := make(chan inFlight, 65536)
	go func() {
		for f := range line {
			if d := time.Until(f.at); d > 0 {
				time.Sleep(d)
			}
			l.deliver(f.p)
			f.p.DecRef()
		}
	}()
	defer close(line)
	next := time.Now()
	for {
		l.mu.Lock()
		if len(l.queue) == 0 {
			l.mu.Unlock()
			select {
			case <-l.wake:
				continue
			case <-l.done:
				return
			}
		}
		p := l.queue[0]
		l.queue[0] = nil
		l.queue = l.queue[1:]
		l.queued -= p.Size()
		l.mu.Unlock()

		now := time.Now()
		if next.Before(now) {
			next = now
		}
		next = next.Add(time.Duration(float64(p.Size()) / l.rateBps * float64(time.Second)))
		// Sleep only when ahead by more than the timer granularity; the
		// departure clock keeps the long-run rate exact.
		if d := time.Until(next); d > 2*time.Millisecond {
			select {
			case <-time.After(d):
			case <-l.done:
				p.DecRef()
				return
			}
		}
		l.Sent.Add(1)
		line <- inFlight{p, next.Add(l.delay)}
	}
}

func (l *netemLink) close() {
	l.stopOnce.Do(func() { close(l.done) })
}

// netemNetwork is two gVisor stacks joined by a pair of netem links:
// "phone" (the iPhone's cellular interface, where LocalProxy dials out) and
// "internet" (every test server).
type netemNetwork struct {
	Phone, Internet *stack.Stack
	PhoneAddr       netip.Addr
	Down, Up        *netemLink
	phoneEP, netEP  *channel.Endpoint
	cancel          context.CancelFunc
}

func newNetemStack(ep *channel.Endpoint, addr netip.Addr, spoof bool) (*stack.Stack, error) {
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocolCUBIC, udp.NewProtocol},
	})
	sack := tcpip.TCPSACKEnabled(true)
	s.SetTransportProtocolOption(tcp.ProtocolNumber, &sack)
	if e := s.CreateNIC(1, ep); e != nil {
		return nil, fmt.Errorf("NIC: %s", e)
	}
	if e := s.AddProtocolAddress(1, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddrFromSlice(addr.AsSlice()).WithPrefix(),
	}, stack.AddressProperties{}); e != nil {
		return nil, fmt.Errorf("address: %s", e)
	}
	if spoof {
		// The internet side answers for every server address.
		s.SetPromiscuousMode(1, true)
		s.SetSpoofing(1, true)
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})
	return s, nil
}

type netemConfig struct {
	DownMbps, UpMbps float64
	RTTms            int
	BufferMs         int
}

func newNetemNetwork(cfg netemConfig) (*netemNetwork, error) {
	n := &netemNetwork{
		PhoneAddr: netip.MustParseAddr("100.64.0.2"),
		phoneEP:   channel.New(8192, 1500, ""),
		netEP:     channel.New(8192, 1500, ""),
	}
	var err error
	if n.Phone, err = newNetemStack(n.phoneEP, n.PhoneAddr, false); err != nil {
		return nil, err
	}
	if n.Internet, err = newNetemStack(n.netEP, netip.MustParseAddr("198.51.100.1"), true); err != nil {
		return nil, err
	}
	inject := func(ep *channel.Endpoint) func(*stack.PacketBuffer) {
		return func(p *stack.PacketBuffer) {
			// Re-materialise the bytes so the receiving stack parses afresh.
			fresh := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithView(p.ToView())})
			ep.InjectInbound(ipv4.ProtocolNumber, fresh)
			fresh.DecRef()
		}
	}
	oneWay := cfg.RTTms / 2
	n.Down = newNetemLink("down", cfg.DownMbps, cfg.BufferMs, oneWay, inject(n.phoneEP))
	n.Up = newNetemLink("up", cfg.UpMbps, cfg.BufferMs, oneWay, inject(n.netEP))
	ctx, cancel := context.WithCancel(context.Background())
	n.cancel = cancel
	pump := func(from *channel.Endpoint, link *netemLink) {
		for {
			p := from.ReadContext(ctx)
			if p == nil {
				return
			}
			link.enqueue(p)
		}
	}
	go pump(n.netEP, n.Down)
	go pump(n.phoneEP, n.Up)
	return n, nil
}

func (n *netemNetwork) Close() {
	n.cancel()
	n.Down.close()
	n.Up.close()
	n.Phone.Close()
	n.Internet.Close()
}

// Dial opens a connection from the phone's cellular interface; it replaces
// the OS dialer for the engine under test.
func (n *netemNetwork) Dial(ctx context.Context, network, address string) (net.Conn, error) {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return nil, err
	}
	remote := tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFromSlice(ap.Addr().AsSlice()), Port: ap.Port()}
	switch network {
	case "tcp", "tcp4", "tcp6":
		return gonet.DialContextTCP(ctx, n.Phone, remote, ipv4.ProtocolNumber)
	case "udp", "udp4", "udp6":
		return gonet.DialUDP(n.Phone, nil, &remote, ipv4.ProtocolNumber)
	}
	return nil, fmt.Errorf("netem: unsupported network %q", network)
}

func (n *netemNetwork) ListenTCP(addr string) (net.Listener, error) {
	ap := netip.MustParseAddrPort(addr)
	return gonet.ListenTCP(n.Internet, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFromSlice(ap.Addr().AsSlice()), Port: ap.Port()}, ipv4.ProtocolNumber)
}

func (n *netemNetwork) ListenUDP(addr string) (*gonet.UDPConn, error) {
	ap := netip.MustParseAddrPort(addr)
	local := tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFromSlice(ap.Addr().AsSlice()), Port: ap.Port()}
	return gonet.DialUDP(n.Internet, &local, nil, ipv4.ProtocolNumber)
}
