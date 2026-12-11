package main

import (
	"context"
	"errors"
	"fmt"
	"golang.zx2c4.com/wireguard/tun"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

const (
	tunQueueCapacity   = 1024
	wireGuardBatchSize = 64
)

const (
	gatewayTCPForwarderSlots = 512
	gatewayTCPDialSlots      = 384
)

const (
	// Accepted tunnel TCP endpoints probe silent clients (sleeping laptops,
	// removed peers) so their relays and outbound sockets are reclaimed.
	gatewayKeepaliveIdle     = 60 * time.Second
	gatewayKeepaliveInterval = 30 * time.Second
	gatewayKeepaliveCount    = 4
	// Clients do reuse source ports quickly (random ephemeral ports at tens of
	// new connections per second). gVisor only lets a new SYN take over a
	// TIME_WAIT 4-tuple when a listening endpoint exists, and the forwarder
	// has none, so such a SYN is ignored until TIME_WAIT ends and the client
	// stalls in SYN retries. Keep TIME_WAIT just long enough to absorb a
	// retransmitted FIN on the Wi-Fi hop; the next SYN retry then succeeds.
	gatewayTimeWait = 1 * time.Second
	// Upper bound on concurrent tunnel UDP flows (each owns an outbound
	// socket, two goroutines and relay buffers).
	gatewayUDPFlowLimit = 1024
	gatewayUDPIdle      = 60 * time.Second
	// Plain DNS through the tunnel is request/response; release the flow
	// soon after the exchange instead of holding it for the generic idle time.
	gatewayDNSIdle = 5 * time.Second
)

type gateway struct {
	echo     *echoRelay
	udp      *udpNAT
	dnsMu    sync.RWMutex
	dns      *dnsForwarder
	ep       *fairEndpoint
	stack    *stack.Stack
	profiler *latencyProfiler
	events   chan tun.Event
	ctx      context.Context
	cancel   context.CancelFunc
	done     <-chan struct{}
	mtu      int
	udpFlows atomic.Int32
	once     sync.Once
	workerMu sync.Mutex
	workers  sync.WaitGroup
	packetMu sync.RWMutex
}

func newGateway(s *service, mtu int, dnsConfig DNSConfig) (*gateway, error) {
	dns, err := newDNSForwarder(dnsConfig, s.dialContext)
	if err != nil {
		return nil, err
	}
	dns.profiler = s.profiler
	ctx, cancel := context.WithCancel(context.Background())
	g := &gateway{dns: dns, ep: newFairEndpoint(tunQueueCapacity, uint32(mtu)), profiler: s.profiler, events: make(chan tun.Event, 1), ctx: ctx, cancel: cancel, done: ctx.Done(), mtu: mtu}
	g.ep.profiler = s.profiler
	g.stack = stack.New(stack.Options{NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol}, TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocolCUBIC, udp.NewProtocol}})
	maxRTO := tcpip.TCPMaxRTOOption(30 * time.Second)
	if e := g.stack.SetTransportProtocolOption(tcp.ProtocolNumber, &maxRTO); e != nil {
		g.Close()
		return nil, fmt.Errorf("TCP maximum retransmission timeout: %s", e)
	}
	sack := tcpip.TCPSACKEnabled(true)
	if e := g.stack.SetTransportProtocolOption(tcp.ProtocolNumber, &sack); e != nil {
		g.Close()
		return nil, fmt.Errorf("TCP SACK: %s", e)
	}
	moderate := tcpip.TCPModerateReceiveBufferOption(true)
	if e := g.stack.SetTransportProtocolOption(tcp.ProtocolNumber, &moderate); e != nil {
		g.Close()
		return nil, fmt.Errorf("TCP receive buffer moderation: %s", e)
	}
	timeWait := tcpip.TCPTimeWaitTimeoutOption(gatewayTimeWait)
	if e := g.stack.SetTransportProtocolOption(tcp.ProtocolNumber, &timeWait); e != nil {
		g.Close()
		return nil, fmt.Errorf("TCP TIME_WAIT timeout: %s", e)
	}
	if e := g.stack.CreateNIC(1, g.ep); e != nil {
		g.Close()
		return nil, fmt.Errorf("NIC: %s", e)
	}
	g.stack.SetPromiscuousMode(1, true)
	g.stack.SetSpoofing(1, true)
	g.stack.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}, {Destination: header.IPv6EmptySubnet, NIC: 1}})
	dialSem := make(chan struct{}, gatewayTCPDialSlots)
	var lastDialLimitLog atomic.Int64
	tf := tcp.NewForwarder(g.stack, 0, gatewayTCPForwarderSlots, func(r *tcp.ForwarderRequest) {
		if !g.run(func() {
			id := r.ID()
			if d := g.currentDNS(); d != nil && d.intercepts(id.LocalPort) {
				if c := acceptGatewayTCP(r); c != nil && s.trackKind(c, "wireguard") {
					defer s.untrack(c)
					g.serveDNS(s, c, id, "TCP")
				}
				return
			}
			select {
			case dialSem <- struct{}{}:
			default:
				r.Complete(true)
				g.profiler.observeTCPDialLimitDrop()
				now := time.Now().Unix()
				if last := lastDialLimitLog.Load(); now-last >= 5 && lastDialLimitLog.CompareAndSwap(last, now) {
					logf("WireGuard TCP: outbound dial limit reached (%d)", gatewayTCPDialSlots)
				}
				return
			}
			ctx, cancel := context.WithTimeout(g.ctx, 15*time.Second)
			remote, e := s.dialContext(ctx, "tcp", net.JoinHostPort(id.LocalAddress.String(), fmt.Sprint(id.LocalPort)))
			cancel()
			if e != nil {
				r.Complete(true)
				<-dialSem
				logf("TCP: %v", e)
				return
			}
			c := acceptGatewayTCP(r)
			<-dialSem
			if c == nil {
				remote.Close()
				return
			}
			if !s.trackKind(c, "wireguard") {
				remote.Close()
				return
			}
			defer s.untrack(c)
			select {
			case <-g.done:
				remote.Close()
				return
			default:
			}
			peer := id.RemoteAddress.String()
			ip := id.LocalAddress.String()
			target := net.JoinHostPort(ip, fmt.Sprint(id.LocalPort))
			flowDest, meterHost := g.resolveDestination(s, peer, ip, target)
			endFlow := s.beginFlow(peer, flowDest, "TCP")
			defer endFlow()
			meter, release := s.meterHost(peer, meterHost)
			defer release()
			s.relayMeteredForPeer(peer, c, remote, meter)
		}) {
			r.Complete(true)
		}
	})
	g.stack.SetTransportProtocolHandler(tcp.ProtocolNumber, tf.HandlePacket)
	var lastUDPFlowLimitLog atomic.Int64
	uf := udp.NewForwarder(g.stack, func(r *udp.ForwarderRequest) {
		id := r.ID()
		if g.udpFlows.Add(1) > gatewayUDPFlowLimit {
			// Drop the datagram without creating an endpoint; the client retries.
			g.udpFlows.Add(-1)
			g.profiler.observeUDPFlowDrop()
			now := time.Now().Unix()
			if last := lastUDPFlowLimitLog.Load(); now-last >= 5 && lastUDPFlowLimitLog.CompareAndSwap(last, now) {
				logf("WireGuard UDP: flow limit reached (%d)", gatewayUDPFlowLimit)
			}
			return
		}
		var wq waiter.Queue
		ep, e := r.CreateEndpoint(&wq)
		if e != nil {
			g.udpFlows.Add(-1)
			return
		}
		c := gonet.NewUDPConn(&wq, ep)
		if !s.trackKind(c, "wireguard") {
			g.udpFlows.Add(-1)
			return
		}
		if !g.run(func() {
			defer g.udpFlows.Add(-1)
			defer s.untrack(c)
			if d := g.currentDNS(); d != nil && d.intercepts(id.LocalPort) {
				g.serveDNS(s, c, id, "UDP")
				return
			}
			remote, e := s.dialContext(g.ctx, "udp", net.JoinHostPort(id.LocalAddress.String(), fmt.Sprint(id.LocalPort)))
			if e != nil {
				if !errors.Is(e, errNonPublicCellular) {
					logf("WireGuard UDP: %v", e)
				}
				return
			}
			if !s.trackKind(remote, "wireguard") {
				return
			}
			defer s.untrack(remote)
			select {
			case <-g.done:
				return
			default:
			}
			peer := id.RemoteAddress.String()
			ip := id.LocalAddress.String()
			target := net.JoinHostPort(ip, fmt.Sprint(id.LocalPort))
			flowDest, meterHost := g.resolveDestination(s, peer, ip, target)
			endFlow := s.beginFlow(peer, flowDest, "UDP")
			defer endFlow()
			meter, release := s.meterHost(peer, meterHost)
			defer release()
			relayGatewayUDP(c, remote, gatewayUDPIdleTimeout(id.LocalPort), meter)
		}) {
			g.udpFlows.Add(-1)
			s.untrack(c)
		}
	})
	g.stack.SetTransportProtocolHandler(udp.ProtocolNumber, uf.HandlePacket)
	g.echo = newEchoRelay(s, g.emitEcho)
	g.udp = newUDPNAT(s, g, mtu)
	g.events <- tun.EventUp
	return g, nil
}

func (g *gateway) currentDNS() *dnsForwarder {
	if g == nil {
		return nil
	}
	g.dnsMu.RLock()
	d := g.dns
	g.dnsMu.RUnlock()
	return d
}

func (g *gateway) setDNS(next *dnsForwarder) {
	g.dnsMu.Lock()
	previous := g.dns
	g.dns = next
	g.dnsMu.Unlock()
	if previous != next {
		previous.close()
	}
}

func (g *gateway) resolveDestination(s *service, peer, ip, target string) (flowDest, meterHost string) {
	if d := g.currentDNS(); d != nil && d.hosts != nil {
		if domain := d.hosts.lookup(s.peerIdentity(peer), ip); domain != "" {
			return domain + " (" + target + ")", domain
		}
	}
	return target, ip
}

func relayGatewayUDP(c, remote net.Conn, idle time.Duration, meter func(int64, int64)) {
	var lastActivity atomic.Int64
	lastActivity.Store(time.Now().UnixNano())
	closeBoth := sync.OnceFunc(func() {
		c.Close()
		remote.Close()
	})
	copyPackets := func(dst, src net.Conn, upload bool) {
		defer closeBoth()
		pooled := udpBuffers.Get().(*[]byte)
		defer udpBuffers.Put(pooled)
		b := *pooled
		for {
			last := time.Unix(0, lastActivity.Load())
			if err := src.SetReadDeadline(last.Add(idle)); err != nil {
				return
			}
			n, err := src.Read(b)
			if err != nil {
				var timeout net.Error
				if errors.As(err, &timeout) && timeout.Timeout() &&
					time.Since(time.Unix(0, lastActivity.Load())) < idle {
					continue
				}
				return
			}
			now := time.Now()
			activity := now.UnixNano()
			for previous := lastActivity.Load(); activity > previous; previous = lastActivity.Load() {
				if lastActivity.CompareAndSwap(previous, activity) {
					break
				}
			}
			if err := dst.SetWriteDeadline(now.Add(idle)); err != nil {
				return
			}
			written, err := dst.Write(b[:n])
			if upload {
				meter(int64(written), 0)
			} else {
				meter(0, int64(written))
			}
			if err != nil {
				return
			}
		}
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		copyPackets(remote, c, true)
	}()
	copyPackets(c, remote, false)
	<-done
}

func gatewayUDPIdleTimeout(port uint16) time.Duration {
	if port == 53 {
		return gatewayDNSIdle
	}
	return gatewayUDPIdle
}

func acceptGatewayTCP(r *tcp.ForwarderRequest) *gonet.TCPConn {
	var wq waiter.Queue
	ep, err := r.CreateEndpoint(&wq)
	r.Complete(err != nil)
	if err != nil {
		return nil
	}
	enableGatewayKeepalive(ep)
	return gonet.NewTCPConn(&wq, ep)
}

func enableGatewayKeepalive(ep tcpip.Endpoint) {
	idle := tcpip.KeepaliveIdleOption(gatewayKeepaliveIdle)
	interval := tcpip.KeepaliveIntervalOption(gatewayKeepaliveInterval)
	ep.SetSockOpt(&idle)
	ep.SetSockOpt(&interval)
	ep.SetSockOptInt(tcpip.KeepaliveCountOption, gatewayKeepaliveCount)
	ep.SocketOptions().SetKeepAlive(true)
}

func (g *gateway) File() *os.File           { return nil }
func (g *gateway) Name() (string, error)    { return "LocalProxy", nil }
func (g *gateway) MTU() (int, error)        { return g.mtu, nil }
func (g *gateway) BatchSize() int           { return wireGuardBatchSize }
func (g *gateway) Events() <-chan tun.Event { return g.events }
func (g *gateway) Read(b [][]byte, sizes []int, offset int) (int, error) {
	if len(b) == 0 || len(sizes) == 0 || offset < 0 || offset > len(b[0]) {
		return 0, os.ErrInvalid
	}
	limit := min(len(b), len(sizes), wireGuardBatchSize)
	if len(b[0])-offset < g.mtu {
		limit = 1
	} else {
		for i := 1; i < limit; i++ {
			if offset > len(b[i]) || len(b[i])-offset < g.mtu {
				limit = i
				break
			}
		}
	}
	var pkts [wireGuardBatchSize]*stack.PacketBuffer
	count := g.ep.ReadBatchContext(g.ctx, pkts[:limit])
	if count == 0 {
		sizes[0] = 0
		return 0, os.ErrClosed
	}
	var t0 time.Time
	if g.profiler != nil {
		g.profiler.observeTunQueue(g.ep.NumQueued(), tunQueueCapacity)
		t0 = time.Now()
	}
	var totalBytes int64
	copied := 0
	for i := 0; i < count; i++ {
		p := pkts[i]
		dst := b[i][offset:]
		if len(dst) < p.Size() {
			for j := i; j < count; j++ {
				pkts[j].DecRef()
			}
			if copied == 0 {
				sizes[0] = 0
				return 0, io.ErrShortBuffer
			}
			if g.profiler != nil {
				g.profiler.recordTunRead(time.Since(t0))
				g.profiler.observeTunTx(int64(copied), totalBytes)
				g.profiler.observeTunReadBatch(copied)
			}
			return copied, io.ErrShortBuffer
		}
		// The views include unused reserved header space. Borrow them only while
		// holding p's reference, and skip that space before copying packet bytes.
		views, skip := p.AsViewList()
		n := 0
		for v := views.Front(); v != nil; v = v.Next() {
			src := v.AsSlice()
			if skip >= len(src) {
				skip -= len(src)
				continue
			}
			n += copy(dst[n:], src[skip:])
			skip = 0
		}
		p.DecRef()
		sizes[i] = n
		totalBytes += int64(n)
		copied++
	}
	if g.profiler != nil {
		g.profiler.recordTunRead(time.Since(t0))
		g.profiler.observeTunTx(int64(copied), totalBytes)
		g.profiler.observeTunReadBatch(copied)
	}
	return copied, nil
}
func (g *gateway) Write(bs [][]byte, offset int) (int, error) {
	g.packetMu.RLock()
	defer g.packetMu.RUnlock()
	if offset < 0 {
		return 0, os.ErrInvalid
	}
	// Validate the whole batch before injecting any packets.
	for _, b := range bs {
		if offset > len(b) {
			return 0, os.ErrInvalid
		}
	}
	select {
	case <-g.done:
		return 0, os.ErrClosed
	default:
	}
	if g.profiler != nil {
		g.profiler.observeWireGuardRx()
	}
	var t0 time.Time
	if g.profiler != nil {
		t0 = time.Now()
	}
	var rxPkts, rxBytes int64
	for _, b := range bs {
		b = b[offset:]
		if len(b) == 0 {
			continue
		}
		rxPkts++
		rxBytes += int64(len(b))
		if g.echo != nil && g.echo.handle(b) {
			continue
		}
		if g.udp != nil && g.udp.handle(b) {
			continue
		}
		var proto tcpip.NetworkProtocolNumber
		switch b[0] >> 4 {
		case 4:
			proto = header.IPv4ProtocolNumber
		case 6:
			proto = header.IPv6ProtocolNumber
		default:
			continue
		}
		p := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(b)})
		g.ep.InjectInbound(proto, p)
		p.DecRef()
	}
	if g.profiler != nil {
		g.profiler.recordTunWrite(time.Since(t0))
		g.profiler.observeTunRx(rxPkts, rxBytes)
	}
	return len(bs), nil
}
func (g *gateway) Close() error {
	g.once.Do(func() {
		g.packetMu.Lock()
		g.workerMu.Lock()
		g.cancel()
		g.workerMu.Unlock()
		g.packetMu.Unlock()
		if g.echo != nil {
			g.echo.close()
		}
		if g.udp != nil {
			g.udp.close()
		}
		g.stack.Close()
		g.ep.Close()
		g.workers.Wait()
		g.setDNS(nil)
		// Wait also removes NICs and releases their routes and endpoint state.
		g.stack.Wait()
		close(g.events)
	})
	return nil
}

func (g *gateway) run(f func()) bool {
	g.workerMu.Lock()
	defer g.workerMu.Unlock()
	if g.ctx.Err() != nil {
		return false
	}
	g.workers.Add(1)
	go func() { defer g.workers.Done(); f() }()
	return true
}
