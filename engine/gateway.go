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
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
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

const tunQueueCapacity = 1024

const (
	// Accepted tunnel TCP endpoints probe silent clients (sleeping laptops,
	// removed peers) so their relays and outbound sockets are reclaimed.
	gatewayKeepaliveIdle     = 60 * time.Second
	gatewayKeepaliveInterval = 30 * time.Second
	gatewayKeepaliveCount    = 4
	// The forwarder never reuses 4-tuples quickly; a shorter TIME_WAIT frees
	// closed endpoint state sooner than gVisor's 60 s default.
	gatewayTimeWait = 15 * time.Second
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
	dns      *dnsForwarder
	ep       *channel.Endpoint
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
	ctx, cancel := context.WithCancel(context.Background())
	g := &gateway{dns: dns, ep: channel.New(tunQueueCapacity, uint32(mtu), ""), profiler: s.profiler, events: make(chan tun.Event, 1), ctx: ctx, cancel: cancel, done: ctx.Done(), mtu: mtu}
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
	tf := tcp.NewForwarder(g.stack, 0, 512, func(r *tcp.ForwarderRequest) {
		if !g.run(func() {
			id := r.ID()
			if g.dns.intercepts(id.LocalPort) {
				if c := acceptGatewayTCP(r); c != nil && s.trackKind(c, "wireguard") {
					defer s.untrack(c)
					g.serveDNS(s, c, id, "TCP")
				}
				return
			}
			remote, e := s.dialContext(g.ctx, "tcp", net.JoinHostPort(id.LocalAddress.String(), fmt.Sprint(id.LocalPort)))
			if e != nil {
				r.Complete(true)
				logf("TCP: %v", e)
				return
			}
			c := acceptGatewayTCP(r)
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
			s.relayMetered(c, remote, meter)
		}) {
			r.Complete(true)
		}
	})
	g.stack.SetTransportProtocolHandler(tcp.ProtocolNumber, tf.HandlePacket)
	uf := udp.NewForwarder(g.stack, func(r *udp.ForwarderRequest) {
		id := r.ID()
		if g.udpFlows.Add(1) > gatewayUDPFlowLimit {
			// Drop the datagram without creating an endpoint; the client retries.
			g.udpFlows.Add(-1)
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
			if g.dns.intercepts(id.LocalPort) {
				g.serveDNS(s, c, id, "UDP")
				return
			}
			remote, e := s.dialContext(g.ctx, "udp", net.JoinHostPort(id.LocalAddress.String(), fmt.Sprint(id.LocalPort)))
			if e != nil {
				if s.cellularOnly && !errors.Is(e, errNonPublicCellular) {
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
			done := make(chan struct{})
			meter, release := s.meterHost(peer, meterHost)
			defer release()
			idle := gatewayUDPIdleTimeout(id.LocalPort)
			copyPackets := func(dst, src net.Conn, upload bool) {
				pooled := udpBuffers.Get().(*[]byte)
				defer udpBuffers.Put(pooled)
				b := *pooled
				for {
					src.SetReadDeadline(time.Now().Add(idle))
					n, e := src.Read(b)
					if e != nil {
						return
					}
					written, writeErr := dst.Write(b[:n])
					if upload {
						meter(int64(written), 0)
					} else {
						meter(0, int64(written))
					}
					if writeErr != nil {
						return
					}
				}
			}
			go func() { copyPackets(remote, c, true); close(done) }()
			copyPackets(c, remote, false)
			c.Close()
			remote.Close()
			<-done
		}) {
			g.udpFlows.Add(-1)
			s.untrack(c)
		}
	})
	g.stack.SetTransportProtocolHandler(udp.ProtocolNumber, uf.HandlePacket)
	g.echo = newEchoRelay(s, g.emitEcho)
	g.events <- tun.EventUp
	return g, nil
}

func (g *gateway) resolveDestination(s *service, peer, ip, target string) (flowDest, meterHost string) {
	if g.dns != nil && g.dns.hosts != nil {
		if domain := g.dns.hosts.lookup(s.peerIdentity(peer), ip); domain != "" {
			return domain + " (" + target + ")", domain
		}
	}
	return target, ip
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
func (g *gateway) BatchSize() int           { return 1 }
func (g *gateway) Events() <-chan tun.Event { return g.events }
func (g *gateway) Read(b [][]byte, sizes []int, offset int) (int, error) {
	if len(b) == 0 || len(sizes) == 0 || offset < 0 || offset > len(b[0]) {
		return 0, os.ErrInvalid
	}
	sizes[0] = 0
	p := g.ep.ReadContext(g.ctx)
	if p == nil {
		return 0, os.ErrClosed
	}
	defer p.DecRef()
	var t0 time.Time
	if g.profiler != nil {
		g.profiler.observeTunQueue(g.ep.NumQueued(), tunQueueCapacity)
		t0 = time.Now()
	}
	dst := b[0][offset:]
	if len(dst) < p.Size() {
		return 0, io.ErrShortBuffer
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
	sizes[0] = n
	if g.profiler != nil {
		g.profiler.recordTunRead(time.Since(t0))
	}
	return 1, nil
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
	for _, b := range bs {
		b = b[offset:]
		if len(b) == 0 {
			continue
		}
		if g.echo != nil && g.echo.handle(b) {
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
		g.stack.Close()
		g.ep.Close()
		g.workers.Wait()
		if g.dns != nil {
			g.dns.close()
		}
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
