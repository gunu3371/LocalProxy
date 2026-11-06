package main

import (
	"context"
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
	"time"
)

type gateway struct {
	ep     *channel.Endpoint
	stack  *stack.Stack
	events chan tun.Event
	done   chan struct{}
	once   sync.Once
}

func newGateway(s *service) (*gateway, error) {
	g := &gateway{ep: channel.New(256, 1280, ""), events: make(chan tun.Event, 1), done: make(chan struct{})}
	g.stack = stack.New(stack.Options{NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol}, TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol}})
	if e := g.stack.CreateNIC(1, g.ep); e != nil {
		return nil, fmt.Errorf("NIC: %s", e)
	}
	g.stack.SetPromiscuousMode(1, true)
	g.stack.SetSpoofing(1, true)
	g.stack.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}, {Destination: header.IPv6EmptySubnet, NIC: 1}})
	tf := tcp.NewForwarder(g.stack, 0, 128, func(r *tcp.ForwarderRequest) {
		go func() {
			id := r.ID()
			remote, e := s.dial("tcp", net.JoinHostPort(id.LocalAddress.String(), fmt.Sprint(id.LocalPort)))
			if e != nil {
				r.Complete(true)
				logf("TCP: %v", e)
				return
			}
			var wq waiter.Queue
			ep, te := r.CreateEndpoint(&wq)
			if te != nil {
				remote.Close()
				r.Complete(true)
				return
			}
			r.Complete(false)
			c := gonet.NewTCPConn(&wq, ep)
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
			endFlow := s.beginFlow(id.RemoteAddress.String(), net.JoinHostPort(id.LocalAddress.String(), fmt.Sprint(id.LocalPort)), "TCP")
			defer endFlow()
			s.relayMetered(c, remote, s.meter(id.RemoteAddress.String(), net.JoinHostPort(id.LocalAddress.String(), fmt.Sprint(id.LocalPort))))
		}()
	})
	g.stack.SetTransportProtocolHandler(tcp.ProtocolNumber, tf.HandlePacket)
	uf := udp.NewForwarder(g.stack, func(r *udp.ForwarderRequest) {
		id := r.ID()
		var wq waiter.Queue
		ep, e := r.CreateEndpoint(&wq)
		if e != nil {
			return
		}
		c := gonet.NewUDPConn(&wq, ep)
		if !s.trackKind(c, "wireguard") {
			return
		}
		go func() {
			defer s.untrack(c)
			remote, e := s.dial("udp", net.JoinHostPort(id.LocalAddress.String(), fmt.Sprint(id.LocalPort)))
			if e != nil {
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
			endFlow := s.beginFlow(id.RemoteAddress.String(), net.JoinHostPort(id.LocalAddress.String(), fmt.Sprint(id.LocalPort)), "UDP")
			defer endFlow()
			done := make(chan struct{})
			meter := s.meter(id.RemoteAddress.String(), net.JoinHostPort(id.LocalAddress.String(), fmt.Sprint(id.LocalPort)))
			copyPackets := func(dst, src net.Conn, upload bool) {
				pooled := udpBuffers.Get().(*[]byte)
				defer udpBuffers.Put(pooled)
				b := *pooled
				for {
					src.SetReadDeadline(time.Now().Add(60 * time.Second))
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
		}()
	})
	g.stack.SetTransportProtocolHandler(udp.ProtocolNumber, uf.HandlePacket)
	g.events <- tun.EventUp
	return g, nil
}
func (g *gateway) File() *os.File           { return nil }
func (g *gateway) Name() (string, error)    { return "LocalProxy", nil }
func (g *gateway) MTU() (int, error)        { return 1280, nil }
func (g *gateway) BatchSize() int           { return 1 }
func (g *gateway) Events() <-chan tun.Event { return g.events }
func (g *gateway) Read(b [][]byte, sizes []int, offset int) (int, error) {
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
	n, e := v.Read(b[0][offset:])
	if e != nil && e != io.EOF {
		return 0, e
	}
	sizes[0] = n
	return 1, nil
}
func (g *gateway) Write(bs [][]byte, offset int) (int, error) {
	for _, b := range bs {
		b = b[offset:]
		if len(b) == 0 {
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
	return len(bs), nil
}
func (g *gateway) Close() error {
	g.once.Do(func() { close(g.done); g.stack.Close(); g.ep.Close(); close(g.events) })
	return nil
}
