//go:build darwin || ios

package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/conn"
)

const (
	soNetServiceType = 0x1116 // SO_NET_SERVICE_TYPE
	netServiceTypeVI = 3      // NET_SERVICE_TYPE_VI (Interactive Video: WMM VI, low-latency Wi-Fi)
)

func newWireGuardBind() conn.Bind {
	return &appleWireGuardBind{}
}

type appleEndpoint struct {
	netip.AddrPort
}

func (e *appleEndpoint) ClearSrc()           {}
func (e *appleEndpoint) SrcToString() string { return "" }
func (e *appleEndpoint) DstToString() string { return e.AddrPort.String() }
func (e *appleEndpoint) DstToBytes() []byte {
	b, _ := e.AddrPort.MarshalBinary()
	return b
}
func (e *appleEndpoint) DstIP() netip.Addr { return e.AddrPort.Addr() }
func (e *appleEndpoint) SrcIP() netip.Addr { return netip.Addr{} }

type appleWireGuardBind struct {
	mu       sync.RWMutex
	ipv4     *net.UDPConn
	ipv6     *net.UDPConn
	profiler *latencyProfiler
}

func (b *appleWireGuardBind) setProfiler(p *latencyProfiler) {
	b.mu.Lock()
	b.profiler = p
	b.mu.Unlock()
}

func (b *appleWireGuardBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		return nil, err
	}
	if ap.Addr().Is4In6() {
		ap = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	}
	return &appleEndpoint{AddrPort: ap}, nil
}

func (b *appleWireGuardBind) BatchSize() int { return wireGuardBatchSize }

func (b *appleWireGuardBind) SetMark(mark uint32) error { return nil }

func appleUDPListenConfig() net.ListenConfig {
	return net.ListenConfig{
		Control: func(network, address string, c syscall.RawConn) error {
			var v6Err error
			if err := c.Control(func(fd uintptr) {
				_ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, soNetServiceType, netServiceTypeVI)
				// Step down from 4MB so iOS kern.ipc.maxsockbuf does not silently reject the whole call.
				for _, sz := range []int{4 << 20, 2 << 20, 1 << 20, 512 << 10} {
					if unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF, sz) == nil {
						break
					}
				}
				for _, sz := range []int{4 << 20, 2 << 20, 1 << 20, 512 << 10} {
					if unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_SNDBUF, sz) == nil {
						break
					}
				}
				if network == "udp6" {
					v6Err = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_V6ONLY, 1)
				}
			}); err != nil {
				return err
			}
			return v6Err
		},
	}
}

func listenAppleUDP(network string, port int) (*net.UDPConn, int, error) {
	lc := appleUDPListenConfig()
	pc, err := lc.ListenPacket(context.Background(), network, ":"+strconv.Itoa(port))
	if err != nil {
		return nil, 0, err
	}
	uc := pc.(*net.UDPConn)
	uaddr, err := net.ResolveUDPAddr(uc.LocalAddr().Network(), uc.LocalAddr().String())
	if err != nil {
		uc.Close()
		return nil, 0, err
	}
	return uc, uaddr.Port, nil
}

func (b *appleWireGuardBind) Open(uport uint16) ([]conn.ReceiveFunc, uint16, error) {
	return b.open(uport, listenAppleUDP)
}

func (b *appleWireGuardBind) open(uport uint16, listen func(string, int) (*net.UDPConn, int, error)) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.ipv4 != nil || b.ipv6 != nil {
		return nil, 0, conn.ErrBindAlreadyOpen
	}

	var v4conn, v6conn *net.UDPConn
	var port int
	var err error
	const maxAttempts = 10
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		port = int(uport)
		var v4port, v6port int
		v4conn, v4port, err = listen("udp4", port)
		if err == nil {
			port = v4port
		} else if !errors.Is(err, syscall.EAFNOSUPPORT) {
			return nil, 0, err
		}
		v6conn, v6port, err = listen("udp6", port)
		if err == nil {
			port = v6port
		} else if !errors.Is(err, syscall.EAFNOSUPPORT) {
			if v4conn != nil {
				v4conn.Close()
			}
			if uport == 0 && errors.Is(err, syscall.EADDRINUSE) && attempt < maxAttempts {
				continue
			}
			return nil, 0, err
		}
		break
	}
	if v4conn == nil && v6conn == nil {
		return nil, 0, syscall.EAFNOSUPPORT
	}

	var fns []conn.ReceiveFunc
	if v4conn != nil {
		b.ipv4 = v4conn
		fns = append(fns, b.makeAppleReceive(v4conn))
	}
	if v6conn != nil {
		b.ipv6 = v6conn
		fns = append(fns, b.makeAppleReceive(v6conn))
	}
	return fns, uint16(port), nil
}

func sockaddrToAddrPort(sa unix.Sockaddr) (netip.AddrPort, bool) {
	switch v := sa.(type) {
	case *unix.SockaddrInet4:
		return netip.AddrPortFrom(netip.AddrFrom4(v.Addr), uint16(v.Port)), true
	case *unix.SockaddrInet6:
		addr := netip.AddrFrom16(v.Addr)
		if addr.Is4In6() {
			addr = addr.Unmap()
		}
		return netip.AddrPortFrom(addr, uint16(v.Port)), true
	default:
		return netip.AddrPort{}, false
	}
}

func addrPortToSockaddr(ap netip.AddrPort) (unix.Sockaddr, bool) {
	addr := ap.Addr()
	if addr.Is4In6() {
		addr = addr.Unmap()
	}
	if addr.Is4() {
		return &unix.SockaddrInet4{Port: int(ap.Port()), Addr: addr.As4()}, true
	}
	if addr.Is6() && addr.Zone() == "" {
		return &unix.SockaddrInet6{Port: int(ap.Port()), Addr: addr.As16()}, true
	}
	return nil, false
}

func (b *appleWireGuardBind) makeAppleReceive(c *net.UDPConn) conn.ReceiveFunc {
	raw, _ := c.SyscallConn()
	return func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		n, addr, err := c.ReadFromUDPAddrPort(packets[0])
		if err != nil {
			return 0, err
		}
		if addr.Addr().Is4In6() {
			addr = netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port())
		}
		sizes[0] = n
		eps[0] = &appleEndpoint{AddrPort: addr}
		maxBatch := min(len(packets), len(sizes), len(eps))
		count := 1
		if maxBatch > 1 && raw != nil {
			_ = raw.Control(func(fd uintptr) {
				for count < maxBatch {
					rn, from, rerr := unix.Recvfrom(int(fd), packets[count], unix.MSG_DONTWAIT)
					if rerr != nil {
						if rerr == syscall.EINTR {
							continue
						}
						break
					}
					ap, ok := sockaddrToAddrPort(from)
					if !ok {
						continue
					}
					sizes[count] = rn
					eps[count] = &appleEndpoint{AddrPort: ap}
					count++
				}
			})
		}
		b.mu.RLock()
		prof := b.profiler
		b.mu.RUnlock()
		if prof != nil {
			prof.observeWGRecvBatch(count)
		}
		return count, nil
	}
}

func (b *appleWireGuardBind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	var err1, err2 error
	if b.ipv4 != nil {
		err1 = b.ipv4.Close()
		b.ipv4 = nil
	}
	if b.ipv6 != nil {
		err2 = b.ipv6.Close()
		b.ipv6 = nil
	}
	if err1 != nil {
		return err1
	}
	return err2
}

func (b *appleWireGuardBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	ae, ok := ep.(*appleEndpoint)
	if !ok {
		return conn.ErrWrongEndpointType
	}
	b.mu.RLock()
	var c *net.UDPConn
	if ae.Addr().Is6() {
		c = b.ipv6
	} else {
		c = b.ipv4
	}
	prof := b.profiler
	b.mu.RUnlock()
	if c == nil {
		return syscall.EAFNOSUPPORT
	}
	if len(bufs) == 0 {
		return nil
	}
	var t0 time.Time
	if prof != nil {
		t0 = time.Now()
	}
	var err error
	if len(bufs) == 1 {
		_, err = c.WriteToUDPAddrPort(bufs[0], ae.AddrPort)
	} else {
		err = sendBatchUDP(c, bufs, ae.AddrPort)
	}
	if prof != nil {
		prof.recordWGUDPSend(len(bufs), time.Since(t0))
	}
	return err
}

func sendBatchUDP(c *net.UDPConn, bufs [][]byte, ap netip.AddrPort) error {
	sa, ok := addrPortToSockaddr(ap)
	raw, rawErr := c.SyscallConn()
	if !ok || rawErr != nil {
		for _, buf := range bufs {
			if _, err := c.WriteToUDPAddrPort(buf, ap); err != nil {
				return err
			}
		}
		return nil
	}
	idx := 0
	var sendErr error
	if err := raw.Write(func(fd uintptr) bool {
		for idx < len(bufs) {
			if err := unix.Sendto(int(fd), bufs[idx], 0, sa); err != nil {
				if err == syscall.EINTR {
					continue
				}
				if err == syscall.EAGAIN || err == syscall.EWOULDBLOCK {
					return false
				}
				sendErr = err
				return true
			}
			idx++
		}
		return true
	}); err != nil {
		return err
	}
	return sendErr
}
