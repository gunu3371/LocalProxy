//go:build (darwin || ios) && cgo

package main

/*
#cgo CFLAGS: -fblocks
#cgo LDFLAGS: -framework Network
#include <netinet/in.h>
#include <stdlib.h>
#include "network_apple.h"
*/
import "C"

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"runtime/cgo"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

const (
	networkChunkSize   = 128 * 1024
	readPipelineDepth  = 4
	writePipelineDepth = 4
	waitingGracePeriod = 4 * time.Second
	networkLoopback    = C.nw_interface_type_loopback
)

var cellularMonitor sync.Once
var cellularMonitorReady = make(chan struct{})
var cellularMonitorReadyOnce sync.Once
var cellularConnections sync.Map

//export lpNetworkCellularMonitorReady
func lpNetworkCellularMonitorReady() {
	cellularMonitorReadyOnce.Do(func() { close(cellularMonitorReady) })
}

func waitForCellularMonitor(ctx context.Context) {
	cellularMonitor.Do(func() { C.lp_network_monitor_cellular() })
	select {
	case <-cellularMonitorReady:
		return
	default:
	}
	timer := time.NewTimer(200 * time.Millisecond)
	defer timer.Stop()
	select {
	case <-cellularMonitorReady:
	case <-timer.C:
	case <-ctx.Done():
	}
}

type networkConn struct {
	network, address string
	local, remote    net.Addr
	udp              bool
	cellular         bool
	ready, closed    chan struct{}
	waiting          chan struct{}
	waitingOnce      sync.Once

	mu              sync.Mutex
	conn            C.nw_connection_t
	lastState       C.int
	connectErr      error
	closeErr        error
	receiveInFlight bool
	receiveEnded    bool
	sendErr         error

	readMu       sync.Mutex
	readDeadline networkDeadline
	receiveCh    chan networkRead
	unread       []byte
	readErr      error

	writeMu       sync.Mutex
	writeDeadline networkDeadline
	sendSem       chan struct{}
	writeClosed   bool
}

type sendToken struct {
	conn *networkConn
	done chan error
}

type networkRead struct {
	bytes []byte
	err   error
	final bool
}

var (
	wellKnownNAT64Prefix = [12]byte{0x00, 0x64, 0xff, 0x9b}
	nat64Mu              sync.RWMutex
	nat64Prefix          = wellKnownNAT64Prefix
	nat64Discovered      bool
	nat64Gen             uint64
)

func currentNAT64Prefix() [12]byte {
	nat64Mu.RLock()
	p := nat64Prefix
	nat64Mu.RUnlock()
	return p
}

func formatNAT64Prefix(p [12]byte) string {
	var b [16]byte
	copy(b[:12], p[:])
	return netip.AddrFrom16(b).String() + "/96"
}

// extractNAT64Prefix extracts the 96-bit NAT64 prefix from an RFC 7050
// ipv4only.arpa AAAA response (ending in 192.0.0.170 or 192.0.0.171).
func extractNAT64Prefix(addr netip.Addr) ([12]byte, bool) {
	if !addr.Is6() || addr.Is4In6() {
		return [12]byte{}, false
	}
	b := addr.As16()
	if b[12] == 192 && b[13] == 0 && b[14] == 0 && (b[15] == 170 || b[15] == 171) {
		var prefix [12]byte
		copy(prefix[:], b[:12])
		return prefix, true
	}
	return [12]byte{}, false
}

//export lpNetworkCellularNAT64Refresh
func lpNetworkCellularNAT64Refresh(ifIndex C.uint32_t) {
	nat64Mu.Lock()
	nat64Gen++
	gen := nat64Gen
	nat64Mu.Unlock()
	go func() {
		var conn net.Conn
		for _, backoff := range []time.Duration{0, 500 * time.Millisecond, 1500 * time.Millisecond} {
			if backoff > 0 {
				time.Sleep(backoff)
			}
			nat64Mu.RLock()
			current := nat64Gen == gen
			nat64Mu.RUnlock()
			if !current {
				return
			}
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			var err error
			conn, err = dialNetworkFramework(ctx, "udp", "ipv4only.arpa:53", C.nw_interface_type_cellular)
			cancel()
			if err == nil {
				break
			}
		}
		if conn == nil {
			return
		}
		remote := conn.RemoteAddr()
		conn.Close()
		ua, ok := remote.(*net.UDPAddr)
		if !ok || ua == nil {
			return
		}
		addr, ok := netip.AddrFromSlice(ua.IP)
		if !ok {
			return
		}
		prefix, ok := extractNAT64Prefix(addr.Unmap())
		if !ok {
			return
		}
		nat64Mu.Lock()
		if nat64Gen == gen && (prefix != nat64Prefix || !nat64Discovered) {
			nat64Prefix = prefix
			nat64Discovered = true
			nat64Mu.Unlock()
			logf("Cellular NAT64 prefix discovered: %s (if=%d)", formatNAT64Prefix(prefix), uint32(ifIndex))
			return
		}
		nat64Mu.Unlock()
	}()
}

func synthesizeNAT64(ip4 netip.Addr) netip.Addr {
	return synthesizeNAT64WithPrefix(currentNAT64Prefix(), ip4)
}

func synthesizeNAT64WithPrefix(prefix [12]byte, ip4 netip.Addr) netip.Addr {
	b := ip4.As4()
	var out [16]byte
	copy(out[:12], prefix[:])
	copy(out[12:], b[:])
	return netip.AddrFrom16(out)
}

func dialCellular(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	waitForCellularMonitor(ctx)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var cIdx C.uint32_t
	var cV4, cV6 C.bool
	C.lp_network_cellular_caps(&cIdx, &cV4, &cV6)
	cellIdx, hasV4, hasV6 := uint32(cIdx), bool(cV4), bool(cV6)

	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		address = net.JoinHostPort(ip.String(), port)
		switch {
		case cellIdx != 0 && ip.Is6() && hasV6:
			return dialBoundCellularBSD(ctx, network+"6", address, cellIdx)
		case cellIdx != 0 && ip.Is4() && !hasV4 && hasV6:
			// On IPv6-only cellular (464XLAT/NAT64) while Wi-Fi is connected,
			// Network.framework fails IPv4 literals with path=unsatisfied.
			// Binding a native IPv6 socket to the cellular interface via NAT64
			// routes directly over cellular at full BSD socket speed.
			nat64Addr := net.JoinHostPort(synthesizeNAT64(ip).String(), port)
			return dialBoundCellularBSD(ctx, network+"6", nat64Addr, cellIdx)
		case cellIdx != 0 && ip.Is4() && hasV4:
			return dialBoundCellularBSD(ctx, network+"4", address, cellIdx)
		}
	}
	return dialNetworkFramework(ctx, network, address, C.nw_interface_type_cellular)
}

type cellularBSDConn struct {
	net.Conn
}

func (c *cellularBSDConn) Close() error {
	cellularConnections.Delete(c)
	return c.Conn.Close()
}

func (c *cellularBSDConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

func dialBoundCellularBSD(ctx context.Context, network, address string, ifIndex uint32) (net.Conn, error) {
	if ifIndex == 0 {
		return nil, syscall.ENETUNREACH
	}
	d := net.Dialer{
		Timeout: 15 * time.Second,
		Control: func(netName, addr string, c syscall.RawConn) error {
			var sockErr error
			if err := c.Control(func(fd uintptr) {
				if strings.HasSuffix(netName, "6") {
					sockErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, 125 /* IPV6_BOUND_IF */, int(ifIndex))
				} else {
					sockErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, C.IP_BOUND_IF, int(ifIndex))
				}
				// Leave SO_RCVBUF unset: setting it disables iOS receive
				// window auto-tuning and caps each flow at rcvbuf/RTT.
			}); err != nil {
				return err
			}
			return sockErr
		},
	}
	conn, err := d.DialContext(ctx, network, address)
	if err != nil {
		return nil, err
	}
	wrapped := &cellularBSDConn{Conn: conn}
	cellularConnections.Store(wrapped, struct{}{})
	if uint32(C.lp_network_cellular_interface_index()) != ifIndex {
		wrapped.Close()
		return nil, syscall.ENETDOWN
	}
	return wrapped, nil
}

func listenCellularUDP(ctx context.Context, ipv6 bool) (net.PacketConn, error) {
	waitForCellularMonitor(ctx)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var cIdx C.uint32_t
	var cV4, cV6 C.bool
	C.lp_network_cellular_caps(&cIdx, &cV4, &cV6)
	cellIdx, hasV4, hasV6 := uint32(cIdx), bool(cV4), bool(cV6)
	if cellIdx == 0 {
		return nil, fmt.Errorf("cellular UDP path unavailable: %w", syscall.ENETUNREACH)
	}
	if ipv6 {
		if !hasV6 {
			return nil, fmt.Errorf("cellular IPv6 UDP path unavailable: %w", syscall.ENETUNREACH)
		}
		conn, err := listenBoundCellularUDP(ctx, "udp6", cellIdx)
		if err != nil {
			return nil, err
		}
		return trackCellularPacketConn(&cellularUDPPacketConn{PacketConn: conn, interfaceIndex: cIdx, ipv6: true}, cIdx)
	}
	if !hasV4 && hasV6 {
		conn, err := listenBoundCellularUDP(ctx, "udp6", cellIdx)
		if err != nil {
			return nil, err
		}
		return trackCellularPacketConn(&cellularUDP6NAT64Conn{PacketConn: conn, interfaceIndex: cIdx}, cIdx)
	}
	if !hasV4 {
		return nil, fmt.Errorf("cellular IPv4 UDP path unavailable: %w", syscall.ENETUNREACH)
	}
	conn, err := listenBoundCellularUDP(ctx, "udp4", cellIdx)
	if err != nil {
		return nil, err
	}
	return trackCellularPacketConn(&cellularUDPPacketConn{PacketConn: conn, interfaceIndex: cIdx, ipv6: false}, cIdx)
}

func listenBoundCellularUDP(ctx context.Context, network string, ifIndex uint32) (net.PacketConn, error) {
	if ifIndex == 0 {
		return nil, syscall.ENETUNREACH
	}
	addr := "0.0.0.0:0"
	if network == "udp6" {
		addr = "[::]:0"
	}
	lc := net.ListenConfig{
		Control: func(netName, _ string, c syscall.RawConn) error {
			var sockErr error
			if err := c.Control(func(fd uintptr) {
				if strings.HasSuffix(netName, "6") {
					sockErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, 125 /* IPV6_BOUND_IF */, int(ifIndex))
				} else {
					sockErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, C.IP_BOUND_IF, int(ifIndex))
				}
			}); err != nil {
				return err
			}
			return sockErr
		},
	}
	return lc.ListenPacket(ctx, network, addr)
}

func trackCellularPacketConn(conn net.PacketConn, index C.uint32_t) (net.PacketConn, error) {
	cellularConnections.Store(conn, struct{}{})
	if index != C.lp_network_cellular_interface_index() {
		conn.Close()
		return nil, syscall.ENETDOWN
	}
	return conn, nil
}

type cellularUDPPacketConn struct {
	net.PacketConn
	interfaceIndex C.uint32_t
	ipv6           bool
}

func (c *cellularUDPPacketConn) Close() error {
	cellularConnections.Delete(c)
	return c.PacketConn.Close()
}

func (c *cellularUDPPacketConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	var index C.uint32_t
	var hasV4, hasV6 C.bool
	C.lp_network_cellular_caps(&index, &hasV4, &hasV6)
	if c.interfaceIndex != index || (c.ipv6 && !bool(hasV6)) || (!c.ipv6 && !bool(hasV4)) {
		return 0, syscall.ENETDOWN
	}
	return c.PacketConn.WriteTo(b, addr)
}

type cellularUDP6NAT64Conn struct {
	net.PacketConn
	interfaceIndex C.uint32_t
}

func (c *cellularUDP6NAT64Conn) Close() error {
	cellularConnections.Delete(c)
	return c.PacketConn.Close()
}

func (c *cellularUDP6NAT64Conn) WriteTo(b []byte, addr net.Addr) (int, error) {
	var index C.uint32_t
	var hasV6 C.bool
	C.lp_network_cellular_caps(&index, nil, &hasV6)
	if c.interfaceIndex != index || !bool(hasV6) {
		return 0, syscall.ENETDOWN
	}
	ua, ok := addr.(*net.UDPAddr)
	if !ok || ua == nil {
		return 0, os.ErrInvalid
	}
	ip4, ok := netip.AddrFromSlice(ua.IP)
	if !ok || !ip4.Unmap().Is4() {
		return 0, os.ErrInvalid
	}
	dst6 := synthesizeNAT64(ip4.Unmap())
	return c.PacketConn.WriteTo(b, &net.UDPAddr{IP: dst6.AsSlice(), Port: ua.Port})
}

func extractNAT64IPv4(src6 netip.Addr, prefix [12]byte) (netip.Addr, bool) {
	if !src6.Is6() || src6.Is4In6() {
		return netip.Addr{}, false
	}
	raw := src6.As16()
	if [12]byte(raw[:12]) != prefix {
		return netip.Addr{}, false
	}
	return netip.AddrFrom4([4]byte{raw[12], raw[13], raw[14], raw[15]}), true
}

func (c *cellularUDP6NAT64Conn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		n, addr, err := c.PacketConn.ReadFrom(p)
		if err != nil {
			return 0, nil, err
		}
		ua, ok := addr.(*net.UDPAddr)
		if !ok || ua == nil {
			continue
		}
		src6, ok := netip.AddrFromSlice(ua.IP)
		if !ok {
			continue
		}
		ip4, ok := extractNAT64IPv4(src6, currentNAT64Prefix())
		if !ok {
			continue
		}
		return n, &net.UDPAddr{IP: ip4.AsSlice(), Port: ua.Port}, nil
	}
}

func cellularStatusSummary() map[string]any {
	var cIdx C.uint32_t
	var cV4, cV6 C.bool
	C.lp_network_cellular_caps(&cIdx, &cV4, &cV6)
	var monBuf [160]C.char
	C.lp_network_cellular_monitor_info(&monBuf[0], C.size_t(len(monBuf)))
	nat64Mu.RLock()
	prefixStr := formatNAT64Prefix(nat64Prefix)
	discovered := nat64Discovered
	nat64Mu.RUnlock()
	return map[string]any{
		"monitor":         C.GoString(&monBuf[0]),
		"cellularIndex":   uint32(cIdx),
		"hasV4":           bool(cV4),
		"hasV6":           bool(cV6),
		"nat64Prefix":     prefixStr,
		"nat64Discovered": discovered,
	}
}

func probeCellularEgress() map[string]any {
	cellularMonitor.Do(func() { C.lp_network_monitor_cellular() })
	var monBuf [160]C.char
	C.lp_network_cellular_monitor_info(&monBuf[0], C.size_t(len(monBuf)))
	cellIdx := uint32(C.lp_network_cellular_interface_index())

	ifaces := []map[string]any{}
	if list, err := net.Interfaces(); err == nil {
		for _, iface := range list {
			if !strings.HasPrefix(iface.Name, "pdp_ip") && !strings.HasPrefix(iface.Name, "en") {
				continue
			}
			addrs := []string{}
			if a, err := iface.Addrs(); err == nil {
				for _, x := range a {
					addrs = append(addrs, x.String())
				}
			}
			ifaces = append(ifaces, map[string]any{
				"name":  iface.Name,
				"index": iface.Index,
				"flags": iface.Flags.String(),
				"addrs": addrs,
			})
		}
	}

	runProbe := func(fn func(context.Context) (net.Conn, error)) map[string]any {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		t0 := time.Now()
		c, err := fn(ctx)
		ms := roundMs(float64(time.Since(t0).Nanoseconds()) / 1e6)
		if err != nil {
			return map[string]any{"ok": false, "ms": ms, "error": err.Error()}
		}
		local := ""
		if c.LocalAddr() != nil {
			local = c.LocalAddr().String()
		}
		c.Close()
		return map[string]any{"ok": true, "ms": ms, "local": local}
	}

	nat64Mu.RLock()
	prefixStr := formatNAT64Prefix(nat64Prefix)
	discovered := nat64Discovered
	nat64Mu.RUnlock()

	results := map[string]any{
		"monitor":         C.GoString(&monBuf[0]),
		"cellularIndex":   cellIdx,
		"nat64Prefix":     prefixStr,
		"nat64Discovered": discovered,
		"interfaces":      ifaces,
		"nw_type_v4": runProbe(func(ctx context.Context) (net.Conn, error) {
			return dialNetworkFramework(ctx, "tcp", "1.0.0.1:443", C.nw_interface_type_cellular)
		}),
		"nw_type_v6": runProbe(func(ctx context.Context) (net.Conn, error) {
			return dialNetworkFramework(ctx, "tcp", "[2606:4700:4700::1111]:443", C.nw_interface_type_cellular)
		}),
		"bsd_bound_v4": runProbe(func(ctx context.Context) (net.Conn, error) {
			return dialBoundCellularBSD(ctx, "tcp4", "1.0.0.1:443", cellIdx)
		}),
		"bsd_bound_v6": runProbe(func(ctx context.Context) (net.Conn, error) {
			return dialBoundCellularBSD(ctx, "tcp6", "[2606:4700:4700::1111]:443", cellIdx)
		}),
		"bsd_nat64_v4": runProbe(func(ctx context.Context) (net.Conn, error) {
			return dialBoundCellularBSD(ctx, "tcp6", net.JoinHostPort(synthesizeNAT64(netip.MustParseAddr("1.0.0.1")).String(), "443"), cellIdx)
		}),
	}
	return results
}

func cellularICMPOpener() func() (net.PacketConn, error) {
	cellularMonitor.Do(func() { C.lp_network_monitor_cellular() })
	return listenCellularICMP
}

func listenCellularICMP() (net.PacketConn, error) {
	waitForCellularMonitor(context.Background())
	var index C.uint32_t
	var hasV4, hasV6 C.bool
	C.lp_network_cellular_caps(&index, &hasV4, &hasV6)
	if index == 0 {
		return nil, fmt.Errorf("cellular ICMP path unavailable: %w", syscall.ENETUNREACH)
	}
	if !bool(hasV4) && bool(hasV6) {
		conn, err := listenBoundICMPv6(uint32(index))
		if err != nil {
			return nil, err
		}
		return trackCellularICMP(&cellularICMPv6NAT64Conn{PacketConn: conn, interfaceIndex: index}, index)
	}
	conn, err := listenBoundICMP(uint32(index))
	if err != nil {
		return nil, err
	}
	return trackCellularICMP(&cellularICMPConn{PacketConn: conn, interfaceIndex: index}, index)
}

func cellularICMPv6Opener() func() (net.PacketConn, error) {
	cellularMonitor.Do(func() { C.lp_network_monitor_cellular() })
	return listenCellularICMPv6
}

func listenCellularICMPv6() (net.PacketConn, error) {
	waitForCellularMonitor(context.Background())
	var index C.uint32_t
	var hasV6 C.bool
	C.lp_network_cellular_caps(&index, nil, &hasV6)
	if index == 0 || !bool(hasV6) {
		return nil, fmt.Errorf("cellular ICMPv6 path unavailable: %w", syscall.ENETUNREACH)
	}
	conn, err := listenBoundICMPv6(uint32(index))
	if err != nil {
		return nil, err
	}
	return trackCellularICMP(&cellularICMPv6Conn{PacketConn: conn, interfaceIndex: index}, index)
}

func trackCellularICMP(conn net.PacketConn, index C.uint32_t) (net.PacketConn, error) {
	cellularConnections.Store(conn, struct{}{})
	if index != C.lp_network_cellular_interface_index() {
		conn.Close()
		return nil, syscall.ENETDOWN
	}
	return conn, nil
}

type cellularICMPv6Conn struct {
	net.PacketConn
	interfaceIndex C.uint32_t
}

func (c *cellularICMPv6Conn) Close() error {
	cellularConnections.Delete(c)
	return c.PacketConn.Close()
}

func (c *cellularICMPv6Conn) WriteTo(b []byte, addr net.Addr) (int, error) {
	var index C.uint32_t
	var hasV6 C.bool
	C.lp_network_cellular_caps(&index, nil, &hasV6)
	if c.interfaceIndex != index || !bool(hasV6) {
		return 0, syscall.ENETDOWN
	}
	return c.PacketConn.WriteTo(b, addr)
}

type cellularICMPv6NAT64Conn struct {
	net.PacketConn
	interfaceIndex C.uint32_t
}

func (c *cellularICMPv6NAT64Conn) Close() error {
	cellularConnections.Delete(c)
	return c.PacketConn.Close()
}

func (c *cellularICMPv6NAT64Conn) WriteTo(b []byte, addr net.Addr) (int, error) {
	if c.interfaceIndex != C.lp_network_cellular_interface_index() {
		return 0, syscall.ENETDOWN
	}
	ua, ok := addr.(*net.UDPAddr)
	if !ok || ua == nil {
		return 0, os.ErrInvalid
	}
	ip4, ok := netip.AddrFromSlice(ua.IP)
	if !ok || !ip4.Unmap().Is4() {
		return 0, os.ErrInvalid
	}
	if len(b) < 8 || b[0] != 8 || b[1] != 0 {
		return 0, os.ErrInvalid
	}
	// Translate ICMPv4 Echo Request (type=8) to ICMPv6 Echo Request (type=128).
	out := make([]byte, len(b))
	copy(out, b)
	out[0] = 128
	out[1] = 0
	out[2] = 0
	out[3] = 0
	dst6 := synthesizeNAT64(ip4.Unmap())
	return c.PacketConn.WriteTo(out, &net.UDPAddr{IP: dst6.AsSlice()})
}

func (c *cellularICMPv6NAT64Conn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		n, addr, err := c.PacketConn.ReadFrom(p)
		if err != nil {
			return 0, nil, err
		}
		if n < 8 || p[0] != 129 || p[1] != 0 {
			continue
		}
		var srcIP net.IP
		switch a := addr.(type) {
		case *net.UDPAddr:
			srcIP = a.IP
		case *net.IPAddr:
			srcIP = a.IP
		}
		src6, ok := netip.AddrFromSlice(srcIP)
		if !ok || !src6.Is6() || src6.Is4In6() {
			continue
		}
		prefix := currentNAT64Prefix()
		raw := src6.As16()
		if [12]byte(raw[:12]) != prefix {
			continue
		}
		// Translate ICMPv6 Echo Reply (type=129) back to ICMPv4 Echo Reply (type=0).
		p[0] = 0
		p[1] = 0
		p[2] = 0
		p[3] = 0
		csum := internetChecksum(p[:n])
		p[2] = byte(csum >> 8)
		p[3] = byte(csum)
		ip4 := net.IPv4(raw[12], raw[13], raw[14], raw[15])
		return n, &net.UDPAddr{IP: ip4}, nil
	}
}

func listenBoundICMPv6(interfaceIndex uint32) (net.PacketConn, error) {
	if interfaceIndex == 0 {
		return nil, syscall.ENETUNREACH
	}
	syscall.ForkLock.RLock()
	fd, err := syscall.Socket(syscall.AF_INET6, syscall.SOCK_DGRAM, syscall.IPPROTO_ICMPV6)
	if err == nil {
		syscall.CloseOnExec(fd)
	}
	syscall.ForkLock.RUnlock()
	if err != nil {
		return nil, os.NewSyscallError("socket (ICMPv6)", err)
	}
	file := os.NewFile(uintptr(fd), "bound IPv6 ICMP socket")
	defer file.Close()
	if err := syscall.SetsockoptInt(fd, syscall.IPPROTO_IPV6, 125 /* IPV6_BOUND_IF */, int(interfaceIndex)); err != nil {
		return nil, os.NewSyscallError("setsockopt IPV6_BOUND_IF (ICMPv6)", err)
	}
	if err := syscall.Bind(fd, &syscall.SockaddrInet6{}); err != nil {
		return nil, os.NewSyscallError("bind (ICMPv6)", err)
	}
	return net.FilePacketConn(file)
}

type cellularICMPConn struct {
	net.PacketConn
	interfaceIndex C.uint32_t
}

func (c *cellularICMPConn) Close() error {
	cellularConnections.Delete(c)
	return c.PacketConn.Close()
}

func (c *cellularICMPConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	if c.interfaceIndex != C.lp_network_cellular_interface_index() {
		return 0, syscall.ENETDOWN
	}
	return c.PacketConn.WriteTo(b, addr)
}

func listenBoundICMP(interfaceIndex uint32) (net.PacketConn, error) {
	if interfaceIndex == 0 {
		return nil, syscall.ENETUNREACH
	}
	syscall.ForkLock.RLock()
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, syscall.IPPROTO_ICMP)
	if err == nil {
		syscall.CloseOnExec(fd)
	}
	syscall.ForkLock.RUnlock()
	if err != nil {
		return nil, os.NewSyscallError("socket (ICMP)", err)
	}
	file := os.NewFile(uintptr(fd), "bound IPv4 ICMP socket")
	defer file.Close()
	if err := syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, C.IP_BOUND_IF, int(interfaceIndex)); err != nil {
		return nil, os.NewSyscallError("setsockopt IP_BOUND_IF (ICMP)", err)
	}
	if err := syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, C.IP_STRIPHDR, 1); err != nil {
		return nil, os.NewSyscallError("setsockopt IP_STRIPHDR (ICMP)", err)
	}
	if err := syscall.Bind(fd, &syscall.SockaddrInet4{}); err != nil {
		return nil, os.NewSyscallError("bind (ICMP)", err)
	}
	return net.FilePacketConn(file)
}

func dialNetworkFramework(ctx context.Context, network, address string, required C.nw_interface_type_t) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if network != "tcp" && network != "udp" {
		return nil, net.UnknownNetworkError(network)
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	if host == "" || strings.ContainsRune(host, 0) {
		return nil, &net.AddrError{Err: "invalid host", Addr: address}
	}
	cHost, cPort := C.CString(host), C.CString(port)
	udp := network == "udp"
	native := C.lp_network_create(cHost, cPort, C.bool(udp), required)
	C.free(unsafe.Pointer(cHost))
	C.free(unsafe.Pointer(cPort))
	if native == nil {
		return nil, &net.AddrError{Err: "cannot create connection", Addr: address}
	}
	conn := &networkConn{
		network: network, address: address, udp: udp, conn: native,
		cellular: required == C.nw_interface_type_cellular,
		ready:    make(chan struct{}), closed: make(chan struct{}),
		waiting:   make(chan struct{}),
		receiveCh: make(chan networkRead, readPipelineDepth),
		sendSem:   make(chan struct{}, writePipelineDepth),
	}
	conn.mu.Lock()
	C.lp_network_start(native, C.uintptr_t(cgo.NewHandle(conn)))
	conn.mu.Unlock()
	var waitTimedOut bool
	select {
	case <-conn.ready:
	case <-conn.closed:
		return nil, conn.closedError()
	case <-conn.waiting:
		timer := time.NewTimer(waitingGracePeriod)
		select {
		case <-conn.ready:
			timer.Stop()
		case <-conn.closed:
			timer.Stop()
			return nil, conn.closedError()
		case <-ctx.Done():
			timer.Stop()
		case <-timer.C:
			conn.mu.Lock()
			stillWaiting := conn.lastState == C.nw_connection_state_waiting
			conn.mu.Unlock()
			if stillWaiting {
				waitTimedOut = true
			} else {
				// Connection moved back to preparing; let the main dial timeout govern it.
				select {
				case <-conn.ready:
				case <-conn.closed:
					return nil, conn.closedError()
				case <-ctx.Done():
				}
			}
		}
	case <-ctx.Done():
	}
	if err := ctx.Err(); err != nil || waitTimedOut {
		var diag [128]C.char
		conn.mu.Lock()
		reason := conn.connectErr
		state := conn.lastState
		if conn.conn != nil {
			C.lp_network_diagnose(conn.conn, &diag[0], C.size_t(len(diag)))
		}
		conn.mu.Unlock()
		conn.Close()
		diagStr := C.GoString(&diag[0])
		if waitTimedOut {
			if reason != nil {
				return nil, fmt.Errorf("%w (%v; state=%s %s)", syscall.ENETUNREACH, reason, networkStateName(state), diagStr)
			}
			return nil, fmt.Errorf("%w (state=%s %s)", syscall.ENETUNREACH, networkStateName(state), diagStr)
		}
		if err == context.DeadlineExceeded {
			if reason != nil {
				return nil, fmt.Errorf("%w (%v; state=%s %s)", err, reason, networkStateName(state), diagStr)
			}
			return nil, fmt.Errorf("%w (state=%s %s)", err, networkStateName(state), diagStr)
		}
		return nil, err
	}

	var path C.struct_lp_network_path
	conn.mu.Lock()
	matched := conn.conn != nil && bool(C.lp_network_path(conn.conn, required, &path))
	if matched && conn.cellular {
		cellularConnections.Store(conn, struct{}{})
	}
	closeErr := conn.closeErr
	conn.mu.Unlock()
	if !matched {
		conn.Close()
		if closeErr != nil {
			return nil, closeErr
		}
		return nil, fmt.Errorf("required network path unavailable: %w", syscall.ENETUNREACH)
	}
	conn.local = conn.endpoint(C.GoString(&path.local_host[0]), int(path.local_port), nil)
	conn.remote = conn.endpoint(C.GoString(&path.remote_host[0]), int(path.remote_port), networkEndpoint{network, address})
	return conn, nil
}

//export lpNetworkCellularUnavailable
func lpNetworkCellularUnavailable() {
	nat64Mu.Lock()
	nat64Gen++
	nat64Prefix = wellKnownNAT64Prefix
	nat64Discovered = false
	nat64Mu.Unlock()

	cellularConnections.Range(func(key, _ any) bool {
		switch conn := key.(type) {
		case *networkConn:
			if conn.closeWithError(syscall.ENETDOWN) {
				logf("Cellular %s %s: %v", conn.network, conn.address, syscall.ENETDOWN)
			}
		case *cellularBSDConn:
			conn.Close()
		case net.PacketConn:
			conn.Close()
		}
		return true
	})
}

//export lpNetworkState
func lpNetworkState(raw C.uintptr_t, state, domain, code C.int) {
	handle := cgo.Handle(raw)
	conn := handle.Value().(*networkConn)
	err := networkFrameworkError(domain, code)
	switch state {
	case C.nw_connection_state_ready:
		conn.mu.Lock()
		conn.lastState = state
		conn.mu.Unlock()
		close(conn.ready)
		return
	case C.nw_connection_state_preparing:
		conn.mu.Lock()
		conn.lastState = state
		conn.mu.Unlock()
		return
	case C.nw_connection_state_waiting:
		conn.mu.Lock()
		conn.lastState = state
		conn.connectErr = err
		conn.mu.Unlock()
		conn.waitingOnce.Do(func() { close(conn.waiting) })
		return
	}
	// The native handlers guarantee a single terminal notification.
	handle.Delete()
	select {
	case <-conn.ready:
		// Pending I/O reports EOF or the transport error. Cancelling here can
		// cut off data that Network.framework received just before a TCP FIN.
		return
	default:
	}
	conn.closeWithError(err)
}

func networkStateName(state C.int) string {
	switch state {
	case C.nw_connection_state_invalid:
		return "invalid"
	case C.nw_connection_state_waiting:
		return "waiting"
	case C.nw_connection_state_preparing:
		return "preparing"
	case C.nw_connection_state_ready:
		return "ready"
	case C.nw_connection_state_failed:
		return "failed"
	case C.nw_connection_state_cancelled:
		return "cancelled"
	default:
		return fmt.Sprintf("state(%d)", state)
	}
}

func networkFrameworkError(domain, code C.int) error {
	switch domain {
	case 0:
		return nil
	case C.nw_error_domain_posix:
		return syscall.Errno(code)
	case C.nw_error_domain_dns:
		return &net.DNSError{Err: fmt.Sprintf("Network.framework DNS error %d", code)}
	default:
		return fmt.Errorf("Network.framework error %d:%d", domain, code)
	}
}

type networkEndpoint struct {
	network, address string
}

func (a networkEndpoint) Network() string { return a.network }
func (a networkEndpoint) String() string  { return a.address }

func (c *networkConn) endpoint(host string, port int, fallback net.Addr) net.Addr {
	ip, err := netip.ParseAddr(host)
	if err != nil && fallback != nil {
		return fallback
	}
	if c.udp {
		return &net.UDPAddr{IP: ip.AsSlice(), Port: port, Zone: ip.Zone()}
	}
	return &net.TCPAddr{IP: ip.AsSlice(), Port: port, Zone: ip.Zone()}
}

func (c *networkConn) LocalAddr() net.Addr  { return c.local }
func (c *networkConn) RemoteAddr() net.Addr { return c.remote }

func (c *networkConn) closedError() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.closeErr
}

func (c *networkConn) closeWithError(err error) bool {
	c.mu.Lock()
	if c.conn == nil {
		c.mu.Unlock()
		return false
	}
	if err == nil {
		err = net.ErrClosed
	}
	c.closeErr = err
	close(c.closed)
	if c.cellular {
		cellularConnections.Delete(c)
	}
	c.readDeadline.set(time.Time{})
	c.writeDeadline.set(time.Time{})
	native := c.conn
	c.conn = nil
	c.mu.Unlock()
	C.lp_network_close(native)
	return true
}

func (c *networkConn) Close() error {
	c.closeWithError(nil)
	return nil
}

// Caller holds c.mu.
func (c *networkConn) kickReceiveLocked() {
	if c.conn == nil || c.receiveInFlight || c.receiveEnded {
		return
	}
	if len(c.receiveCh) >= cap(c.receiveCh) {
		return
	}
	c.receiveInFlight = true
	token := cgo.NewHandle(c)
	C.lp_network_receive(c.conn, C.bool(c.udp), C.uint32_t(networkChunkSize), C.uintptr_t(token))
}

func (c *networkConn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	select {
	case <-c.closed:
		return 0, c.closedError()
	default:
	}
	select {
	case <-c.readDeadline.wait():
		return 0, os.ErrDeadlineExceeded
	default:
	}
	if len(p) == 0 && !c.udp {
		return 0, nil
	}
	for len(c.unread) == 0 && c.readErr == nil {
		expired := c.readDeadline.wait()
		select {
		case <-expired:
			return 0, os.ErrDeadlineExceeded
		default:
		}
		c.mu.Lock()
		if c.conn == nil && len(c.receiveCh) == 0 {
			err := c.closeErr
			c.mu.Unlock()
			return 0, err
		}
		c.kickReceiveLocked()
		c.mu.Unlock()
		select {
		case result := <-c.receiveCh:
			c.mu.Lock()
			c.kickReceiveLocked()
			c.mu.Unlock()
			c.unread = result.bytes
			c.readErr = result.err
			if !c.udp && result.final && result.err == nil {
				c.readErr = io.EOF
			}
			if c.udp {
				n := copy(p, c.unread)
				c.unread = nil // UDP truncates any excess from this datagram.
				return n, result.err
			}
		case <-expired:
			// Keep the receive pipeline active for a later Read.
			return 0, os.ErrDeadlineExceeded
		case <-c.closed:
			return 0, c.closedError()
		}
	}
	if len(c.unread) == 0 {
		return 0, c.readErr
	}
	n := copy(p, c.unread)
	c.unread = c.unread[n:]
	return n, nil
}

//export lpNetworkReceive
func lpNetworkReceive(raw C.uintptr_t, bytes unsafe.Pointer, size C.size_t, final C.bool, domain, code C.int) {
	handle := cgo.Handle(raw)
	c := handle.Value().(*networkConn)
	handle.Delete()
	err := networkFrameworkError(domain, code)
	var data []byte
	if size > 0 {
		data = C.GoBytes(bytes, C.int(size))
	}
	item := networkRead{bytes: data, err: err, final: bool(final)}
	select {
	case c.receiveCh <- item:
	case <-c.closed:
	}
	c.mu.Lock()
	c.receiveInFlight = false
	if err != nil || (!c.udp && bool(final)) {
		c.receiveEnded = true
	} else {
		c.kickReceiveLocked()
	}
	c.mu.Unlock()
}

func (c *networkConn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.writeClosed {
		return 0, net.ErrClosed
	}
	if c.udp {
		if len(p) > 65535 {
			return 0, syscall.EMSGSIZE
		}
		if err := c.send(p, false); err != nil {
			return 0, err
		}
		return len(p), nil
	}
	var written int
	for written < len(p) {
		end := min(written+networkChunkSize, len(p))
		if err := c.send(p[written:end], false); err != nil {
			return written, err
		}
		written = end
	}
	return written, nil
}

func (c *networkConn) CloseWrite() error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.udp || c.writeClosed {
		return nil
	}
	if err := c.send(nil, true); err != nil {
		return err
	}
	c.writeClosed = true
	return nil
}

func (c *networkConn) send(p []byte, final bool) error {
	expired := c.writeDeadline.wait()
	select {
	case <-expired:
		return os.ErrDeadlineExceeded
	default:
	}
	c.mu.Lock()
	if c.conn == nil {
		err := c.closeErr
		c.mu.Unlock()
		return err
	}
	if c.sendErr != nil {
		err := c.sendErr
		c.mu.Unlock()
		return err
	}
	c.mu.Unlock()

	select {
	case c.sendSem <- struct{}{}:
	case <-expired:
		return os.ErrDeadlineExceeded
	case <-c.closed:
		return c.closedError()
	}

	c.mu.Lock()
	if c.conn == nil {
		err := c.closeErr
		c.mu.Unlock()
		<-c.sendSem
		return err
	}
	if c.sendErr != nil {
		err := c.sendErr
		c.mu.Unlock()
		<-c.sendSem
		return err
	}
	var done chan error
	if final {
		done = make(chan error, 1)
	}
	token := cgo.NewHandle(sendToken{conn: c, done: done})
	C.lp_network_send(c.conn, unsafe.Pointer(unsafe.SliceData(p)), C.size_t(len(p)), C.bool(final), C.uintptr_t(token))
	c.mu.Unlock()

	if !final {
		return nil
	}
	select {
	case err := <-done:
		c.mu.Lock()
		if err == nil {
			err = c.sendErr
		}
		c.mu.Unlock()
		return err
	case <-expired:
		// A submitted send cannot be withdrawn independently. Closing prevents
		// a retry on this connection while that send is still queued.
		c.closeWithError(os.ErrDeadlineExceeded)
		return os.ErrDeadlineExceeded
	case <-c.closed:
		return c.closedError()
	}
}

//export lpNetworkSend
func lpNetworkSend(raw C.uintptr_t, domain, code C.int) {
	handle := cgo.Handle(raw)
	req := handle.Value().(sendToken)
	handle.Delete()
	err := networkFrameworkError(domain, code)
	if err != nil {
		req.conn.mu.Lock()
		if req.conn.sendErr == nil {
			req.conn.sendErr = err
		}
		req.conn.mu.Unlock()
	}
	<-req.conn.sendSem
	if req.done != nil {
		req.done <- err
	}
}

func (c *networkConn) SetDeadline(t time.Time) error {
	return c.setDeadline(t, &c.readDeadline, &c.writeDeadline)
}

func (c *networkConn) SetReadDeadline(t time.Time) error  { return c.setDeadline(t, &c.readDeadline) }
func (c *networkConn) SetWriteDeadline(t time.Time) error { return c.setDeadline(t, &c.writeDeadline) }

func (c *networkConn) setDeadline(t time.Time, deadlines ...*networkDeadline) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn == nil {
		return c.closeErr
	}
	for _, deadline := range deadlines {
		deadline.set(t)
	}
	return nil
}

// A deadline change updates the channel already being watched by an in-flight I/O.
type networkDeadline struct {
	mu      sync.Mutex
	expired chan struct{}
	timer   *time.Timer
	version uint64
}

func (d *networkDeadline) set(t time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.version++
	if d.timer != nil {
		d.timer.Stop()
		d.timer = nil
	}
	if d.expired == nil {
		d.expired = make(chan struct{})
	}
	select {
	case <-d.expired:
		d.expired = make(chan struct{})
	default:
	}
	if t.IsZero() {
		return
	}
	if delay := time.Until(t); delay > 0 {
		version := d.version
		d.timer = time.AfterFunc(delay, func() {
			d.mu.Lock()
			defer d.mu.Unlock()
			if d.version == version {
				close(d.expired)
			}
		})
	} else {
		close(d.expired)
	}
}

func (d *networkDeadline) wait() <-chan struct{} {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.expired == nil {
		d.expired = make(chan struct{})
	}
	return d.expired
}
