package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"syscall"
	"time"
)

var errNonPublicCellular = errors.New("non-public destination")

// testDialHook, when set by a test before start, replaces the OS dialer on
// the non-cellular path (the traffic harness routes egress through an
// emulated cellular link). Never set in production.
var testDialHook func(ctx context.Context, network, address string) (net.Conn, error)

func (s *service) dialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, _, e := net.SplitHostPort(address)
	if e != nil {
		return nil, e
	}
	ip, ipErr := netip.ParseAddr(host)
	if ipErr == nil && ip.Is6() && ip.IsLinkLocalUnicast() && ip.Zone() == "" {
		return nil, fmt.Errorf("IPv6 link-local destination %s requires an interface scope; exclude local discovery traffic from the client proxy", host)
	}
	s.profiler.beginDial()
	t0 := time.Now()
	if s.cellularOnly {
		// Private/broadcast/multicast/loopback literals cannot route over cellular;
		// failing immediately avoids stalling Network.framework in waiting state.
		ip = ip.Unmap()
		if ipErr == nil && (!ip.IsGlobalUnicast() || ip.IsPrivate()) {
			err := fmt.Errorf("cellular %s %s: %w (%w)", network, address, errNonPublicCellular, syscall.ENETUNREACH)
			s.profiler.endDial(network, address, time.Since(t0), err)
			return nil, err
		}
		// Apply the policy before resolving a hostname or opening a socket.
		ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		conn, err := dialCellular(ctx, network, address)
		if err != nil {
			wrapped := fmt.Errorf("cellular %s %s: %w", network, address, err)
			s.profiler.endDial(network, address, time.Since(t0), wrapped)
			return nil, wrapped
		}
		elapsed := time.Since(t0)
		s.profiler.endDial(network, address, elapsed, nil)
		s.observeDialRTT(conn, network, elapsed)
		return conn, nil
	}
	// No app-side DNS64 probing, NAT64 prefix cache, or synthesized destination.
	var conn net.Conn
	var err error
	if testDialHook != nil {
		ctx, cancel := context.WithTimeout(ctx, s.dialer.Timeout)
		conn, err = testDialHook(ctx, network, address)
		cancel()
	} else {
		conn, err = s.dialer.DialContext(ctx, network, address)
	}
	elapsed := time.Since(t0)
	s.profiler.endDial(network, address, elapsed, err)
	if err == nil {
		s.observeDialRTT(conn, network, elapsed)
	}
	return conn, err
}

func (s *service) observeDialRTT(conn net.Conn, network string, elapsed time.Duration) {
	if s.qos == nil || conn == nil || (network != "tcp" && network != "tcp4" && network != "tcp6") {
		return
	}
	addr, ok := conn.RemoteAddr().(*net.TCPAddr)
	if !ok || addr == nil {
		return
	}
	ip, ok := netip.AddrFromSlice(addr.IP)
	ip = ip.Unmap()
	if ok && ip.IsGlobalUnicast() && !ip.IsPrivate() && !sharedDialAddress.Contains(ip) {
		s.qos.observePrefixRTT(ip, elapsed)
	}
}

var sharedDialAddress = netip.MustParsePrefix("100.64.0.0/10")
