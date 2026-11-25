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

func (s *service) dialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, _, e := net.SplitHostPort(address)
	if e != nil {
		return nil, e
	}
	if ip, e := netip.ParseAddr(host); e == nil && ip.Is6() && ip.IsLinkLocalUnicast() && ip.Zone() == "" {
		return nil, fmt.Errorf("IPv6 link-local destination %s requires an interface scope; exclude local discovery traffic from the client proxy", host)
	}
	s.profiler.beginDial()
	t0 := time.Now()
	if s.cellularOnly {
		// Private/broadcast/multicast/loopback literals cannot route over cellular;
		// failing immediately avoids stalling Network.framework in waiting state.
		if ip, e := netip.ParseAddr(host); e == nil && (!ip.IsGlobalUnicast() || ip.IsPrivate()) {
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
		s.profiler.endDial(network, address, time.Since(t0), nil)
		return conn, nil
	}
	// No app-side DNS64 probing, NAT64 prefix cache, or synthesized destination.
	conn, err := s.dialer.DialContext(ctx, network, address)
	s.profiler.endDial(network, address, time.Since(t0), err)
	return conn, err
}
