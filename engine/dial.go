package main

import (
	"context"
	"fmt"
	"net"
	"net/netip"
)

func (s *service) dialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, _, e := net.SplitHostPort(address)
	if e != nil {
		return nil, e
	}
	if ip, e := netip.ParseAddr(host); e == nil && ip.Is6() && ip.IsLinkLocalUnicast() && ip.Zone() == "" {
		return nil, fmt.Errorf("IPv6 link-local destination %s requires an interface scope; exclude local discovery traffic from the client proxy", host)
	}
	// No app-side DNS64 probing, NAT64 prefix cache, or synthesized destination.
	return s.dialer.DialContext(ctx, network, address)
}
