//go:build (!darwin && !ios) || !cgo

package main

import (
	"context"
	"errors"
	"net"
)

func dialCellular(context.Context, string, string) (net.Conn, error) {
	return nil, errors.New("cellular connections require Apple Network.framework")
}

func listenCellularUDP(context.Context, bool) (net.PacketConn, error) {
	return nil, errors.New("cellular UDP requires Apple Network.framework")
}

func cellularICMPOpener() func() (net.PacketConn, error) {
	return func() (net.PacketConn, error) {
		return nil, errors.New("cellular ICMP requires Apple Network.framework")
	}
}

func cellularICMPv6Opener() func() (net.PacketConn, error) {
	return cellularICMPOpener()
}

func cellularStatusSummary() map[string]any {
	return map[string]any{"unavailable": true}
}

func probeCellularEgress() map[string]any {
	return map[string]any{"error": "cellular probe requires Apple Network.framework"}
}
