package main

import (
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/waiter"
)

func TestGatewayTCPTuning(t *testing.T) {
	g, err := newGateway(&service{}, 1280, DNSConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()

	var sack tcpip.TCPSACKEnabled
	if e := g.stack.TransportProtocolOption(tcp.ProtocolNumber, &sack); e != nil || !bool(sack) {
		t.Fatalf("SACK must be enabled: %v %v", sack, e)
	}
	var moderate tcpip.TCPModerateReceiveBufferOption
	if e := g.stack.TransportProtocolOption(tcp.ProtocolNumber, &moderate); e != nil || !bool(moderate) {
		t.Fatalf("receive buffer moderation must be enabled: %v %v", moderate, e)
	}
	var timeWait tcpip.TCPTimeWaitTimeoutOption
	if e := g.stack.TransportProtocolOption(tcp.ProtocolNumber, &timeWait); e != nil || time.Duration(timeWait) != gatewayTimeWait {
		t.Fatalf("TIME_WAIT = %v, want %v (%v)", time.Duration(timeWait), gatewayTimeWait, e)
	}
}

func TestGatewayKeepaliveOptions(t *testing.T) {
	g, err := newGateway(&service{}, 1280, DNSConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	var wq waiter.Queue
	ep, e := g.stack.NewEndpoint(tcp.ProtocolNumber, ipv4.ProtocolNumber, &wq)
	if e != nil {
		t.Fatal(e)
	}
	defer ep.Close()
	enableGatewayKeepalive(ep)
	if !ep.SocketOptions().GetKeepAlive() {
		t.Fatal("keepalive not enabled")
	}
	var idle tcpip.KeepaliveIdleOption
	var interval tcpip.KeepaliveIntervalOption
	ep.GetSockOpt(&idle)
	ep.GetSockOpt(&interval)
	count, _ := ep.GetSockOptInt(tcpip.KeepaliveCountOption)
	if time.Duration(idle) != gatewayKeepaliveIdle || time.Duration(interval) != gatewayKeepaliveInterval || count != gatewayKeepaliveCount {
		t.Fatalf("keepalive idle=%v interval=%v count=%d", time.Duration(idle), time.Duration(interval), count)
	}
}

func TestGatewayUDPIdleTimeout(t *testing.T) {
	if gatewayUDPIdleTimeout(53) != gatewayDNSIdle {
		t.Fatal("DNS flows must use the short idle timeout")
	}
	if gatewayUDPIdleTimeout(443) != gatewayUDPIdle {
		t.Fatal("other UDP flows keep the generic idle timeout")
	}
}
