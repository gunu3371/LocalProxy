package main

import (
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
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

func TestGatewayUDPFlowLimitDrops(t *testing.T) {
	p := newLatencyProfiler()
	g, err := newGateway(&service{profiler: p}, 1280, DNSConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	g.udpFlows.Store(gatewayUDPFlowLimit)
	packet := make([]byte, header.IPv4MinimumSize+header.UDPMinimumSize+1)
	ip := header.IPv4(packet)
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16(len(packet)),
		TTL:         64,
		Protocol:    uint8(header.UDPProtocolNumber),
		SrcAddr:     tcpip.AddrFrom4([4]byte{10, 77, 0, 2}),
		DstAddr:     tcpip.AddrFrom4([4]byte{192, 0, 2, 1}),
	})
	ip.SetChecksum(^ip.CalculateChecksum())
	udp := header.UDP(packet[header.IPv4MinimumSize:])
	udp.Encode(&header.UDPFields{SrcPort: 12345, DstPort: 12346, Length: uint16(len(udp))})
	for range 2 {
		if n, err := g.Write([][]byte{packet}, 0); n != 1 || err != nil {
			t.Fatalf("gateway write = %d, %v", n, err)
		}
	}
	if got := g.udpFlows.Load(); got != gatewayUDPFlowLimit {
		t.Fatalf("UDP flows = %d, want %d", got, gatewayUDPFlowLimit)
	}
	if got := p.snapshot().UDPFlowDrops; got != 2 {
		t.Fatalf("UDP flow drops = %d, want 2", got)
	}
}

func TestGatewayQueueSojournProfiler(t *testing.T) {
	p := newLatencyProfiler()
	g, err := newGateway(&service{profiler: p}, 1280, DNSConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	now := time.Unix(100, 0)
	g.ep.now = func() time.Time { return now }
	if fairWrite(t, g.ep, fairTestPacket(t, 443, 100)) != 1 {
		t.Fatal("packet rejected")
	}
	now = now.Add(8 * time.Millisecond)
	pkt := g.ep.Read()
	if pkt == nil {
		t.Fatal("packet missing")
	}
	pkt.DecRef()
	if got := p.snapshot().Stages["tun_queue_sojourn"]; got.Count != 1 || got.AvgMs != 8 {
		t.Fatalf("sojourn stats = %+v, want one 8 ms sample", got)
	}
}
