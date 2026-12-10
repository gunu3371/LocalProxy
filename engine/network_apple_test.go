//go:build darwin && !ios && cgo

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"syscall"
	"testing"
	"time"
)

func TestSynthesizeNAT64(t *testing.T) {
	got := synthesizeNAT64(netip.MustParseAddr("1.1.1.1"))
	want := netip.MustParseAddr("64:ff9b::101:101")
	if got != want {
		t.Fatalf("synthesizeNAT64(1.1.1.1) = %s, want %s", got, want)
	}
	// RFC 7050 ipv4only.arpa (192.0.0.170 / 192.0.0.171) extraction
	nsp, ok := extractNAT64Prefix(netip.MustParseAddr("2001:db8:64::c000:aa"))
	if !ok {
		t.Fatal("failed to extract NSP from 192.0.0.170")
	}
	gotNSP := synthesizeNAT64WithPrefix(nsp, netip.MustParseAddr("8.8.8.8"))
	wantNSP := netip.MustParseAddr("2001:db8:64::808:808")
	if gotNSP != wantNSP {
		t.Fatalf("synthesizeNAT64WithPrefix = %s, want %s", gotNSP, wantNSP)
	}
	if _, ok := extractNAT64Prefix(netip.MustParseAddr("2001:db8:64::101:101")); ok {
		t.Fatal("unexpectedly extracted prefix from non-ipv4only.arpa address")
	}
}

func TestCellularUnavailableResetsNAT64(t *testing.T) {
	nat64Mu.Lock()
	oldPrefix, oldDiscovered := nat64Prefix, nat64Discovered
	gen := nat64Gen
	nat64Prefix = [12]byte{0x20, 0x01, 0x0d, 0xb8}
	nat64Discovered = true
	nat64Mu.Unlock()
	t.Cleanup(func() {
		nat64Mu.Lock()
		nat64Prefix, nat64Discovered = oldPrefix, oldDiscovered
		nat64Mu.Unlock()
	})

	lpNetworkCellularUnavailable()

	nat64Mu.RLock()
	prefix, discovered, nextGen := nat64Prefix, nat64Discovered, nat64Gen
	nat64Mu.RUnlock()
	if prefix != wellKnownNAT64Prefix || discovered || nextGen != gen+1 {
		t.Fatalf("NAT64 state = %s, discovered=%t, generation=%d; want well-known prefix, false, %d",
			formatNAT64Prefix(prefix), discovered, nextGen, gen+1)
	}
}

func TestNetworkFrameworkWriteDeadlineWithFullSendQueue(t *testing.T) {
	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := dialNetworkFramework(ctx, "udp", peer.LocalAddr().String(), networkLoopback)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	c := conn.(*networkConn)

	// Occupy every send slot without submitting native sends.
	for range cap(c.sendSem) {
		c.sendSem <- struct{}{}
	}
	if err := c.SetWriteDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if n, err := c.Write([]byte("blocked")); n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("blocked write = %d, %v; want 0, deadline exceeded", n, err)
	}
	if err := c.SetWriteDeadline(time.Time{}); err != nil {
		t.Fatalf("resetting write deadline after timeout: %v", err)
	}
	for len(c.sendSem) > 0 {
		<-c.sendSem
	}

	if err := peer.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write([]byte("retry")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 16)
	n, _, err := peer.ReadFromUDP(buf)
	if err != nil || string(buf[:n]) != "retry" {
		t.Fatalf("received %q, %v; want retry", buf[:n], err)
	}
}

func TestBoundICMPSocket(t *testing.T) {
	if conn, err := listenBoundICMP(0); !errors.Is(err, syscall.ENETUNREACH) {
		if conn != nil {
			conn.Close()
		}
		t.Fatalf("unbound ICMP socket: %v", err)
	}
	loopback, err := net.InterfaceByName("lo0")
	if err != nil {
		t.Fatal(err)
	}
	conn, err := listenBoundICMP(uint32(loopback.Index))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	raw, err := conn.(*net.UDPConn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var index int
	var socketErr error
	if err := raw.Control(func(fd uintptr) {
		index, socketErr = syscall.GetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_BOUND_IF)
	}); err != nil {
		t.Fatal(err)
	}
	if socketErr != nil || index != loopback.Index {
		t.Fatalf("IP_BOUND_IF = %d, %v; want %d", index, socketErr, loopback.Index)
	}
	checkEchoLoopbackRoundTrip(t, conn)
}

func TestNetworkFrameworkTCP(t *testing.T) {
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	deadline := time.Now().Add(5 * time.Second)
	listener.SetDeadline(deadline)
	payload := bytes.Repeat([]byte("tcp relay"), 10000)
	server := make(chan error, 1)
	go func() {
		peer, err := listener.AcceptTCP()
		if err != nil {
			server <- err
			return
		}
		defer peer.Close()
		peer.SetDeadline(deadline)
		request, err := io.ReadAll(peer)
		if err == nil && !bytes.Equal(request, payload) {
			err = fmt.Errorf("received %d bytes, expected %d matching bytes", len(request), len(payload))
		}
		if err == nil {
			_, err = peer.Write([]byte("response after FIN"))
		}
		server <- err
	}()
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	conn, err := dialNetworkFramework(ctx, "tcp", listener.Addr().String(), networkLoopback)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(deadline)
	if n, err := conn.Write(payload); err != nil || n != len(payload) {
		t.Fatalf("write = %d, %v", n, err)
	}
	if err := conn.(*networkConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if reply, err := io.ReadAll(conn); err != nil || string(reply) != "response after FIN" {
		adapter := conn.(*networkConn)
		t.Fatalf("reply = %q, %v (receive: %v, connection: %v)", reply, err, adapter.readErr, adapter.closedError())
	}
	if err := <-server; err != nil {
		t.Fatal(err)
	}
}

func TestNetworkFrameworkUDP(t *testing.T) {
	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	deadline := time.Now().Add(5 * time.Second)
	peer.SetDeadline(deadline)
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	conn, err := dialNetworkFramework(ctx, "udp", peer.LocalAddr().String(), networkLoopback)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if remote, ok := conn.RemoteAddr().(*net.UDPAddr); !ok || remote.String() != peer.LocalAddr().String() {
		t.Fatalf("unexpected remote address %v", conn.RemoteAddr())
	}
	if err := conn.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write([]byte("open UDP flow")); err != nil {
		t.Fatal(err)
	}
	buffer := make([]byte, 128)
	n, source, err := peer.ReadFromUDP(buffer)
	if err != nil || string(buffer[:n]) != "open UDP flow" {
		t.Fatalf("first datagram = %q, %v", buffer[:n], err)
	}

	// Update the deadline while Read is blocked, then reuse its outstanding receive.
	firstRead := make(chan error, 1)
	go func() {
		_, err := conn.Read(make([]byte, 16))
		firstRead <- err
	}()
	conn.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	if err := <-firstRead; !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("read deadline = %v", err)
	}
	conn.SetReadDeadline(deadline)
	for _, message := range []string{"first datagram", "next"} {
		if _, err := peer.WriteToUDP([]byte(message), source); err != nil {
			t.Fatal(err)
		}
	}
	for _, want := range []string{"firs", "next"} {
		n, err := conn.Read(buffer[:4])
		if err != nil || string(buffer[:n]) != want {
			t.Fatalf("datagram = %q, %v, want %q", buffer[:n], err, want)
		}
	}

	readClosed := make(chan error, 1)
	go func() {
		_, err := conn.Read(make([]byte, 16))
		readClosed <- err
	}()
	conn.Close()
	if err := <-readClosed; !errors.Is(err, net.ErrClosed) {
		t.Fatalf("read after close = %v", err)
	}
}

func TestCellularEgressDoesNotFallBackToLoopback(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	server := &service{cellularOnly: true}
	if conn, err := server.dialContext(ctx, "tcp", listener.Addr().String()); err == nil {
		conn.Close()
		t.Fatal("cellular-only connection reached a loopback listener")
	}
	listener.(*net.TCPListener).SetDeadline(time.Now().Add(20 * time.Millisecond))
	if client, err := listener.Accept(); err == nil {
		client.Close()
		t.Fatal("cellular dial opened a loopback connection")
	} else if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal(err)
	}
}

func TestCellularUnavailableClosesICMPSockets(t *testing.T) {
	sockets := []*fakeEchoSocket{newFakeEcho(), newFakeEcho(), newFakeEcho()}
	conns := []net.PacketConn{
		&cellularICMPConn{PacketConn: sockets[0]},
		&cellularICMPv6NAT64Conn{PacketConn: sockets[1]},
		&cellularICMPv6Conn{PacketConn: sockets[2]},
	}
	for _, conn := range conns {
		if _, err := trackCellularICMP(conn, 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
	}
	lpNetworkCellularUnavailable()
	for i, conn := range conns {
		if _, tracked := cellularConnections.Load(conn); tracked {
			t.Errorf("connection %T remained tracked", conn)
		}
		select {
		case <-sockets[i].done:
		default:
			t.Errorf("connection %T remained open", conn)
		}
	}
}

func TestCellularBoundICMPv6Socket(t *testing.T) {
	loopback, err := net.InterfaceByName("lo0")
	if err != nil {
		t.Skipf("loopback interface unavailable: %v", err)
	}
	conn, err := listenBoundICMPv6(uint32(loopback.Index))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	request := []byte{128, 0, 0, 0, 0, 42, 0, 7, '6'}
	if _, err := conn.WriteTo(request, &net.UDPAddr{IP: net.IPv6loopback}); err != nil {
		t.Fatal(err)
	}
	var b [64]byte
	for {
		n, addr, err := conn.ReadFrom(b[:])
		if err != nil {
			t.Fatal(err)
		}
		if n == len(request) && b[0] == 129 && b[1] == 0 && bytes.Equal(b[4:n], request[4:]) {
			if !addr.(*net.UDPAddr).IP.Equal(net.IPv6loopback) {
				t.Fatalf("unexpected ICMPv6 reply source %v", addr)
			}
			break
		}
	}
}

func TestBoundCellularUDPSockets(t *testing.T) {
	if conn, err := listenBoundCellularUDP(context.Background(), "udp4", 0); !errors.Is(err, syscall.ENETUNREACH) {
		if conn != nil {
			conn.Close()
		}
		t.Fatalf("unbound UDP4 socket: %v", err)
	}
	loopback, err := net.InterfaceByName("lo0")
	if err != nil {
		t.Skipf("loopback interface unavailable: %v", err)
	}

	t.Run("IPv4", func(t *testing.T) {
		conn, err := listenBoundCellularUDP(context.Background(), "udp4", uint32(loopback.Index))
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		raw, err := conn.(*net.UDPConn).SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		var idx int
		var sockErr error
		if err := raw.Control(func(fd uintptr) {
			idx, sockErr = syscall.GetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_BOUND_IF)
		}); err != nil {
			t.Fatal(err)
		}
		if sockErr != nil || idx != loopback.Index {
			t.Fatalf("IP_BOUND_IF = %d, %v; want %d", idx, sockErr, loopback.Index)
		}
	})

	t.Run("IPv6", func(t *testing.T) {
		conn, err := listenBoundCellularUDP(context.Background(), "udp6", uint32(loopback.Index))
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		raw, err := conn.(*net.UDPConn).SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		var idx int
		var sockErr error
		if err := raw.Control(func(fd uintptr) {
			idx, sockErr = syscall.GetsockoptInt(int(fd), syscall.IPPROTO_IPV6, 125 /* IPV6_BOUND_IF */)
		}); err != nil {
			t.Fatal(err)
		}
		if sockErr != nil || idx != loopback.Index {
			t.Fatalf("IPV6_BOUND_IF = %d, %v; want %d", idx, sockErr, loopback.Index)
		}
	})
}

func TestCellularUnavailableClosesUDPPacketConns(t *testing.T) {
	sockets := []*fakePacketConn{newFakePacketConn(), newFakePacketConn(), newFakePacketConn()}
	conns := []net.PacketConn{
		&cellularUDPPacketConn{PacketConn: sockets[0], ipv6: false},
		&cellularUDPPacketConn{PacketConn: sockets[1], ipv6: true},
		&cellularUDP6NAT64Conn{PacketConn: sockets[2]},
	}
	for _, conn := range conns {
		if _, err := trackCellularPacketConn(conn, 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
	}
	lpNetworkCellularUnavailable()
	for i, conn := range conns {
		if _, tracked := cellularConnections.Load(conn); tracked {
			t.Errorf("connection %T remained tracked", conn)
		}
		select {
		case <-sockets[i].closedCh:
		default:
			t.Errorf("connection %T remained open", conn)
		}
	}
}

func TestExtractNAT64IPv4(t *testing.T) {
	prefix := wellKnownNAT64Prefix
	v6 := synthesizeNAT64WithPrefix(prefix, netip.MustParseAddr("198.51.100.42"))
	got, ok := extractNAT64IPv4(v6, prefix)
	if !ok || got != netip.MustParseAddr("198.51.100.42") {
		t.Fatalf("extractNAT64IPv4(%s) = %s, %v; want 198.51.100.42, true", v6, got, ok)
	}
	if _, ok := extractNAT64IPv4(netip.MustParseAddr("2606:4700:4700::1111"), prefix); ok {
		t.Fatal("extracted IPv4 from non-NAT64 IPv6 address")
	}
	if _, ok := extractNAT64IPv4(netip.MustParseAddr("::ffff:1.1.1.1"), prefix); ok {
		t.Fatal("extracted IPv4 from IPv4-mapped IPv6 address")
	}
}
