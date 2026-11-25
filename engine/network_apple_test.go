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
