//go:build darwin && !ios

package main

import (
	"errors"
	"net"
	"syscall"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
)

func TestAppleWireGuardBindOpenSendClose(t *testing.T) {
	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	if err := peer.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}

	bind := newWireGuardBind()
	receive, port, err := bind.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	defer bind.Close()
	if len(receive) == 0 || port == 0 {
		t.Fatalf("Open returned %d receivers and port %d", len(receive), port)
	}
	if _, _, err := bind.Open(port); !errors.Is(err, conn.ErrBindAlreadyOpen) {
		t.Fatalf("opening twice: %v", err)
	}
	endpoint, err := bind.ParseEndpoint(peer.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	if err := bind.Send([][]byte{[]byte("packet")}, endpoint); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 16)
	n, from, err := peer.ReadFromUDPAddrPort(buf)
	if err != nil || from.Port() != port || string(buf[:n]) != "packet" {
		t.Fatalf("received %q from %v, %v; want packet from port %d", buf[:n], from, err, port)
	}
	if err := bind.Close(); err != nil {
		t.Fatal(err)
	}
	if err := bind.Send([][]byte{buf}, endpoint); !errors.Is(err, syscall.EAFNOSUPPORT) {
		t.Fatalf("send after close: %v", err)
	}
}

func TestAppleWireGuardBindPreservesPortWithoutIPv6(t *testing.T) {
	bind := &appleWireGuardBind{}
	defer bind.Close()
	var v4port int
	receive, port, err := bind.open(0, func(network string, port int) (*net.UDPConn, int, error) {
		if network == "udp6" {
			if port != v4port {
				t.Fatalf("IPv6 requested port %d, want %d", port, v4port)
			}
			return nil, 0, syscall.EAFNOSUPPORT
		}
		socket, actual, err := listenAppleUDP(network, port)
		v4port = actual
		return socket, actual, err
	})
	if err != nil || len(receive) != 1 || port == 0 || int(port) != v4port {
		t.Fatalf("Open returned %d receivers, port %d, err %v; want one receiver at IPv4 port %d", len(receive), port, err, v4port)
	}
}
