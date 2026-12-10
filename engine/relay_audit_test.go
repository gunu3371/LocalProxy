package main

import (
	"context"
	"io"
	"net"
	"testing"
	"time"
)

func auditTCPPair(t *testing.T) (*net.TCPConn, *net.TCPConn) {
	t.Helper()
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	client, err := net.DialTCP("tcp4", nil, listener.Addr().(*net.TCPAddr))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	server, err := listener.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close() })
	client.SetDeadline(time.Now().Add(3 * time.Second))
	return client, server
}

func auditWait(t *testing.T, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("relay did not exit promptly")
	}
}

func TestRelayMeteredHalfClose(t *testing.T) {
	for _, direction := range []string{"upload first", "download first"} {
		t.Run(direction, func(t *testing.T) {
			client, a := auditTCPPair(t)
			server, b := auditTCPPair(t)
			s := &service{connections: map[net.Conn]bool{a: true}}
			done := make(chan struct{})
			go func() {
				defer close(done)
				s.relayMetered(a, b, nil)
			}()

			first, other := client, server
			if direction == "download first" {
				first, other = server, client
			}
			if err := first.CloseWrite(); err != nil {
				t.Fatal(err)
			}
			var buf [32]byte
			if n, err := other.Read(buf[:]); n != 0 || err != io.EOF {
				t.Fatalf("expected forwarded EOF, got %d bytes and %v", n, err)
			}
			if _, err := other.Write([]byte("after FIN")); err != nil {
				t.Fatal(err)
			}
			if err := other.CloseWrite(); err != nil {
				t.Fatal(err)
			}
			if data, err := io.ReadAll(first); string(data) != "after FIN" || err != nil {
				t.Fatalf("remaining stream = %q, %v", data, err)
			}
			auditWait(t, done)
		})
	}
}

func TestRelayMeteredUnblocksOnErrorAndCancellation(t *testing.T) {
	for _, reason := range []string{"transport error", "service cancellation"} {
		t.Run(reason, func(t *testing.T) {
			a, client := net.Pipe()
			b, server := net.Pipe()
			defer a.Close()
			defer client.Close()
			defer b.Close()
			defer server.Close()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			s := &service{connections: map[net.Conn]bool{a: true}, ctx: ctx}
			done := make(chan struct{})
			go func() {
				defer close(done)
				s.relayMetered(a, b, nil)
			}()
			if reason == "transport error" {
				// Closing the relay socket itself reports an error to its reader.
				a.Close()
			} else {
				cancel()
			}
			auditWait(t, done)
		})
	}
}

func TestRelayGatewayUDPActivityAndIdle(t *testing.T) {
	c, client := net.Pipe()
	remote, server := net.Pipe()
	defer c.Close()
	defer client.Close()
	defer remote.Close()
	defer server.Close()
	const idle = 200 * time.Millisecond
	done := make(chan struct{})
	go func() {
		defer close(done)
		relayGatewayUDP(c, remote, idle, func(int64, int64) {})
	}()
	client.SetWriteDeadline(time.Now().Add(2 * time.Second))
	server.SetReadDeadline(time.Now().Add(2 * time.Second))
	for i := 0; i < 8; i++ {
		if _, err := client.Write([]byte{byte(i)}); err != nil {
			t.Fatal(err)
		}
		var packet [1]byte
		if _, err := io.ReadFull(server, packet[:]); err != nil || packet[0] != byte(i) {
			t.Fatalf("packet %d: got %v, %v", i, packet, err)
		}
		time.Sleep(idle / 4)
	}
	select {
	case <-done:
		t.Fatal("relay exited before the shared idle deadline")
	default:
	}
	auditWait(t, done)
	for _, peer := range []net.Conn{client, server} {
		var packet [1]byte
		if _, err := peer.Read(packet[:]); err != io.EOF {
			t.Fatalf("expected peer closure, got %v", err)
		}
	}
}

func TestRelayGatewayUDPStopsOnError(t *testing.T) {
	c, client := net.Pipe()
	remote, server := net.Pipe()
	defer c.Close()
	defer client.Close()
	defer remote.Close()
	defer server.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		relayGatewayUDP(c, remote, time.Minute, func(int64, int64) {})
	}()
	client.Close()
	auditWait(t, done)
}
