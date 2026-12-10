package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestUnscopedLinkLocal(t *testing.T) {
	_, e := (&service{}).dialContext(context.Background(), "tcp", "[fe80::1]:8771")
	if e == nil || !strings.Contains(e.Error(), "interface scope") {
		t.Fatalf("got %v", e)
	}
}

func TestCellularRejectsNonPublicIPsImmediately(t *testing.T) {
	s := &service{cellularOnly: true}
	for _, addr := range []string{
		"10.77.0.2:5351",
		"172.17.0.1:41641",
		"192.168.1.162:51820",
		"192.168.97.255:21027",
		"127.0.0.1:80",
		"[::ffff:127.0.0.1]:80",
		"[::ffff:192.168.1.1]:80",
		"224.0.0.251:5353",
		"255.255.255.255:9",
		"[fd77::2]:443",
	} {
		conn, err := s.dialContext(context.Background(), "udp", addr)
		if conn != nil {
			conn.Close()
		}
		if !errors.Is(err, syscall.ENETUNREACH) || !errors.Is(err, errNonPublicCellular) {
			t.Fatalf("%s: got %v, want ENETUNREACH/errNonPublicCellular", addr, err)
		}
	}
}

type dialRTTTestConn struct {
	net.Conn
	addr *net.TCPAddr
}

func (c dialRTTTestConn) RemoteAddr() net.Addr { return c.addr }

func TestDialRTTSamplesPublicTCP(t *testing.T) {
	s := &service{qos: &ingressQoS{}}
	conn := func(ip string) net.Conn {
		return dialRTTTestConn{addr: &net.TCPAddr{IP: net.ParseIP(ip), Port: 443}}
	}
	for _, ip := range []string{"127.0.0.1", "192.168.1.1", "100.64.1.1", "fc00::1"} {
		s.observeDialRTT(conn(ip), "tcp", time.Millisecond)
	}
	s.observeDialRTT(conn("1.1.1.1"), "udp", time.Millisecond)
	if !s.qos.lastSample.IsZero() {
		t.Fatal("accepted nonpublic or non-TCP sample")
	}
	s.observeDialRTT(conn("1.1.1.1"), "tcp", 40*time.Millisecond)
	s.observeDialRTT(conn("1.1.1.2"), "tcp4", 20*time.Millisecond)
	s.observeDialRTT(conn("8.8.8.8"), "tcp4", 180*time.Millisecond)
	s.observeDialRTT(conn("2606:4700:4700::1111"), "tcp6", 80*time.Millisecond)
	s.observeDialRTT(conn("2606:4700:4700:1::1"), "tcp6", 60*time.Millisecond)
	for prefix, want := range map[string]time.Duration{
		"1.1.1.0/24":          20 * time.Millisecond,
		"8.8.8.0/24":          180 * time.Millisecond,
		"2606:4700:4700::/48": 60 * time.Millisecond,
	} {
		if got := s.qos.baselines[netip.MustParsePrefix(prefix)].minRTT; got != want {
			t.Errorf("baseline for %s = %v, want %v", prefix, got, want)
		}
	}
	if got := len(s.qos.baselines); got != 3 {
		t.Errorf("got %d destination prefixes, want 3", got)
	}
}
