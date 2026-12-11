package main

import (
	"context"
	"errors"
	"strings"
	"syscall"
	"testing"
)

func TestUnscopedLinkLocal(t *testing.T) {
	_, e := (&service{}).dialContext(context.Background(), "tcp", "[fe80::1]:8771")
	if e == nil || !strings.Contains(e.Error(), "interface scope") {
		t.Fatalf("got %v", e)
	}
}

func TestCellularRejectsNonPublicIPsImmediately(t *testing.T) {
	s := &service{}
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
