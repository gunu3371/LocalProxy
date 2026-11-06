package main

import (
	"net"
	"testing"
	"time"
)

func TestIndependentProtocols(t *testing.T) {
	priv, pub := pair(t)
	yes, no := true, false
	cfg := Config{PrivateKey: priv, PeerPublicKey: pub, WireGuardPort: freePort(t, "udp"), SOCKSPort: freePort(t, "tcp"), EnableWireGuard: &no, EnableSOCKS: &yes}
	if e := start(cfg); e != nil {
		t.Fatal(e)
	}
	defer func() { current.stop(); current = nil }()
	c, e := net.Dial("tcp", current.listener.Addr().String())
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	c.Write([]byte{5, 1, 0})
	b := make([]byte, 2)
	if _, e = c.Read(b); e != nil {
		t.Fatal(e)
	}
	cfg.EnableWireGuard = &yes
	if e = current.configure(cfg); e != nil {
		t.Fatal(e)
	}
	wg := current.wg
	cfg.EnableWireGuard = &no
	if e = current.configure(cfg); e != nil {
		t.Fatal(e)
	}
	c.Write([]byte{5, 2, 0, 1, 0, 0, 0, 0, 0, 0})
	if _, e = c.Read(make([]byte, 10)); e != nil {
		t.Fatalf("SOCKS interrupted by WireGuard toggle: %v", e)
	}
	cfg.EnableWireGuard = &yes
	if e = current.configure(cfg); e != nil {
		t.Fatal(e)
	}
	wg = current.wg
	cfg.EnableSOCKS = &no
	if e = current.configure(cfg); e != nil {
		t.Fatal(e)
	}
	if current.wg != wg {
		t.Fatal("WireGuard replaced while stopping SOCKS")
	}
	if _, e = wg.IpcGet(); e != nil {
		t.Fatal(e)
	}
	cfg.EnableWireGuard = &no
	if e = current.configure(cfg); e != nil {
		t.Fatal(e)
	}
	if current.wg != nil || current.listener != nil {
		t.Fatal("servers still running")
	}
	end := current.beginFlow("10.77.0.2", "1.1.1.1:443", "TCP")
	if len(current.flowSnapshot()) != 1 {
		t.Fatal("missing flow")
	}
	end()
	if len(current.flowSnapshot()) != 0 {
		t.Fatal("stale flow")
	}
}
