package main

import (
	"strings"
	"testing"
)

func TestWireGuardHotReload(t *testing.T) {
	priv, _ := pair(t)
	_, a := pair(t)
	_, b := pair(t)
	_, c := pair(t)
	psk, _ := pair(t)
	cfg := Config{PrivateKey: priv, WireGuardPort: freePort(t, "udp"),
		Peers: []PeerConfig{
			{PublicKey: a, IPv4: "10.77.0.2", IPv6: "fd77::2"},
			{PublicKey: b, IPv4: "10.77.0.3", IPv6: "fd77::3", PresharedKey: psk},
		},
	}
	if err := start(cfg); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(LPStop)
	wg, tun, session := current.wg, current.tun, current.session
	oldDNS := tun.currentDNS()
	cfg.DNSForwarding = DNSConfig{Mode: "plain", Endpoint: "1.1.1.1"}
	cfg.Peers = []PeerConfig{
		{PublicKey: b, IPv4: "10.77.0.4", IPv6: "fd77:0:0:0:0:0:0:4"},
		{PublicKey: c, IPv4: "10.77.0.2", IPv6: "fd77::2"},
	}
	if err := current.configure(cfg); err != nil {
		t.Fatal(err)
	}
	if current.wg != wg || current.tun != tun || current.session != session {
		t.Fatal("reload restarted WireGuard")
	}
	dns := tun.currentDNS()
	if dns == oldDNS || dns.config != cfg.DNSForwarding || !dns.intercepts(53) {
		t.Fatal("DNS forwarder did not reload")
	}
	if current.peerIdentity("10.77.0.2") != c || current.peerIdentity("fd77::4") != b || current.peerIdentity("10.77.0.3") != "10.77.0.3" {
		t.Fatal("incorrect peer identities after reload")
	}
	ipc, err := wg.IpcGet()
	aHex, _ := keyHex(a)
	bHex, _ := keyHex(b)
	cHex, _ := keyHex(c)
	pskHex, _ := keyHex(psk)
	if err != nil || strings.Contains(ipc, aHex) || !strings.Contains(ipc, bHex) || !strings.Contains(ipc, cHex) ||
		strings.Contains(ipc, pskHex) || strings.Contains(ipc, "10.77.0.3/32") || !strings.Contains(ipc, "10.77.0.4/32") {
		t.Fatalf("incorrect live WireGuard configuration: %v", err)
	}

	cfg.DNSForwarding.Mode = "invalid"
	cfg.Peers = nil
	if err := current.configure(cfg); err == nil {
		t.Fatal("accepted an invalid DNS configuration")
	}
	if tun.currentDNS() != dns || current.peerIdentity("fd77::4") != b {
		t.Fatal("invalid configuration changed live settings")
	}
	cfg.DNSForwarding = DNSConfig{}
	cfg.PeerPublicKey = a
	if err := current.configure(cfg); err != nil {
		t.Fatal(err)
	}
	if tun.currentDNS().intercepts(53) || current.peerIdentity("10.77.0.2") != a {
		t.Fatal("reload did not apply legacy peer and disable forwarding")
	}
}
