package main

import (
	"strings"
	"testing"
)

func TestMultiplePeerIPC(t *testing.T) {
	_, a := pair(t)
	_, b := pair(t)
	cfg := Config{Peers: []PeerConfig{{PublicKey: a, IPv4: "10.77.0.2", IPv6: "fd77::2"}, {PublicKey: b, IPv4: "10.77.0.3", IPv6: "fd77::3"}}}
	ipc, e := peerIPC(cfg)
	if e != nil || strings.Count(ipc, "public_key=") != 2 {
		t.Fatalf("%s %v", ipc, e)
	}
	for _, p := range []PeerConfig{{PublicKey: a, IPv4: "10.77.0.4", IPv6: "fd77::4"}, {PublicKey: b, IPv4: "10.77.0.2", IPv6: "fd77::2"}, {PublicKey: b, IPv4: "10.77.0.3", IPv6: "fd77::4"}, {PublicKey: b, IPv4: "192.168.1.3", IPv6: "fd77::3"}} {
		_, e = peerIPC(Config{Peers: []PeerConfig{cfg.Peers[0], p}})
		if e == nil {
			t.Fatalf("accepted invalid peer %+v", p)
		}
	}
	legacy, e := peerIPC(Config{PeerPublicKey: a})
	if e != nil || !strings.Contains(legacy, "10.77.0.2/32") {
		t.Fatal("legacy migration failed")
	}
	empty, e := peerIPC(Config{Peers: []PeerConfig{}})
	if e != nil || empty != "" {
		t.Fatal("empty configuration failed")
	}
}

func TestPeerPresharedKey(t *testing.T) {
	_, pub := pair(t)
	psk, _ := pair(t)
	cfg := Config{Peers: []PeerConfig{{PublicKey: pub, IPv4: "10.77.0.2", IPv6: "fd77::2", PresharedKey: psk}}}
	want, _ := keyHex(psk)
	ipc, err := peerIPC(cfg)
	if err != nil || !strings.Contains(ipc, "preshared_key="+want+"\n") {
		t.Fatalf("missing preshared key: %v", err)
	}
	cfg.Peers[0].PresharedKey = "bad"
	if _, err := peerIPC(cfg); err == nil {
		t.Fatal("accepted invalid preshared key")
	}
}

func TestPeerBypassQoSChanges(t *testing.T) {
	_, pub := pair(t)
	prev, err := validatedPeers(Config{Peers: []PeerConfig{{PublicKey: pub, IPv4: "10.77.0.2", IPv6: "fd77::2", BypassQoS: false}}})
	if err != nil {
		t.Fatal(err)
	}
	next, err := validatedPeers(Config{Peers: []PeerConfig{{PublicKey: pub, IPv4: "10.77.0.2", IPv6: "fd77::2", BypassQoS: true}}})
	if err != nil {
		t.Fatal(err)
	}
	if changes := peerChanges(prev, next); changes != "" {
		t.Fatalf("BypassQoS toggle should not emit WireGuard IPC changes: %q", changes)
	}
	if !peerBypassQoSChanged(prev, next) {
		t.Fatal("expected peerBypassQoSChanged to detect toggle")
	}
	s := &service{}
	ep := newFairEndpoint(16, 1420)
	defer ep.Close()
	s.setConfiguredPeersFor(next, &gateway{ep: ep})
	if !s.isBypassQoSPeer("10.77.0.2") || !s.isBypassQoSPeer("fd77::2") || s.isBypassQoSPeer("10.77.0.3") {
		t.Fatal("unexpected bypass QoS peer map state")
	}
}
