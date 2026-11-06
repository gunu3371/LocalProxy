package main

import (
	"strings"
	"testing"
)

func TestMultiplePeerIPC(t *testing.T) {
	_, a := pair(t)
	_, b := pair(t)
	cfg := Config{Peers: []PeerConfig{{a, "10.77.0.2", "fd77::2"}, {b, "10.77.0.3", "fd77::3"}}}
	ipc, e := peerIPC(cfg)
	if e != nil || strings.Count(ipc, "public_key=") != 2 {
		t.Fatalf("%s %v", ipc, e)
	}
	for _, p := range []PeerConfig{{a, "10.77.0.4", "fd77::4"}, {b, "10.77.0.2", "fd77::2"}, {b, "10.77.0.3", "fd77::4"}, {b, "192.168.1.3", "fd77::3"}} {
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
