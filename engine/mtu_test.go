package main

import "testing"

func TestWireGuardMTU(t *testing.T) {
	for _, value := range []int{0, 1280, 1380, 1420} {
		got, err := wireGuardMTU(value)
		want := value
		if want == 0 {
			want = 1280
		}
		if err != nil || got != want {
			t.Fatalf("MTU %d: got %d, %v", value, got, err)
		}
	}
	for _, value := range []int{-1, 1279, 1421, 65535} {
		if _, err := wireGuardMTU(value); err == nil {
			t.Fatalf("accepted MTU %d", value)
		}
	}
}

func TestConfiguredWireGuardMTU(t *testing.T) {
	private, _ := pair(t)
	_, public := pair(t)
	no := false
	cfg := Config{PrivateKey: private, PeerPublicKey: public, WireGuardPort: freePort(t, "udp"), WireGuardMTU: 1420, EnableSOCKS: &no}
	if err := start(cfg); err != nil {
		t.Fatal(err)
	}
	defer func() { current.stop(); current = nil }()
	if mtu, _ := current.tun.MTU(); mtu != 1420 || current.tun.ep.MTU() != 1420 {
		t.Fatalf("MTU not applied: %d", mtu)
	}
	cfg.WireGuardMTU = 1380
	if err := current.configure(cfg); err == nil {
		t.Fatal("allowed live MTU change")
	}
	if mtu, _ := current.tun.MTU(); mtu != 1420 {
		t.Fatal("rejected change mutated MTU")
	}
}
