package main

import (
	"fmt"
	"net/netip"
	"strings"
)

type PeerConfig struct {
	PublicKey string
	IPv4      string
	IPv6      string
}

func peerIPC(cfg Config) (string, error) {
	peers := cfg.Peers
	if peers == nil && cfg.PeerPublicKey != "" {
		peers = []PeerConfig{{cfg.PeerPublicKey, "10.77.0.2", "fd77::2"}}
	}
	if len(peers) > 253 {
		return "", fmt.Errorf("too many peers")
	}
	keys := make(map[string]bool)
	addresses := make(map[string]bool)
	var out strings.Builder
	for _, p := range peers {
		key, e := keyHex(p.PublicKey)
		if e != nil {
			return "", e
		}
		if keys[key] {
			return "", fmt.Errorf("duplicate peer key")
		}
		keys[key] = true
		v4, e := netip.ParseAddr(p.IPv4)
		if e != nil || !v4.Is4() {
			return "", fmt.Errorf("invalid peer IPv4")
		}
		b := v4.As4()
		slot := b[3]
		if b[0] != 10 || b[1] != 77 || b[2] != 0 || slot < 2 || slot > 254 {
			return "", fmt.Errorf("peer IPv4 outside client pool")
		}
		v6, e := netip.ParseAddr(p.IPv6)
		if e != nil || v6 != netip.MustParseAddr(fmt.Sprintf("fd77::%x", slot)) {
			return "", fmt.Errorf("invalid peer IPv6")
		}
		if addresses[v4.String()] {
			return "", fmt.Errorf("duplicate peer address")
		}
		addresses[v4.String()] = true
		fmt.Fprintf(&out, "public_key=%s\nallowed_ip=%s/32\nallowed_ip=%s/128\n", key, v4, v6)
	}
	return out.String(), nil
}
