package main

import (
	"fmt"
	"net/netip"
	"strings"
)

type PeerConfig struct {
	PublicKey    string
	IPv4         string
	IPv6         string
	PresharedKey string `json:",omitempty"`
	BypassQoS    bool   `json:",omitempty"`
}

func samePeerIPC(a, b PeerConfig) bool {
	return a.PublicKey == b.PublicKey && a.IPv4 == b.IPv4 && a.IPv6 == b.IPv6 && a.PresharedKey == b.PresharedKey
}

func peerBypassQoSChanged(previous, next map[string]PeerConfig) bool {
	if len(previous) != len(next) {
		return true
	}
	for key, p := range next {
		old, ok := previous[key]
		if !ok || old.BypassQoS != p.BypassQoS {
			return true
		}
	}
	return false
}

func peerIPC(cfg Config) (string, error) {
	peers, err := validatedPeers(cfg)
	if err != nil {
		return "", err
	}
	return peerChanges(nil, peers), nil
}

func validatedPeers(cfg Config) (map[string]PeerConfig, error) {
	peers := cfg.Peers
	if peers == nil && cfg.PeerPublicKey != "" {
		peers = []PeerConfig{{PublicKey: cfg.PeerPublicKey, IPv4: "10.77.0.2", IPv6: "fd77::2"}}
	}
	if len(peers) > 253 {
		return nil, fmt.Errorf("too many peers")
	}
	byKey := make(map[string]PeerConfig, len(peers))
	addresses := make(map[string]bool)
	for _, p := range peers {
		key, e := keyHex(p.PublicKey)
		if e != nil {
			return nil, e
		}
		if _, exists := byKey[key]; exists {
			return nil, fmt.Errorf("duplicate peer key")
		}
		v4, e := netip.ParseAddr(p.IPv4)
		if e != nil || !v4.Is4() {
			return nil, fmt.Errorf("invalid peer IPv4")
		}
		b := v4.As4()
		slot := b[3]
		if b[0] != 10 || b[1] != 77 || b[2] != 0 || slot < 2 || slot > 254 {
			return nil, fmt.Errorf("peer IPv4 outside client pool")
		}
		v6, e := netip.ParseAddr(p.IPv6)
		if e != nil || v6 != netip.MustParseAddr(fmt.Sprintf("fd77::%x", slot)) {
			return nil, fmt.Errorf("invalid peer IPv6")
		}
		if addresses[v4.String()] {
			return nil, fmt.Errorf("duplicate peer address")
		}
		addresses[v4.String()] = true
		if p.PresharedKey != "" {
			if _, err := keyHex(p.PresharedKey); err != nil {
				return nil, fmt.Errorf("invalid peer preshared key: %w", err)
			}
		}
		p.IPv4, p.IPv6 = v4.String(), v6.String()
		byKey[key] = p
	}
	return byKey, nil
}

func peerChanges(previous, next map[string]PeerConfig) string {
	var out strings.Builder
	for key := range previous {
		if _, exists := next[key]; !exists {
			fmt.Fprintf(&out, "public_key=%s\nremove=true\n", key)
		}
	}
	for key, p := range next {
		old, existed := previous[key]
		if existed && samePeerIPC(old, p) {
			continue
		}
		fmt.Fprintf(&out, "public_key=%s\nreplace_allowed_ips=true\nallowed_ip=%s/32\nallowed_ip=%s/128\n", key, p.IPv4, p.IPv6)
		if p.PresharedKey != "" {
			psk, _ := keyHex(p.PresharedKey)
			fmt.Fprintf(&out, "preshared_key=%s\n", psk)
		} else if old.PresharedKey != "" {
			fmt.Fprintf(&out, "preshared_key=%064x\n", 0)
		}
	}
	return out.String()
}
