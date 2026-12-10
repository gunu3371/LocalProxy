package main

import (
	"fmt"
	"net/netip"
	"time"

	"golang.zx2c4.com/wireguard/device"
)

func enabled(v *bool) bool { return v == nil || *v }
func (s *service) configure(cfg Config) error {
	if cfg.CellularOnly != s.cellularOnly {
		return fmt.Errorf("stop the service before changing internet egress")
	}
	if enabled(cfg.EnableWireGuard) {
		mtu, e := wireGuardMTU(cfg.WireGuardMTU)
		if e != nil {
			return e
		}
		if s.wg != nil && s.tun.mtu != mtu {
			return fmt.Errorf("stop WireGuard before changing MTU")
		}

		var err error
		if s.wg == nil {
			err = s.startWireGuard(cfg)
		} else {
			err = s.reloadWireGuard(cfg)
		}
		if err != nil {
			return err
		}
	} else {
		s.stopWireGuard()
	}
	s.dataCapMu.Lock()
	s.dataCapBytes.Store(cfg.DataCapBytes)
	s.dataCapMu.Unlock()
	if s.wg != nil {
		s.checkDataCap(s.sessionBytes.Load())
	}
	return s.configureDebug(cfg)
}
func (s *service) allowKind(kind string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.disabledKinds == nil {
		s.disabledKinds = make(map[string]bool)
	}
	s.disabledKinds[kind] = false
}
func (s *service) closeKind(kind string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.disabledKinds == nil {
		s.disabledKinds = make(map[string]bool)
	}
	s.disabledKinds[kind] = true
	for c, k := range s.kinds {
		if k == kind {
			if cancel := s.bulkCancels[c]; cancel != nil {
				cancel()
			}
			c.Close()
			delete(s.connections, c)
			delete(s.kinds, c)
		}
	}
}
func (s *service) startWireGuard(cfg Config) error {
	if cfg.WireGuardPort < 1 || cfg.WireGuardPort > 65535 {
		return fmt.Errorf("invalid WireGuard port")
	}
	priv, e := keyHex(cfg.PrivateKey)
	if e != nil {
		return e
	}
	peers, e := validatedPeers(cfg)
	if e != nil {
		return e
	}
	mtu, e := wireGuardMTU(cfg.WireGuardMTU)
	if e != nil {
		return e
	}
	t, e := newGateway(s, mtu, cfg.DNSForwarding)
	if e != nil {
		return e
	}
	// The device can start processing packets as soon as it sees EventUp.
	// Enable the cap once configure commits the settings and checks the total.
	previousCap := s.dataCapBytes.Swap(0)
	previousBytes := s.sessionBytes.Swap(0)
	previousReached := s.dataCapReached.Swap(false)
	defer func() {
		if s.wg == nil {
			s.dataCapBytes.Store(previousCap)
			s.sessionBytes.Store(previousBytes)
			s.dataCapReached.Store(previousReached)
		}
	}()
	s.allowKind("wireguard")
	d := device.NewDevice(t, newWireGuardBind(), &device.Logger{Verbosef: func(format string, args ...any) {
		if s.debugVerbose.Load() {
			logf("WireGuard: "+format, args...)
		}
	}, Errorf: logf})
	if e = d.IpcSet(fmt.Sprintf("private_key=%s\nlisten_port=%d\n", priv, cfg.WireGuardPort) + peerChanges(nil, peers)); e != nil {
		d.Close()
		s.closeKind("wireguard")
		return e
	}
	s.setConfiguredPeersFor(peers, t)
	if e = d.Up(); e != nil {
		d.Close()
		s.setConfiguredPeersFor(nil, nil)
		s.closeKind("wireguard")
		return e
	}
	s.wg = d
	s.tun = t
	s.session = fmt.Sprint(time.Now().UnixNano())
	logf("WireGuard v0.4.0 started UDP :%d", cfg.WireGuardPort)
	return nil
}

// The caller serializes WireGuard lifecycle changes.
func (s *service) setConfiguredPeers(peers map[string]PeerConfig) {
	s.setConfiguredPeersFor(peers, s.tun)
}

func (s *service) setConfiguredPeersFor(peers map[string]PeerConfig, tun *gateway) {
	identities := make(map[string]string, len(peers)*2)
	var bypassStrings map[string]bool
	var bypassAddrs []netip.Addr
	for _, p := range peers {
		identities[p.IPv4] = p.PublicKey
		identities[p.IPv6] = p.PublicKey
		if p.BypassQoS {
			if bypassStrings == nil {
				bypassStrings = make(map[string]bool, len(peers)*2)
			}
			bypassStrings[p.IPv4] = true
			bypassStrings[p.IPv6] = true
			if a, err := netip.ParseAddr(p.IPv4); err == nil {
				bypassAddrs = append(bypassAddrs, a)
			}
			if a, err := netip.ParseAddr(p.IPv6); err == nil {
				bypassAddrs = append(bypassAddrs, a)
			}
		}
	}
	s.configuredPeers = peers
	s.mu.Lock()
	s.peerIdentities = identities
	s.bypassQoSPeers = bypassStrings
	s.mu.Unlock()
	if tun != nil && tun.ep != nil {
		tun.ep.setBypassPeers(bypassAddrs)
	}
}

func (s *service) reloadWireGuard(cfg Config) error {
	peers, err := validatedPeers(cfg)
	if err != nil {
		return err
	}
	var next *dnsForwarder
	if now := s.tun.currentDNS(); now == nil || now.config != cfg.DNSForwarding {
		next, err = newDNSForwarder(cfg.DNSForwarding, s.dialContext)
		if err != nil {
			return err
		}
		next.profiler = s.profiler
	}
	if changes := peerChanges(s.configuredPeers, peers); changes != "" {
		if err := s.wg.IpcSet(changes); err != nil {
			next.close()
			return err
		}
		s.setConfiguredPeers(peers)
		logf("WireGuard peers updated (%d active)", len(peers))
	} else if peerBypassQoSChanged(s.configuredPeers, peers) {
		s.setConfiguredPeers(peers)
		logf("WireGuard peer QoS bypass updated")
	}
	if next != nil {
		s.tun.setDNS(next)
		logf("DNS forwarding updated (%s)", cfg.DNSForwarding.Mode)
	}
	return nil
}

func (s *service) stopWireGuard() {
	s.stopDebug()
	s.closeKind("wireguard")
	if s.wg != nil {
		s.wg.Close()
		s.wg = nil
		s.tun = nil
		s.setConfiguredPeers(nil)
		logf("WireGuard stopped")
	}
}
