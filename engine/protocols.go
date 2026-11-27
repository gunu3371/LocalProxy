package main

import (
	"fmt"
	"golang.zx2c4.com/wireguard/device"
	"net"
	"time"
)

func enabled(v *bool) bool { return v == nil || *v }
func (s *service) configure(cfg Config) error {
	if cfg.CellularOnly != s.cellularOnly {
		return fmt.Errorf("stop both servers before changing internet egress")
	}
	if enabled(cfg.EnableWireGuard) {
		mtu, e := wireGuardMTU(cfg.WireGuardMTU)
		if e != nil {
			return e
		}
		if s.wg != nil && s.tun.mtu != mtu {
			return fmt.Errorf("stop WireGuard before changing MTU")
		}
		if s.wg != nil && s.tun.dns.config != cfg.DNSForwarding {
			return fmt.Errorf("stop WireGuard before changing DNS forwarding")
		}
	}
	if enabled(cfg.EnableWireGuard) && s.wg == nil {
		if e := s.startWireGuard(cfg); e != nil {
			return e
		}
	} else if !enabled(cfg.EnableWireGuard) {
		s.stopWireGuard()
	}
	if enabled(cfg.EnableSOCKS) && s.listener == nil {
		if e := s.startSOCKS(cfg); e != nil {
			return e
		}
	} else if !enabled(cfg.EnableSOCKS) {
		s.stopSOCKS()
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
	peers, e := peerIPC(cfg)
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
	s.mu.Lock()
	s.peerIdentities = make(map[string]string)
	configured := cfg.Peers
	if configured == nil && cfg.PeerPublicKey != "" {
		configured = []PeerConfig{{cfg.PeerPublicKey, "10.77.0.2", "fd77::2"}}
	}
	for _, p := range configured {
		s.peerIdentities[p.IPv4] = p.PublicKey
		s.peerIdentities[p.IPv6] = p.PublicKey
	}
	s.mu.Unlock()
	s.allowKind("wireguard")
	d := device.NewDevice(t, newWireGuardBind(), &device.Logger{Verbosef: func(format string, args ...any) {
		if s.debugVerbose.Load() {
			logf("WireGuard: "+format, args...)
		}
	}, Errorf: logf})
	if e = d.IpcSet(fmt.Sprintf("private_key=%s\nlisten_port=%d\n", priv, cfg.WireGuardPort) + peers); e != nil {
		d.Close()
		s.closeKind("wireguard")
		return e
	}
	if e = d.Up(); e != nil {
		d.Close()
		s.closeKind("wireguard")
		return e
	}
	s.wg = d
	s.tun = t
	s.session = fmt.Sprint(time.Now().UnixNano())
	logf("WireGuard v0.4.0 started UDP :%d", cfg.WireGuardPort)
	return nil
}
func (s *service) stopWireGuard() {
	s.closeKind("wireguard")
	if s.wg != nil {
		s.wg.Close()
		s.wg = nil
		s.tun = nil
		logf("WireGuard stopped")
	}
}
func (s *service) startSOCKS(cfg Config) error {
	if cfg.SOCKSPort < 1 || cfg.SOCKSPort > 65535 {
		return fmt.Errorf("invalid SOCKS port")
	}
	l, e := net.Listen("tcp", fmt.Sprintf(":%d", cfg.SOCKSPort))
	if e != nil {
		return e
	}
	s.allowKind("socks")
	s.listener = l
	s.workers.Add(1)
	go func() {
		defer s.workers.Done()
		for {
			c, e := l.Accept()
			if e != nil {
				return
			}
			if s.trackKind(c, "socks") {
				s.workers.Add(1)
				go func() { defer s.workers.Done(); s.socks(c) }()
			}
		}
	}()
	logf("SOCKS5 v0.4.0 TCP+UDP started :%d", cfg.SOCKSPort)
	return nil
}
func (s *service) stopSOCKS() {
	if s.listener != nil {
		s.listener.Close()
		s.listener = nil
		logf("SOCKS5 stopped")
	}
	s.closeKind("socks")
}
