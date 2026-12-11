package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
	"gvisor.dev/gvisor/pkg/tcpip/header"
)

func buildTestUDPv4(src, dst netip.Addr, srcPort, dstPort uint16, payload []byte) []byte {
	udpTotal := header.UDPMinimumSize + len(payload)
	pkt := make([]byte, header.IPv4MinimumSize+udpTotal)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
	pkt[8] = 64
	pkt[9] = 17
	s4, d4 := src.As4(), dst.As4()
	copy(pkt[12:16], s4[:])
	copy(pkt[16:20], d4[:])
	binary.BigEndian.PutUint16(pkt[10:12], internetChecksum(pkt[:20]))

	udpSeg := pkt[20:]
	binary.BigEndian.PutUint16(udpSeg[0:2], srcPort)
	binary.BigEndian.PutUint16(udpSeg[2:4], dstPort)
	binary.BigEndian.PutUint16(udpSeg[4:6], uint16(udpTotal))
	copy(udpSeg[8:], payload)
	csum := udpChecksum4(s4[:], d4[:], udpSeg)
	if csum == 0 {
		csum = 0xffff
	}
	binary.BigEndian.PutUint16(udpSeg[6:8], csum)
	return pkt
}

func buildTestUDPv6(src, dst netip.Addr, srcPort, dstPort uint16, payload []byte) []byte {
	udpTotal := header.UDPMinimumSize + len(payload)
	pkt := make([]byte, header.IPv6MinimumSize+udpTotal)
	pkt[0] = 0x60
	binary.BigEndian.PutUint16(pkt[4:6], uint16(udpTotal))
	pkt[6] = 17
	pkt[7] = 64
	s6, d6 := src.As16(), dst.As16()
	copy(pkt[8:24], s6[:])
	copy(pkt[24:40], d6[:])

	udpSeg := pkt[40:]
	binary.BigEndian.PutUint16(udpSeg[0:2], srcPort)
	binary.BigEndian.PutUint16(udpSeg[2:4], dstPort)
	binary.BigEndian.PutUint16(udpSeg[4:6], uint16(udpTotal))
	copy(udpSeg[8:], payload)
	csum := udpChecksum6(s6[:], d6[:], udpSeg)
	if csum == 0 {
		csum = 0xffff
	}
	binary.BigEndian.PutUint16(udpSeg[6:8], csum)
	return pkt
}

func TestUDPNATFullConeEndToEnd(t *testing.T) {
	useHostTestUDP(t)
	sp, spub := pair(t)
	cp, cpub := pair(t)
	wgport := freePort(t, "udp")
	const mtu = 1420
	if err := start(Config{PrivateKey: sp, PeerPublicKey: cpub, WireGuardPort: wgport, WireGuardMTU: mtu}); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if current != nil {
			current.stop()
			current = nil
		}
	}()

	route, err := net.Dial("udp4", "192.0.2.1:80")
	if err != nil {
		t.Fatal(err)
	}
	hostIP := route.LocalAddr().(*net.UDPAddr).IP.To4()
	route.Close()

	// Two STUN-like servers and a third peer that has never received traffic from the client.
	stun1, err := net.ListenUDP("udp4", &net.UDPAddr{IP: hostIP})
	if err != nil {
		t.Fatal(err)
	}
	defer stun1.Close()
	stun2, err := net.ListenUDP("udp4", &net.UDPAddr{IP: hostIP})
	if err != nil {
		t.Fatal(err)
	}
	defer stun2.Close()
	thirdPeer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: hostIP})
	if err != nil {
		t.Fatal(err)
	}
	defer thirdPeer.Close()

	wgTun, ns, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.77.0.2"), netip.MustParseAddr("fd77::2")}, nil, mtu)
	if err != nil {
		t.Fatal(err)
	}
	client := device.NewDevice(wgTun, conn.NewDefaultBind(), device.NewLogger(device.LogLevelError, "eim-test: "))
	defer client.Close()
	priv, _ := keyHex(cp)
	pub, _ := keyHex(spub)
	if err := client.IpcSet(fmt.Sprintf("private_key=%s\npublic_key=%s\nendpoint=127.0.0.1:%d\nallowed_ip=0.0.0.0/0\nallowed_ip=::/0\n", priv, pub, wgport)); err != nil {
		t.Fatal(err)
	}
	if err := client.Up(); err != nil {
		t.Fatal(err)
	}

	// Open a single unconnected client UDP socket inside the WireGuard tunnel (like Tailscale :41641).
	clientSock, err := ns.ListenUDP(&net.UDPAddr{IP: net.IPv4(10, 77, 0, 2), Port: 41641})
	if err != nil {
		t.Fatal(err)
	}
	defer clientSock.Close()
	deadline := time.Now().Add(5 * time.Second)
	clientSock.SetDeadline(deadline)
	stun1.SetDeadline(deadline)
	stun2.SetDeadline(deadline)
	thirdPeer.SetDeadline(deadline)

	// 1. Endpoint-Independent Mapping (EIM): STUN 1 and STUN 2 must observe the exact same external port.
	if _, err := clientSock.WriteTo([]byte("stun-1"), stun1.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2048)
	n, seen1, err := stun1.ReadFromUDP(buf)
	if err != nil || string(buf[:n]) != "stun-1" {
		t.Fatalf("stun1 read = %q, %v", buf[:n], err)
	}

	if _, err := clientSock.WriteTo([]byte("stun-2"), stun2.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	n, seen2, err := stun2.ReadFromUDP(buf)
	if err != nil || string(buf[:n]) != "stun-2" {
		t.Fatalf("stun2 read = %q, %v", buf[:n], err)
	}
	if seen1.Port != seen2.Port || !seen1.IP.Equal(seen2.IP) {
		t.Fatalf("EIM violated: stun1 saw %s, stun2 saw %s", seen1, seen2)
	}

	// 2. Endpoint-Independent Filtering (Full-Cone): unsolicited packet from thirdPeer to the mapped port must arrive.
	if _, err := thirdPeer.WriteToUDP([]byte("disco-punch"), seen1); err != nil {
		t.Fatal(err)
	}
	n, from, err := clientSock.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "disco-punch" {
		t.Fatalf("client unsolicited read = %q, %v", buf[:n], err)
	}
	fromUDP, ok := from.(*net.UDPAddr)
	if !ok || !fromUDP.IP.Equal(thirdPeer.LocalAddr().(*net.UDPAddr).IP) || fromUDP.Port != thirdPeer.LocalAddr().(*net.UDPAddr).Port {
		t.Fatalf("unsolicited packet source = %v, want %v", from, thirdPeer.LocalAddr())
	}

	// 3. Only one NAT session / outbound socket should exist for all three remote endpoints.
	if got := current.tun.udpFlows.Load(); got != 1 {
		t.Fatalf("udpFlows = %d, want 1", got)
	}

	// 4. A different client source port gets its own distinct outbound mapping.
	otherSock, err := ns.ListenUDP(&net.UDPAddr{IP: net.IPv4(10, 77, 0, 2), Port: 41642})
	if err != nil {
		t.Fatal(err)
	}
	defer otherSock.Close()
	otherSock.SetDeadline(deadline)
	if _, err := otherSock.WriteTo([]byte("other-port"), stun1.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	n, seenOther, err := stun1.ReadFromUDP(buf)
	if err != nil || string(buf[:n]) != "other-port" {
		t.Fatalf("stun1 other read = %q, %v", buf[:n], err)
	}
	if seenOther.Port == seen1.Port {
		t.Fatalf("different client ports collided on external port %d", seen1.Port)
	}
	if got := current.tun.udpFlows.Load(); got != 2 {
		t.Fatalf("udpFlows = %d, want 2", got)
	}

	// 5. Shutdown cleanly releases all sessions, flows, and traffic counters.
	s := current
	g := s.tun
	s.stop()
	current = nil
	s.history.snapshot()
	if g.udpFlows.Load() != 0 || len(s.flowSnapshot()) != 0 || pendingTraffic(s.history) != 0 {
		t.Fatalf("shutdown retained UDP state: flows=%d activeFlows=%d pendingTraffic=%d",
			g.udpFlows.Load(), len(s.flowSnapshot()), pendingTraffic(s.history))
	}
}

func TestUDPNATIPv6FullCone(t *testing.T) {
	useHostTestUDP(t)
	// Verify IPv6 EIM + EIF directly against udpNAT using loopback IPv6 sockets.
	stun1, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback})
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	defer stun1.Close()
	stun2, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback})
	if err != nil {
		t.Fatal(err)
	}
	defer stun2.Close()
	thirdPeer, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback})
	if err != nil {
		t.Fatal(err)
	}
	defer thirdPeer.Close()

	emitted := make(chan []byte, 4)
	g := &gateway{ctx: context.Background()}
	nat := &udpNAT{
		gw:       g,
		open:     openLocalTestUDP,
		emit:     func(b []byte, _ bool) { emitted <- bytes.Clone(b) },
		mtu:      1420,
		sessions: make(map[udpNATKey]*udpNATSession),
	}
	defer nat.close()

	peer := netip.MustParseAddr("fd77::2")
	dst := netip.MustParseAddr("::1")
	p1 := buildTestUDPv6(peer, dst, 41641, uint16(stun1.LocalAddr().(*net.UDPAddr).Port), []byte("v6-stun1"))
	p2 := buildTestUDPv6(peer, dst, 41641, uint16(stun2.LocalAddr().(*net.UDPAddr).Port), []byte("v6-stun2"))
	if !nat.handle(p1) || !nat.handle(p2) {
		t.Fatal("IPv6 UDP packets were not handled by udpNAT")
	}

	deadline := time.Now().Add(3 * time.Second)
	stun1.SetDeadline(deadline)
	stun2.SetDeadline(deadline)
	buf := make([]byte, 128)
	n, seen1, err := stun1.ReadFromUDP(buf)
	if err != nil || string(buf[:n]) != "v6-stun1" {
		t.Fatalf("v6 stun1 = %q, %v", buf[:n], err)
	}
	n, seen2, err := stun2.ReadFromUDP(buf)
	if err != nil || string(buf[:n]) != "v6-stun2" {
		t.Fatalf("v6 stun2 = %q, %v", buf[:n], err)
	}
	if seen1.Port != seen2.Port {
		t.Fatalf("IPv6 EIM violated: %d != %d", seen1.Port, seen2.Port)
	}

	// Unsolicited inbound from thirdPeer.
	if _, err := thirdPeer.WriteToUDP([]byte("v6-punch"), seen1); err != nil {
		t.Fatal(err)
	}
	select {
	case pkt := <-emitted:
		if len(pkt) < 48 || pkt[0]>>4 != 6 || pkt[6] != 17 {
			t.Fatalf("unexpected IPv6 packet header: len=%d", len(pkt))
		}
		udpSeg := pkt[40:]
		if got := binary.BigEndian.Uint16(udpSeg[0:2]); got != uint16(thirdPeer.LocalAddr().(*net.UDPAddr).Port) {
			t.Fatalf("srcPort = %d, want %d", got, thirdPeer.LocalAddr().(*net.UDPAddr).Port)
		}
		if got := binary.BigEndian.Uint16(udpSeg[2:4]); got != 41641 {
			t.Fatalf("dstPort = %d, want 41641", got)
		}
		if udpChecksum6(pkt[8:24], pkt[24:40], udpSeg) != 0 {
			t.Fatal("invalid IPv6 UDP checksum on emitted packet")
		}
		if string(udpSeg[8:]) != "v6-punch" {
			t.Fatalf("payload = %q, want v6-punch", udpSeg[8:])
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for IPv6 unsolicited packet")
	}
}

func TestUDPNATFragmentationIPv4AndIPv6(t *testing.T) {
	const mtu = 1280
	payload := bytes.Repeat([]byte("ABCDEFGH"), 380) // 3040 bytes > MTU

	t.Run("IPv4", func(t *testing.T) {
		var frags [][]byte
		nat := &udpNAT{
			mtu: mtu,
			emit: func(b []byte, fragmented bool) {
				if !fragmented {
					t.Errorf("expected fragmented=true for oversized IPv4 datagram")
				}
				if len(b) > mtu {
					t.Errorf("fragment length %d exceeds MTU %d", len(b), mtu)
				}
				frags = append(frags, bytes.Clone(b))
			},
		}
		src := netip.MustParseAddr("1.1.1.1")
		dst := netip.MustParseAddr("10.77.0.2")
		nat.emitDatagram(src, 53, dst, 50000, payload)
		if len(frags) < 3 {
			t.Fatalf("got %d fragments, want >= 3", len(frags))
		}
		var reassembled []byte
		var commonID uint16
		for i, f := range frags {
			if internetChecksum(f[:20]) != 0 {
				t.Fatalf("fragment %d invalid IPv4 checksum", i)
			}
			id := binary.BigEndian.Uint16(f[4:6])
			if i == 0 {
				commonID = id
			} else if id != commonID {
				t.Fatalf("fragment %d ID=%d, want %d", i, id, commonID)
			}
			flagsOff := binary.BigEndian.Uint16(f[6:8])
			mf := flagsOff&0x2000 != 0
			off := int(flagsOff&0x1fff) * 8
			if off != len(reassembled) {
				t.Fatalf("fragment %d offset=%d, want %d", i, off, len(reassembled))
			}
			if (i < len(frags)-1) != mf {
				t.Fatalf("fragment %d MF=%v, want %v", i, mf, i < len(frags)-1)
			}
			reassembled = append(reassembled, f[20:]...)
		}
		s4, d4 := src.As4(), dst.As4()
		if udpChecksum4(s4[:], d4[:], reassembled) != 0 {
			t.Fatal("reassembled IPv4 UDP checksum mismatch")
		}
		if !bytes.Equal(reassembled[8:], payload) {
			t.Fatal("reassembled IPv4 payload mismatch")
		}
	})

	t.Run("IPv6", func(t *testing.T) {
		var frags [][]byte
		nat := &udpNAT{
			mtu: mtu,
			emit: func(b []byte, fragmented bool) {
				if !fragmented {
					t.Errorf("expected fragmented=true for oversized IPv6 datagram")
				}
				if len(b) > mtu {
					t.Errorf("fragment length %d exceeds MTU %d", len(b), mtu)
				}
				frags = append(frags, bytes.Clone(b))
			},
		}
		src := netip.MustParseAddr("2606:4700:4700::1111")
		dst := netip.MustParseAddr("fd77::2")
		nat.emitDatagram(src, 53, dst, 50001, payload)
		if len(frags) < 3 {
			t.Fatalf("got %d fragments, want >= 3", len(frags))
		}
		var reassembled []byte
		var commonID uint32
		for i, f := range frags {
			if f[6] != 44 || f[40] != 17 {
				t.Fatalf("fragment %d unexpected next headers: %d, %d", i, f[6], f[40])
			}
			offField := binary.BigEndian.Uint16(f[42:44])
			mf := offField&1 != 0
			off := int(offField & 0xfff8)
			id := binary.BigEndian.Uint32(f[44:48])
			if i == 0 {
				commonID = id
			} else if id != commonID {
				t.Fatalf("fragment %d ID=%d, want %d", i, id, commonID)
			}
			if off != len(reassembled) {
				t.Fatalf("fragment %d offset=%d, want %d", i, off, len(reassembled))
			}
			if (i < len(frags)-1) != mf {
				t.Fatalf("fragment %d M=%v, want %v", i, mf, i < len(frags)-1)
			}
			reassembled = append(reassembled, f[48:]...)
		}
		s6, d6 := src.As16(), dst.As16()
		if udpChecksum6(s6[:], d6[:], reassembled) != 0 {
			t.Fatal("reassembled IPv6 UDP checksum mismatch")
		}
		if !bytes.Equal(reassembled[8:], payload) {
			t.Fatal("reassembled IPv6 payload mismatch")
		}
	})
}

func TestUDPNATDNSInterceptAndIdlePromotion(t *testing.T) {
	useHostTestUDP(t)
	s := &service{}
	g, err := newGateway(s, 1280, DNSConfig{Mode: "plain", Endpoint: "1.1.1.1"})
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()

	// Port 53 must fall through to gVisor when DNS forwarding intercepts port 53.
	dnsPkt := buildTestUDPv4(netip.MustParseAddr("10.77.0.2"), netip.MustParseAddr("1.1.1.1"), 51234, 53, []byte("dns"))
	if g.udp.handle(dnsPkt) {
		t.Fatal("port 53 should fall through when DNS forwarder intercepts")
	}

	// Disable DNS forwarding: port 53 starts with gatewayDNSIdle and promotes to gatewayUDPIdle on non-53 traffic.
	g.setDNS(nil)
	echo, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()

	key := udpNATKey{peer: netip.MustParseAddr("10.77.0.2"), srcPort: 51235, ipv6: false}
	g.udp.send(key, netip.MustParseAddr("127.0.0.1"), 53, []byte("q"))
	g.udp.mu.Lock()
	sess := g.udp.sessions[key]
	g.udp.mu.Unlock()
	if sess == nil {
		t.Fatal("expected UDP NAT session for port 53")
	}
	if got := time.Duration(sess.idleNanos.Load()); got != gatewayDNSIdle {
		t.Fatalf("DNS-only idle = %v, want %v", got, gatewayDNSIdle)
	}

	g.udp.send(key, netip.MustParseAddr("127.0.0.1"), uint16(echo.LocalAddr().(*net.UDPAddr).Port), []byte("non-dns"))
	if got := time.Duration(sess.idleNanos.Load()); got != gatewayUDPIdle {
		t.Fatalf("promoted idle = %v, want %v", got, gatewayUDPIdle)
	}
}

func TestUDPNATCellularPolicyBlocksNonPublic(t *testing.T) {
	var opened atomic.Int32
	g := &gateway{ctx: context.Background()}
	nat := &udpNAT{
		service: &service{},
		gw:      g,
		open: func(context.Context, bool) (net.PacketConn, error) {
			opened.Add(1)
			return nil, fmt.Errorf("should not open")
		},
		sessions: make(map[udpNATKey]*udpNATSession),
	}
	defer nat.close()

	for _, dst := range []string{"127.0.0.1", "10.0.0.1", "192.168.1.1", "239.255.255.250", "255.255.255.255"} {
		pkt := buildTestUDPv4(netip.MustParseAddr("10.77.0.2"), netip.MustParseAddr(dst), 41641, 1900, []byte("blocked"))
		if !nat.handle(pkt) {
			t.Fatalf("expected cellular policy to consume non-public destination %s", dst)
		}
	}
	for _, dst := range []string{"::1", "fe80::1", "fc00::1", "ff02::1"} {
		pkt := buildTestUDPv6(netip.MustParseAddr("fd77::2"), netip.MustParseAddr(dst), 41641, 1900, []byte("blocked"))
		if !nat.handle(pkt) {
			t.Fatalf("expected cellular policy to consume non-public IPv6 destination %s", dst)
		}
	}
	if opened.Load() != 0 {
		t.Fatalf("opened %d sockets for blocked destinations", opened.Load())
	}
}

type fakePacketConn struct {
	mu       sync.Mutex
	closed   bool
	closedCh chan struct{}
	writeErr error
	writes   int
}

func newFakePacketConn() *fakePacketConn {
	return &fakePacketConn{closedCh: make(chan struct{})}
}

func (f *fakePacketConn) ReadFrom([]byte) (int, net.Addr, error) {
	<-f.closedCh
	return 0, nil, net.ErrClosed
}
func (f *fakePacketConn) WriteTo(b []byte, _ net.Addr) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return 0, net.ErrClosed
	}
	f.writes++
	if f.writeErr != nil {
		return 0, f.writeErr
	}
	return len(b), nil
}
func (f *fakePacketConn) Close() error {
	f.mu.Lock()
	if !f.closed {
		f.closed = true
		close(f.closedCh)
	}
	f.mu.Unlock()
	return nil
}
func (f *fakePacketConn) LocalAddr() net.Addr              { return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 55555} }
func (f *fakePacketConn) SetDeadline(time.Time) error      { return nil }
func (f *fakePacketConn) SetReadDeadline(time.Time) error  { return nil }
func (f *fakePacketConn) SetWriteDeadline(time.Time) error { return nil }

func TestUDPNATTransientWriteErrorKeepsSessionAndENETDOWNRecovers(t *testing.T) {
	var opened atomic.Int32
	var first, second *fakePacketConn
	g := &gateway{ctx: context.Background()}
	nat := &udpNAT{
		gw: g,
		open: func(context.Context, bool) (net.PacketConn, error) {
			n := opened.Add(1)
			fc := newFakePacketConn()
			if n == 1 {
				first = fc
			} else {
				second = fc
			}
			return fc, nil
		},
		sessions: make(map[udpNATKey]*udpNATSession),
	}
	defer nat.close()

	key := udpNATKey{peer: netip.MustParseAddr("10.77.0.2"), srcPort: 41641}
	dst := netip.MustParseAddr("1.1.1.1")

	// First packet opens session.
	nat.send(key, dst, 3478, []byte("ok"))
	if opened.Load() != 1 || first == nil {
		t.Fatalf("opened = %d, want 1", opened.Load())
	}

	// Transient destination error (e.g. unreachable peer candidate) must NOT kill the session.
	first.mu.Lock()
	first.writeErr = syscall.EHOSTUNREACH
	first.mu.Unlock()
	nat.send(key, netip.MustParseAddr("198.51.100.1"), 41641, []byte("unreachable"))
	nat.send(key, dst, 3478, []byte("still-same-socket"))
	if opened.Load() != 1 {
		t.Fatalf("transient error tore down session: opened=%d", opened.Load())
	}

	// Interface-down error (ENETDOWN) must drop the dead socket so the next packet opens a fresh one.
	first.mu.Lock()
	first.writeErr = syscall.ENETDOWN
	first.mu.Unlock()
	nat.send(key, dst, 3478, []byte("down"))
	nat.send(key, dst, 3478, []byte("recovered"))
	if opened.Load() != 2 || second == nil {
		t.Fatalf("ENETDOWN did not trigger recovery: opened=%d", opened.Load())
	}
}
