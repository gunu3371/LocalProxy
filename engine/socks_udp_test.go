package main

import (
	"encoding/binary"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

func udpTestAssociation(t *testing.T) (net.Conn, *net.UDPConn, *net.UDPAddr) {
	t.Helper()
	s := &service{connections: make(map[net.Conn]bool)}
	l, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		c, e := l.Accept()
		if e == nil && s.track(c) {
			s.socks(c)
		}
	}()
	c, e := net.Dial("tcp", l.Addr().String())
	if e != nil {
		t.Fatal(e)
	}
	c.SetDeadline(time.Now().Add(3 * time.Second))
	c.Write([]byte{5, 1, 0})
	h := make([]byte, 2)
	if _, e = io.ReadFull(c, h); e != nil {
		t.Fatal(e)
	}
	c.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0})
	h = make([]byte, 10)
	if _, e = io.ReadFull(c, h); e != nil || h[1] != 0 {
		t.Fatalf("associate %v %v", h, e)
	}
	relay := &net.UDPAddr{IP: net.IP(h[4:8]), Port: int(binary.BigEndian.Uint16(h[8:10]))}
	u, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { c.Close(); u.Close(); l.Close(); s.stop(); wg.Wait() })
	return c, u, relay
}
func TestSOCKSUDPRelay(t *testing.T) {
	control, u, relay := udpTestAssociation(t)
	echo, e := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv6unspecified})
	if e != nil {
		t.Fatal(e)
	}
	defer echo.Close()
	go func() {
		b := make([]byte, 65535)
		for {
			n, a, e := echo.ReadFromUDP(b)
			if e != nil {
				return
			}
			echo.WriteToUDP(b[:n], a)
		}
	}()
	port := echo.LocalAddr().(*net.UDPAddr).Port
	cases := []struct {
		name   string
		header []byte
	}{{"IPv4", []byte{1, 127, 0, 0, 1}}, {"domain", append([]byte{3, 9}, []byte("localhost")...)}, {"IPv6", append([]byte{4}, net.IPv6loopback.To16()...)}}
	for _, v := range cases {
		t.Run(v.name, func(t *testing.T) {
			header := binary.BigEndian.AppendUint16(v.header, uint16(port))
			packet := append([]byte{0, 0, 0}, header...)
			packet = append(packet, []byte("udp-echo")...)
			u.SetDeadline(time.Now().Add(3 * time.Second))
			u.WriteToUDP(packet, relay)
			b := make([]byte, 1024)
			n, _, e := u.ReadFromUDP(b)
			if e != nil {
				t.Fatal(e)
			}
			_, _, payload, e := parseUDP(b[:n])
			if e != nil || string(payload) != "udp-echo" {
				t.Fatalf("response %q %v", payload, e)
			}
		})
	}
	// Once the source endpoint is learned, another source port must be rejected.
	other, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if e != nil {
		t.Fatal(e)
	}
	defer other.Close()
	packet := binary.BigEndian.AppendUint16([]byte{0, 0, 0, 1, 127, 0, 0, 1}, uint16(port))
	packet = append(packet, 42)
	other.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	other.WriteToUDP(packet, relay)
	if _, _, e = other.ReadFromUDP(make([]byte, 128)); e == nil {
		t.Fatal("accepted unexpected source port")
	}
	fragmented := append([]byte(nil), packet...)
	fragmented[2] = 1
	u.WriteToUDP(fragmented, relay)
	u.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	if _, _, e = u.ReadFromUDP(make([]byte, 128)); e == nil {
		t.Fatal("forwarded fragmented datagram")
	}
	control.Close()
	time.Sleep(50 * time.Millisecond)
	u.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	u.WriteToUDP(packet, relay)
	if _, _, e = u.ReadFromUDP(make([]byte, 128)); e == nil {
		t.Fatal("association survived control close")
	}
}
func TestSOCKSUDPRejectMalformed(t *testing.T) {
	for _, b := range [][]byte{nil, {0, 0, 0}, {1, 0, 0, 1, 127, 0, 0, 1, 0, 53}, {0, 0, 1, 1, 127, 0, 0, 1, 0, 53}, {0, 0, 0, 3, 0, 0, 53}, {0, 0, 0, 4, 0}, {0, 0, 0, 1, 127, 0, 0, 1, 0, 0}} {
		if _, _, _, e := parseUDP(b); e == nil {
			t.Fatalf("accepted %v", b)
		}
	}
}
