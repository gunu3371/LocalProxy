package main

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func pair(t *testing.T) (string, string) {
	t.Helper()
	k, e := ecdh.X25519().GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	return base64.StdEncoding.EncodeToString(k.Bytes()), base64.StdEncoding.EncodeToString(k.PublicKey().Bytes())
}
func freePort(t *testing.T, network string) int {
	t.Helper()
	if network == "udp" {
		c, e := net.ListenPacket("udp", "0.0.0.0:0")
		if e != nil {
			t.Fatal(e)
		}
		defer c.Close()
		return c.LocalAddr().(*net.UDPAddr).Port
	}
	c, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	return c.Addr().(*net.TCPAddr).Port
}
func TestGatewayEndToEnd(t *testing.T) {
	sp, spub := pair(t)
	cp, cpub := pair(t)
	wgport, socksport := freePort(t, "udp"), freePort(t, "tcp")
	if e := start(Config{PrivateKey: sp, PeerPublicKey: cpub, WireGuardPort: wgport, SOCKSPort: socksport}); e != nil {
		t.Fatal(e)
	}
	defer func() { current.stop(); current = nil }()
	target := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "gateway-ok") }))
	target.Listener.Close()
	var e error
	target.Listener, e = net.Listen("tcp", "0.0.0.0:0")
	if e != nil {
		t.Fatal(e)
	}
	target.Start()
	route, e := net.Dial("udp", "192.0.2.1:80")
	if e != nil {
		t.Fatal(e)
	}
	host := route.LocalAddr().(*net.UDPAddr).IP.String()
	route.Close()
	targetAddress := net.JoinHostPort(host, fmt.Sprint(target.Listener.Addr().(*net.TCPAddr).Port))
	defer target.Close()
	t.Run("SOCKS fragmented greeting and HTTP", func(t *testing.T) {
		c, e := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", socksport), time.Second)
		if e != nil {
			t.Fatal(e)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(5 * time.Second))
		for _, b := range []byte{5, 1, 0} {
			c.Write([]byte{b})
		}
		reply := make([]byte, 2)
		if _, e = io.ReadFull(c, reply); e != nil || reply[1] != 0 {
			t.Fatalf("greeting: %v %v", reply, e)
		}
		addr := target.Listener.Addr().(*net.TCPAddr)
		p := addr.Port
		c.Write([]byte{5, 1, 0, 1, 127, 0, 0, 1, byte(p >> 8), byte(p)})
		reply = make([]byte, 10)
		if _, e = io.ReadFull(c, reply); e != nil || reply[1] != 0 {
			t.Fatalf("connect: %v %v", reply, e)
		}
		fmt.Fprint(c, "GET / HTTP/1.0\r\nHost: localhost\r\n\r\n")
		b, e := io.ReadAll(c)
		if e != nil || !strings.Contains(string(b), "gateway-ok") {
			t.Fatalf("HTTP: %q %v", b, e)
		}
	})
	tun, ns, e := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.77.0.2"), netip.MustParseAddr("fd77::2")}, nil, 1280)
	if e != nil {
		t.Fatal(e)
	}
	client := device.NewDevice(tun, conn.NewDefaultBind(), device.NewLogger(device.LogLevelError, "test: "))
	defer client.Close()
	priv, _ := keyHex(cp)
	pub, _ := keyHex(spub)
	if e = client.IpcSet(fmt.Sprintf("private_key=%s\npublic_key=%s\nendpoint=127.0.0.1:%d\nallowed_ip=0.0.0.0/0\nallowed_ip=::/0\n", priv, pub, wgport)); e != nil {
		t.Fatal(e)
	}
	if e = client.Up(); e != nil {
		t.Fatal(e)
	}
	t.Run("WireGuard TCP HTTP", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		c, e := ns.DialContext(ctx, "tcp", targetAddress)
		if e != nil {
			t.Fatal(e)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(5 * time.Second))
		fmt.Fprint(c, "GET / HTTP/1.0\r\nHost: localhost\r\n\r\n")
		b, e := io.ReadAll(c)
		if e != nil || !strings.Contains(string(b), "gateway-ok") {
			t.Fatalf("HTTP: %q %v", b, e)
		}
	})
	t.Run("WireGuard UDP datagrams", func(t *testing.T) {
		echo, e := net.ListenPacket("udp", "0.0.0.0:0")
		if e != nil {
			t.Fatal(e)
		}
		defer echo.Close()
		go func() {
			b := make([]byte, 2048)
			for {
				n, a, e := echo.ReadFrom(b)
				if e != nil {
					return
				}
				echo.WriteTo(b[:n], a)
			}
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		c, e := ns.DialContext(ctx, "udp", net.JoinHostPort(host, fmt.Sprint(echo.LocalAddr().(*net.UDPAddr).Port)))
		if e != nil {
			t.Fatal(e)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(5 * time.Second))
		for _, message := range []string{"first", "second-datagram"} {
			if _, e = c.Write([]byte(message)); e != nil {
				t.Fatal(e)
			}
			b := make([]byte, 1024)
			n, e := c.Read(b)
			if e != nil || string(b[:n]) != message {
				t.Fatalf("UDP: %q %v", b[:n], e)
			}
		}
	})
}
func TestValidationAndRedaction(t *testing.T) {
	if _, e := keyHex("bad"); e == nil {
		t.Fatal("accepted malformed key")
	}
	if strings.Contains(redact("private_key=secret\npreshared_key=secret\nrx_bytes=3"), "secret") {
		t.Fatal("private key leaked")
	}
}
