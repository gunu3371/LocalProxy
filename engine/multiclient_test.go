package main

import (
	"context"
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

func TestTwoWireGuardClients(t *testing.T) {
	useHostTestEgress(t)
	sp, spub := pair(t)
	ap, apub := pair(t)
	bp, bpub := pair(t)
	port := freePort(t, "udp")
	if e := start(Config{PrivateKey: sp, WireGuardPort: port, Peers: []PeerConfig{{PublicKey: apub, IPv4: "10.77.0.2", IPv6: "fd77::2"}, {PublicKey: bpub, IPv4: "10.77.0.3", IPv6: "fd77::3"}}}); e != nil {
		t.Fatal(e)
	}
	defer func() { current.stop(); current = nil }()
	route, e := net.Dial("udp", "192.0.2.1:80")
	if e != nil {
		t.Fatal(e)
	}
	host := route.LocalAddr().(*net.UDPAddr).IP.String()
	route.Close()
	target := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "multi-client-ok") }))
	target.Listener.Close()
	target.Listener, e = net.Listen("tcp", "0.0.0.0:0")
	if e != nil {
		t.Fatal(e)
	}
	target.Start()
	defer target.Close()
	destination := net.JoinHostPort(host, fmt.Sprint(target.Listener.Addr().(*net.TCPAddr).Port))
	pub, _ := keyHex(spub)
	type client struct{ key, ip string }
	results := make(chan error, 2)
	for _, p := range []client{{ap, "10.77.0.2"}, {bp, "10.77.0.3"}} {
		tun, ns, e := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr(p.ip)}, nil, 1280)
		if e != nil {
			t.Fatal(e)
		}
		d := device.NewDevice(tun, conn.NewDefaultBind(), device.NewLogger(device.LogLevelError, "multi: "))
		defer d.Close()
		key, _ := keyHex(p.key)
		if e = d.IpcSet(fmt.Sprintf("private_key=%s\npublic_key=%s\nendpoint=127.0.0.1:%d\nallowed_ip=0.0.0.0/0\n", key, pub, port)); e != nil {
			t.Fatal(e)
		}
		if e = d.Up(); e != nil {
			t.Fatal(e)
		}
		go func(n *netstack.Net) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			c, e := n.DialContext(ctx, "tcp", destination)
			if e != nil {
				results <- e
				return
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(5 * time.Second))
			fmt.Fprint(c, "GET / HTTP/1.0\r\nHost: test\r\n\r\n")
			b, e := io.ReadAll(c)
			if e == nil && !strings.Contains(string(b), "multi-client-ok") {
				e = fmt.Errorf("unexpected HTTP response")
			}
			results <- e
		}(ns)
	}
	for i := 0; i < 2; i++ {
		if e := <-results; e != nil {
			t.Fatal(e)
		}
	}
	records := current.history.snapshot()
	if len(records) != 2 || records[0].Uploaded == 0 || records[0].Downloaded == 0 || records[0].ClientKey == records[1].ClientKey {
		t.Fatalf("incorrect real peer history: %+v", records)
	}
	ipc, e := current.wg.IpcGet()
	if e != nil || strings.Count(ipc, "last_handshake_time_sec=0") != 0 {
		t.Fatalf("missing client handshake: %v", e)
	}
}
