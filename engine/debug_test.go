package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

func debugFixture(t *testing.T) (*service, Config) {
	t.Helper()
	private, _ := pair(t)
	_, public := pair(t)
	cfg := Config{PrivateKey: private, PeerPublicKey: public, WireGuardPort: freePort(t, "udp"), SOCKSPort: freePort(t, "tcp"), DebugMode: true, DebugPort: freePort(t, "tcp")}
	lifecycle.Lock()
	err := start(cfg)
	s := current
	lifecycle.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		lifecycle.Lock()
		s.stop()
		if current == s {
			current = nil
		}
		lifecycle.Unlock()
	})
	return s, cfg
}

func debugRequest(t *testing.T, port int, method, path, token string) (int, string, http.Header) {
	t.Helper()
	r, err := http.NewRequest(method, fmt.Sprintf("http://127.0.0.1:%d%s", port, path), nil)
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	client := &http.Client{Timeout: 3 * time.Second}
	response, err := client.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	return response.StatusCode, string(body), response.Header
}

func TestDebugHTTPDiagnostics(t *testing.T) {
	s, cfg := debugFixture(t)
	token := s.debug.token
	end := s.beginFlow("10.77.0.2", "example.org:443", "TCP")
	defer end()
	s.history.add("client", "example.org", 10, 20)
	for _, path := range []string{"/api/status", "/api/status?token=" + token} {
		code, _, _ := debugRequest(t, cfg.DebugPort, "GET", path, "")
		if code != 401 {
			t.Fatalf("unauthenticated request returned %d", code)
		}
	}
	if code, _, _ := debugRequest(t, cfg.DebugPort, "GET", "/api/status", "wrong"); code != 401 {
		t.Fatal(code)
	}
	if code, _, header := debugRequest(t, cfg.DebugPort, "POST", "/api/status", token); code != 405 || header.Get("Allow") != "GET" {
		t.Fatal(code)
	}
	for path, contentType := range map[string]string{"/": "text/html", "/debug.js": "text/javascript", "/debug.css": "text/css"} {
		code, body, header := debugRequest(t, cfg.DebugPort, "GET", path, "")
		if code != 200 || !strings.HasPrefix(header.Get("Content-Type"), contentType) {
			t.Fatalf("asset %s: %d", path, code)
		}
		if strings.Contains(body, token) {
			t.Fatal("token leaked in public asset")
		}
		if header.Get("Content-Security-Policy") == "" || header.Get("Cache-Control") != "no-store" {
			t.Fatal("missing browser protections")
		}
	}
	if code, _, _ := debugRequest(t, cfg.DebugPort, "GET", "/missing", token); code != 404 {
		t.Fatal(code)
	}
	for _, history := range []bool{false, true} {
		path := "/api/status"
		if history {
			path += "?history=1"
		}
		code, body, _ := debugRequest(t, cfg.DebugPort, "GET", path, token)
		if code != 200 {
			t.Fatalf("status %d: %s", code, body)
		}
		private, _ := keyHex(cfg.PrivateKey)
		for _, secret := range []string{token, cfg.PrivateKey, private, "private_key=", "preshared_key="} {
			if strings.Contains(body, secret) {
				t.Fatal("secret leaked in diagnostics")
			}
		}
		var data struct {
			Running     bool             `json:"wireguardRunning"`
			IPC         string           `json:"wireguard"`
			Connections []FlowInfo       `json:"connections"`
			Traffic     *[]TrafficRecord `json:"traffic"`
			Diagnostics struct {
				MTU int `json:"mtu"`
			} `json:"diagnostics"`
		}
		if err := json.Unmarshal([]byte(body), &data); err != nil {
			t.Fatal(err)
		}
		if !data.Running || data.Diagnostics.MTU != 1280 || len(data.Connections) != 1 || !strings.Contains(data.IPC, "public_key=") {
			t.Fatalf("incomplete snapshot: %s", body)
		}
		if (data.Traffic != nil) != history {
			t.Fatalf("unexpected history: %s", body)
		}
	}
	status := decodeStatus(t, false)
	if !strings.Contains(string(status["debug"]), token) {
		t.Fatal("app status lacks access token")
	}
}

func TestDebugTogglePreservesProtocolsAndClosesPort(t *testing.T) {
	s, cfg := debugFixture(t)
	wg, socks, session := s.wg, s.listener, s.session
	old := s.debug
	cfg.DebugMode = false
	lifecycle.Lock()
	err := s.configure(cfg)
	lifecycle.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if s.debug != nil || s.debugVerbose.Load() || s.wg != wg || s.listener != socks || s.session != session {
		t.Fatal("debug toggle interrupted protocols")
	}
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", cfg.DebugPort), time.Second)
	if err == nil {
		conn.Close()
		t.Fatal("debug listener remains open")
	}
	if _, exists := decodeStatus(t, false)["debug"]; exists {
		t.Fatal("disabled debug status retained token")
	}
	cfg.DebugMode = true
	lifecycle.Lock()
	err = s.configure(cfg)
	lifecycle.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if s.debug.token == old.token {
		t.Fatal("access token was not rotated")
	}
	if code, _, _ := debugRequest(t, cfg.DebugPort, "GET", "/api/status", old.token); code != 401 {
		t.Fatal("old token remains valid")
	}
	// Requests racing with shutdown must finish, including those waiting for lifecycle.
	var requests sync.WaitGroup
	for i := 0; i < 10; i++ {
		requests.Add(1)
		go func() {
			defer requests.Done()
			client := &http.Client{Timeout: 2 * time.Second}
			response, err := client.Get(fmt.Sprintf("http://127.0.0.1:%d/", cfg.DebugPort))
			if err == nil {
				response.Body.Close()
			}
		}()
	}
	no := false
	cfg.EnableWireGuard = &no
	cfg.EnableSOCKS = &no
	lifecycle.Lock()
	err = s.configure(cfg)
	lifecycle.Unlock()
	requests.Wait()
	if err != nil || s.debug != nil {
		t.Fatalf("last protocol did not stop debug: %v", err)
	}
}

func TestDebugBindFailureLeavesExistingServerUsable(t *testing.T) {
	s, cfg := debugFixture(t)
	cfg.DebugMode = false
	lifecycle.Lock()
	err := s.configure(cfg)
	lifecycle.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	occupied, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	cfg.DebugMode = true
	cfg.DebugPort = occupied.Addr().(*net.TCPAddr).Port
	wg, socks := s.wg, s.listener
	lifecycle.Lock()
	err = s.configure(cfg)
	lifecycle.Unlock()
	if err == nil || s.debug != nil || s.debugVerbose.Load() || s.wg != wg || s.listener != socks {
		t.Fatal("bind failure changed existing protocols")
	}
	cfg.DebugPort = -1
	lifecycle.Lock()
	err = s.configure(cfg)
	lifecycle.Unlock()
	if err == nil {
		t.Fatal("invalid debug port accepted")
	}
}
