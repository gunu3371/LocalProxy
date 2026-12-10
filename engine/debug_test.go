package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func debugFixture(t *testing.T) (*service, Config) {
	t.Helper()
	private, _ := pair(t)
	_, public := pair(t)
	cfg := Config{PrivateKey: private, PeerPublicKey: public, WireGuardPort: freePort(t, "udp"), DebugMode: true, DebugPort: freePort(t, "tcp")}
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

func TestDebugTogglePreservesWireGuardAndClosesPort(t *testing.T) {
	s, cfg := debugFixture(t)
	wg, session := s.wg, s.session
	old := s.debug
	cfg.DebugMode = false
	lifecycle.Lock()
	err := s.configure(cfg)
	lifecycle.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if s.debug != nil || s.debugVerbose.Load() || s.wg != wg || s.session != session {
		t.Fatal("debug toggle interrupted WireGuard")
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
	lifecycle.Lock()
	err = s.configure(cfg)
	lifecycle.Unlock()
	requests.Wait()
	if err != nil || s.debug != nil {
		t.Fatalf("disabling WireGuard did not stop debug: %v", err)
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
	wg := s.wg
	lifecycle.Lock()
	err = s.configure(cfg)
	lifecycle.Unlock()
	if err == nil || s.debug != nil || s.debugVerbose.Load() || s.wg != wg {
		t.Fatal("bind failure changed WireGuard")
	}
	cfg.DebugPort = -1
	lifecycle.Lock()
	err = s.configure(cfg)
	lifecycle.Unlock()
	if err == nil {
		t.Fatal("invalid debug port accepted")
	}
}

func TestDebugLocalClient(t *testing.T) {
	for _, tc := range []struct {
		ip      string
		allowed bool
	}{
		{"127.0.0.1", true}, {"::1", true}, {"192.168.1.5", true},
		{"10.0.0.2", true}, {"172.16.0.1", true}, {"169.254.1.2", true},
		{"fe80::1", true}, {"fe80::1%en0", true}, {"fd00::1", true},
		{"100.64.0.0", true}, {"100.127.255.255", true},
		{"::ffff:192.168.1.5", true}, {"::ffff:8.8.8.8", false},
		{"8.8.8.8", false}, {"2606:4700:4700::1111", false},
		{"100.63.255.255", false}, {"100.128.0.0", false},
		{"0.0.0.0", false}, {"224.0.0.1", false}, {"localhost", false},
	} {
		t.Run(tc.ip, func(t *testing.T) {
			remote := net.JoinHostPort(tc.ip, "12345")
			if got := isLocalDebugClient(remote); got != tc.allowed {
				t.Errorf("isLocalDebugClient(%q) = %t, want %t", remote, got, tc.allowed)
			}
		})
	}
	if isLocalDebugClient("127.0.0.1") {
		t.Error("accepted address without port")
	}
}

func TestDebugRejectsPublicClient(t *testing.T) {
	s := &service{}
	d := &debugServer{token: "test-token"}
	for _, path := range []string{"/", "/api/status"} {
		r := httptest.NewRequest(http.MethodGet, path, nil)
		r.RemoteAddr = "8.8.8.8:12345"
		r.Header.Set("Authorization", "Bearer "+d.token)
		r.Header.Set("X-Forwarded-For", "127.0.0.1")
		w := httptest.NewRecorder()
		s.debugHandler(d).ServeHTTP(w, r)
		if w.Code != http.StatusForbidden || strings.TrimSpace(w.Body.String()) != "Local network access only" {
			t.Errorf("%s: got %d %q", path, w.Code, w.Body.String())
		}
	}
}

func TestDebugCellularProbeBusy(t *testing.T) {
	s := &service{}
	d := &debugServer{token: "test-token"}
	d.probeInFlight.Store(true)
	r := httptest.NewRequest(http.MethodGet, "/api/cellular-probe", nil)
	r.RemoteAddr = "127.0.0.1:12345"
	r.Header.Set("Authorization", "Bearer "+d.token)
	w := httptest.NewRecorder()
	s.debugHandler(d).ServeHTTP(w, r)
	if w.Code != http.StatusTooManyRequests || strings.TrimSpace(w.Body.String()) != "Cellular probe already running" {
		t.Errorf("got %d %q", w.Code, w.Body.String())
	}
	if !d.probeInFlight.Load() {
		t.Error("rejected request cleared the active probe")
	}
}

func TestDebugPprofEndpoints(t *testing.T) {
	s := &service{}
	d := &debugServer{token: "test-token"}
	h := s.debugHandler(d)

	do := func(method, path, remote, token string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, nil)
		r.RemoteAddr = remote
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}

	// Auth and client restrictions
	if w := do(http.MethodGet, "/api/pprof/heap", "127.0.0.1:1234", ""); w.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated heap: got %d", w.Code)
	}
	if w := do(http.MethodGet, "/api/pprof/heap", "8.8.8.8:1234", d.token); w.Code != http.StatusForbidden {
		t.Fatalf("public client heap: got %d", w.Code)
	}
	if w := do(http.MethodPost, "/api/pprof/heap", "127.0.0.1:1234", d.token); w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST heap: got %d", w.Code)
	}

	// Heap, allocs, goroutine
	for _, tc := range []struct {
		path string
		ct   string
	}{
		{"/api/pprof/heap", "application/octet-stream"},
		{"/api/pprof/allocs", "application/octet-stream"},
		{"/api/pprof/goroutine?debug=1", "text/plain; charset=utf-8"},
		{"/api/pprof/goroutine?debug=0", "application/octet-stream"},
	} {
		w := do(http.MethodGet, tc.path, "127.0.0.1:1234", d.token)
		if w.Code != http.StatusOK || w.Header().Get("Content-Type") != tc.ct || w.Body.Len() == 0 {
			t.Fatalf("%s: code=%d ct=%q len=%d", tc.path, w.Code, w.Header().Get("Content-Type"), w.Body.Len())
		}
	}
	if w := do(http.MethodGet, "/api/pprof/goroutine?debug=9", "127.0.0.1:1234", d.token); w.Code != http.StatusBadRequest {
		t.Fatalf("invalid goroutine debug: got %d", w.Code)
	}

	// CPU profile validation and concurrency guard
	if w := do(http.MethodGet, "/api/pprof/cpu?seconds=0", "127.0.0.1:1234", d.token); w.Code != http.StatusBadRequest {
		t.Fatalf("seconds=0: got %d", w.Code)
	}
	if w := do(http.MethodGet, "/api/pprof/cpu?seconds=99", "127.0.0.1:1234", d.token); w.Code != http.StatusBadRequest {
		t.Fatalf("seconds=99: got %d", w.Code)
	}
	d.cpuProfileInFlight.Store(true)
	if w := do(http.MethodGet, "/api/pprof/cpu?seconds=1", "127.0.0.1:1234", d.token); w.Code != http.StatusTooManyRequests {
		t.Fatalf("busy cpu profile: got %d", w.Code)
	}
	d.cpuProfileInFlight.Store(false)

	w := do(http.MethodGet, "/api/pprof/cpu?seconds=1", "127.0.0.1:1234", d.token)
	if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "application/octet-stream" || w.Body.Len() == 0 {
		t.Fatalf("cpu profile 1s: code=%d ct=%q len=%d", w.Code, w.Header().Get("Content-Type"), w.Body.Len())
	}
}
