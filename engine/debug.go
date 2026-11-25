package main

import (
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"time"
)

//go:embed debug.html debug.css debug.js
var debugAssets embed.FS

type debugServer struct {
	server   *http.Server
	listener net.Listener
	port     int
	token    string
	started  time.Time
}

// Called under lifecycle, just like the other protocol listeners.
func (s *service) configureDebug(cfg Config) error {
	if !cfg.DebugMode || (s.wg == nil && s.listener == nil) {
		s.stopDebug()
		return nil
	}
	port := cfg.DebugPort
	if port == 0 {
		port = 8080
	}
	if port < 1 || port > 65535 {
		return fmt.Errorf("invalid debug HTTP port")
	}
	if s.debug != nil {
		if s.debug.port != port {
			return fmt.Errorf("disable debug mode before changing its port")
		}
		return nil
	}
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return fmt.Errorf("debug access token: %w", err)
	}
	listener, err := net.Listen("tcp", net.JoinHostPort("", strconv.Itoa(port)))
	if err != nil {
		return fmt.Errorf("debug HTTP listen: %w", err)
	}
	d := &debugServer{port: port, token: hex.EncodeToString(secret), started: time.Now(), listener: listener}
	d.server = &http.Server{
		Handler: s.debugHandler(d), ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 10 * time.Second, WriteTimeout: 15 * time.Second,
		IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8192,
	}
	s.debug = d
	s.debugVerbose.Store(true)
	go func() {
		if err := d.server.Serve(listener); err != nil && err != http.ErrServerClosed {
			logf("Debug HTTP: %v", err)
		}
	}()
	logf("Debug HTTP started TCP :%d (access link in app)", port)
	return nil
}

func (s *service) stopDebug() {
	s.debugVerbose.Store(false)
	if s.debug == nil {
		return
	}
	// Close, rather than Shutdown: a handler may be waiting for lifecycle.
	s.debug.server.Close()
	// Serve may not have registered its listener yet when immediately stopped.
	s.debug.listener.Close()
	s.debug = nil
	logf("Debug HTTP stopped")
}

func (s *service) debugHandler(d *debugServer) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
		if r.URL.Path == "/api/profiler/reset" {
			if r.Method != http.MethodPost {
				w.Header().Set("Allow", "POST")
				http.Error(w, "POST required", http.StatusMethodNotAllowed)
				return
			}
			if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+d.token)) != 1 {
				http.Error(w, "Open the access link shown in LocalProxy.", http.StatusUnauthorized)
				return
			}
			s.profiler.reset()
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			io.WriteString(w, `{"ok":true}`)
			return
		}
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			http.Error(w, "GET required", http.StatusMethodNotAllowed)
			return
		}
		if r.URL.Path == "/api/ping" {
			if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+d.token)) != 1 {
				http.Error(w, "Open the access link shown in LocalProxy.", http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			fmt.Fprintf(w, `{"serverTimeMs":%d}`, time.Now().UnixMilli())
			return
		}
		if r.URL.Path == "/api/cellular-probe" {
			if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+d.token)) != 1 {
				http.Error(w, "Open the access link shown in LocalProxy.", http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			json.NewEncoder(w).Encode(probeCellularEgress())
			return
		}
		if r.URL.Path == "/api/status" {
			if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+d.token)) != 1 {
				http.Error(w, "Open the access link shown in LocalProxy.", http.StatusUnauthorized)
				return
			}
			lifecycle.Lock()
			if current != s || s.debug != d {
				lifecycle.Unlock()
				http.Error(w, "Debug mode stopped", http.StatusServiceUnavailable)
				return
			}
			status := statusSnapshot(r.URL.Query().Get("history") == "1")
			delete(status, "debug") // Never include the access token in downloadable diagnostics.
			mtu := 0
			if s.tun != nil {
				mtu = s.tun.mtu
			}
			status["diagnostics"] = map[string]any{"mtu": mtu, "debugUptimeSeconds": int64(time.Since(d.started).Seconds()), "sampledAt": time.Now().UTC().Format(time.RFC3339)}
			status["profiler"] = s.profiler.snapshot()
			lifecycle.Unlock()
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			json.NewEncoder(w).Encode(status)
			return
		}
		file, contentType := "", ""
		switch r.URL.Path {
		case "/":
			file, contentType = "debug.html", "text/html; charset=utf-8"
		case "/debug.css":
			file, contentType = "debug.css", "text/css; charset=utf-8"
		case "/debug.js":
			file, contentType = "debug.js", "text/javascript; charset=utf-8"
		default:
			http.NotFound(w, r)
			return
		}
		data, err := debugAssets.ReadFile(file)
		if err != nil {
			http.Error(w, "Asset unavailable", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", contentType)
		io.WriteString(w, string(data))
	})
}
