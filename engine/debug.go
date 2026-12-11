package main

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"runtime"
	"runtime/pprof"
	"sort"
	"strconv"
	"sync/atomic"
	"time"
)

//go:embed debug.html debug.css debug.js
var debugAssets embed.FS

type debugServer struct {
	server             *http.Server
	listener           net.Listener
	port               int
	token              string
	started            time.Time
	probeInFlight      atomic.Bool
	cpuProfileInFlight atomic.Bool
}

// Called under lifecycle, just like the other protocol listeners.
func (s *service) configureDebug(cfg Config) error {
	if !cfg.DebugMode || s.wg == nil {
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

var debugCGNAT = netip.MustParsePrefix("100.64.0.0/10")

func isLocalDebugClient(remoteAddr string) bool {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return false
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	return addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || debugCGNAT.Contains(addr)
}

func (s *service) debugHandler(d *debugServer) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
		if !isLocalDebugClient(r.RemoteAddr) {
			http.Error(w, "Local network access only", http.StatusForbidden)
			return
		}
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
			if !d.probeInFlight.CompareAndSwap(false, true) {
				http.Error(w, "Cellular probe already running", http.StatusTooManyRequests)
				return
			}
			defer d.probeInFlight.Store(false)
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			json.NewEncoder(w).Encode(probeCellularEgress())
			return
		}
		if r.URL.Path == "/api/pprof/cpu" || r.URL.Path == "/api/pprof/heap" || r.URL.Path == "/api/pprof/allocs" || r.URL.Path == "/api/pprof/goroutine" {
			if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+d.token)) != 1 {
				http.Error(w, "Open the access link shown in LocalProxy.", http.StatusUnauthorized)
				return
			}
			serveDebugPprof(w, r, d)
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
			bypassPeers := make([]string, 0)
			for _, p := range s.configuredPeers {
				if p.BypassQoS {
					bypassPeers = append(bypassPeers, p.IPv4)
				}
			}
			sort.Strings(bypassPeers)
			status["diagnostics"] = map[string]any{
				"mtu":                mtu,
				"batchSize":          wireGuardBatchSize,
				"bypassQoSPeers":     bypassPeers,
				"cellular":           cellularStatusSummary(),
				"debugUptimeSeconds": int64(time.Since(d.started).Seconds()),
				"sampledAt":          time.Now().UTC().Format(time.RFC3339),
			}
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

func serveDebugPprof(w http.ResponseWriter, r *http.Request, d *debugServer) {
	switch r.URL.Path {
	case "/api/pprof/cpu":
		seconds := 10
		if raw := r.URL.Query().Get("seconds"); raw != "" {
			n, err := strconv.Atoi(raw)
			if err != nil || n < 1 || n > 30 {
				http.Error(w, "seconds must be an integer between 1 and 30", http.StatusBadRequest)
				return
			}
			seconds = n
		}
		if !d.cpuProfileInFlight.CompareAndSwap(false, true) {
			http.Error(w, "CPU profile already running", http.StatusTooManyRequests)
			return
		}
		defer d.cpuProfileInFlight.Store(false)
		rc := http.NewResponseController(w)
		_ = rc.SetWriteDeadline(time.Now().Add(time.Duration(seconds+10) * time.Second))

		var buf bytes.Buffer
		if err := pprof.StartCPUProfile(&buf); err != nil {
			http.Error(w, fmt.Sprintf("CPU profile unavailable: %v", err), http.StatusInternalServerError)
			return
		}
		timer := time.NewTimer(time.Duration(seconds) * time.Second)
		select {
		case <-timer.C:
		case <-r.Context().Done():
			timer.Stop()
			pprof.StopCPUProfile()
			return
		}
		pprof.StopCPUProfile()
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", `attachment; filename="localproxy-cpu.pb.gz"`)
		_, _ = w.Write(buf.Bytes())

	case "/api/pprof/heap":
		if r.URL.Query().Get("gc") == "1" {
			runtime.GC()
		}
		var buf bytes.Buffer
		if err := pprof.WriteHeapProfile(&buf); err != nil {
			http.Error(w, fmt.Sprintf("Heap profile error: %v", err), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", `attachment; filename="localproxy-heap.pb.gz"`)
		_, _ = w.Write(buf.Bytes())

	case "/api/pprof/allocs":
		prof := pprof.Lookup("allocs")
		if prof == nil {
			http.Error(w, "Allocs profile unavailable", http.StatusInternalServerError)
			return
		}
		var buf bytes.Buffer
		if err := prof.WriteTo(&buf, 0); err != nil {
			http.Error(w, fmt.Sprintf("Allocs profile error: %v", err), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", `attachment; filename="localproxy-allocs.pb.gz"`)
		_, _ = w.Write(buf.Bytes())

	case "/api/pprof/goroutine":
		debugLevel := 1
		if raw := r.URL.Query().Get("debug"); raw != "" {
			n, err := strconv.Atoi(raw)
			if err != nil || n < 0 || n > 2 {
				http.Error(w, "debug must be 0, 1, or 2", http.StatusBadRequest)
				return
			}
			debugLevel = n
		}
		prof := pprof.Lookup("goroutine")
		if prof == nil {
			http.Error(w, "Goroutine profile unavailable", http.StatusInternalServerError)
			return
		}
		var buf bytes.Buffer
		if err := prof.WriteTo(&buf, debugLevel); err != nil {
			http.Error(w, fmt.Sprintf("Goroutine profile error: %v", err), http.StatusInternalServerError)
			return
		}
		if debugLevel == 0 {
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Content-Disposition", `attachment; filename="localproxy-goroutine.pb.gz"`)
		} else {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.Header().Set("Content-Disposition", `attachment; filename="localproxy-goroutine.txt"`)
		}
		_, _ = w.Write(buf.Bytes())
	}
}
