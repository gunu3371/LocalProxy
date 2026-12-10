package main

import (
	"encoding/json"
	"fmt"
	"reflect"
	"sync"
	"testing"
)

func setStatusService(t testing.TB, s *service) {
	t.Helper()
	lifecycle.Lock()
	previous := current
	current = s
	lifecycle.Unlock()
	t.Cleanup(func() {
		lifecycle.Lock()
		current = previous
		lifecycle.Unlock()
	})
}

func decodeStatus(t *testing.T, includeTraffic bool) map[string]json.RawMessage {
	t.Helper()
	var result map[string]json.RawMessage
	if err := json.Unmarshal([]byte(statusJSON(includeTraffic)), &result); err != nil {
		t.Fatal(err)
	}
	return result
}

func TestStatusLiveAndFull(t *testing.T) {
	history, err := openTraffic("")
	if err != nil {
		t.Fatal(err)
	}
	history.add("client-a", "example.com", 123, 456)
	history.add("client-b", "example.org", 7, 8)
	s := &service{history: history, session: "test-session", cellularOnly: true}
	end := s.beginFlow("10.77.0.2", "example.com:443", "TCP")
	defer end()
	setStatusService(t, s)

	live := decodeStatus(t, false)
	if _, exists := live["traffic"]; exists {
		t.Fatal("live status must omit traffic entirely")
	}
	if string(live["trafficVersion"]) != "1" {
		t.Fatalf("live status did not see pending changes: %s", live["trafficVersion"])
	}
	full := decodeStatus(t, true)
	var traffic []TrafficRecord
	if err := json.Unmarshal(full["traffic"], &traffic); err != nil {
		t.Fatal(err)
	}
	if len(traffic) != 2 {
		t.Fatalf("full history: %+v", traffic)
	}
	for i, want := range []TrafficRecord{
		{ClientKey: "client-a", Host: "example.com", Uploaded: 123, Downloaded: 456},
		{ClientKey: "client-b", Host: "example.org", Uploaded: 7, Downloaded: 8},
	} {
		got := traffic[i]
		if got.FirstSeen <= 0 || got.LastSeen < got.FirstSeen {
			t.Fatalf("invalid timestamps: %+v", got)
		}
		got.FirstSeen, got.LastSeen = 0, 0
		if got != want {
			t.Fatalf("traffic[%d] = %+v, want %+v", i, got, want)
		}
	}
	delete(full, "traffic")
	if !reflect.DeepEqual(live, full) {
		t.Fatalf("live fields differ: live=%s full=%s", live, full)
	}
	for key, want := range map[string]string{
		"running": "false", "wireguardRunning": "false",
		"sessionBytes": "0", "dataCapReached": "false",
		"session": `"test-session"`, "wireguard": `""`, "cellularOnly": "true",
	} {
		if string(live[key]) != want {
			t.Errorf("%s = %s, want %s", key, live[key], want)
		}
	}
	var flows []FlowInfo
	if err := json.Unmarshal(live["connections"], &flows); err != nil || !reflect.DeepEqual(flows, s.flowSnapshot()) {
		t.Fatalf("connections = %+v, error = %v", flows, err)
	}
	if len(live) != 10 {
		t.Fatalf("unexpected live fields: %v", live)
	}
}

func TestStatusEmptyCompatibility(t *testing.T) {
	for _, s := range []*service{nil, {history: &trafficStore{}}} {
		setStatusService(t, s)
		full := decodeStatus(t, true)
		if string(full["traffic"]) != "[]" || string(full["connections"]) != "[]" ||
			string(full["running"]) != "false" || string(full["wireguardRunning"]) != "false" ||
			string(full["trafficVersion"]) != "0" || string(full["sessionBytes"]) != "0" ||
			string(full["dataCapReached"]) != "false" || full["dataCapBytes"] != nil {
			t.Fatalf("unexpected empty status: %s", full)
		}
		live := decodeStatus(t, false)
		if _, exists := live["traffic"]; exists {
			t.Fatal("empty live status includes traffic")
		}
		delete(full, "traffic")
		if !reflect.DeepEqual(live, full) {
			t.Fatal("empty live fields differ from full status")
		}
	}
}

func TestStatusConcurrentLifecycle(t *testing.T) {
	setStatusService(t, nil)
	private, public := pair(t)
	if err := start(Config{PrivateKey: private, PeerPublicKey: public, WireGuardPort: freePort(t, "udp")}); err != nil {
		t.Fatal(err)
	}
	s := current
	t.Cleanup(s.stop)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 500; i++ {
			lifecycle.Lock()
			current = s
			lifecycle.Unlock()
			lifecycle.Lock()
			current = nil
			lifecycle.Unlock()
		}
	}()
	defer wg.Wait()
	session := fmt.Sprintf("%q", s.session)
	for i := 0; i < 500; i++ {
		status := decodeStatus(t, i%2 == 0)
		running := string(status["running"]) == "true"
		if running != (string(status["session"]) == session) || running != (string(status["wireguardRunning"]) == "true") {
			t.Fatalf("inconsistent lifecycle snapshot: %s", status)
		}
	}
}

var benchmarkStatusJSON string

func BenchmarkStatusLargeHistory(b *testing.B) {
	for _, includeTraffic := range []bool{true, false} {
		name := "Live"
		if includeTraffic {
			name = "Full"
		}
		b.Run(name, func(b *testing.B) {
			history := &trafficStore{rows: make(map[string]TrafficRecord)}
			for i := 0; i < 10000; i++ {
				host := fmt.Sprintf("host-%05d.example.com", i)
				history.rows[host] = TrafficRecord{"client", host, int64(i), int64(i * 2), 1, 2}
			}
			// Measure steady-state polling with the traffic cache already populated.
			history.snapshot()
			s := &service{history: history, session: "benchmark"}
			for i := 0; i < 200; i++ {
				s.beginFlow("10.77.0.2", "example.com:443", "TCP")
			}
			setStatusService(b, s)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				benchmarkStatusJSON = statusJSON(includeTraffic)
			}
		})
	}
}
