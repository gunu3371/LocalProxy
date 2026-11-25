package main

import (
	"encoding/json"
	"fmt"
	"net"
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

// Only the listener's presence is inspected; no network socket is needed.
type statusTestListener struct{ net.Listener }

func TestStatusLiveAndFull(t *testing.T) {
	history, err := openTraffic("")
	if err != nil {
		t.Fatal(err)
	}
	history.add("client-a", "example.com", 123, 456)
	history.add("client-b", "example.org", 7, 8)
	s := &service{history: history, session: "test-session", listener: statusTestListener{}, cellularOnly: true}
	end := s.beginFlow("10.77.0.2", "example.com:443", "TCP")
	defer end()
	setStatusService(t, s)

	live := decodeStatus(t, false)
	if _, exists := live["traffic"]; exists {
		t.Fatal("live status must omit traffic entirely")
	}
	history.mu.Lock()
	rows := len(history.rows)
	history.mu.Unlock()
	if rows != 0 {
		t.Fatal("live status drained traffic counters")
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
		"running": "true", "wireguardRunning": "false", "socksRunning": "true",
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
	if len(live) != 8 {
		t.Fatalf("unexpected live fields: %v", live)
	}
}

func TestStatusEmptyCompatibility(t *testing.T) {
	for _, s := range []*service{nil, {history: &trafficStore{}}} {
		setStatusService(t, s)
		full := decodeStatus(t, true)
		if string(full["traffic"]) != "[]" || string(full["connections"]) != "[]" || string(full["running"]) != "false" {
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
	s := &service{session: "active", listener: statusTestListener{}}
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
	for i := 0; i < 500; i++ {
		status := decodeStatus(t, i%2 == 0)
		running := string(status["running"]) == "true"
		if running != (string(status["session"]) == `"active"`) || running != (string(status["socksRunning"]) == "true") {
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
