package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestTrafficHistory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "history.json")
	h, e := openTraffic(path)
	if e != nil {
		t.Fatal(e)
	}
	s := &service{history: h, peerIdentities: map[string]string{"10.77.0.2": "peer-a", "10.77.0.3": "peer-b"}}
	a, release := s.meter("10.77.0.2", "1.1.1.1:443")
	defer release()
	a(10, 20)
	bMeter, releaseB := s.meter("10.77.0.2", "1.1.1.1:80")
	bMeter(5, 4)
	releaseB()
	cMeter, releaseC := s.meter("10.77.0.3", "1.1.1.1:443")
	cMeter(3, 2)
	releaseC()
	rows := h.snapshot()
	if len(rows) != 2 || rows[0].Uploaded != 15 || rows[0].Downloaded != 24 {
		t.Fatalf("wrong per-peer aggregate %+v", rows)
	}
	var out bytes.Buffer
	writer := meterWriter{Writer: &out, meter: a, upload: true}
	writer.Write([]byte("abc"))
	if h.snapshot()[0].Uploaded != 18 {
		t.Fatal("write not counted")
	}
	if got := s.sessionBytes.Load(); got != 47 {
		t.Fatalf("session bytes = %d, want 47", got)
	}
	if e = h.flush(); e != nil {
		t.Fatal(e)
	}
	// Load a copy under another path to verify the persisted JSON, not the cached store.
	b, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	copyPath := filepath.Join(t.TempDir(), "copy.json")
	if e = os.WriteFile(copyPath, b, 0600); e != nil {
		t.Fatal(e)
	}
	loaded, e := openTraffic(copyPath)
	if e != nil || len(loaded.snapshot()) != 2 || loaded.snapshot()[0].Uploaded != 18 {
		t.Fatalf("history failed to restore: %v", e)
	}
}

func TestTrafficHistoryCap(t *testing.T) {
	s, _ := openTraffic("")
	for i := 1; i <= trafficMaxRows+7; i++ {
		counter := s.counter("client", fmt.Sprint(i))
		counter.add(1, 0)
		counter.first.Store(int64(i))
		counter.last.Store(int64(i))
		counter.release()
	}
	rows := s.snapshot()
	if len(rows) != trafficMaxRows {
		t.Fatalf("retained %d rows", len(rows))
	}
	for _, row := range rows {
		if row.LastSeen < 8 {
			t.Fatalf("retained an old row: %+v", row)
		}
	}
	if version := s.versionNum(); version != 1 || version != s.versionNum() {
		t.Fatalf("unstable version: %d", version)
	}
}

func TestTrafficClearAndPrune(t *testing.T) {
	path := filepath.Join(t.TempDir(), "history.json")
	s, _ := openTraffic(path)
	active := s.counter("clear", "host")
	active.add(10, 20)
	s.add("keep", "host", 3, 4)
	s.add("prune", "host", 5, 6)
	version := s.versionNum()
	active.add(7, 8)
	if err := s.clear("clear"); err != nil {
		t.Fatal(err)
	}
	if got := s.versionNum(); got <= version {
		t.Fatalf("clear did not advance version: %d", got)
	}
	active.add(1, 2)
	rows := s.snapshot()
	for _, row := range rows {
		if row.ClientKey == "clear" && (row.Uploaded != 1 || row.Downloaded != 2) {
			t.Fatalf("clear preserved pre-clear bytes: %+v", row)
		}
	}
	if err := s.prune(map[string]bool{"keep": true}); err != nil {
		t.Fatal(err)
	}
	active.add(1, 2)
	checkSaved := func(want int) {
		t.Helper()
		offline, err := openTraffic(path)
		if err != nil {
			t.Fatal(err)
		}
		rows := offline.snapshot()
		if len(rows) != want || (want == 1 && rows[0].ClientKey != "keep") {
			t.Fatalf("saved rows: %+v", rows)
		}
	}
	if rows := s.snapshot(); len(rows) != 1 {
		t.Fatalf("pruned counter recreated rows: %+v", rows)
	}
	checkSaved(1)
	if err := s.clear(""); err != nil {
		t.Fatal(err)
	}
	checkSaved(0)
}
