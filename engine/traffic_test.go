package main

import (
	"bytes"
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
	a := s.meter("10.77.0.2", "1.1.1.1:443")
	a(10, 20)
	s.meter("10.77.0.2", "1.1.1.1:80")(5, 4)
	s.meter("10.77.0.3", "1.1.1.1:443")(3, 2)
	rows := h.snapshot()
	if len(rows) != 2 || rows[0].Uploaded != 15 || rows[0].Downloaded != 24 {
		t.Fatalf("wrong per-peer aggregate %+v", rows)
	}
	var out bytes.Buffer
	writer := meterWriter{&out, a, true}
	writer.Write([]byte("abc"))
	if h.snapshot()[0].Uploaded != 18 {
		t.Fatal("write not counted")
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
