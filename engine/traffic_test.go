package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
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

func startDataCapFixture(t *testing.T, capBytes uint64) (*service, Config) {
	t.Helper()
	private, public := pair(t)
	cfg := Config{
		PrivateKey: private, PeerPublicKey: public, WireGuardPort: freePort(t, "udp"),
		DataCapBytes: capBytes,
	}
	lifecycle.Lock()
	err := start(cfg)
	s := current
	lifecycle.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(LPStop)
	return s, cfg
}

func waitForDataCapStop(t *testing.T, g *gateway) map[string]any {
	t.Helper()
	select {
	case <-g.done:
	case <-time.After(5 * time.Second):
		t.Fatal("data cap did not stop the gateway")
	}

	// Taking the lifecycle lock waits for shutdown to drain the gateway.
	snapshot := make(chan map[string]any, 1)
	go func() {
		lifecycle.Lock()
		snapshot <- statusSnapshot(false)
		lifecycle.Unlock()
	}()
	select {
	case status := <-snapshot:
		return status
	case <-time.After(5 * time.Second):
		t.Fatal("gateway shutdown did not complete")
		return nil
	}
}

func TestSessionDataCapStopsWireGuard(t *testing.T) {
	s, _ := startDataCapFixture(t, 100)
	g := s.tun
	meter, release := s.meter("10.77.0.2", "example.com:443")
	defer release()
	meter(40, 50)
	status := decodeStatus(t, false)
	if string(status["wireguardRunning"]) != "true" || string(status["sessionBytes"]) != "90" ||
		string(status["dataCapReached"]) != "false" || string(status["dataCapBytes"]) != "100" {
		t.Fatalf("unexpected status below cap: %s", status)
	}

	// Meter the final bytes from a worker that shutdown has to drain.
	if !g.run(func() {
		meter(0, 10)
		<-g.done
	}) {
		t.Fatal("gateway rejected worker")
	}
	stopped := waitForDataCapStop(t, g)
	if stopped["running"] != false || stopped["wireguardRunning"] != false || stopped["dataCapReached"] != true ||
		stopped["sessionBytes"] != uint64(100) || stopped["dataCapBytes"] != uint64(100) || len(g.stack.NICInfo()) != 0 {
		t.Fatalf("unexpected status or retained gateway interfaces after cap: %v", stopped)
	}
}

func TestSessionDataCapLiveConfigureAndRestart(t *testing.T) {
	s, cfg := startDataCapFixture(t, 0)
	configure := func() {
		t.Helper()
		lifecycle.Lock()
		err := s.configure(cfg)
		lifecycle.Unlock()
		if err != nil {
			t.Fatal(err)
		}
	}
	g, session := s.tun, s.session
	meter, release := s.meter("10.77.0.2", "example.com:443")
	meter(60, 60)
	release()
	cfg.DataCapBytes = 200
	configure()
	live := decodeStatus(t, false)
	if string(live["wireguardRunning"]) != "true" || string(live["sessionBytes"]) != "120" ||
		string(live["dataCapBytes"]) != "200" || s.tun != g || s.session != session {
		t.Fatalf("live cap update restarted WireGuard or lost accounting: %s", live)
	}

	cfg.DataCapBytes = 100
	configure()
	stopped := waitForDataCapStop(t, g)
	if stopped["running"] != false || stopped["dataCapReached"] != true ||
		stopped["sessionBytes"] != uint64(120) || stopped["dataCapBytes"] != uint64(100) {
		t.Fatalf("lowering the cap did not stop WireGuard immediately: %v", stopped)
	}

	configure()
	restarted := decodeStatus(t, false)
	if string(restarted["running"]) != "true" || string(restarted["wireguardRunning"]) != "true" ||
		string(restarted["dataCapReached"]) != "false" || string(restarted["sessionBytes"]) != "0" ||
		string(restarted["dataCapBytes"]) != "100" || s.session == session {
		t.Fatalf("restart did not reset accounting: %s", restarted)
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
