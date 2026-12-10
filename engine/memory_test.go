package main

import (
	"fmt"
	"path/filepath"
	"runtime/debug"
	"sync"
	"testing"
	"time"
)

func pendingTraffic(h *trafficStore) int {
	n := 0
	h.pending.Range(func(_, _ any) bool { n++; return true })
	return n
}

func TestTrafficReclaimsCompletedCounters(t *testing.T) {
	h, err := openTraffic("")
	if err != nil {
		t.Fatal(err)
	}
	active := h.counter("peer", "active")
	active.add(1, 2)
	for round := 0; round < 10; round++ {
		for i := 0; i < 1000; i++ {
			h.add("peer", fmt.Sprint(i), 3, 4)
		}
		h.snapshot()
		if got := pendingTraffic(h); got != 1 {
			t.Fatalf("round %d: retained %d counters, want only the active one", round, got)
		}
	}
	active.add(5, 6)
	active.release()
	rows := h.snapshot()
	if pendingTraffic(h) != 0 || len(rows) != 1001 {
		t.Fatal("completed counters retained or history lost")
	}
	for _, row := range rows {
		if row.Host == "active" {
			if row.Uploaded != 6 || row.Downloaded != 8 {
				t.Fatalf("active counter was detached prematurely: %+v", row)
			}
		} else if row.Uploaded != 30 || row.Downloaded != 40 {
			t.Fatalf("history lost across counter replacement: %+v", row)
		}
	}
}

func TestTrafficReleaseDuringDrain(t *testing.T) {
	h, _ := openTraffic("")
	const writers, rounds = 8, 1000
	var wg sync.WaitGroup
	for i := 0; i < writers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < rounds; j++ {
				c := h.counter("peer", "shared-host")
				c.add(17, 31)
				c.release()
			}
		}()
	}
	for i := 0; i < 100; i++ {
		h.snapshot()
	}
	wg.Wait()
	rows := h.snapshot()
	if len(rows) != 1 || rows[0].Uploaded != writers*rounds*17 || rows[0].Downloaded != writers*rounds*31 || pendingTraffic(h) != 0 {
		t.Fatalf("lost final writes or retained counters: %+v, pending=%d", rows, pendingTraffic(h))
	}
}

func TestTrafficCounterTimestampMerge(t *testing.T) {
	h, _ := openTraffic("")
	a, b := h.counter("peer", "host"), h.counter("peer", "host")
	a.add(1, 0)
	a.first.Store(10)
	a.last.Store(20)
	b.add(0, 2)
	b.first.Store(5)
	b.last.Store(30)
	a.release()
	b.release()
	rows := h.snapshot()
	if len(rows) != 1 || rows[0].FirstSeen != 5 || rows[0].LastSeen != 30 {
		t.Fatalf("timestamp merge depends on counter iteration order: %+v", rows)
	}
}

func TestTrafficSaverStopsAndOfflineReadsStayOffline(t *testing.T) {
	path := filepath.Join(t.TempDir(), "history.json")
	h, err := openTraffic(path)
	if err != nil {
		t.Fatal(err)
	}
	if h.savingDone != nil {
		t.Fatal("reading history started a background saver")
	}
	h.startSaving()
	t.Cleanup(func() { h.close() })
	h.add("peer", "host", 123, 456)
	if err := h.close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-h.savingDone:
	default:
		t.Fatal("close returned with the saver still running")
	}
	for i := 0; i < 10; i++ {
		loaded, err := openTraffic(path)
		if err != nil {
			t.Fatal(err)
		}
		rows := loaded.snapshot()
		if loaded == h || loaded.savingDone != nil || len(rows) != 1 || rows[0].Uploaded != 123 || rows[0].Downloaded != 456 {
			t.Fatalf("offline read retained a store, started workers, or lost history: %+v", rows)
		}
	}
}

func TestGatewayCloseReleasesNICsAndWorkers(t *testing.T) {
	for i := 0; i < 10; i++ {
		g := hotpathGateway(t, 1280)
		exited := make(chan struct{})
		if !g.run(func() { <-g.done; close(exited) }) {
			t.Fatal("running gateway rejected a worker")
		}
		g.Close()
		select {
		case <-exited:
		default:
			t.Fatal("Close returned before the worker exited")
		}
		if len(g.stack.NICInfo()) != 0 || len(g.stack.RegisteredEndpoints()) != 0 || len(g.stack.CleanupEndpoints()) != 0 {
			t.Fatal("Close retained network interfaces or endpoints")
		}
		if g.run(func() { t.Error("worker ran after Close") }) {
			t.Fatal("closed gateway accepted a worker")
		}
	}
}

func TestServerRestartReleasesHistoryAndConnections(t *testing.T) {
	setStatusService(t, nil)
	t.Cleanup(LPStop)
	private, public := pair(t)
	path := filepath.Join(t.TempDir(), "history.json")
	for i := 1; i <= 10; i++ {
		cfg := Config{HistoryPath: path, PrivateKey: private, PeerPublicKey: public, WireGuardPort: freePort(t, "udp")}
		if err := start(cfg); err != nil {
			t.Fatal(err)
		}
		h := current.history
		live, err := trafficForPath(path)
		if err != nil || live != h {
			t.Fatal("history query did not reuse the running service")
		}
		h.add("peer", "host", 3, 4)
		LPStop()
		if current != nil {
			t.Fatal("stopped service still retained")
		}
		select {
		case <-h.savingDone:
		case <-time.After(time.Second):
			t.Fatal("server restart leaked a history saver")
		}
		loaded, err := trafficForPath(path)
		if err != nil {
			t.Fatal(err)
		}
		rows := loaded.snapshot()
		if loaded == h || loaded.savingDone != nil || len(rows) != 1 || rows[0].Uploaded != int64(i*3) || rows[0].Downloaded != int64(i*4) {
			t.Fatalf("restart %d lost history or retained the old store: %+v", i, rows)
		}
	}
}

func TestSetMemoryLimit(t *testing.T) {
	before := debug.SetMemoryLimit(-1)
	t.Cleanup(func() { debug.SetMemoryLimit(before) })
	const limit = 64 * 1024 * 1024
	setMemoryLimit(limit)
	setMemoryLimit(0)
	setMemoryLimit(-1)
	if got := debug.SetMemoryLimit(-1); got != limit {
		t.Fatalf("memory limit = %d, want %d", got, limit)
	}
}
