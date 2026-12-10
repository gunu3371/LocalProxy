package main

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

const trafficMaxRows = 4096

type TrafficRecord struct {
	ClientKey  string `json:"clientKey"`
	Host       string `json:"host"`
	Uploaded   int64  `json:"uploaded"`
	Downloaded int64  `json:"downloaded"`
	FirstSeen  int64  `json:"firstSeen"`
	LastSeen   int64  `json:"lastSeen"`
}
type trafficCounter struct {
	client, host                      string
	uploaded, downloaded, first, last atomic.Int64
	released                          atomic.Bool
}

// Called after both relay directions have finished writing this counter.
func (c *trafficCounter) release() {
	if c != nil {
		c.released.Store(true)
	}
}

func (c *trafficCounter) add(up, down int64) {
	if c == nil || up+down <= 0 {
		return
	}
	now := time.Now().Unix()
	c.first.CompareAndSwap(0, now)
	c.last.Store(now)
	c.uploaded.Add(up)
	c.downloaded.Add(down)
}

type trafficStore struct {
	pending    sync.Map
	saveMu     sync.Mutex
	cache      []TrafficRecord
	mu         sync.Mutex
	path       string
	rows       map[string]TrafficRecord
	dirty      bool
	version    uint64
	stopSaving chan struct{}
	savingDone chan struct{}
}

func openTraffic(path string) (*trafficStore, error) {
	s := &trafficStore{path: path, rows: make(map[string]TrafficRecord)}
	if path != "" {
		b, e := os.ReadFile(path)
		if e == nil {
			var rows []TrafficRecord
			if e = json.Unmarshal(b, &rows); e != nil {
				return nil, fmt.Errorf("traffic history: %w", e)
			}
			for _, r := range rows {
				s.rows[r.ClientKey+"\x00"+r.Host] = r
			}
		} else if !os.IsNotExist(e) {
			return nil, e
		}
	}
	if s.evictOldRows() {
		s.modified()
	}
	return s, nil
}

// Only a running service owns a saver. Reading saved history starts no workers
// and keeps no process-wide reference to the loaded records.
func (s *trafficStore) startSaving() {
	if s.path == "" {
		return
	}
	s.stopSaving = make(chan struct{})
	s.savingDone = make(chan struct{})
	go func() {
		defer close(s.savingDone)
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-s.stopSaving:
				return
			case <-ticker.C:
				if e := s.flush(); e != nil {
					logf("Traffic save: %v", e)
				}
			}
		}
	}()
}

func (s *trafficStore) close() error {
	if s == nil {
		return nil
	}
	if s.stopSaving != nil {
		// Lifecycle calls are serialized; allow an already stopped service.
		select {
		case <-s.stopSaving:
		default:
			close(s.stopSaving)
		}
		<-s.savingDone
	}
	return s.flush()
}
func (s *trafficStore) counter(client, host string) *trafficCounter {
	if s == nil || client == "" {
		return nil
	}
	c := &trafficCounter{client: client, host: host}
	s.mu.Lock()
	s.pending.Store(c, struct{}{})
	s.mu.Unlock()
	return c
}
func (s *trafficStore) add(client, host string, up, down int64) {
	c := s.counter(client, host)
	c.add(up, down)
	c.release()
}

// Caller holds mu; packet writers only touch atomic counters.
func (s *trafficStore) drain() {
	changed := false
	s.pending.Range(func(key, _ any) bool {
		c := key.(*trafficCounter)
		// Observe release before draining to avoid losing a concurrent final write.
		if c.released.Load() {
			s.pending.Delete(key)
		}
		up, down := c.uploaded.Swap(0), c.downloaded.Swap(0)
		if up+down == 0 {
			return true
		}
		rowKey := c.client + "\x00" + c.host
		r := s.rows[rowKey]
		first, last := c.first.Load(), c.last.Load()
		if last == 0 {
			last = time.Now().Unix()
		}
		if first == 0 {
			first = last
		}
		if r.ClientKey == "" {
			r.ClientKey = c.client
			r.Host = c.host
			r.FirstSeen = first
		}
		if first < r.FirstSeen {
			r.FirstSeen = first
		}
		r.Uploaded += up
		r.Downloaded += down
		if last > r.LastSeen {
			r.LastSeen = last
		}
		s.rows[rowKey] = r
		changed = true
		return true
	})
	if s.evictOldRows() || changed {
		s.modified()
	}
}

// Caller holds mu.
func (s *trafficStore) evictOldRows() bool {
	if len(s.rows) <= trafficMaxRows {
		return false
	}
	keys := make([]string, 0, len(s.rows))
	for key := range s.rows {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := s.rows[keys[i]], s.rows[keys[j]]
		if a.LastSeen == b.LastSeen {
			return keys[i] < keys[j]
		}
		return a.LastSeen < b.LastSeen
	})
	for _, key := range keys[:len(keys)-trafficMaxRows] {
		delete(s.rows, key)
	}
	return true
}

func (s *trafficStore) modified() {
	s.version++
	s.cache = nil
	s.dirty = true
}

func (s *trafficStore) versionNum() uint64 {
	if s == nil {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.drain()
	return s.version
}

func (s *trafficStore) clear(clientKey string) error {
	return s.deleteMatching(func(key string) bool { return clientKey == "" || key == clientKey }, false)
}

func (s *trafficStore) prune(keepKeys map[string]bool) error {
	return s.deleteMatching(func(key string) bool { return !keepKeys[key] }, true)
}

func (s *trafficStore) deleteMatching(matches func(string) bool, detach bool) error {
	s.mu.Lock()
	for key, row := range s.rows {
		if matches(row.ClientKey) {
			delete(s.rows, key)
		}
	}
	s.pending.Range(func(key, _ any) bool {
		c := key.(*trafficCounter)
		if matches(c.client) {
			if detach || c.released.Load() {
				s.pending.Delete(key)
			} else {
				c.first.Store(0)
				c.last.Store(0)
				c.uploaded.Swap(0)
				c.downloaded.Swap(0)
			}
		}
		return true
	})
	s.modified()
	s.mu.Unlock()
	return s.flush()
}

func (s *trafficStore) snapshot() []TrafficRecord {
	rows, _ := s.snapshotWithVersion()
	return rows
}

func (s *trafficStore) snapshotWithVersion() ([]TrafficRecord, uint64) {
	if s == nil {
		return []TrafficRecord{}, 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.drain()
	if s.cache != nil {
		return append([]TrafficRecord{}, s.cache...), s.version
	}
	r := make([]TrafficRecord, 0, len(s.rows))
	for _, v := range s.rows {
		r = append(r, v)
	}
	sort.Slice(r, func(i, j int) bool { return r[i].Uploaded+r[i].Downloaded > r[j].Uploaded+r[j].Downloaded })
	s.cache = r
	return append([]TrafficRecord{}, r...), s.version
}
func (s *trafficStore) flush() (err error) {
	if s == nil || s.path == "" {
		return nil
	}
	s.saveMu.Lock()
	defer s.saveMu.Unlock()
	s.mu.Lock()
	s.drain()
	if !s.dirty {
		s.mu.Unlock()
		return nil
	}
	rows := make([]TrafficRecord, 0, len(s.rows))
	for _, r := range s.rows {
		rows = append(rows, r)
	}
	s.dirty = false
	s.mu.Unlock()
	defer func() {
		if err != nil {
			s.mu.Lock()
			s.dirty = true
			s.mu.Unlock()
		}
	}()
	b, err := json.Marshal(rows)
	if err != nil {
		return err
	}
	if err = os.MkdirAll(filepath.Dir(s.path), 0700); err != nil {
		return err
	}
	temp := s.path + ".tmp"
	if err = os.WriteFile(temp, b, 0600); err != nil {
		return err
	}
	return os.Rename(temp, s.path)
}
func (s *service) peerIdentity(clientIP string) string {
	s.mu.Lock()
	key := s.peerIdentities[clientIP]
	s.mu.Unlock()
	if key == "" {
		return clientIP
	}
	return key
}

func (s *service) meter(clientIP, destination string) (func(int64, int64), func()) {
	host, _, e := net.SplitHostPort(destination)
	if e != nil {
		host = destination
	}
	return s.meterHost(clientIP, host)
}

func (s *service) meterHost(clientIP, host string) (func(int64, int64), func()) {
	s.mu.Lock()
	key := s.peerIdentities[clientIP]
	s.mu.Unlock()
	counter := s.history.counter(key, host)
	return func(tx, rx int64) {
		counter.add(tx, rx)
		if tx > 0 || rx > 0 {
			total := s.sessionBytes.Add(uint64(max(tx, 0)) + uint64(max(rx, 0)))
			s.checkDataCap(total)
		}
	}, counter.release
}

func (s *service) checkDataCap(total uint64) {
	if capBytes := s.dataCapBytes.Load(); capBytes == 0 || total < capBytes || s.dataCapReached.Load() {
		return
	}

	// Recheck the limit while serialized with live configuration updates.
	s.dataCapMu.Lock()
	capBytes := s.dataCapBytes.Load()
	total = s.sessionBytes.Load()
	reached := capBytes > 0 && total >= capBytes && s.dataCapReached.CompareAndSwap(false, true)
	s.dataCapMu.Unlock()
	if !reached {
		return
	}

	logf("WireGuard session data cap reached (%d/%d bytes); stopping WireGuard", total, capBytes)
	// WireGuard waits for gateway workers during shutdown, including relays
	// that can call this method.
	go func() {
		lifecycle.Lock()
		defer lifecycle.Unlock()
		if current == s && s.wg != nil && s.dataCapReached.Load() {
			s.stopWireGuard()
		}
	}()
}
