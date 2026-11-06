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
	pending sync.Map
	saveMu  sync.Mutex
	cache   []TrafficRecord
	mu      sync.Mutex
	path    string
	rows    map[string]TrafficRecord
	dirty   bool
}

var historyStores = map[string]*trafficStore{}

func openTraffic(path string) (*trafficStore, error) {
	// Called under the engine lifecycle mutex (or sequentially from tests).
	if path != "" {
		if s := historyStores[path]; s != nil {
			return s, nil
		}
	}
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
		historyStores[path] = s
		go func() {
			ticker := time.NewTicker(5 * time.Second)
			defer ticker.Stop()
			for range ticker.C {
				if e := s.flush(); e != nil {
					logf("Traffic save: %v", e)
				}
			}
		}()
	}
	return s, nil
}
func (s *trafficStore) counter(client, host string) *trafficCounter {
	if s == nil || client == "" {
		return nil
	}
	key := client + "\x00" + host
	if c, ok := s.pending.Load(key); ok {
		return c.(*trafficCounter)
	}
	c, _ := s.pending.LoadOrStore(key, &trafficCounter{client: client, host: host})
	return c.(*trafficCounter)
}
func (s *trafficStore) add(client, host string, up, down int64) {
	s.counter(client, host).add(up, down)
}

// Caller holds mu; packet writers only touch atomic counters.
func (s *trafficStore) drain() {
	s.pending.Range(func(key, value any) bool {
		c := value.(*trafficCounter)
		up, down := c.uploaded.Swap(0), c.downloaded.Swap(0)
		if up+down == 0 {
			return true
		}
		r := s.rows[key.(string)]
		if r.ClientKey == "" {
			r.ClientKey = c.client
			r.Host = c.host
			r.FirstSeen = c.first.Load()
		}
		r.Uploaded += up
		r.Downloaded += down
		r.LastSeen = c.last.Load()
		s.rows[key.(string)] = r
		s.dirty = true
		s.cache = nil
		return true
	})
}
func (s *trafficStore) snapshot() []TrafficRecord {
	if s == nil {
		return []TrafficRecord{}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.drain()
	if s.cache != nil {
		return append([]TrafficRecord{}, s.cache...)
	}
	r := make([]TrafficRecord, 0, len(s.rows))
	for _, v := range s.rows {
		r = append(r, v)
	}
	sort.Slice(r, func(i, j int) bool { return r[i].Uploaded+r[i].Downloaded > r[j].Uploaded+r[j].Downloaded })
	s.cache = r
	return append([]TrafficRecord{}, r...)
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
func (s *service) meter(clientIP, destination string) func(int64, int64) {
	s.mu.Lock()
	key := s.peerIdentities[clientIP]
	s.mu.Unlock()
	host, _, e := net.SplitHostPort(destination)
	if e != nil {
		host = destination
	}
	counter := s.history.counter(key, host)
	return counter.add
}
