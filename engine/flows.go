package main

import (
	"sort"
	"time"
)

type FlowInfo struct {
	ID          uint64 `json:"id"`
	ClientIP    string `json:"clientIP"`
	Destination string `json:"destination"`
	Protocol    string `json:"protocol"`
	StartedAt   int64  `json:"startedAt"`
}

func (s *service) beginFlow(client, dest, protocol string) func() {
	s.flowMu.Lock()
	if s.flows == nil {
		s.flows = make(map[uint64]FlowInfo)
	}
	s.nextFlow++
	id := s.nextFlow
	s.flows[id] = FlowInfo{id, client, dest, protocol, time.Now().Unix()}
	s.flowMu.Unlock()
	return func() { s.flowMu.Lock(); delete(s.flows, id); s.flowMu.Unlock() }
}
func (s *service) flowSnapshot() []FlowInfo {
	s.flowMu.Lock()
	defer s.flowMu.Unlock()
	result := make([]FlowInfo, 0, len(s.flows))
	for _, f := range s.flows {
		result = append(result, f)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].ID > result[j].ID })
	if len(result) > 200 {
		result = result[:200]
	}
	return result
}
