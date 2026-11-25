package main

import (
	"fmt"
	"sync"
	"testing"
)

func TestFlowSnapshotLatest200(t *testing.T) {
	for _, count := range []int{0, 1, 199, 200, 201, 1000} {
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			s := &service{}
			for i := 0; i < count; i++ {
				s.beginFlow("client", "destination", "TCP")
			}
			got := s.flowSnapshot()
			wantCount := min(count, 200)
			if got == nil || len(got) != wantCount {
				t.Fatalf("snapshot length = %d, want non-nil length %d", len(got), wantCount)
			}
			for i, flow := range got {
				if flow.ID != uint64(count-i) || flow.ClientIP != "client" || flow.Destination != "destination" || flow.Protocol != "TCP" {
					t.Fatalf("flow[%d] = %+v", i, flow)
				}
			}
			if count > 0 {
				got[0].Destination = "changed"
				if s.flowSnapshot()[0].Destination != "destination" {
					t.Fatal("snapshot aliases stored flows")
				}
			}
		})
	}
}

func TestFlowSnapshotConcurrentUpdates(t *testing.T) {
	s := &service{}
	var wg sync.WaitGroup
	for worker := 0; worker < 4; worker++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 500; i++ {
				end := s.beginFlow("client", "destination", "UDP")
				end()
			}
		}()
	}
	defer wg.Wait()
	for i := 0; i < 500; i++ {
		flows := s.flowSnapshot()
		if len(flows) > 200 {
			t.Fatalf("too many flows: %d", len(flows))
		}
		for j := 1; j < len(flows); j++ {
			if flows[j-1].ID <= flows[j].ID {
				t.Fatal("flows are not in descending ID order")
			}
		}
	}
	wg.Wait()
	if len(s.flowSnapshot()) != 0 {
		t.Fatal("ended flows remain in snapshot")
	}
}
