package main

import (
	"bytes"
	"encoding/json"
	"io"
	"sync"
	"testing"
)

func TestBufferedTrafficCounters(t *testing.T) {
	h, e := openTraffic("")
	if e != nil {
		t.Fatal(e)
	}
	b, _ := json.Marshal(h.snapshot())
	if string(b) != "[]" {
		t.Fatalf("empty history must be array, got %s", b)
	}
	c := h.counter("client", "host")
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 1000; j++ {
				c.add(17, 31)
			}
		}()
	}
	for i := 0; i < 100; i++ {
		h.snapshot()
	}
	wg.Wait()
	r := h.snapshot()
	if len(r) != 1 || r[0].Uploaded != 8*1000*17 || r[0].Downloaded != 8*1000*31 {
		t.Fatalf("counter loss %+v", r)
	}
}
func TestPooledStreamData(t *testing.T) {
	data := bytes.Repeat([]byte("network-data"), 10000)
	for i := 0; i < 4; i++ {
		var dst bytes.Buffer
		n, e := copyStream(&dst, bytes.NewReader(data))
		if e != nil || n != int64(len(data)) || !bytes.Equal(dst.Bytes(), data) {
			t.Fatalf("pooled copy: %d %v", n, e)
		}
	}
}
func BenchmarkTrafficCounter(b *testing.B) {
	h, _ := openTraffic("")
	c := h.counter("client", "host")
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		c.add(1024, 2048)
	}
}
func BenchmarkPooledCopy(b *testing.B) {
	data := bytes.Repeat([]byte("x"), 32768)
	reader := bytes.NewReader(data)
	b.ReportAllocs()
	b.SetBytes(int64(len(data)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		reader.Reset(data)
		copyStream(meterWriter{Writer: io.Discard}, reader)
	}
}
