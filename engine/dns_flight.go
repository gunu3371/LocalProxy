package main

import (
	"bytes"
	"context"
	"encoding/binary"

	"golang.org/x/net/dns/dnsmessage"
)

// Identical concurrent questions (same name/type/class/CD bit and transport)
// share one upstream exchange. Browsers commonly fire the same A/AAAA/HTTPS
// lookups from several sockets at once; over cellular each would otherwise
// cost its own round trip and a forwarding slot.
type dnsFlightKey struct {
	cache dnsCacheKey
	tcp   bool
}

type dnsFlight struct {
	done   chan struct{}
	wire   []byte
	header dnsmessage.Header
	err    error
}

// resolve answers from upstream, coalescing with an in-flight exchange for the
// same question, and stores successful replies in the cache.
func (f *dnsForwarder) resolve(ctx context.Context, query []byte, isTCP bool, udpLimit int, header dnsmessage.Header, questions []dnsmessage.Question) ([]byte, dnsmessage.Header, error) {
	cacheKey, ok := makeDNSCacheKey(header, questions)
	if !ok {
		return f.exchange(ctx, query, isTCP, udpLimit, header, questions)
	}
	key := dnsFlightKey{cache: cacheKey, tcp: isTCP}
	f.flightMu.Lock()
	if fl, found := f.flights[key]; found {
		f.flightMu.Unlock()
		select {
		case <-fl.done:
		case <-ctx.Done():
			return nil, dnsmessage.Header{}, ctx.Err()
		}
		if fl.err != nil {
			return nil, dnsmessage.Header{}, fl.err
		}
		out := bytes.Clone(fl.wire)
		binary.BigEndian.PutUint16(out[0:2], header.ID)
		h := fl.header
		h.ID = header.ID
		return out, h, nil
	}
	fl := &dnsFlight{done: make(chan struct{})}
	if f.flights == nil {
		f.flights = make(map[dnsFlightKey]*dnsFlight)
	}
	f.flights[key] = fl
	f.flightMu.Unlock()

	fl.wire, fl.header, fl.err = f.exchange(ctx, query, isTCP, udpLimit, header, questions)
	if fl.err == nil {
		f.cache.put(header, questions, fl.header, fl.wire)
	}
	f.flightMu.Lock()
	delete(f.flights, key)
	f.flightMu.Unlock()
	close(fl.done)
	return fl.wire, fl.header, fl.err
}

// refreshStale re-resolves an expired answer that was just served from the
// serve-stale window. Concurrent refreshes coalesce in resolve.
func (f *dnsForwarder) refreshStale(query []byte, isTCP bool, udpLimit int, header dnsmessage.Header, questions []dnsmessage.Question) {
	f.bgMu.Lock()
	defer f.bgMu.Unlock()
	if f.bgCtx == nil || f.bgCtx.Err() != nil {
		return
	}
	query = bytes.Clone(query)
	questions = append([]dnsmessage.Question(nil), questions...)
	f.bg.Add(1)
	go func() {
		defer f.bg.Done()
		f.resolve(f.bgCtx, query, isTCP, udpLimit, header, questions)
	}()
}
