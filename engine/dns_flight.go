package main

import (
	"bytes"
	"context"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// Identical concurrent questions (same name, type, class, CD bit, EDNS and DO flags, and transport)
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
	cacheKey, ok := makeDNSCacheKey(query, header, questions)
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
		rewriteDNSResponse(out, query, header.ID)
		h := fl.header
		h.ID = header.ID
		return out, h, nil
	}
	fl := f.startFlight(key)
	f.flightMu.Unlock()
	f.runFlight(ctx, key, fl, query, udpLimit, header, questions, false)
	return fl.wire, fl.header, fl.err
}

// Caller holds flightMu.
func (f *dnsForwarder) startFlight(key dnsFlightKey) *dnsFlight {
	fl := &dnsFlight{done: make(chan struct{})}
	if f.flights == nil {
		f.flights = make(map[dnsFlightKey]*dnsFlight)
	}
	f.flights[key] = fl
	return fl
}

const dnsStaleFailureBackoff = 15 * time.Second

func (f *dnsForwarder) runFlight(ctx context.Context, key dnsFlightKey, fl *dnsFlight, query []byte, udpLimit int, header dnsmessage.Header, questions []dnsmessage.Question, refresh bool) {
	fl.wire, fl.header, fl.err = f.exchange(ctx, query, key.tcp, udpLimit, header, questions)
	f.flightMu.Lock()
	defer f.flightMu.Unlock()
	defer close(fl.done)
	if f.flights[key] != fl {
		return
	}
	if fl.err == nil {
		f.cache.put(key.cache, fl.header, fl.wire)
	}
	if fl.err == nil && (fl.header.RCode == dnsmessage.RCodeSuccess || fl.header.RCode == dnsmessage.RCodeNameError) {
		delete(f.staleFailUntil, key)
	} else if refresh {
		now := time.Now()
		if f.staleFailUntil == nil {
			f.staleFailUntil = make(map[dnsFlightKey]time.Time)
		}
		for k, until := range f.staleFailUntil {
			if !now.Before(until) {
				delete(f.staleFailUntil, k)
			}
		}
		f.staleFailUntil[key] = now.Add(dnsStaleFailureBackoff)
	}
	delete(f.flights, key)
}

// refreshStale reserves the flight before launching a background refresh.
func (f *dnsForwarder) refreshStale(query []byte, isTCP bool, udpLimit int, header dnsmessage.Header, questions []dnsmessage.Question) {
	cacheKey, ok := makeDNSCacheKey(query, header, questions)
	if !ok {
		return
	}
	key := dnsFlightKey{cache: cacheKey, tcp: isTCP}
	f.bgMu.Lock()
	defer f.bgMu.Unlock()
	if f.bgCtx == nil || f.bgCtx.Err() != nil {
		return
	}
	f.flightMu.Lock()
	if f.flights[key] != nil || time.Now().Before(f.staleFailUntil[key]) {
		f.flightMu.Unlock()
		return
	}
	fl := f.startFlight(key)
	f.flightMu.Unlock()

	query = bytes.Clone(query)
	questions = append([]dnsmessage.Question(nil), questions...)
	f.bg.Add(1)
	go func() {
		defer f.bg.Done()
		f.runFlight(f.bgCtx, key, fl, query, udpLimit, header, questions, true)
	}()
}
