package main

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const (
	dnsTypeSVCB  dnsmessage.Type = 64
	dnsTypeHTTPS dnsmessage.Type = 65

	dnsCacheMaxEntries = 1024
	dnsCacheMinTTL     = 5 * time.Second
	dnsCacheMaxTTL     = 1 * time.Hour
	dnsCacheNegMaxTTL  = 5 * time.Minute
	// RFC 8767 serve-stale: an expired positive answer may be returned (with
	// dnsCacheStaleTTL) for this long while a background refresh runs, so a
	// cellular round trip never sits in front of a popular name.
	dnsCacheStaleWindow  = 10 * time.Minute
	dnsCacheStaleTTL     = 30
	dnsHostMapMaxEntries = 2048
	dnsHostMapMinTTL     = 10 * time.Minute
	dnsHostMapMaxTTL     = 2 * time.Hour
)

type dnsCacheKey struct {
	name     string
	qtype    dnsmessage.Type
	qclass   dnsmessage.Class
	cd       bool
	edns     bool
	dnssecOK bool
}

type dnsTTLField struct {
	offset  int
	origTTL uint32
}

type dnsCacheEntry struct {
	wire      []byte
	header    dnsmessage.Header
	ttls      []dnsTTLField
	storedAt  time.Time
	expiresAt time.Time
	// staleUntil is expiresAt for answers that must not be served stale.
	staleUntil time.Time
}

type dnsCache struct {
	mu      sync.Mutex
	entries map[dnsCacheKey]dnsCacheEntry
	now     func() time.Time
}

func newDNSCache() *dnsCache {
	return &dnsCache{
		entries: make(map[dnsCacheKey]dnsCacheEntry),
		now:     time.Now,
	}
}

func makeDNSCacheKey(query []byte, header dnsmessage.Header, questions []dnsmessage.Question) (dnsCacheKey, bool) {
	if header.OpCode != 0 || !header.RecursionDesired || len(questions) != 1 {
		return dnsCacheKey{}, false
	}
	q := questions[0]
	key := dnsCacheKey{
		name:   strings.ToLower(q.Name.String()),
		qtype:  q.Type,
		qclass: q.Class,
		cd:     header.CheckingDisabled,
	}
	if len(query) < dnsHeaderSize {
		return dnsCacheKey{}, false
	}
	if binary.BigEndian.Uint16(query[10:12]) == 0 {
		return key, true
	}
	var p dnsmessage.Parser
	if _, err := p.Start(query); err != nil || p.SkipAllQuestions() != nil ||
		p.SkipAllAnswers() != nil || p.SkipAllAuthorities() != nil {
		return dnsCacheKey{}, false
	}
	for {
		h, err := p.AdditionalHeader()
		if err == dnsmessage.ErrSectionDone {
			return key, true
		}
		if err != nil || p.SkipAdditional() != nil {
			return dnsCacheKey{}, false
		}
		if h.Type == dnsmessage.TypeOPT {
			key.edns = true
			key.dnssecOK = h.TTL&0x8000 != 0
			return key, true
		}
	}
}

func (c *dnsCache) len() int {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.entries)
}

func (c *dnsCache) clear() {
	if c == nil {
		return
	}
	c.mu.Lock()
	clear(c.entries)
	c.mu.Unlock()
}

// get returns a cached response rewritten for header's ID. stale reports an
// expired answer served within the serve-stale window; the caller should
// refresh it.
func (c *dnsCache) get(query []byte, header dnsmessage.Header, questions []dnsmessage.Question) (wire []byte, respHeader dnsmessage.Header, stale bool, ok bool) {
	if c == nil {
		return nil, dnsmessage.Header{}, false, false
	}
	key, ok := makeDNSCacheKey(query, header, questions)
	if !ok {
		return nil, dnsmessage.Header{}, false, false
	}
	now := c.now()
	c.mu.Lock()
	entry, found := c.entries[key]
	if !found {
		c.mu.Unlock()
		return nil, dnsmessage.Header{}, false, false
	}
	if !now.Before(entry.staleUntil) {
		delete(c.entries, key)
		c.mu.Unlock()
		return nil, dnsmessage.Header{}, false, false
	}
	c.mu.Unlock()
	stale = !now.Before(entry.expiresAt)

	out := bytes.Clone(entry.wire)
	rewriteDNSResponse(out, query, header.ID)
	elapsed := uint32(max(int64(0), int64(now.Sub(entry.storedAt)/time.Second)))
	for _, f := range entry.ttls {
		rem := uint32(0)
		if stale {
			rem = dnsCacheStaleTTL
		} else if f.origTTL > elapsed {
			rem = f.origTTL - elapsed
		} else if f.origTTL > 0 {
			rem = 1
		}
		binary.BigEndian.PutUint32(out[f.offset:f.offset+4], rem)
	}
	respHeader = entry.header
	respHeader.ID = header.ID
	return out, respHeader, stale, true
}

func (c *dnsCache) put(key dnsCacheKey, respHeader dnsmessage.Header, wire []byte) {
	if c == nil || respHeader.Truncated {
		return
	}
	if respHeader.RCode != dnsmessage.RCodeSuccess && respHeader.RCode != dnsmessage.RCodeNameError {
		return
	}
	ttls, minTTL, ok := scanDNSTTLs(wire)
	if !ok || minTTL == 0 {
		return
	}
	ttl := time.Duration(minTTL) * time.Second
	if respHeader.RCode == dnsmessage.RCodeNameError {
		ttl = min(ttl, dnsCacheNegMaxTTL)
	} else {
		ttl = min(ttl, dnsCacheMaxTTL)
	}
	ttl = max(ttl, dnsCacheMinTTL)

	now := c.now()
	entry := dnsCacheEntry{
		wire:      bytes.Clone(wire),
		header:    respHeader,
		ttls:      ttls,
		storedAt:  now,
		expiresAt: now.Add(ttl),
	}
	entry.staleUntil = entry.expiresAt
	if respHeader.RCode == dnsmessage.RCodeSuccess {
		entry.staleUntil = entry.expiresAt.Add(dnsCacheStaleWindow)
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.entries) >= dnsCacheMaxEntries {
		for k, v := range c.entries {
			if !now.Before(v.staleUntil) {
				delete(c.entries, k)
			}
		}
		for len(c.entries) >= dnsCacheMaxEntries {
			var oldestKey dnsCacheKey
			var oldestTime time.Time
			first := true
			for k, v := range c.entries {
				if first || v.storedAt.Before(oldestTime) {
					oldestKey = k
					oldestTime = v.storedAt
					first = false
				}
			}
			delete(c.entries, oldestKey)
		}
	}
	c.entries[key] = entry
}

// Rewrite only the first question's label bytes, preserving offsets used by
// compression pointers elsewhere in the response.
func rewriteDNSResponse(out, query []byte, id uint16) {
	binary.BigEndian.PutUint16(out[:2], id)
	if binary.BigEndian.Uint16(out[4:6]) != 1 {
		return
	}
	for off := dnsHeaderSize; off < len(out) && off < len(query); {
		size := int(query[off])
		end := off + 1 + size
		if size == 0 || size > 63 || out[off] != query[off] || end > len(out) || end > len(query) {
			return
		}
		copy(out[off+1:end], query[off+1:end])
		off = end
	}
}

// scanDNSTTLs walks a wire-format DNS response and returns the byte offset and
// original TTL of every non-OPT resource record, along with the minimum TTL
// across Answer and Authority sections.
func scanDNSTTLs(wire []byte) ([]dnsTTLField, uint32, bool) {
	if len(wire) < dnsHeaderSize {
		return nil, 0, false
	}
	qdCount := int(binary.BigEndian.Uint16(wire[4:6]))
	anCount := int(binary.BigEndian.Uint16(wire[6:8]))
	nsCount := int(binary.BigEndian.Uint16(wire[8:10]))
	arCount := int(binary.BigEndian.Uint16(wire[10:12]))

	off := dnsHeaderSize
	for range qdCount {
		next, ok := skipDNSWireName(wire, off)
		if !ok || next+4 > len(wire) {
			return nil, 0, false
		}
		off = next + 4
	}

	totalRR := anCount + nsCount + arCount
	var fields []dnsTTLField
	var minTTL uint32
	hasMinTTL := false

	for i := range totalRR {
		next, ok := skipDNSWireName(wire, off)
		if !ok || next+10 > len(wire) {
			return nil, 0, false
		}
		rrType := dnsmessage.Type(binary.BigEndian.Uint16(wire[next : next+2]))
		ttlOff := next + 4
		ttl := binary.BigEndian.Uint32(wire[ttlOff : ttlOff+4])
		rdLen := int(binary.BigEndian.Uint16(wire[next+8 : next+10]))
		off = next + 10 + rdLen
		if off > len(wire) {
			return nil, 0, false
		}
		if rrType == dnsmessage.TypeOPT {
			continue
		}
		fields = append(fields, dnsTTLField{offset: ttlOff, origTTL: ttl})
		if i < anCount+nsCount {
			if !hasMinTTL || ttl < minTTL {
				minTTL = ttl
				hasMinTTL = true
			}
		}
	}
	if !hasMinTTL {
		return fields, 0, true
	}
	return fields, minTTL, true
}

func skipDNSWireName(wire []byte, off int) (int, bool) {
	for off < len(wire) {
		b := wire[off]
		if b == 0 {
			return off + 1, true
		}
		if b&0xC0 == 0xC0 {
			if off+2 > len(wire) {
				return 0, false
			}
			return off + 2, true
		}
		if b&0xC0 != 0 {
			return 0, false
		}
		off += 1 + int(b)
	}
	return 0, false
}

type dnsHostKey struct {
	client string
	ip     string
}

type dnsHostEntry struct {
	domain    string
	updatedAt time.Time
	expiresAt time.Time
}

type dnsHostTable struct {
	mu      sync.Mutex
	entries map[dnsHostKey]dnsHostEntry
	now     func() time.Time
}

func newDNSHostTable() *dnsHostTable {
	return &dnsHostTable{
		entries: make(map[dnsHostKey]dnsHostEntry),
		now:     time.Now,
	}
}

func (t *dnsHostTable) recordResponse(client string, wire []byte) {
	if t == nil || client == "" || len(wire) < dnsHeaderSize {
		return
	}
	var p dnsmessage.Parser
	header, err := p.Start(wire)
	if err != nil || !header.Response || header.RCode != dnsmessage.RCodeSuccess {
		return
	}
	q, err := p.Question()
	if err != nil {
		return
	}
	domain := strings.ToLower(strings.TrimSuffix(q.Name.String(), "."))
	if domain == "" {
		return
	}
	if err := p.SkipAllQuestions(); err != nil {
		return
	}

	now := t.now()
	type ipRecord struct {
		ip  string
		ttl time.Duration
	}
	var found []ipRecord
answerLoop:
	for {
		ah, err := p.AnswerHeader()
		if err != nil {
			break
		}
		ttl := time.Duration(ah.TTL) * time.Second
		if ttl < dnsHostMapMinTTL {
			ttl = dnsHostMapMinTTL
		} else if ttl > dnsHostMapMaxTTL {
			ttl = dnsHostMapMaxTTL
		}
		switch {
		case ah.Type == dnsmessage.TypeA && ah.Length == 4:
			r, err := p.AResource()
			if err != nil {
				break answerLoop
			}
			found = append(found, ipRecord{ip: netip.AddrFrom4(r.A).String(), ttl: ttl})
		case ah.Type == dnsmessage.TypeAAAA && ah.Length == 16:
			r, err := p.AAAAResource()
			if err != nil {
				break answerLoop
			}
			found = append(found, ipRecord{ip: netip.AddrFrom16(r.AAAA).String(), ttl: ttl})
		case ah.Type == dnsTypeSVCB || ah.Type == dnsTypeHTTPS:
			r, err := p.UnknownResource()
			if err != nil {
				break answerLoop
			}
			for _, ip := range dnsServiceBindingHints(r.Data) {
				found = append(found, ipRecord{ip: ip.String(), ttl: ttl})
			}
		default:
			if p.SkipAnswer() != nil {
				break answerLoop
			}
		}
	}
	if len(found) == 0 {
		return
	}
	found = found[:min(len(found), dnsHostMapMaxEntries)]

	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.entries)+len(found) > dnsHostMapMaxEntries {
		for k, v := range t.entries {
			if !now.Before(v.expiresAt) {
				delete(t.entries, k)
			}
		}
		for len(t.entries)+len(found) > dnsHostMapMaxEntries && len(t.entries) > 0 {
			var oldestKey dnsHostKey
			var oldestTime time.Time
			first := true
			for k, v := range t.entries {
				if first || v.updatedAt.Before(oldestTime) {
					oldestKey = k
					oldestTime = v.updatedAt
					first = false
				}
			}
			delete(t.entries, oldestKey)
		}
	}
	for _, rec := range found {
		t.entries[dnsHostKey{client: client, ip: rec.ip}] = dnsHostEntry{
			domain:    domain,
			updatedAt: now,
			expiresAt: now.Add(rec.ttl),
		}
	}
}

// dnsServiceBindingHints reads address hints from ServiceMode RDATA (RFC 9460).
func dnsServiceBindingHints(data []byte) []netip.Addr {
	if len(data) < 3 || binary.BigEndian.Uint16(data[:2]) == 0 {
		return nil
	}
	data = data[2:]
	// TargetName is an uncompressed DNS name, at most 255 bytes on the wire.
	for off := 0; ; {
		if off >= min(len(data), 255) {
			return nil
		}
		labelLen := int(data[off])
		if labelLen == 0 {
			data = data[off+1:]
			break
		}
		if labelLen > 63 {
			return nil
		}
		off += 1 + labelLen
	}

	var hints []netip.Addr
	lastKey := -1
	for len(data) > 0 {
		if len(data) < 4 {
			return nil
		}
		key := int(binary.BigEndian.Uint16(data[:2]))
		size := int(binary.BigEndian.Uint16(data[2:4]))
		data = data[4:]
		if key <= lastKey || size > len(data) {
			return nil
		}
		lastKey = key
		value := data[:size]
		data = data[size:]
		switch key {
		case 4: // ipv4hint
			if size == 0 || size%4 != 0 {
				return nil
			}
			for ; len(value) > 0; value = value[4:] {
				hints = append(hints, netip.AddrFrom4([4]byte(value)))
			}
		case 6: // ipv6hint
			if size == 0 || size%16 != 0 {
				return nil
			}
			for ; len(value) > 0; value = value[16:] {
				hints = append(hints, netip.AddrFrom16([16]byte(value)))
			}
		}
	}
	return hints
}

func (t *dnsHostTable) len() int {
	if t == nil {
		return 0
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.entries)
}

func (t *dnsHostTable) lookup(client, ip string) string {
	if t == nil || client == "" || ip == "" {
		return ""
	}
	now := t.now()
	t.mu.Lock()
	defer t.mu.Unlock()
	entry, ok := t.entries[dnsHostKey{client: client, ip: ip}]
	if !ok {
		return ""
	}
	if !now.Before(entry.expiresAt) {
		delete(t.entries, dnsHostKey{client: client, ip: ip})
		return ""
	}
	return entry.domain
}
