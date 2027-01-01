package relay

// DNS handling for intercepted queries. Answers are fetched through the tunnel
// (TCP to a resolver via the SOCKS5 proxy) and cached. AAAA queries are
// answered with NODATA when the relay is in IPv6Block mode (so targets cannot
// use IPv6 to bypass the relay); otherwise they pass through. The names of A
// and AAAA records are remembered so later flows can be dialled by name: VPN
// clients route by domain better than by address.

import (
	"context"
	"encoding/binary"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	dnsHeaderLen   = 12
	dnsTypeA       = 1
	dnsTypeAAAA    = 28
	dnsClassINET   = 1
	dnsMinTTL      = 5 * time.Second
	dnsMaxTTL      = 5 * time.Minute
	dnsNegativeTTL = 30 * time.Second
	dnsNameTTL     = 30 * time.Minute
	dnsMaxCache    = 4096
)

// dnsUpstream sends one DNS query (as bytes, over any transport) and returns
// the reply.
type dnsUpstream func(ctx context.Context, query []byte) ([]byte, error)

type dnsCacheEntry struct {
	resp    []byte // upstream reply with the ID zeroed
	expires time.Time
}

type dnsName struct {
	name    string
	expires time.Time
}

// dnsStats are the counters of a dnsHandler.
type dnsStats struct {
	queries, cacheHits, filteredAAAA, failures uint64
}

type dnsHandler struct {
	upstream   dnsUpstream
	filterAAAA bool
	now        func() time.Time
	logf       func(format string, args ...any)

	mu    sync.Mutex
	cache map[string]dnsCacheEntry
	names map[netip.Addr]dnsName
	stats dnsStats
}

func newDNSHandler(upstream dnsUpstream, filterAAAA bool, logf func(string, ...any)) *dnsHandler {
	return &dnsHandler{
		upstream:   upstream,
		filterAAAA: filterAAAA,
		now:        time.Now,
		logf:       logf,
		cache:      map[string]dnsCacheEntry{},
		names:      map[netip.Addr]dnsName{},
	}
}

// Name returns the most recent domain name that resolved to ip, if any.
func (d *dnsHandler) Name(ip netip.Addr) (string, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	e, ok := d.names[ip]
	if !ok || d.now().After(e.expires) {
		return "", false
	}
	return e.name, true
}

// answer turns one client query into a reply; nil means "do not answer".
func (d *dnsHandler) answer(ctx context.Context, query []byte) []byte {
	if len(query) < dnsHeaderLen {
		return nil
	}
	if query[2]&0x80 != 0 {
		return nil // a response, not a query
	}
	d.mu.Lock()
	d.stats.queries++
	d.mu.Unlock()

	if (query[2]>>3)&0x0f != 0 {
		return d.forwardRaw(ctx, query) // opcodes other than QUERY: pass through untouched
	}
	name, qtype, qclass, qend, ok := parseQuestion(query)
	if !ok {
		return d.forwardRaw(ctx, query)
	}
	if qtype == dnsTypeAAAA && d.filterAAAA {
		d.mu.Lock()
		d.stats.filteredAAAA++
		d.mu.Unlock()
		return errorResponse(query, qend, 0)
	}

	key := name + "|" + strconv.Itoa(int(qtype)) + "|" + strconv.Itoa(int(qclass))
	now := d.now()
	d.mu.Lock()
	if e, hit := d.cache[key]; hit && now.Before(e.expires) {
		resp := append([]byte(nil), e.resp...)
		d.stats.cacheHits++
		d.mu.Unlock()
		copy(resp[0:2], query[0:2])
		return resp
	}
	d.mu.Unlock()

	resp, err := d.upstream(ctx, query)
	if err != nil || len(resp) < dnsHeaderLen {
		d.mu.Lock()
		d.stats.failures++
		d.mu.Unlock()
		if d.logf != nil {
			d.logf("dns %s (type %d): %v", name, qtype, err)
		}
		return errorResponse(query, qend, 2) // SERVFAIL
	}

	ttl := dnsNegativeTTL
	rcode := resp[3] & 0x0f
	if answers, ok := parseAnswers(resp); ok {
		if t, found := minTTL(answers); found {
			ttl = t
		}
		if qtype == dnsTypeA || qtype == dnsTypeAAAA {
			d.rememberNames(answers, now)
		}
	}
	if rcode == 0 || rcode == 3 { // NOERROR, NXDOMAIN
		stored := append([]byte(nil), resp...)
		stored[0], stored[1] = 0, 0
		d.mu.Lock()
		d.cache[key] = dnsCacheEntry{resp: stored, expires: now.Add(ttl)}
		if len(d.cache) > dnsMaxCache {
			for k, e := range d.cache {
				if now.After(e.expires) {
					delete(d.cache, k)
				}
			}
		}
		d.mu.Unlock()
	}
	copy(resp[0:2], query[0:2])
	return resp
}

func (d *dnsHandler) forwardRaw(ctx context.Context, query []byte) []byte {
	resp, err := d.upstream(ctx, query)
	if err != nil || len(resp) < dnsHeaderLen {
		d.mu.Lock()
		d.stats.failures++
		d.mu.Unlock()
		return nil
	}
	return resp
}

// rememberNames records which names the A and AAAA records belong to.
func (d *dnsHandler) rememberNames(answers []dnsRR, now time.Time) {
	expires := now.Add(dnsNameTTL)
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, rr := range answers {
		if rr.class != dnsClassINET {
			continue
		}
		var ip netip.Addr
		switch {
		case rr.typ == dnsTypeA && len(rr.rdata) == 4:
			ip = netip.AddrFrom4([4]byte(rr.rdata))
		case rr.typ == dnsTypeAAAA && len(rr.rdata) == 16:
			ip = netip.AddrFrom16([16]byte(rr.rdata))
		default:
			continue
		}
		d.names[ip] = dnsName{name: rr.name, expires: expires}
	}
	if len(d.names) > dnsMaxCache {
		for ip, e := range d.names {
			if now.After(e.expires) {
				delete(d.names, ip)
			}
		}
	}
}

// errorResponse echoes the question with the given RCODE and no records.
func errorResponse(query []byte, qend int, rcode byte) []byte {
	resp := append([]byte(nil), query[:qend]...)
	resp[2] = 0x80 | (query[2] & 0x01) // QR=1, opcode 0, RD copied
	resp[3] = 0x80 | (rcode & 0x0f)    // RA=1
	for i := 6; i < dnsHeaderLen; i++ {
		resp[i] = 0
	}
	return resp
}

type dnsRR struct {
	name  string
	typ   uint16
	class uint16
	ttl   uint32
	rdata []byte
}

// parseQuestion reads the first question of a query.
func parseQuestion(msg []byte) (name string, qtype, qclass uint16, qend int, ok bool) {
	if len(msg) < dnsHeaderLen || binary.BigEndian.Uint16(msg[4:6]) != 1 {
		return "", 0, 0, 0, false
	}
	name, off, ok := readName(msg, dnsHeaderLen)
	if !ok || off+4 > len(msg) {
		return "", 0, 0, 0, false
	}
	return name, binary.BigEndian.Uint16(msg[off : off+2]), binary.BigEndian.Uint16(msg[off+2 : off+4]), off + 4, true
}

// parseAnswers returns the answer records of a reply.
func parseAnswers(msg []byte) ([]dnsRR, bool) {
	if len(msg) < dnsHeaderLen {
		return nil, false
	}
	qd := int(binary.BigEndian.Uint16(msg[4:6]))
	an := int(binary.BigEndian.Uint16(msg[6:8]))
	off := dnsHeaderLen
	for i := 0; i < qd; i++ {
		_, next, ok := readName(msg, off)
		if !ok || next+4 > len(msg) {
			return nil, false
		}
		off = next + 4
	}
	out := make([]dnsRR, 0, an)
	for i := 0; i < an; i++ {
		name, next, ok := readName(msg, off)
		if !ok || next+10 > len(msg) {
			return nil, false
		}
		off = next
		rr := dnsRR{
			name:  name,
			typ:   binary.BigEndian.Uint16(msg[off : off+2]),
			class: binary.BigEndian.Uint16(msg[off+2 : off+4]),
			ttl:   binary.BigEndian.Uint32(msg[off+4 : off+8]),
		}
		rdlen := int(binary.BigEndian.Uint16(msg[off+8 : off+10]))
		off += 10
		if off+rdlen > len(msg) {
			return nil, false
		}
		rr.rdata = msg[off : off+rdlen]
		off += rdlen
		out = append(out, rr)
	}
	return out, true
}

// minTTL returns the smallest answer TTL, clamped to sane bounds.
func minTTL(rrs []dnsRR) (time.Duration, bool) {
	if len(rrs) == 0 {
		return 0, false
	}
	best := rrs[0].ttl
	for _, rr := range rrs[1:] {
		if rr.ttl < best {
			best = rr.ttl
		}
	}
	ttl := time.Duration(best) * time.Second
	if ttl < dnsMinTTL {
		ttl = dnsMinTTL
	}
	if ttl > dnsMaxTTL {
		ttl = dnsMaxTTL
	}
	return ttl, true
}

// readName reads a (possibly compressed) domain name at off and returns it in
// lower case without a trailing dot, plus the offset just past it in the
// original message.
func readName(msg []byte, off int) (string, int, bool) {
	var labels []string
	next := -1
	for jumps := 0; jumps < 32; jumps++ {
		if off < 0 || off >= len(msg) {
			return "", 0, false
		}
		l := int(msg[off])
		switch {
		case l == 0:
			off++
			if next < 0 {
				next = off
			}
			if len(labels) == 0 {
				return ".", next, true
			}
			return strings.ToLower(strings.Join(labels, ".")), next, true
		case l&0xc0 == 0xc0:
			if off+2 > len(msg) {
				return "", 0, false
			}
			ptr := int(binary.BigEndian.Uint16(msg[off:off+2]) & 0x3fff)
			if ptr >= len(msg) {
				return "", 0, false
			}
			if next < 0 {
				next = off + 2
			}
			off = ptr
		case l <= 63:
			off++
			if off+l > len(msg) {
				return "", 0, false
			}
			labels = append(labels, string(msg[off:off+l]))
			off += l
		default:
			return "", 0, false
		}
	}
	return "", 0, false
}
