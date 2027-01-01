package relay

import (
	"context"
	"encoding/binary"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// dnsQuery builds a standard query for name and qtype.
func dnsQuery(id uint16, name string, qtype uint16) []byte {
	msg := make([]byte, 0, 12+len(name)+6)
	msg = binary.BigEndian.AppendUint16(msg, id)
	msg = binary.BigEndian.AppendUint16(msg, 0x0100) // RD
	msg = binary.BigEndian.AppendUint16(msg, 1)      // QDCOUNT
	msg = append(msg, 0, 0, 0, 0, 0, 0)
	for _, label := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		msg = append(msg, byte(len(label)))
		msg = append(msg, label...)
	}
	msg = append(msg, 0)
	msg = binary.BigEndian.AppendUint16(msg, qtype)
	msg = binary.BigEndian.AppendUint16(msg, dnsClassINET)
	return msg
}

// dnsReplyWithA builds a reply to query with a single A record at 0xc00c.
func dnsReplyWithA(query []byte, qend int, ip [4]byte, ttl uint32) []byte {
	resp := append([]byte(nil), query[:qend]...)
	resp[2], resp[3] = 0x81, 0x80 // QR, RD, RA, NOERROR
	resp[6], resp[7] = 0, 1       // ANCOUNT = 1
	resp[8], resp[9], resp[10], resp[11] = 0, 0, 0, 0
	rr := []byte{0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01}
	rr = binary.BigEndian.AppendUint32(rr, ttl)
	rr = append(rr, 0x00, 0x04)
	rr = append(rr, ip[:]...)
	return append(resp, rr...)
}

// dnsReplyWithAAAA builds a reply to query with a single AAAA record at 0xc00c.
func dnsReplyWithAAAA(query []byte, qend int, ip netip.Addr, ttl uint32) []byte {
	resp := append([]byte(nil), query[:qend]...)
	resp[2], resp[3] = 0x81, 0x80
	resp[6], resp[7] = 0, 1
	resp[8], resp[9], resp[10], resp[11] = 0, 0, 0, 0
	a := ip.As16()
	rr := []byte{0xc0, 0x0c, 0x00, dnsTypeAAAA, 0x00, 0x01}
	rr = binary.BigEndian.AppendUint32(rr, ttl)
	rr = append(rr, 0x00, 0x10)
	rr = append(rr, a[:]...)
	return append(resp, rr...)
}

// dnsNodataReply builds a reply with no answers.
func dnsNodataReply(query []byte, qend int, rcode byte) []byte {
	resp := append([]byte(nil), query[:qend]...)
	resp[2], resp[3] = 0x81, 0x80|(rcode&0x0f)
	resp[6], resp[7], resp[8], resp[9], resp[10], resp[11] = 0, 0, 0, 0, 0, 0
	return resp
}

func TestDNSAnswerCacheAndNames(t *testing.T) {
	now := time.Unix(1700000000, 0)
	calls := 0
	h := newDNSHandler(func(_ context.Context, q []byte) ([]byte, error) {
		calls++
		name, qtype, _, qend, ok := parseQuestion(q)
		if !ok {
			return nil, errors.New("bad question")
		}
		if name == "example.com" && qtype == dnsTypeA {
			return dnsReplyWithA(q, qend, [4]byte{93, 184, 216, 34}, 120), nil
		}
		return dnsNodataReply(q, qend, 0), nil
	}, true, nil)
	h.now = func() time.Time { return now }
	ctx := context.Background()

	resp := h.answer(ctx, dnsQuery(0x1234, "example.com", dnsTypeA))
	if len(resp) == 0 {
		t.Fatal("no reply")
	}
	if got := binary.BigEndian.Uint16(resp[0:2]); got != 0x1234 {
		t.Fatalf("reply ID = %#x", got)
	}
	rrs, ok := parseAnswers(resp)
	if !ok || len(rrs) != 1 || rrs[0].typ != dnsTypeA || netip.AddrFrom4([4]byte(rrs[0].rdata)) != netip.MustParseAddr("93.184.216.34") {
		t.Fatalf("answers = %+v ok=%v", rrs, ok)
	}
	if calls != 1 {
		t.Fatalf("upstream calls = %d", calls)
	}
	if name, ok := h.Name(netip.MustParseAddr("93.184.216.34")); !ok || name != "example.com" {
		t.Fatalf("Name = %q, %v", name, ok)
	}

	// A second query with another ID is served from the cache.
	resp = h.answer(ctx, dnsQuery(0x5678, "EXAMPLE.com", dnsTypeA))
	if got := binary.BigEndian.Uint16(resp[0:2]); got != 0x5678 {
		t.Fatalf("cached reply ID = %#x", got)
	}
	if calls != 1 {
		t.Fatalf("cached query went upstream: calls = %d", calls)
	}
	if h.stats.cacheHits != 1 {
		t.Fatalf("cacheHits = %d", h.stats.cacheHits)
	}

	// Past the TTL the resolver is asked again.
	now = now.Add(121 * time.Second)
	h.answer(ctx, dnsQuery(0x9999, "example.com", dnsTypeA))
	if calls != 2 {
		t.Fatalf("expired entry not refreshed: calls = %d", calls)
	}
}

func TestDNSFilterAAAA(t *testing.T) {
	calls := 0
	h := newDNSHandler(func(_ context.Context, q []byte) ([]byte, error) {
		calls++
		_, _, _, qend, _ := parseQuestion(q)
		return dnsReplyWithA(q, qend, [4]byte{93, 184, 216, 34}, 60), nil
	}, true, nil)
	resp := h.answer(context.Background(), dnsQuery(0x2222, "example.com", dnsTypeAAAA))
	if calls != 0 {
		t.Fatalf("AAAA query was forwarded upstream: calls = %d", calls)
	}
	if len(resp) == 0 {
		t.Fatal("no reply to the AAAA query")
	}
	if rcode := resp[3] & 0x0f; rcode != 0 {
		t.Fatalf("rcode = %d, want NOERROR", rcode)
	}
	if an := binary.BigEndian.Uint16(resp[6:8]); an != 0 {
		t.Fatalf("ANCOUNT = %d, want 0", an)
	}
	if qd := binary.BigEndian.Uint16(resp[4:6]); qd != 1 {
		t.Fatalf("QDCOUNT = %d, want 1", qd)
	}
	if resp[2]&0x80 == 0 || resp[3]&0x80 == 0 {
		t.Fatalf("QR/RA not set: % x", resp[:4])
	}
	if h.stats.filteredAAAA != 1 {
		t.Fatalf("filteredAAAA = %d", h.stats.filteredAAAA)
	}

	// Without filtering the AAAA query goes upstream.
	h2 := newDNSHandler(func(_ context.Context, q []byte) ([]byte, error) {
		calls++
		_, _, _, qend, _ := parseQuestion(q)
		return dnsNodataReply(q, qend, 0), nil
	}, false, nil)
	h2.answer(context.Background(), dnsQuery(0x3333, "example.com", dnsTypeAAAA))
	if calls != 1 {
		t.Fatalf("AAAA query not forwarded when filtering is off: calls = %d", calls)
	}
}

func TestDNSAAAAAndNames(t *testing.T) {
	calls := 0
	answer6 := netip.MustParseAddr("2001:db8::aaaa")
	h := newDNSHandler(func(_ context.Context, q []byte) ([]byte, error) {
		calls++
		name, qtype, _, qend, ok := parseQuestion(q)
		if !ok {
			return nil, errors.New("bad question")
		}
		if name == "example.com" && qtype == dnsTypeAAAA {
			return dnsReplyWithAAAA(q, qend, answer6, 120), nil
		}
		return dnsNodataReply(q, qend, 0), nil
	}, false, nil)
	ctx := context.Background()

	resp := h.answer(ctx, dnsQuery(0xaaaa, "example.com", dnsTypeAAAA))
	if len(resp) == 0 || binary.BigEndian.Uint16(resp[0:2]) != 0xaaaa {
		t.Fatalf("bad reply: % x", resp)
	}
	rrs, ok := parseAnswers(resp)
	if !ok || len(rrs) != 1 || rrs[0].typ != dnsTypeAAAA || len(rrs[0].rdata) != 16 || netip.AddrFrom16([16]byte(rrs[0].rdata)) != answer6 {
		t.Fatalf("answers = %+v, ok=%v", rrs, ok)
	}
	if name, ok := h.Name(answer6); !ok || name != "example.com" {
		t.Fatalf("Name = %q, %v", name, ok)
	}
	// Cached like any other answer.
	h.answer(ctx, dnsQuery(0xbbbb, "example.com", dnsTypeAAAA))
	if calls != 1 {
		t.Fatalf("cached AAAA went upstream: calls = %d", calls)
	}
	if h.stats.filteredAAAA != 0 {
		t.Fatalf("filteredAAAA = %d", h.stats.filteredAAAA)
	}
}

func TestDNSErrorsAndOddQueries(t *testing.T) {
	h := newDNSHandler(func(_ context.Context, q []byte) ([]byte, error) {
		if q[2] == 0x28 { // non-standard opcode: echo it back with QR set
			resp := append([]byte(nil), q...)
			resp[2] |= 0x80
			return resp, nil
		}
		return nil, errors.New("upstream down")
	}, true, nil)
	ctx := context.Background()

	resp := h.answer(ctx, dnsQuery(0x4444, "example.com", dnsTypeA))
	if len(resp) == 0 || resp[3]&0x0f != 2 {
		t.Fatalf("expected SERVFAIL, got % x", resp)
	}
	if binary.BigEndian.Uint16(resp[0:2]) != 0x4444 || binary.BigEndian.Uint16(resp[4:6]) != 1 {
		t.Fatalf("SERVFAIL header wrong: % x", resp)
	}
	if h.stats.failures != 1 {
		t.Fatalf("failures = %d", h.stats.failures)
	}

	if got := h.answer(ctx, []byte{1, 2, 3}); got != nil {
		t.Fatalf("short query answered: % x", got)
	}
	q := dnsQuery(0x5555, "example.com", dnsTypeA)
	q[2] |= 0x80 // QR: a response, not a query
	if got := h.answer(ctx, q); got != nil {
		t.Fatalf("response was answered: % x", got)
	}

	odd := dnsQuery(0x6666, "example.com", dnsTypeA)
	odd[2] = 0x28
	got := h.answer(ctx, odd)
	if len(got) == 0 || got[2]&0x80 == 0 {
		t.Fatalf("non-standard opcode not passed through: % x", got)
	}
}

func TestDNSNegativeCache(t *testing.T) {
	now := time.Unix(1700000000, 0)
	calls := 0
	h := newDNSHandler(func(_ context.Context, q []byte) ([]byte, error) {
		calls++
		_, _, _, qend, _ := parseQuestion(q)
		return dnsNodataReply(q, qend, 3), nil // NXDOMAIN
	}, true, nil)
	h.now = func() time.Time { return now }
	ctx := context.Background()
	q := dnsQuery(0x1111, "missing.example", dnsTypeA)
	resp := h.answer(ctx, q)
	if resp[3]&0x0f != 3 {
		t.Fatalf("rcode = %d, want NXDOMAIN", resp[3]&0x0f)
	}
	h.answer(ctx, dnsQuery(0x2222, "missing.example", dnsTypeA))
	if calls != 1 {
		t.Fatalf("NXDOMAIN was not cached: calls = %d", calls)
	}
	now = now.Add(dnsNegativeTTL + time.Second)
	h.answer(ctx, dnsQuery(0x3333, "missing.example", dnsTypeA))
	if calls != 2 {
		t.Fatalf("NXDOMAIN cached too long: calls = %d", calls)
	}
}

func TestDNSCompressedNames(t *testing.T) {
	msg := []byte{0, 0, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0}
	msg = append(msg, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1)
	msg = append(msg, 3, 'w', 'w', 'w', 0xc0, 0x0c) // "www" + pointer to offset 12
	msg = append(msg, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4)
	rrs, ok := parseAnswers(msg)
	if !ok || len(rrs) != 1 {
		t.Fatalf("parseAnswers = %+v, %v", rrs, ok)
	}
	if rrs[0].name != "www.example.com" || rrs[0].typ != dnsTypeA || rrs[0].ttl != 60 || rrs[0].rdata[0] != 1 {
		t.Fatalf("rr = %+v", rrs[0])
	}
	if _, _, ok := readName([]byte{0xc0, 0x00}, 0); ok {
		t.Fatal("self-pointing name accepted")
	}
	if _, _, ok := readName([]byte{5, 'a'}, 0); ok {
		t.Fatal("truncated name accepted")
	}
}
