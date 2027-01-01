package mitm

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pifpafi4/lanbridge/internal/wire"
)

var (
	ourMAC = net.HardwareAddr{0x02, 0, 0, 0, 0, 0x01}
	tgtMAC = net.HardwareAddr{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}
	gwMAC  = net.HardwareAddr{0xd4, 0xb7, 0x09, 0xf2, 0xcb, 0xe6}
	anyMAC = net.HardwareAddr{0x11, 0x22, 0x33, 0x44, 0x55, 0x66}
	ourIP  = netip.MustParseAddr("192.168.1.2")
	tgtIP  = netip.MustParseAddr("192.168.1.42")
	gwIP   = netip.MustParseAddr("192.168.1.1")
	inetIP = netip.MustParseAddr("1.1.1.1")
	router = netip.MustParseAddr("fe80::1")
	tgtLL  = netip.MustParseAddr("fe80::1234:5678")
)

// recBackend records what the engine sends and feeds it queued frames.
type recBackend struct {
	mu    sync.Mutex
	queue [][]byte
	sent  [][]byte
	fail  error
}

func (b *recBackend) Recv(timeout time.Duration) ([]byte, error) {
	if b.fail != nil {
		return nil, b.fail
	}
	deadline := time.Now().Add(timeout)
	for {
		b.mu.Lock()
		if len(b.queue) > 0 {
			f := b.queue[0]
			b.queue = b.queue[1:]
			b.mu.Unlock()
			return f, nil
		}
		b.mu.Unlock()
		if !time.Now().Before(deadline) {
			return nil, nil
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func (b *recBackend) Send(f []byte) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.sent = append(b.sent, append([]byte(nil), f...))
	return nil
}

func (b *recBackend) Close() error { return nil }

func (b *recBackend) push(f []byte) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.queue = append(b.queue, f)
}

// waitSent blocks until the engine has sent at least n frames.
func (b *recBackend) waitSent(t *testing.T, n int) [][]byte {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		b.mu.Lock()
		sent := append([][]byte(nil), b.sent...)
		b.mu.Unlock()
		if len(sent) >= n {
			return sent
		}
		if time.Now().After(deadline) {
			t.Fatalf("engine sent %d frames, want at least %d", len(sent), n)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func (b *recBackend) sentCount() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.sent)
}

// syncLog is a log sink that engine goroutines may write while a test reads it.
type syncLog struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *syncLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *syncLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func newTestEngine(t *testing.T, relay func(net.HardwareAddr, uint16, []byte) bool, v6 bool, targets []*Target, tune func(*Options)) (*Engine, *recBackend, *syncLog) {
	t.Helper()
	b := &recBackend{}
	log := &syncLog{}
	opt := Options{
		Backend: b, OurMAC: ourMAC, OurIP: ourIP, GatewayIP: gwIP, GatewayMAC: gwMAC,
		Interval: time.Hour, // no periodic poison unless a test asks for it
		Log:      func(format string, args ...any) { fmt.Fprintf(log, format+"\n", args...) },
		Relay:    relay,
	}
	if v6 {
		opt.RouterLL, opt.RouterMAC = router, gwMAC
	}
	if tune != nil {
		tune(&opt)
	}
	e, err := New(opt, targets...)
	if err != nil {
		t.Fatal(err)
	}
	return e, b, log
}

func arpFrame(src net.HardwareAddr, op uint16, sha net.HardwareAddr, spa, tpa netip.Addr) []byte {
	return wire.BuildEthernet(wire.Broadcast, src, wire.EtherTypeARP, wire.BuildARP(op, sha, spa, wire.ZeroMAC, tpa))
}

// tcpFrame is an IPv4/TCP packet from src to dst inside an Ethernet frame.
func tcpFrame(srcMAC, dstMAC net.HardwareAddr, src, dst netip.Addr, sport, dport uint16, flags byte) []byte {
	tcp := make([]byte, 20)
	binary.BigEndian.PutUint16(tcp[0:2], sport)
	binary.BigEndian.PutUint16(tcp[2:4], dport)
	binary.BigEndian.PutUint16(tcp[4:6], 1000)
	tcp[12] = 5 << 4
	tcp[13] = flags
	ip := make([]byte, 20)
	ip[0], ip[9] = 0x45, wire.ProtoTCP
	binary.BigEndian.PutUint16(ip[2:4], 40)
	s4, d4 := src.As4(), dst.As4()
	copy(ip[12:16], s4[:])
	copy(ip[16:20], d4[:])
	return wire.BuildEthernet(dstMAC, srcMAC, wire.EtherTypeIPv4, append(ip, tcp...))
}

func icmpUnreachableFrame(srcMAC, dstMAC net.HardwareAddr, src, dst netip.Addr, typ, code byte) []byte {
	icmp := []byte{typ, code, 0, 0, 0, 0, 0, 0}
	ip := make([]byte, 20)
	ip[0], ip[9] = 0x45, wire.ProtoICMP
	binary.BigEndian.PutUint16(ip[2:4], 28)
	s4, d4 := src.As4(), dst.As4()
	copy(ip[12:16], s4[:])
	copy(ip[16:20], d4[:])
	return wire.BuildEthernet(dstMAC, srcMAC, wire.EtherTypeIPv4, append(ip, icmp...))
}

// nsFrame is a Neighbor Solicitation for targetLL, multicast, as a host without a cache entry sends it.
func nsFrame(srcMAC net.HardwareAddr, src netip.Addr, targetLL netip.Addr) []byte {
	msg := make([]byte, 24) // type/code/checksum, reserved (4), target (16)
	msg[0] = wire.ICMPv6NeighborSolicitation
	t := targetLL.As16()
	copy(msg[8:24], t[:])
	pkt := wire.BuildIPv6(src, wire.SolicitedNodeMulticast(targetLL), wire.ProtoICMPv6, 255, msg)
	return wire.BuildEthernet(wire.SolicitedNodeMAC(targetLL), srcMAC, wire.EtherTypeIPv6, pkt)
}

func TestARPRequestGetsPoisonedReply(t *testing.T) {
	e, b, log := newTestEngine(t, nil, false, []*Target{NewTarget(tgtMAC, "phone")}, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- e.Run(ctx) }()

	// The target's address is not known yet, so the opening poison round sends
	// nothing. The target asks where the gateway is, revealing its address.
	time.Sleep(20 * time.Millisecond)
	if b.sentCount() != 0 {
		t.Fatalf("engine sent %d frames before knowing the target's address", b.sentCount())
	}
	b.push(arpFrame(tgtMAC, wire.ARPRequest, tgtMAC, tgtIP, gwIP))
	sent := b.waitSent(t, 1)
	if len(sent) != 1 {
		t.Fatalf("got %d frames, want exactly one poison reply", len(sent))
	}
	fr, _ := wire.ParseEthernet(sent[0])
	arp, ok := wire.ParseARP(fr.Payload)
	if !ok || string(fr.Dst) != string(tgtMAC) || string(fr.Src) != string(ourMAC) || fr.EtherType != wire.EtherTypeARP {
		t.Fatalf("poison frame = %+v", fr)
	}
	if arp.Op != wire.ARPReply || string(arp.SHA) != string(ourMAC) || arp.SPA != gwIP || string(arp.THA) != string(tgtMAC) || arp.TPA != tgtIP {
		t.Fatalf("poison ARP = %+v", arp)
	}
	if !strings.Contains(log.String(), "target phone: IPv4 192.168.1.42") {
		t.Fatalf("address learning not logged: %s", log)
	}
	s := e.Snapshot()[0]
	if s.ARPReplies != 1 || s.Poison != 0 || s.ConfirmedARP != 0 {
		t.Fatalf("stats = %+v", s)
	}

	// Someone else asking for the gateway is none of our business.
	b.push(arpFrame(anyMAC, wire.ARPRequest, anyMAC, netip.MustParseAddr("192.168.1.50"), gwIP))
	b.push(arpFrame(tgtMAC, wire.ARPRequest, tgtMAC, tgtIP, netip.MustParseAddr("192.168.1.99")))
	time.Sleep(20 * time.Millisecond)
	if b.sentCount() != 1 {
		t.Fatalf("engine answered a request it should ignore (%d frames)", b.sentCount())
	}

	// The target answering "the gateway" at our MAC proves that the poison holds.
	b.push(wire.BuildEthernet(ourMAC, tgtMAC, wire.EtherTypeARP, wire.BuildARP(wire.ARPReply, tgtMAC, tgtIP, ourMAC, gwIP)))
	deadline := time.Now().Add(2 * time.Second)
	for e.Snapshot()[0].ConfirmedARP == 0 && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}
	if s := e.Snapshot()[0]; s.ConfirmedARP != 1 || b.sentCount() != 1 {
		t.Fatalf("confirmation not counted: %+v, sent %d", s, b.sentCount())
	}
	if !strings.Contains(log.String(), "resolves the gateway to this machine") {
		t.Fatalf("confirmation not logged: %s", log)
	}

	// A poison round now that the address is known: a reply and a request.
	if err := e.Poison(); err != nil {
		t.Fatal(err)
	}
	sent = b.waitSent(t, 3)
	for i, want := range []uint16{wire.ARPReply, wire.ARPRequest} {
		fr, _ := wire.ParseEthernet(sent[1+i])
		if arp, _ := wire.ParseARP(fr.Payload); string(fr.Dst) != string(tgtMAC) || string(fr.Src) != string(ourMAC) || arp.Op != want || arp.SPA != gwIP || arp.TPA != tgtIP || string(arp.SHA) != string(ourMAC) {
			t.Fatalf("poison frame %d = dst %s src %s arp %+v", i, fr.Dst, fr.Src, arp)
		}
	}
	if s := e.Snapshot()[0]; s.Poison != 1 {
		t.Fatalf("poison round not counted: %+v", s)
	}

	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}

	// Restore: five honest replies, and only those.
	restored := b.waitSent(t, 3+restoreRepeat)
	for _, f := range restored[3:] {
		fr, _ := wire.ParseEthernet(f)
		arp, _ := wire.ParseARP(fr.Payload)
		if string(arp.SHA) != string(gwMAC) || arp.SPA != gwIP || arp.TPA != tgtIP {
			t.Fatalf("restore frame = %+v", arp)
		}
	}
	if n := b.sentCount(); n != 3+restoreRepeat {
		t.Fatalf("sent %d frames after restore, want %d", n, 3+restoreRepeat)
	}
	if !strings.Contains(log.String(), "gateway role returned") {
		t.Fatalf("restore not logged: %s", log)
	}
}

func TestForwardingRules(t *testing.T) {
	e, b, _ := newTestEngine(t, nil, false, []*Target{NewTarget(tgtMAC, "phone", tgtIP)}, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- e.Run(ctx) }()
	b.waitSent(t, 2) // the opening poison pair

	syn := tcpFrame(tgtMAC, ourMAC, tgtIP, inetIP, 50000, 443, 0x02)
	b.push(syn)
	sent := b.waitSent(t, 3)
	fr, _ := wire.ParseEthernet(sent[2])
	if string(fr.Dst) != string(gwMAC) || string(fr.Src) != string(ourMAC) || fr.EtherType != wire.EtherTypeIPv4 || !bytes.Equal(fr.Payload, syn[14:]) {
		t.Fatalf("forwarded frame = dst %s src %s type %#x", fr.Dst, fr.Src, fr.EtherType)
	}

	// Addressed to this machine: the kernel serves it, we must not duplicate it.
	b.push(tcpFrame(tgtMAC, ourMAC, tgtIP, ourIP, 50001, 8080, 0x02))
	// Not from a target.
	b.push(tcpFrame(anyMAC, ourMAC, netip.MustParseAddr("192.168.1.50"), inetIP, 2, 2, 0x02))
	// Multicast from the target: mDNS and friends.
	b.push(wire.BuildEthernet(wire.Broadcast, tgtMAC, wire.EtherTypeIPv4, syn[14:]))
	// The target sending straight to the real gateway: a leak we can only count.
	b.push(tcpFrame(tgtMAC, gwMAC, tgtIP, inetIP, 3, 3, 0x02))
	// Our own frame, as Npcap shows it to us.
	b.push(tcpFrame(ourMAC, tgtMAC, ourIP, tgtIP, 4, 4, 0x02))
	time.Sleep(30 * time.Millisecond)
	if n := b.sentCount(); n != 3 {
		t.Fatalf("engine sent %d frames, want 3", n)
	}
	s := e.Snapshot()[0]
	if s.Forwarded != 1 || s.ForwardedBytes != uint64(len(syn)-14) || s.ToPC != 1 || s.Bypassed != 1 || s.KernelICMP != 0 {
		t.Fatalf("stats = %+v", s)
	}
	if len(s.Top) != 1 || s.Top[0].Addr != "1.1.1.1" || s.Top[0].Proto != wire.ProtoTCP || s.Top[0].Port != 443 || s.Top[0].Count != 1 {
		t.Fatalf("top destinations = %+v", s.Top)
	}
	if s.FirstSeen.IsZero() || s.LastSeen.Before(s.FirstSeen) {
		t.Fatal("first/last seen not recorded")
	}
	cancel()
	<-done
}

func TestRelayConsumesPackets(t *testing.T) {
	type relayCall struct {
		mac  net.HardwareAddr
		typ  uint16
		size int
	}
	calls := make(chan relayCall, 16)
	relay := func(mac net.HardwareAddr, ethertype uint16, payload []byte) bool {
		calls <- relayCall{mac, ethertype, len(payload)}
		return true
	}
	e, b, _ := newTestEngine(t, relay, false, []*Target{NewTarget(tgtMAC, "phone", tgtIP)}, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- e.Run(ctx) }()
	b.waitSent(t, 2) // the opening poison pair

	syn := tcpFrame(tgtMAC, ourMAC, tgtIP, inetIP, 50000, 443, 0x02)
	b.push(syn)
	select {
	case c := <-calls:
		if string(c.mac) != string(tgtMAC) || c.typ != wire.EtherTypeIPv4 || c.size != len(syn)-14 {
			t.Fatalf("relay got %s %#x %d", c.mac, c.typ, c.size)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("relay was not called")
	}
	// The relayed counter is bumped after Relay returns; wait for it.
	deadline := time.Now().Add(2 * time.Second)
	for e.Snapshot()[0].Relayed == 0 && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}
	if s := e.Snapshot()[0]; s.Relayed != 1 || s.RelayedBytes != uint64(len(syn)-14) || s.Forwarded != 0 {
		t.Fatalf("stats = %+v", s)
	}
	if n := b.sentCount(); n != 2 {
		t.Fatalf("engine forwarded despite the relay (%d frames)", n)
	}
	cancel()
	<-done
}

func TestKernelICMPWarning(t *testing.T) {
	e, b, log := newTestEngine(t, nil, false, []*Target{NewTarget(tgtMAC, "phone", tgtIP)}, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- e.Run(ctx) }()
	b.waitSent(t, 2) // the opening poison pair

	for i := 0; i < 2; i++ {
		b.push(icmpUnreachableFrame(ourMAC, tgtMAC, ourIP, tgtIP, 3, 13))
	}
	b.push(icmpUnreachableFrame(ourMAC, anyMAC, ourIP, netip.MustParseAddr("192.168.1.50"), 3, 13)) // not a target
	b.push(icmpUnreachableFrame(ourMAC, tgtMAC, ourIP, tgtIP, 0, 0))                                // echo reply, fine
	time.Sleep(30 * time.Millisecond)
	if s := e.Snapshot()[0]; s.KernelICMP != 2 {
		t.Fatalf("KernelICMP = %d, want 2", s.KernelICMP)
	}
	if strings.Count(log.String(), "warning: this machine itself tells") != 1 {
		t.Fatalf("warning should be logged once: %s", log)
	}
	cancel()
	<-done
}

func TestIPv6SolicitationAndPoison(t *testing.T) {
	e, b, log := newTestEngine(t, nil, true, []*Target{NewTarget(tgtMAC, "phone", tgtIP)}, func(o *Options) {
		o.OurIPv6 = []netip.Addr{netip.MustParseAddr("2001:db8::2")}
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- e.Run(ctx) }()
	b.waitSent(t, 2) // the ARP pair: no link-local address known yet

	// "Where is the router?" — multicast, as a host without a cache entry asks.
	b.push(nsFrame(tgtMAC, tgtLL, router))
	sent := b.waitSent(t, 3)
	fr, _ := wire.ParseEthernet(sent[2])
	ip6, ok := wire.ParseIPv6(fr.Payload)
	if string(fr.Dst) != string(tgtMAC) || fr.EtherType != wire.EtherTypeIPv6 || !ok || ip6.Src != router || ip6.Dst != tgtLL || ip6.HopLimit != 255 {
		t.Fatalf("NA frame: dst %s type %#x ipv6 %+v", fr.Dst, fr.EtherType, ip6)
	}
	na := ip6.Payload
	if len(na) != 32 || na[0] != wire.ICMPv6NeighborAdvertisement || na[1] != 0 || na[24] != 2 || na[25] != 1 || string(na[26:32]) != string(ourMAC) {
		t.Fatalf("NA = %x", na)
	}
	if flags := binary.BigEndian.Uint32(na[4:8]); flags != (1<<30 | 1<<29) {
		t.Fatalf("NA flags = %#x, want solicited+override", flags)
	}
	r16 := router.As16()
	if target16 := na[8:24]; !bytes.Equal(target16, r16[:]) {
		t.Fatalf("NA target = %x", target16)
	}
	// Checksum over the pseudo-header must hold.
	sum := append([]byte(nil), na...)
	binary.BigEndian.PutUint16(sum[2:4], 0)
	if want := wire.Checksum(append(pseudoHeader(router, tgtLL, uint32(len(sum))), sum...)); want != binary.BigEndian.Uint16(na[2:4]) {
		t.Fatalf("NA checksum = %#x, recomputed %#x", binary.BigEndian.Uint16(na[2:4]), want)
	}
	if !strings.Contains(log.String(), "target phone: link-local fe80::1234:5678") {
		t.Fatalf("link-local not learned: %s", log)
	}
	if s := e.Snapshot()[0]; s.NDPReplies != 1 {
		t.Fatalf("stats = %+v", s)
	}

	// From now on a poison round also claims the router, by advertisement and by
	// asking the target where it lives (the router's entry is refreshed as it answers).
	if err := e.Poison(); err != nil {
		t.Fatal(err)
	}
	sent = b.waitSent(t, 7)
	if fr, _ := wire.ParseEthernet(sent[5]); fr.EtherType != wire.EtherTypeIPv6 || fr.Payload[40] != wire.ICMPv6NeighborAdvertisement {
		t.Fatalf("expected an unsolicited NA in the poison round, got type %#x icmp %d", fr.EtherType, fr.Payload[40])
	}
	fr, _ = wire.ParseEthernet(sent[6])
	ip6, ok = wire.ParseIPv6(fr.Payload)
	if fr.EtherType != wire.EtherTypeIPv6 || !ok || ip6.Src != router || ip6.Dst != tgtLL || ip6.HopLimit != 255 || ip6.Payload[0] != wire.ICMPv6NeighborSolicitation {
		t.Fatalf("expected a solicitation from the router, got type %#x ipv6 %+v", fr.EtherType, ip6)
	}
	tgt16 := tgtLL.As16()
	if len(ip6.Payload) != 32 || !bytes.Equal(ip6.Payload[4:8], []byte{0, 0, 0, 0}) || !bytes.Equal(ip6.Payload[8:24], tgt16[:]) {
		t.Fatalf("solicitation target = %x", ip6.Payload[8:24])
	}
	if slla := ip6.Payload[26:32]; ip6.Payload[24] != 1 || ip6.Payload[25] != 1 || !bytes.Equal(slla, ourMAC) {
		t.Fatalf("solicitation SLLA = %x", slla)
	}
	sum = append([]byte(nil), ip6.Payload...)
	binary.BigEndian.PutUint16(sum[2:4], 0)
	if want := wire.Checksum(append(pseudoHeader(router, tgtLL, uint32(len(sum))), sum...)); want != binary.BigEndian.Uint16(ip6.Payload[2:4]) {
		t.Fatalf("solicitation checksum = %#x, recomputed %#x", binary.BigEndian.Uint16(ip6.Payload[2:4]), want)
	}

	// The target advertising itself "to the router" at our MAC proves the NDP poison holds.
	b.push(wire.BuildEthernet(ourMAC, tgtMAC, wire.EtherTypeIPv6, wire.NeighborAdvertisement(tgtLL, router, tgtLL, tgtMAC, true, true)))
	deadline := time.Now().Add(2 * time.Second)
	for e.Snapshot()[0].ConfirmedNDP == 0 && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}
	if s := e.Snapshot()[0]; s.ConfirmedNDP != 1 || b.sentCount() != 7 {
		t.Fatalf("NDP confirmation not counted: %+v, sent %d", s, b.sentCount())
	}

	// Linux answers a unicast solicitation without the target link-layer option.
	noTLLA := make([]byte, 24)
	noTLLA[0] = wire.ICMPv6NeighborAdvertisement
	copy(noTLLA[8:24], tgt16[:])
	b.push(wire.BuildEthernet(ourMAC, tgtMAC, wire.EtherTypeIPv6, wire.BuildIPv6(tgtLL, router, wire.ProtoICMPv6, 255, noTLLA)))
	deadline = time.Now().Add(2 * time.Second)
	for e.Snapshot()[0].ConfirmedNDP < 2 && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}
	if s := e.Snapshot()[0]; s.ConfirmedNDP != 2 {
		t.Fatalf("NA without the TLLA option not counted: %+v", s)
	}

	// A solicitation from the unspecified address (DAD) cannot be answered unicast.
	b.push(nsFrame(tgtMAC, netip.IPv6Unspecified(), router))
	// Our own IPv6 address is the kernel's business.
	b.push(wire.BuildEthernet(ourMAC, tgtMAC, wire.EtherTypeIPv6, wire.BuildIPv6(tgtLL, netip.MustParseAddr("2001:db8::2"), wire.ProtoUDP, 64, make([]byte, 8))))
	time.Sleep(30 * time.Millisecond)
	if n := b.sentCount(); n != 7 {
		t.Fatalf("engine sent %d frames, want 7", n)
	}
	cancel()
	<-done
	// Restore now also returns the router: five honest NAs with the real MAC.
	sent = b.waitSent(t, 7+2*restoreRepeat)
	nas := 0
	for _, f := range sent[7:] {
		if fr, _ := wire.ParseEthernet(f); fr.EtherType == wire.EtherTypeIPv6 {
			nas++
			if ip6, _ := wire.ParseIPv6(fr.Payload); string(ip6.Payload[26:32]) != string(gwMAC) {
				t.Fatalf("restore NA carries %x, want the router's real MAC", ip6.Payload[26:32])
			}
		}
	}
	if nas != restoreRepeat {
		t.Fatalf("%d restore NAs, want %d", nas, restoreRepeat)
	}
}

func TestIPv6DisabledDropsIPv6(t *testing.T) {
	e, b, _ := newTestEngine(t, nil, false, []*Target{NewTarget(tgtMAC, "phone", tgtIP)}, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- e.Run(ctx) }()
	b.waitSent(t, 2) // the ARP pair only
	b.push(nsFrame(tgtMAC, tgtLL, router))
	b.push(wire.BuildEthernet(ourMAC, tgtMAC, wire.EtherTypeIPv6, wire.BuildIPv6(tgtLL, netip.MustParseAddr("2001:db8::1"), wire.ProtoUDP, 64, make([]byte, 8))))
	time.Sleep(30 * time.Millisecond)
	if n := b.sentCount(); n != 2 {
		t.Fatalf("engine sent %d frames without IPv6 armed, want 2", n)
	}
	cancel()
	<-done
}

func TestPeriodicPoison(t *testing.T) {
	b := &recBackend{}
	log := &strings.Builder{}
	e, err := New(Options{Backend: b, OurMAC: ourMAC, OurIP: ourIP, GatewayIP: gwIP, GatewayMAC: gwMAC, Interval: 30 * time.Millisecond,
		Log: func(format string, args ...any) { fmt.Fprintf(log, format+"\n", args...) }}, NewTarget(tgtMAC, "", tgtIP))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- e.Run(ctx) }()
	time.Sleep(150 * time.Millisecond)
	cancel()
	<-done
	if s := e.Snapshot()[0]; s.Poison < 3 {
		t.Fatalf("only %d poison rounds in 150 ms", s.Poison)
	}
}

func TestBackendFailureStopsAndRestores(t *testing.T) {
	e, b, _ := newTestEngine(t, nil, false, []*Target{NewTarget(tgtMAC, "phone", tgtIP)}, nil)
	b.fail = errors.New("adapter gone")
	err := e.Run(context.Background())
	if err == nil || !strings.Contains(err.Error(), "adapter gone") {
		t.Fatalf("Run = %v, want the backend error", err)
	}
	if n := b.sentCount(); n != 2+restoreRepeat {
		t.Fatalf("sent %d frames, want the poison pair + %d restore frames", n, restoreRepeat)
	}
}

func TestNewValidation(t *testing.T) {
	base := Options{Backend: &recBackend{}, OurMAC: ourMAC, OurIP: ourIP, GatewayIP: gwIP, GatewayMAC: gwMAC}
	if _, err := New(base, NewTarget(tgtMAC, "", tgtIP)); err != nil {
		t.Fatalf("valid options rejected: %v", err)
	}
	cases := map[string]struct {
		opts    func(*Options)
		targets []*Target
	}{
		"no backend":         {opts: func(o *Options) { o.Backend = nil }},
		"no own mac":         {opts: func(o *Options) { o.OurMAC = nil }},
		"bad our ip":         {opts: func(o *Options) { o.OurIP = netip.MustParseAddr("fe80::1") }},
		"no gateway ip":      {opts: func(o *Options) { o.GatewayIP = netip.Addr{} }},
		"is gateway":         {opts: func(o *Options) { o.OurIP = gwIP }},
		"no gateway mac":     {opts: func(o *Options) { o.GatewayMAC = nil }},
		"no targets":         {targets: nil},
		"target is us":       {targets: []*Target{NewTarget(ourMAC, "")}},
		"target is gateway":  {targets: []*Target{NewTarget(gwMAC, "")}},
		"target without mac": {targets: []*Target{NewTarget(nil, "")}},
		"target twice":       {targets: []*Target{NewTarget(tgtMAC, "a"), NewTarget(tgtMAC, "b")}},
	}
	for name, c := range cases {
		o := base
		if c.opts != nil {
			c.opts(&o)
		}
		if _, err := New(o, c.targets...); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func pseudoHeader(src, dst netip.Addr, length uint32) []byte {
	var p [40]byte
	s, d := src.As16(), dst.As16()
	copy(p[0:16], s[:])
	copy(p[16:32], d[:])
	binary.BigEndian.PutUint32(p[32:36], length)
	p[39] = wire.ProtoICMPv6
	return p[:]
}
