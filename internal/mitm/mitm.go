// Package mitm puts this machine between chosen LAN hosts and their gateway.
//
// Only the targets' view of the gateway is changed: they are told, by ARP for
// IPv4 and by NDP for IPv6, that the gateway lives at our MAC. The gateway
// itself and every other host are left alone, so nothing passes through here
// unless a target sends it. Frames a target sends to our MAC go to Relay, the
// VPN path; without a Relay they are forwarded on L2 to the real gateway,
// which keeps the target's plain connectivity.
package mitm

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"sync"
	"time"

	"github.com/pifpafi4/lanbridge/internal/l2"
	"github.com/pifpafi4/lanbridge/internal/wire"
)

const (
	defaultInterval   = 2 * time.Second // ARP caches are re-verified after ~30 s; 2 s leaves a wide margin
	restoreRepeat     = 5
	restoreGap        = 200 * time.Millisecond
	maxAddrsPerTarget = 8
	maxDestinations   = 512
	topDestinations   = 8
)

// Options configures an Engine.
type Options struct {
	Backend    l2.Backend
	OurMAC     net.HardwareAddr
	OurIP      netip.Addr
	GatewayIP  netip.Addr
	GatewayMAC net.HardwareAddr // the real one: needed to forward and to restore

	// OurIPv6 lists this machine's own IPv6 addresses on the interface. The
	// kernel serves those itself, so they are left to it.
	OurIPv6 []netip.Addr

	// IPv6 spoofing is enabled when both RouterLL and RouterMAC are set.
	RouterLL  netip.Addr
	RouterMAC net.HardwareAddr

	Interval time.Duration // poison refresh period, 2 s when zero
	Log      func(format string, args ...any)

	// Relay receives every IP packet a target sends to our MAC except those
	// addressed to this machine. Returning true means the packet was consumed;
	// otherwise the engine forwards it on L2 to the real gateway.
	Relay func(srcMAC net.HardwareAddr, ethertype uint16, payload []byte) bool
}

// Target is one spoofed host, identified by its MAC. Its addresses are learned
// from its own traffic as it talks.
type Target struct {
	MAC  net.HardwareAddr
	Name string

	ips       []netip.Addr // IPv4 addresses seen from this MAC, primary first
	linkLocal netip.Addr   // learned, needed to unicast NDP to it
	stat      counters
}

// NewTarget makes a target; ips may be empty, in which case they are learned.
func NewTarget(mac net.HardwareAddr, name string, ips ...netip.Addr) *Target {
	t := &Target{MAC: mac, Name: name}
	for _, ip := range ips {
		if ip.IsValid() && ip.Is4() {
			t.ips = append(t.ips, ip)
		}
	}
	return t
}

// Addrs returns the target's IPv4 addresses, primary first.
func (t *Target) Addrs() []netip.Addr {
	return append([]netip.Addr(nil), t.ips...)
}

func (t *Target) String() string {
	if t.Name != "" {
		return t.Name
	}
	return t.MAC.String()
}

type counters struct {
	poison, arpReplies, ndpReplies uint64 // sent to keep the gateway's role
	fwd, fwdBytes                  uint64 // forwarded on L2 to the real gateway
	relay, relayBytes              uint64 // handed to Relay
	toPC                           uint64 // addressed to this machine: the kernel's
	bypass                         uint64 // sent by the target straight to another MAC
	mcast                          uint64 // broadcast/multicast from the target: proof it is alive
	kernelICMP                     uint64 // our own OS told the target a destination is unreachable
	askedARP, askedNDP             uint64 // the target asked where the gateway/router is
	confirmedARP, confirmedNDP     uint64 // the target addressed the gateway/router to us: the poison holds
	firstSeen, lastSeen            time.Time
	dst                            map[dstKey]uint64
}

type dstKey struct {
	addr  string
	proto uint8
	port  uint16
}

// Stats is a point-in-time copy of a target's counters.
type Stats struct {
	Target                         *Target
	Poison, ARPReplies, NDPReplies uint64
	Forwarded, ForwardedBytes      uint64
	Relayed, RelayedBytes          uint64
	ToPC, Bypassed, Multicast      uint64
	KernelICMP, AskedARP, AskedNDP uint64
	ConfirmedARP, ConfirmedNDP     uint64
	FirstSeen, LastSeen            time.Time
	Top                            []Destination
}

// Destination is one of a target's most-used endpoints.
type Destination struct {
	Addr  string
	Proto uint8
	Port  uint16
	Count uint64
}

// Engine runs the spoof for a fixed set of targets on one L2 backend.
type Engine struct {
	opt      Options
	targets  []*Target
	byMAC    map[string]*Target
	interval time.Duration

	mu      sync.Mutex // guards targets' learned addresses, counters, warned and nextLog
	warned  map[string]bool
	nextLog map[string]time.Time
}

// New validates the options and returns an engine for the targets.
func New(opt Options, targets ...*Target) (*Engine, error) {
	switch {
	case opt.Backend == nil:
		return nil, errors.New("mitm: no L2 backend")
	case len(opt.OurMAC) != 6:
		return nil, errors.New("mitm: our MAC is missing")
	case !opt.OurIP.Is4() || !opt.GatewayIP.Is4():
		return nil, errors.New("mitm: our IPv4 address and the gateway's must be set")
	case opt.OurIP == opt.GatewayIP:
		return nil, errors.New("mitm: our address is the gateway's")
	case len(opt.GatewayMAC) != 6:
		return nil, errors.New("mitm: the gateway's real MAC is missing")
	case len(targets) == 0:
		return nil, errors.New("mitm: no targets")
	}
	e := &Engine{
		opt:      opt,
		targets:  targets,
		byMAC:    map[string]*Target{},
		interval: opt.Interval,
		warned:   map[string]bool{},
	}
	if e.interval <= 0 {
		e.interval = defaultInterval
	}
	for _, t := range targets {
		switch {
		case len(t.MAC) != 6:
			return nil, fmt.Errorf("mitm: target %s has no MAC", t)
		case bytes.Equal(t.MAC, opt.OurMAC):
			return nil, errors.New("mitm: a target cannot be this machine")
		case bytes.Equal(t.MAC, opt.GatewayMAC):
			return nil, errors.New("mitm: a target cannot be the gateway: it is never spoofed")
		case e.byMAC[string(t.MAC)] != nil:
			return nil, fmt.Errorf("mitm: target %s listed twice", t)
		}
		e.byMAC[string(t.MAC)] = t
	}
	return e, nil
}

// IPv6 reports whether IPv6 spoofing is armed.
func (e *Engine) IPv6() bool { return e.opt.RouterMAC != nil && e.opt.RouterLL.IsValid() }

// Targets returns the targets with their learned addresses.
func (e *Engine) Targets() []*Target { return e.targets }

// Run poisons, serves the targets' frames and re-poisons every Interval until
// ctx is cancelled or the backend fails, then restores the targets' caches.
// The backend is used exclusively for the duration.
func (e *Engine) Run(ctx context.Context) error {
	errc := make(chan error, 1)
	go func() { errc <- e.recvLoop(ctx) }()
	ticker := time.NewTicker(e.interval)
	defer ticker.Stop()
	if err := e.Poison(); err != nil {
		e.restore()
		return err
	}
	for {
		select {
		case err := <-errc:
			e.restore()
			return err
		case <-ctx.Done():
			e.restore()
			return nil
		case <-ticker.C:
			if err := e.Poison(); err != nil {
				e.restore()
				return err
			}
		}
	}
}

// Poison tells every target, once, that the gateway is at our MAC.
func (e *Engine) Poison() error {
	var errs []error
	for _, t := range e.targets {
		for _, ip := range e.addrs(t) {
			if err := e.send(poisonARP(e.opt, t, ip)); err != nil {
				errs = append(errs, err)
				continue
			}
			// Linux keeps a neighbour entry REACHABLE while traffic confirms it and
			// then ignores stray replies with another MAC. A request "from the
			// gateway" makes the target update the entry while answering.
			if err := e.send(askARP(e.opt, t, ip)); err != nil {
				errs = append(errs, err)
				continue
			}
			e.bump(&t.stat.poison)
		}
		if err := e.advertise(t, netip.Addr{}, false); err != nil {
			errs = append(errs, err)
		}
		if err := e.solicit(t); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// poisonARP tells the target that the gateway is at our MAC.
func poisonARP(opt Options, t *Target, ip netip.Addr) []byte {
	return wire.BuildEthernet(t.MAC, opt.OurMAC, wire.EtherTypeARP,
		wire.BuildARP(wire.ARPReply, opt.OurMAC, opt.GatewayIP, t.MAC, ip))
}

// askARP asks the target, as the gateway, for its own address: the answer comes
// to whatever MAC the target believes the gateway has, so seeing it here proves
// the poison holds.
func askARP(opt Options, t *Target, ip netip.Addr) []byte {
	return wire.BuildEthernet(t.MAC, opt.OurMAC, wire.EtherTypeARP,
		wire.BuildARP(wire.ARPRequest, opt.OurMAC, opt.GatewayIP, t.MAC, ip))
}

// restore hands the gateway's role back: several honest ARP replies, and NDP
// advertisements, per target, spread over a second so that none gets lost.
func (e *Engine) restore() {
	for i := 0; i < restoreRepeat; i++ {
		for _, t := range e.targets {
			for _, ip := range e.addrs(t) {
				_ = e.send(wire.BuildEthernet(t.MAC, e.opt.OurMAC, wire.EtherTypeARP,
					wire.BuildARP(wire.ARPReply, e.opt.GatewayMAC, e.opt.GatewayIP, t.MAC, ip)))
			}
			if ll := e.linkLocal(t); ll.IsValid() && e.opt.RouterMAC != nil {
				na := wire.NeighborAdvertisement(e.opt.RouterLL, ll, e.opt.RouterLL, e.opt.RouterMAC, false, true)
				_ = e.send(wire.BuildEthernet(t.MAC, e.opt.OurMAC, wire.EtherTypeIPv6, na))
			}
		}
		time.Sleep(restoreGap)
	}
	e.logf("gateway role returned to %s for %d target(s)", e.opt.GatewayMAC, len(e.targets))
}

func (e *Engine) recvLoop(ctx context.Context) error {
	for {
		frame, err := e.opt.Backend.Recv(500 * time.Millisecond)
		if err != nil {
			return fmt.Errorf("reading frames: %w", err)
		}
		if ctx.Err() != nil {
			return nil
		}
		if frame == nil {
			continue
		}
		if err := e.handle(frame); err != nil {
			return fmt.Errorf("sending frame: %w", err)
		}
	}
}

func (e *Engine) handle(frame []byte) error {
	fr, ok := wire.ParseEthernet(frame)
	if !ok || len(fr.Src) != 6 || len(fr.Dst) != 6 {
		return nil
	}
	if bytes.Equal(fr.Src, e.opt.OurMAC) {
		return e.handleOwn(fr)
	}
	if fr.EtherType == wire.EtherTypeARP {
		return e.handleARP(fr)
	}
	t := e.byMAC[string(fr.Src)]
	if t == nil {
		return nil // not ours to touch
	}
	if fr.EtherType == wire.EtherTypeIPv6 {
		return e.handleIPv6(t, fr)
	}
	if wire.IsMulticast(fr.Dst) {
		e.bump(&t.stat.mcast) // mDNS, SSDP and the like: not ours, but the target is on the air
		return nil
	}
	if !bytes.Equal(fr.Dst, e.opt.OurMAC) {
		// The target still believes the gateway is elsewhere: the real one.
		e.bump(&t.stat.bypass)
		return nil
	}
	if fr.EtherType == wire.EtherTypeIPv4 {
		if ip, ok := wire.ParseIPv4(fr.Payload); ok {
			e.learnIP(t, ip.Src)
			if ip.Dst == e.opt.OurIP {
				e.bump(&t.stat.toPC) // the kernel serves it
				return nil
			}
		}
	}
	return e.deliver(t, fr.EtherType, fr.Payload, false)
}

// handleARP answers a target asking for the gateway, and learns its address
// from whatever it sends. The real gateway answers such a request too, and
// faster; ours has to be the last word, so it is sent right here.
func (e *Engine) handleARP(fr wire.Frame) error {
	arp, ok := wire.ParseARP(fr.Payload)
	if !ok {
		return nil
	}
	t := e.byMAC[string(fr.Src)]
	if t == nil {
		return nil
	}
	e.learnIP(t, arp.SPA)
	if arp.Op == wire.ARPReply && arp.TPA == e.opt.GatewayIP {
		// The target answers "the gateway" at our MAC: it took the poison.
		e.bump(&t.stat.confirmedARP)
		e.logThrottled("arp-ok:"+t.MAC.String(), 30*time.Second, "target %s resolves the gateway to this machine (its ARP answer arrived here)", t)
		return nil
	}
	if arp.Op != wire.ARPRequest || arp.TPA != e.opt.GatewayIP {
		return nil
	}
	e.bump(&t.stat.askedARP)
	e.logThrottled("arp-ask:"+t.MAC.String(), 30*time.Second, "target %s asked where the gateway is (ARP): answered", t)
	for _, ip := range e.addrs(t) {
		if err := e.send(poisonARP(e.opt, t, ip)); err != nil {
			return err
		}
		e.bump(&t.stat.arpReplies)
	}
	return nil
}

// handleIPv6 answers a target asking where the IPv6 router is, and passes the
// rest on like IPv4. The solicitation usually arrives as multicast, which is
// why it is handled before the multicast filter.
func (e *Engine) handleIPv6(t *Target, fr wire.Frame) error {
	ip6, ok := wire.ParseIPv6(fr.Payload)
	if !ok {
		return nil
	}
	if ip6.Src.IsLinkLocalUnicast() {
		e.setLinkLocal(t, ip6.Src)
	}
	if target, ok := wire.NeighborSolicitationTarget(ip6); ok && e.IPv6() && wire.Equal(target, e.opt.RouterLL) {
		e.bump(&t.stat.askedNDP)
		// A solicitation from the unspecified address (duplicate address
		// detection) cannot be answered unicast.
		if ip6.Src.IsValid() && !ip6.Src.IsUnspecified() {
			if err := e.advertise(t, ip6.Src, true); err != nil {
				return err
			}
			e.bump(&t.stat.ndpReplies)
			e.logThrottled("ndp-ask:"+t.MAC.String(), 30*time.Second, "target %s asked where the IPv6 router is (NDP): answered", t)
		}
		return nil
	}
	if wire.IsNeighborAdvertisement(ip6) && wire.Equal(ip6.Dst, e.opt.RouterLL) && bytes.Equal(fr.Dst, e.opt.OurMAC) {
		// The target advertises itself "to the router" at our MAC: it took the
		// poison. Nothing to pass on: the real router did not ask. Linux answers
		// a unicast solicitation without the target link-layer option, so the
		// option is not required here.
		e.bump(&t.stat.confirmedNDP)
		e.logThrottled("ndp-ok:"+t.MAC.String(), 30*time.Second, "target %s resolves the IPv6 router to this machine (its neighbour advertisement arrived here)", t)
		return nil
	}
	if wire.IsMulticast(fr.Dst) {
		return nil
	}
	if !bytes.Equal(fr.Dst, e.opt.OurMAC) {
		e.bump(&t.stat.bypass)
		return nil
	}
	for _, a := range e.opt.OurIPv6 {
		if wire.Equal(a, ip6.Dst) {
			e.bump(&t.stat.toPC)
			return nil
		}
	}
	return e.deliver(t, wire.EtherTypeIPv6, fr.Payload, true)
}

// advertise sends the target a Neighbor Advertisement: the router lives at our
// MAC. With no destination address it goes to the target's learned link-local
// address, as an unsolicited (though unicast) advertisement.
func (e *Engine) advertise(t *Target, dst netip.Addr, solicited bool) error {
	if !e.IPv6() {
		return nil
	}
	if !dst.IsValid() {
		dst = e.linkLocal(t)
		if !dst.IsValid() {
			return nil // nothing to unicast to yet
		}
	}
	na := wire.NeighborAdvertisement(e.opt.RouterLL, dst, e.opt.RouterLL, e.opt.OurMAC, solicited, true)
	return e.send(wire.BuildEthernet(t.MAC, e.opt.OurMAC, wire.EtherTypeIPv6, na))
}

// solicit asks the target, as the IPv6 router, where its link-local address is:
// the neighbour entry of the router is refreshed while it answers.
func (e *Engine) solicit(t *Target) error {
	if !e.IPv6() {
		return nil
	}
	ll := e.linkLocal(t)
	if !ll.IsValid() {
		return nil
	}
	ns := wire.NeighborSolicitation(e.opt.RouterLL, ll, ll, e.opt.OurMAC)
	return e.send(wire.BuildEthernet(t.MAC, e.opt.OurMAC, wire.EtherTypeIPv6, ns))
}

// deliver hands a target's packet to Relay, or forwards it to the real gateway.
func (e *Engine) deliver(t *Target, ethertype uint16, payload []byte, v6 bool) error {
	e.mu.Lock()
	now := time.Now()
	if t.stat.firstSeen.IsZero() {
		t.stat.firstSeen = now
		e.logf("target %s: traffic is passing through us", t)
	}
	t.stat.lastSeen = now
	e.noteDstLocked(t, ethertype, payload)
	e.mu.Unlock()

	if e.opt.Relay != nil && e.opt.Relay(t.MAC, ethertype, payload) {
		e.bumpBytes(&t.stat.relay, &t.stat.relayBytes, uint64(len(payload)))
		return nil
	}
	gw := e.opt.GatewayMAC
	if v6 {
		// Without a router MAC we never claimed the router's role for IPv6;
		// dropping beats sending the packet somewhere unknown.
		if gw = e.opt.RouterMAC; gw == nil {
			return nil
		}
	}
	if err := e.send(wire.BuildEthernet(gw, e.opt.OurMAC, ethertype, payload)); err != nil {
		return err
	}
	e.bumpBytes(&t.stat.fwd, &t.stat.fwdBytes, uint64(len(payload)))
	return nil
}

// handleOwn looks at our own outgoing frames, which Npcap shows us: the OS
// answering a target with "destination unreachable" would defeat the relay.
func (e *Engine) handleOwn(fr wire.Frame) error {
	if fr.EtherType != wire.EtherTypeIPv4 {
		return nil
	}
	ip, ok := wire.ParseIPv4(fr.Payload)
	if !ok || ip.Proto != wire.ProtoICMP || len(ip.Payload) < 8 || ip.Payload[0] != 3 {
		return nil
	}
	e.mu.Lock()
	var hit *Target
	for _, t := range e.targets {
		for _, a := range t.ips {
			if a == ip.Dst {
				hit = t
			}
		}
	}
	e.mu.Unlock()
	if hit == nil {
		return nil
	}
	e.bump(&hit.stat.kernelICMP)
	if e.warnOnce("kernel-icmp") {
		e.logf("warning: this machine itself tells %s that destinations are unreachable (ICMP type 3 code %d); the OS is reacting to the intercepted frames", ip.Dst, ip.Payload[1])
	}
	return nil
}

func (e *Engine) noteDstLocked(t *Target, ethertype uint16, payload []byte) {
	var k dstKey
	switch ethertype {
	case wire.EtherTypeIPv4:
		ip, ok := wire.ParseIPv4(payload)
		if !ok {
			return
		}
		k = dstKey{addr: ip.Dst.String(), proto: ip.Proto}
		if ip.Proto == wire.ProtoTCP || ip.Proto == wire.ProtoUDP {
			_, k.port, _ = wire.Ports(ip.Payload)
		}
	case wire.EtherTypeIPv6:
		ip, ok := wire.ParseIPv6(payload)
		if !ok || (ip.NextHeader != wire.ProtoTCP && ip.NextHeader != wire.ProtoUDP) {
			return
		}
		k = dstKey{addr: ip.Dst.String(), proto: ip.NextHeader}
		_, k.port, _ = wire.Ports(ip.Payload)
	default:
		return
	}
	if t.stat.dst == nil {
		t.stat.dst = map[dstKey]uint64{}
	}
	if _, seen := t.stat.dst[k]; !seen && len(t.stat.dst) >= maxDestinations {
		return
	}
	t.stat.dst[k]++
}

// learnIP records an IPv4 address the target speaks from.
func (e *Engine) learnIP(t *Target, ip netip.Addr) {
	if !ip.IsValid() || !ip.Is4() || ip.IsUnspecified() {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, known := range t.ips {
		if known == ip {
			return
		}
	}
	if len(t.ips) >= maxAddrsPerTarget {
		return
	}
	t.ips = append(t.ips, ip)
	if len(t.ips) == 1 {
		e.logf("target %s: IPv4 %s", t, ip)
	} else {
		e.logf("target %s: extra IPv4 %s", t, ip)
	}
}

func (e *Engine) setLinkLocal(t *Target, ll netip.Addr) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !t.linkLocal.IsValid() {
		t.linkLocal = ll.WithZone("")
		e.logf("target %s: link-local %s", t, t.linkLocal)
	}
}

func (e *Engine) addrs(t *Target) []netip.Addr {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]netip.Addr(nil), t.ips...)
}

func (e *Engine) linkLocal(t *Target) netip.Addr {
	e.mu.Lock()
	defer e.mu.Unlock()
	return t.linkLocal
}

func (e *Engine) send(frame []byte) error { return e.opt.Backend.Send(frame) }

// bump increments a counter under the lock.
func (e *Engine) bump(c *uint64) {
	e.mu.Lock()
	*c++
	e.mu.Unlock()
}

// bumpBytes increments a counter and adds n to its byte total.
func (e *Engine) bumpBytes(c, total *uint64, n uint64) {
	e.mu.Lock()
	*c++
	*total += n
	e.mu.Unlock()
}

// throttled maps a log key to the next time it may be logged again.
func (e *Engine) logThrottled(key string, every time.Duration, format string, args ...any) {
	e.mu.Lock()
	now := time.Now()
	if next, ok := e.nextLog[key]; ok && now.Before(next) {
		e.mu.Unlock()
		return
	}
	if e.nextLog == nil {
		e.nextLog = map[string]time.Time{}
	}
	e.nextLog[key] = now.Add(every)
	e.mu.Unlock()
	e.logf(format, args...)
}

func (e *Engine) warnOnce(key string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.warned[key] {
		return false
	}
	e.warned[key] = true
	return true
}

func (e *Engine) logf(format string, args ...any) {
	if e.opt.Log != nil {
		e.opt.Log(format, args...)
	}
}

// Snapshot copies the counters of every target.
func (e *Engine) Snapshot() []Stats {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]Stats, 0, len(e.targets))
	for _, t := range e.targets {
		s := Stats{
			Target: t, Poison: t.stat.poison, ARPReplies: t.stat.arpReplies, NDPReplies: t.stat.ndpReplies,
			Forwarded: t.stat.fwd, ForwardedBytes: t.stat.fwdBytes, Relayed: t.stat.relay, RelayedBytes: t.stat.relayBytes,
			ToPC: t.stat.toPC, Bypassed: t.stat.bypass, Multicast: t.stat.mcast,
			KernelICMP: t.stat.kernelICMP, AskedARP: t.stat.askedARP, AskedNDP: t.stat.askedNDP,
			ConfirmedARP: t.stat.confirmedARP, ConfirmedNDP: t.stat.confirmedNDP,
			FirstSeen: t.stat.firstSeen, LastSeen: t.stat.lastSeen,
		}
		for k, n := range t.stat.dst {
			s.Top = append(s.Top, Destination{Addr: k.addr, Proto: k.proto, Port: k.port, Count: n})
		}
		sort.Slice(s.Top, func(i, j int) bool {
			if s.Top[i].Count != s.Top[j].Count {
				return s.Top[i].Count > s.Top[j].Count
			}
			return s.Top[i].Addr < s.Top[j].Addr
		})
		if len(s.Top) > topDestinations {
			s.Top = s.Top[:topDestinations]
		}
		out = append(out, s)
	}
	return out
}
