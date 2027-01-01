// Package discovery finds the hosts of the local network: the OS neighbour
// cache, plus an ARP sweep that wakes up devices the cache has forgotten.
package discovery

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"time"

	"github.com/pifpafi4/lanbridge/internal/l2"
	"github.com/pifpafi4/lanbridge/internal/netinfo"
	"github.com/pifpafi4/lanbridge/internal/wire"
)

// Neighbor is one host of the LAN.
type Neighbor struct {
	IP     netip.Addr
	MAC    net.HardwareAddr
	Source string // "cache", "sweep" or "cache+sweep"
}

// ErrNotFound is returned when an address cannot be resolved.
var ErrNotFound = errors.New("no host with that address answered on the LAN")

// neighbors reads the OS neighbour cache; a variable so that tests can replace it.
var neighbors = netinfo.Neighbors

// maxSweepBits caps the sweep; larger subnets are reduced to the /22 around our address.
const maxSweepBits = 10

// Table returns the IPv4 hosts in the OS neighbour cache of the interface.
func Table(ifc *netinfo.Interface) ([]Neighbor, error) {
	ns, err := neighbors(ifc)
	if err != nil {
		return nil, err
	}
	var out []Neighbor
	for _, n := range ns {
		if n.IP.Is4() && n.IP != ifc.IPv4 {
			out = append(out, Neighbor{IP: n.IP, MAC: n.MAC, Source: "cache"})
		}
	}
	return out, nil
}

// Sweep sends an ARP request to every address of the interface's subnet and
// collects who answers, merged with the neighbour cache. The backend is used
// exclusively for the duration; callers must not read from it meanwhile.
func Sweep(ctx context.Context, b l2.Backend, ifc *netinfo.Interface, wait time.Duration) ([]Neighbor, error) {
	if wait <= 0 {
		wait = 1500 * time.Millisecond
	}
	found := map[netip.Addr]net.HardwareAddr{}
	for _, ip := range sweepAddresses(ifc) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err := b.Send(request(ifc, ip)); err != nil {
			return nil, err
		}
		// Replies queue in the kernel buffer, so the pace only has to keep the wire calm.
		time.Sleep(2 * time.Millisecond)
	}
	deadline := time.Now().Add(wait)
	for time.Now().Before(deadline) {
		frame, err := b.Recv(100 * time.Millisecond)
		if err != nil {
			return nil, err
		}
		if frame != nil {
			learn(found, frame, ifc.IPv4)
		}
	}
	return merge(ifc, found)
}

// Resolve returns the MAC of ip: from the neighbour cache when it is there,
// otherwise by asking. The request is repeated until the timeout, because
// Wi-Fi devices in power-save mode answer late or not at all. The backend is
// used exclusively for the duration.
func Resolve(ctx context.Context, b l2.Backend, ifc *netinfo.Interface, ip netip.Addr, timeout time.Duration) (net.HardwareAddr, error) {
	if timeout <= 0 {
		timeout = 1500 * time.Millisecond
	}
	if ns, err := neighbors(ifc); err == nil {
		for _, n := range ns {
			if n.IP == ip && len(n.MAC) == 6 {
				return n.MAC, nil
			}
		}
	}
	found := map[netip.Addr]net.HardwareAddr{}
	deadline := time.Now().Add(timeout)
	var asked time.Time
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if time.Since(asked) >= 600*time.Millisecond {
			if err := b.Send(request(ifc, ip)); err != nil {
				return nil, err
			}
			asked = time.Now()
		}
		if !time.Now().Before(deadline) {
			break
		}
		frame, err := b.Recv(100 * time.Millisecond)
		if err != nil {
			return nil, err
		}
		if frame == nil {
			continue
		}
		learn(found, frame, ifc.IPv4)
		if mac, ok := found[ip]; ok {
			return mac, nil
		}
	}
	return nil, fmt.Errorf("%w: %s", ErrNotFound, ip)
}

// Lookup returns the IPv4 address a MAC uses, asking the whole subnet when the
// neighbour cache does not know it.
func Lookup(ctx context.Context, b l2.Backend, ifc *netinfo.Interface, mac net.HardwareAddr, wait time.Duration) (netip.Addr, error) {
	if ns, err := neighbors(ifc); err == nil {
		for _, n := range ns {
			if n.IP.Is4() && macEqual(n.MAC, mac) {
				return n.IP, nil
			}
		}
	}
	ns, err := Sweep(ctx, b, ifc, wait)
	if err != nil {
		return netip.Addr{}, err
	}
	for _, n := range ns {
		if macEqual(n.MAC, mac) {
			return n.IP, nil
		}
	}
	return netip.Addr{}, fmt.Errorf("%w: %s", ErrNotFound, mac)
}

func macEqual(a, b net.HardwareAddr) bool {
	return len(a) == 6 && len(b) == 6 && string(a) == string(b)
}

func request(ifc *netinfo.Interface, ip netip.Addr) []byte {
	return wire.BuildEthernet(wire.Broadcast, ifc.MAC, wire.EtherTypeARP,
		wire.BuildARP(wire.ARPRequest, ifc.MAC, ifc.IPv4, wire.ZeroMAC, ip))
}

// learn records who announces itself in an ARP frame addressed to us.
func learn(found map[netip.Addr]net.HardwareAddr, frame []byte, ourIP netip.Addr) {
	fr, ok := wire.ParseEthernet(frame)
	if !ok || fr.EtherType != wire.EtherTypeARP {
		return
	}
	arp, ok := wire.ParseARP(fr.Payload)
	if !ok || arp.TPA != ourIP || len(arp.SHA) != 6 || !arp.SPA.IsValid() || arp.SPA.IsUnspecified() {
		return
	}
	if arp.Op == wire.ARPReply || arp.Op == wire.ARPRequest {
		found[arp.SPA] = arp.SHA
	}
}

// sweepAddresses lists the addresses to ask: every host address of the subnet,
// ours excluded, starting right after our own address so that close neighbours
// are asked first.
func sweepAddresses(ifc *netinfo.Interface) []netip.Addr {
	b := ifc.IPv4.As4()
	ip := binary.BigEndian.Uint32(b[:])
	ones := ifc.Prefix
	if 32-ones > maxSweepBits {
		ones = 32 - maxSweepBits
	}
	hosts := uint32(1) << (32 - ones)
	mask := hosts - 1
	base, offset := ip&^mask, ip&mask

	var out []netip.Addr
	for i := uint32(1); i < hosts; i++ {
		n := (offset + i) & mask
		var a [4]byte
		binary.BigEndian.PutUint32(a[:], base|n)
		out = append(out, netip.AddrFrom4(a))
	}
	return out
}

func merge(ifc *netinfo.Interface, found map[netip.Addr]net.HardwareAddr) ([]Neighbor, error) {
	cache, err := Table(ifc)
	if err != nil {
		return nil, err
	}
	seen := map[netip.Addr]*Neighbor{}
	for i := range cache {
		n := cache[i]
		seen[n.IP] = &Neighbor{IP: n.IP, MAC: n.MAC, Source: "cache"}
	}
	for ip, mac := range found {
		if n, ok := seen[ip]; ok {
			n.Source = "cache+sweep"
			n.MAC = mac
			continue
		}
		seen[ip] = &Neighbor{IP: ip, MAC: mac, Source: "sweep"}
	}
	out := make([]Neighbor, 0, len(seen))
	for _, n := range seen {
		out = append(out, *n)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].IP.Less(out[j].IP) })
	return out, nil
}
