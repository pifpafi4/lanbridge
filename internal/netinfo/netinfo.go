// Package netinfo finds the local network behind whatever VPN is running:
// the physical interface, its DHCP gateway, the neighbours and the IPv6 router.
package netinfo

import (
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
)

// Interface is one IPv4 interface of this machine.
type Interface struct {
	Name        string // OS name: "Ethernet 3", "en0", "eth0"
	Description string
	Device      string // what l2.Open expects on this OS
	Index       int
	MAC         net.HardwareAddr
	IPv4        netip.Addr
	Prefix      int
	Gateway     netip.Addr   // zero when the interface has no gateway
	DHCP        bool         // the address came from DHCP
	Virtual     bool         // VPN tunnel, bridge, hypervisor switch, ...
	Metric      int          // default-route metric, lower wins
	IPv6        []netip.Addr // our own global IPv6 addresses on it
}

// Neighbor is one entry of the OS neighbour cache (ARP or NDP).
type Neighbor struct {
	IP  netip.Addr
	MAC net.HardwareAddr
}

type snapshot struct {
	ifaces    []*Interface
	neighbors map[int][]Neighbor // ARP and NDP entries by interface index
	router6   map[int]netip.Addr // IPv6 default gateway by interface index
}

// LAN returns the interface that owns the local network. A VPN's TUN adapter has
// a gateway too and often the default route, so the DHCP-configured physical
// adapter wins; with a VPN that hijacks the default route it is the only place
// the real gateway is still visible. ifname pins the choice by name or device,
// gateway overrides the detected gateway.
func LAN(ifname, gateway string) (*Interface, error) {
	snap, err := query()
	if err != nil {
		return nil, err
	}
	candidates := snap.usable()
	var chosen *Interface
	if ifname != "" {
		for _, ifc := range candidates {
			if ifc.matches(ifname) {
				chosen = ifc
				break
			}
		}
		if chosen == nil {
			return nil, fmt.Errorf("interface %q not found or has no IPv4 address; candidates: %s", ifname, describe(candidates))
		}
	} else {
		if len(candidates) == 0 || !candidates[0].Gateway.IsValid() {
			return nil, fmt.Errorf("no interface with a gateway found (VPN up?); pass --iface and --gateway; candidates: %s", describe(candidates))
		}
		chosen = candidates[0]
	}
	if gateway != "" {
		gw, err := netip.ParseAddr(gateway)
		if err != nil || !gw.Is4() {
			return nil, fmt.Errorf("gateway %q is not an IPv4 address", gateway)
		}
		chosen.Gateway = gw
	}
	return chosen, nil
}

// Neighbors returns the OS neighbour cache of the interface: ARP entries first.
func Neighbors(ifc *Interface) ([]Neighbor, error) {
	snap, err := query()
	if err != nil {
		return nil, err
	}
	return snap.neighbors[ifc.Index], nil
}

// Router6 returns the link-local address and MAC of the IPv6 default router of
// the interface. ok is false when the interface has no IPv6 router; a router
// without a cached MAC is reported as ok with a nil MAC.
func Router6(ifc *Interface) (ll netip.Addr, mac net.HardwareAddr, ok bool, err error) {
	snap, err := query()
	if err != nil {
		return netip.Addr{}, nil, false, err
	}
	ll, ok = snap.router6[ifc.Index]
	if !ok {
		return netip.Addr{}, nil, false, nil
	}
	for _, n := range snap.neighbors[ifc.Index] {
		if wireEqual(n.IP, ll) && len(n.MAC) == 6 {
			return ll, n.MAC, true, nil
		}
	}
	return ll, nil, true, nil
}

// usable keeps interfaces that can carry Ethernet frames and have an IPv4
// address, best first: physical before virtual, DHCP before manual, with a
// gateway before without, then by route metric.
func (s *snapshot) usable() []*Interface {
	var out []*Interface
	for _, ifc := range s.ifaces {
		if !ifc.IPv4.IsValid() || ifc.IPv4.IsLoopback() || len(ifc.MAC) != 6 || isZeroMAC(ifc.MAC) {
			continue
		}
		out = append(out, ifc)
	}
	sort.SliceStable(out, func(i, j int) bool { return less(out[i], out[j]) })
	return out
}

func less(a, b *Interface) bool {
	for _, pair := range [][2]bool{{a.Virtual, b.Virtual}, {!a.DHCP, b.DHCP}, {!a.Gateway.IsValid(), b.Gateway.IsValid()}} {
		if pair[0] != pair[1] {
			return !pair[0]
		}
	}
	return a.Metric < b.Metric
}

// matches recognises the OS name, the description and the l2 device name.
func (ifc *Interface) matches(name string) bool {
	for _, s := range []string{ifc.Name, ifc.Description, ifc.Device} {
		if strings.EqualFold(s, name) {
			return true
		}
	}
	// Windows: a bare adapter GUID, with or without braces, also identifies the device.
	guid := strings.ToLower(name)
	if i := strings.Index(guid, "npf_"); i >= 0 {
		guid = guid[i+len("npf_"):]
	}
	guid = strings.Trim(guid, "{}")
	return len(guid) >= 32 && strings.Contains(strings.ToLower(ifc.Device), guid)
}

func describe(ifaces []*Interface) string {
	parts := make([]string, 0, len(ifaces))
	for _, ifc := range ifaces {
		s := fmt.Sprintf("%s (%s %s/%d", ifc.Name, ifc.MAC, ifc.IPv4, ifc.Prefix)
		if ifc.Gateway.IsValid() {
			s += " gw " + ifc.Gateway.String()
		}
		if ifc.Virtual {
			s += ", virtual"
		}
		if ifc.DHCP {
			s += ", DHCP"
		}
		parts = append(parts, s+")")
	}
	return strings.Join(parts, ", ")
}

func isZeroMAC(mac net.HardwareAddr) bool {
	for _, b := range mac {
		if b != 0 {
			return false
		}
	}
	return true
}

// wireEqual compares addresses the way the wire does: no zone, no IPv4-mapped form.
func wireEqual(a, b netip.Addr) bool {
	return a.WithZone("").Unmap() == b.WithZone("").Unmap()
}

// parseMAC accepts "aa-bb-cc-dd-ee-ff", "aa:bb:cc:dd:ee:ff", "aabb.ccdd.eeff"
// and the single-digit form "d4:b7:9:f2:cb:e6" of macOS ndp; nil when it is not a MAC.
func parseMAC(s string) net.HardwareAddr {
	s = strings.ToLower(strings.TrimSpace(s))
	if strings.Contains(s, ".") && !strings.Contains(s, ":") {
		// "aabb.ccdd.eeff": three groups of four hex digits, two octets each.
		groups := strings.Split(s, ".")
		if len(groups) != 3 {
			return nil
		}
		hex := strings.Join(groups, "")
		octets := make([]string, 0, 6)
		for i := 0; i+2 <= len(hex); i += 2 {
			octets = append(octets, hex[i:i+2])
		}
		s = strings.Join(octets, ":")
	}
	parts := strings.FieldsFunc(s, func(r rune) bool { return r == ':' || r == '-' })
	if len(parts) != 6 {
		return nil
	}
	for i, p := range parts {
		if len(p) > 2 {
			return nil
		}
		if len(p) == 1 {
			parts[i] = "0" + p
		}
	}
	mac, err := net.ParseMAC(strings.Join(parts, ":"))
	if err != nil || len(mac) != 6 {
		return nil
	}
	return mac
}

// parseAddr strips the zone of scoped IPv6 addresses ("fe80::1%en0").
func parseAddr(s string) (netip.Addr, bool) {
	a, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil {
		return netip.Addr{}, false
	}
	return a.WithZone(""), true
}

// isLanNeighbor filters the multicast and broadcast entries that OSes keep in their neighbour caches.
func isLanNeighbor(ip netip.Addr, mac net.HardwareAddr) bool {
	if !ip.IsValid() || ip.IsMulticast() || ip.IsUnspecified() || (ip.Is4() && ip.String() == "255.255.255.255") {
		return false
	}
	return len(mac) == 6 && !isZeroMAC(mac) && mac[0]&1 == 0
}
