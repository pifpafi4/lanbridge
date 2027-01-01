//go:build linux

package netinfo

import (
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sort"
	"time"
)

// Output of iproute2 with -j (JSON), which every current distribution ships.
type ipAddr struct {
	Ifindex  int      `json:"ifindex"`
	Ifname   string   `json:"ifname"`
	AddrInfo []ipInfo `json:"addr_info"`
}

type ipInfo struct {
	Family    string `json:"family"`
	Local     string `json:"local"`
	Prefixlen int    `json:"prefixlen"`
}

type ipRoute struct {
	Dst      string `json:"dst"`
	Gateway  string `json:"gateway"`
	Dev      string `json:"dev"`
	Metric   int    `json:"metric"`
	Protocol string `json:"protocol"`
}

type ipNeigh struct {
	Dst    string `json:"dst"`
	Dev    string `json:"dev"`
	LLAddr string `json:"lladdr"`
}

func query() (*snapshot, error) {
	snap := &snapshot{neighbors: map[int][]Neighbor{}, router6: map[int]netip.Addr{}}
	systemIfs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var addrs []ipAddr
	var routes, routes6 []ipRoute
	var neighs []ipNeigh
	for _, q := range []struct {
		dst  any
		args []string
	}{
		{&addrs, []string{"-j", "-4", "addr", "show"}},
		{&routes, []string{"-j", "-4", "route", "show", "table", "main"}},
		{&routes6, []string{"-j", "-6", "route", "show", "default"}},
		{&neighs, []string{"-j", "neigh", "show"}},
	} {
		out, err := run(15*time.Second, "ip", q.args...)
		if err != nil {
			return nil, fmt.Errorf("%w (iproute2 without JSON output? pass --iface and --gateway)", err)
		}
		if err := json.Unmarshal([]byte(out), q.dst); err != nil {
			return nil, fmt.Errorf("ip %v: %w", q.args, err)
		}
	}

	byName := map[string]*Interface{}
	for _, si := range systemIfs {
		ifc := &Interface{
			Name:    si.Name,
			Device:  si.Name,
			Index:   si.Index,
			MAC:     si.HardwareAddr,
			Virtual: isVirtualName(si.Name) || len(si.HardwareAddr) != 6,
		}
		byName[si.Name] = ifc
		snap.ifaces = append(snap.ifaces, ifc)
		addrsIf, _ := si.Addrs()
		for _, a := range addrsIf {
			if ip, ok := parseAddr(a.String()); ok && ip.IsGlobalUnicast() && !ip.IsPrivate() {
				ifc.IPv6 = append(ifc.IPv6, ip)
			}
		}
	}
	for _, a := range addrs {
		ifc := byName[a.Ifname]
		if ifc == nil {
			continue
		}
		for _, info := range a.AddrInfo {
			if ip, ok := parseAddr(info.Local); info.Family == "inet" && ok && !ifc.IPv4.IsValid() {
				ifc.IPv4, ifc.Prefix = ip, info.Prefixlen
			}
		}
	}
	// A tunnel usually grabs the default route; the DHCP route of the physical
	// interface is the real gateway, whatever the metric says.
	for _, r := range routes {
		ifc := byName[r.Dev]
		gw, ok := parseAddr(r.Gateway)
		if ifc == nil || r.Dst != "default" || !ok || !gw.Is4() {
			continue
		}
		if !ifc.Gateway.IsValid() || (r.Protocol == "dhcp" && !ifc.DHCP) || (r.Protocol != "dhcp" == !ifc.DHCP && r.Metric < ifc.Metric) {
			ifc.Gateway, ifc.Metric = gw, r.Metric
			ifc.DHCP = r.Protocol == "dhcp"
		}
	}
	for _, r := range routes6 {
		ifc := byName[r.Dev]
		gw, ok := parseAddr(r.Gateway)
		if ifc == nil || !ok || gw.Is4() {
			continue
		}
		if _, seen := snap.router6[ifc.Index]; !seen || r.Metric < ifc.Metric {
			snap.router6[ifc.Index] = gw
		}
	}
	for _, n := range neighs {
		ifc := byName[n.Dev]
		if ifc == nil {
			continue
		}
		if ip, ok := parseAddr(n.Dst); ok {
			if mac := parseMAC(n.LLAddr); isLanNeighbor(ip, mac) {
				snap.neighbors[ifc.Index] = append(snap.neighbors[ifc.Index], Neighbor{IP: ip, MAC: mac})
			}
		}
	}
	for idx := range snap.neighbors {
		sortNeighbors(snap.neighbors[idx])
	}
	sort.Slice(snap.ifaces, func(i, j int) bool { return snap.ifaces[i].Index < snap.ifaces[j].Index })
	return snap, nil
}

// IsAdmin reports whether the process has root, which AF_PACKET raw sockets require.
func IsAdmin() bool {
	return os.Geteuid() == 0
}
