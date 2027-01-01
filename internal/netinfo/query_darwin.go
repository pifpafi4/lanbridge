//go:build darwin

package netinfo

import (
	"bufio"
	"net"
	"net/netip"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"
)

var (
	// "inet 192.168.1.5 netmask 0xffffff00 broadcast ..." or the point-to-point "inet 10.8.0.6 --> 10.8.0.5 netmask ..."
	reIfconfigInet = regexp.MustCompile(`^\s*inet\s+(\d+\.\d+\.\d+\.\d+)(\s+-->\s+\S+)?\s+netmask\s+(0x[0-9a-fA-F]+|\d+\.\d+\.\d+\.\d+)`)
	// "? (192.168.1.1) at d4:b7:09:f2:cb:e6 on en0 ifscope [ethernet]"
	reArpLine = regexp.MustCompile(`\((\d+\.\d+\.\d+\.\d+)\) at ([0-9A-Fa-f:]+) on (\S+)`)
	// "fe80::1%en0 d4:b7:9:f2:cb:e6 en0 13s R R reachable"
	reNdpLine = regexp.MustCompile(`^([0-9A-Fa-f:]+)%(\S+)\s+([0-9A-Fa-f:]+)\s+(\S+)`)
	// "fe80::1%en0 if=en0, flags=OT, pref=medium, expire=28m58s"
	reNdpRouter = regexp.MustCompile(`^([0-9A-Fa-f:]+)%(\S+)\s+if=(\S+?)[,\s]`)
)

// query reads the network state with the tools every macOS has. The DHCP router
// comes from ipconfig, because with a VPN the default route points into utun.
func query() (*snapshot, error) {
	snap := &snapshot{neighbors: map[int][]Neighbor{}, router6: map[int]netip.Addr{}}
	systemIfs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}

	// The devices networksetup lists are the real hardware ports.
	ports := map[string]bool{}
	if out, err := run(15*time.Second, "networksetup", "-listallhardwareports"); err == nil {
		for _, line := range strings.Split(out, "\n") {
			if dev, ok := strings.CutPrefix(strings.TrimSpace(line), "Device:"); ok && strings.TrimSpace(dev) != "" {
				ports[strings.TrimSpace(dev)] = true
			}
		}
	}

	ifs := map[string]*Interface{}
	var cur *Interface
	out, err := run(15*time.Second, "ifconfig", "-a")
	if err != nil {
		return nil, err
	}
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			continue
		}
		if !strings.HasPrefix(line, "\t") {
			name, _, _ := strings.Cut(strings.TrimRight(line, ":"), ":")
			cur = &Interface{Name: name, Device: name}
			ifs[name] = cur
			continue
		}
		if cur == nil {
			continue
		}
		fields := strings.Fields(line)
		switch fields[0] {
		case "inet":
			if m := reIfconfigInet.FindStringSubmatch(line); m != nil {
				cur.IPv4, _ = parseAddr(m[1])
				cur.Prefix = prefixLen(m[2])
				if m[2] != "" && strings.Contains(m[2], "-->") {
					cur.Virtual = true // point-to-point: a tunnel
				}
			}
		case "ether":
			if len(fields) >= 2 {
				cur.MAC = parseMAC(fields[1])
			}
		}
	}

	for _, si := range systemIfs {
		ifc := ifs[si.Name]
		if ifc == nil {
			continue
		}
		ifc.Index = si.Index
		if len(si.HardwareAddr) == 6 {
			ifc.MAC = si.HardwareAddr
		}
		ifc.Virtual = ifc.Virtual || isVirtualName(si.Name) || !ports[si.Name]
		addrs, _ := si.Addrs()
		for _, a := range addrs {
			ip, ok := parseAddr(a.String())
			if ok && ip.IsGlobalUnicast() && !ip.IsPrivate() {
				ifc.IPv6 = append(ifc.IPv6, ip)
			}
		}
	}

	// Gateways: the route table first, then the DHCP lease where there is one.
	if out, err := run(15*time.Second, "netstat", "-rn", "-f", "inet"); err == nil {
		for _, line := range strings.Split(out, "\n") {
			f := strings.Fields(line)
			if len(f) < 3 || f[0] != "default" {
				continue
			}
			if ifc := ifs[f[len(f)-1]]; ifc != nil {
				if gw, ok := parseAddr(f[1]); ok && gw.Is4() {
					ifc.Gateway = gw
				}
			}
		}
	}
	for name, ifc := range ifs {
		if !ifc.IPv4.IsValid() {
			continue
		}
		if out, err := run(5*time.Second, "ipconfig", "getoption", name, "router"); err == nil {
			if gw, ok := parseAddr(out); ok && gw.Is4() {
				ifc.Gateway, ifc.DHCP = gw, true
			}
		}
	}

	if out, err := run(10*time.Second, "ndp", "-rn"); err == nil {
		for _, line := range strings.Split(out, "\n") {
			m := reNdpRouter.FindStringSubmatch(line)
			if m == nil {
				continue
			}
			if ifc := ifs[m[3]]; ifc != nil {
				if ll, ok := parseAddr(m[1]); ok && !ll.IsUnspecified() {
					snap.router6[ifc.Index] = ll
				}
			}
		}
	}
	if out, err := run(10*time.Second, "arp", "-an"); err == nil {
		for _, line := range strings.Split(out, "\n") {
			m := reArpLine.FindStringSubmatch(line)
			if m == nil {
				continue
			}
			addNeighbor(snap, ifs[m[3]], m[1], m[2])
		}
	}
	if out, err := run(10*time.Second, "ndp", "-an"); err == nil {
		for _, line := range strings.Split(out, "\n") {
			if m := reNdpLine.FindStringSubmatch(line); m != nil && !strings.Contains(line, "(incomplete)") {
				addNeighbor(snap, ifs[m[4]], m[1], m[3])
			}
		}
	}

	for idx := range snap.neighbors {
		sortNeighbors(snap.neighbors[idx])
	}
	for _, ifc := range ifs {
		snap.ifaces = append(snap.ifaces, ifc)
	}
	sort.Slice(snap.ifaces, func(i, j int) bool { return snap.ifaces[i].Index < snap.ifaces[j].Index })
	return snap, nil
}

func addNeighbor(snap *snapshot, ifc *Interface, ipText, macText string) {
	if ifc == nil {
		return
	}
	ip, ok := parseAddr(ipText)
	mac := parseMAC(macText)
	if !ok || !isLanNeighbor(ip, mac) {
		return
	}
	snap.neighbors[ifc.Index] = append(snap.neighbors[ifc.Index], Neighbor{IP: ip, MAC: mac})
}

// IsAdmin reports whether the process runs as root, which /dev/bpf requires.
func IsAdmin() bool {
	return os.Geteuid() == 0
}
