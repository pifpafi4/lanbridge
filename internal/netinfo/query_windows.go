//go:build windows

package netinfo

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"os/exec"
	"strings"
	"time"

	"golang.org/x/sys/windows"
)

// One PowerShell call collects everything as JSON sections. The cmdlets are
// used instead of the textual tools because their output does not depend on
// the system language.
const psScript = `$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
'###adapters'
ConvertTo-Json -Compress -InputObject @(Get-NetAdapter | Select-Object Name,InterfaceGuid,InterfaceDescription,MacAddress,Status,Virtual,ifIndex)
'###ipv4'
ConvertTo-Json -Compress -InputObject @(Get-NetIPAddress -AddressFamily IPv4 | Select-Object InterfaceIndex,IPAddress,PrefixLength,PrefixOrigin,AddressState)
'###routes4'
ConvertTo-Json -Compress -InputObject @(Get-NetRoute -AddressFamily IPv4 | Where-Object { $_.DestinationPrefix -eq '0.0.0.0/0' } | Select-Object InterfaceIndex,NextHop,RouteMetric,InterfaceMetric)
'###routes6'
ConvertTo-Json -Compress -InputObject @(Get-NetRoute -AddressFamily IPv6 | Where-Object { $_.DestinationPrefix -eq '::/0' } | Select-Object InterfaceIndex,NextHop,RouteMetric,InterfaceMetric)
'###addrs6'
ConvertTo-Json -Compress -InputObject @(Get-NetIPAddress -AddressFamily IPv6 | Select-Object InterfaceIndex,IPAddress,AddressState)
'###neigh'
ConvertTo-Json -Compress -InputObject @(Get-NetNeighbor | Select-Object InterfaceIndex,IPAddress,LinkLayerAddress,State)
`

// Enum values of the NetTCPIP cmdlets.
const (
	prefixOriginDhcp   = 3
	addressStateOK     = 4 // Preferred
	neighborStateProbe = 2 // Probe, Delay, Stale, Reachable, Permanent follow; Unreachable and Incomplete do not
)

type winAdapter struct {
	Name                 string
	InterfaceGuid        string
	InterfaceDescription string
	MacAddress           string
	Status               string
	Virtual              bool
	IfIndex              int `json:"ifindex"`
}

type winAddr4 struct {
	InterfaceIndex int
	IPAddress      string
	PrefixLength   int
	PrefixOrigin   int
	AddressState   int
}

type winRoute struct {
	InterfaceIndex  int
	NextHop         string
	RouteMetric     int
	InterfaceMetric int
}

type winAddr6 struct {
	InterfaceIndex int
	IPAddress      string
	AddressState   int
}

type winNeigh struct {
	InterfaceIndex   int
	IPAddress        string
	LinkLayerAddress string
	State            int
}

func query() (*snapshot, error) {
	out, err := runPowerShell(psScript, 60*time.Second)
	if err != nil {
		return nil, err
	}
	return parseSnapshot(out)
}

func runPowerShell(script string, timeout time.Duration) (string, error) {
	exe, err := exec.LookPath("powershell.exe")
	if err != nil {
		if sysdir, e := windows.GetSystemDirectory(); e == nil {
			exe = sysdir + `\WindowsPowerShell\v1.0\powershell.exe`
		}
	}
	cmd := exec.Command(exe, "-NoProfile", "-NonInteractive", "-Command", script)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := timeoutRun(cmd, timeout); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = strings.TrimSpace(stdout.String())
		}
		return "", fmt.Errorf("powershell: %v: %s", err, msg)
	}
	return stdout.String(), nil
}

// splitSections cuts the marker-delimited output of psScript.
func splitSections(out string) map[string]string {
	sections := map[string]string{}
	var cur string
	var buf []string
	flush := func() {
		if cur != "" {
			sections[cur] = strings.Join(buf, "\n")
		}
	}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.HasPrefix(line, "###") {
			flush()
			cur, buf = strings.TrimPrefix(line, "###"), nil
			continue
		}
		if line != "" {
			buf = append(buf, line)
		}
	}
	flush()
	return sections
}

// parseSnapshot turns the script output into a snapshot. Separate from running
// it so that it can be tested against recorded output.
func parseSnapshot(out string) (*snapshot, error) {
	sec := splitSections(out)
	var (
		adapters []winAdapter
		addr4    []winAddr4
		routes4  []winRoute
		routes6  []winRoute
		addrs6   []winAddr6
		neigh    []winNeigh
	)
	for _, d := range []struct {
		name string
		dst  any
	}{
		{"adapters", &adapters}, {"ipv4", &addr4}, {"routes4", &routes4},
		{"routes6", &routes6}, {"addrs6", &addrs6}, {"neigh", &neigh},
	} {
		if err := json.Unmarshal([]byte(sec[d.name]), d.dst); err != nil {
			return nil, fmt.Errorf("section %s: %w", d.name, err)
		}
	}

	snap := &snapshot{neighbors: map[int][]Neighbor{}, router6: map[int]netip.Addr{}}
	byIndex := map[int]*Interface{}
	for _, a := range adapters {
		if a.Status != "Up" {
			continue
		}
		mac := parseMAC(a.MacAddress)
		if mac == nil {
			continue
		}
		ifc := &Interface{
			Name:        a.Name,
			Description: a.InterfaceDescription,
			Device:      `\Device\NPF_{` + strings.Trim(a.InterfaceGuid, "{}") + `}`,
			Index:       a.IfIndex,
			MAC:         mac,
			Virtual:     a.Virtual,
		}
		snap.ifaces = append(snap.ifaces, ifc)
		byIndex[a.IfIndex] = ifc
	}
	for _, a := range addr4 {
		ifc := byIndex[a.InterfaceIndex]
		ip, ok := parseAddr(a.IPAddress)
		if ifc == nil || !ok || a.AddressState != addressStateOK || ifc.IPv4.IsValid() {
			continue
		}
		ifc.IPv4, ifc.Prefix, ifc.DHCP = ip, a.PrefixLength, a.PrefixOrigin == prefixOriginDhcp
	}
	// The best default route of an interface names its gateway.
	best := map[int]int{}
	consider := func(idx, metric int, set func()) {
		if byIndex[idx] == nil {
			return
		}
		if m, seen := best[idx]; !seen || metric < m {
			best[idx] = metric
			set()
		}
	}
	for _, r := range routes4 {
		gw, ok := parseAddr(r.NextHop)
		if !ok || !gw.Is4() || gw.IsUnspecified() {
			continue
		}
		idx, metric := r.InterfaceIndex, r.RouteMetric+r.InterfaceMetric
		consider(idx, metric, func() { byIndex[idx].Gateway, byIndex[idx].Metric = gw, metric })
	}
	best = map[int]int{}
	for _, r := range routes6 {
		gw, ok := parseAddr(r.NextHop)
		if !ok || gw.Is4() || gw.IsUnspecified() {
			continue
		}
		idx, metric := r.InterfaceIndex, r.RouteMetric+r.InterfaceMetric
		consider(idx, metric, func() { snap.router6[idx] = gw })
	}
	for _, a := range addrs6 {
		ip, ok := parseAddr(a.IPAddress)
		if ifc := byIndex[a.InterfaceIndex]; ifc != nil && ok && a.AddressState == addressStateOK && ip.IsGlobalUnicast() && !ip.IsPrivate() {
			ifc.IPv6 = append(ifc.IPv6, ip)
		}
	}
	for _, n := range neigh {
		ip, ok := parseAddr(n.IPAddress)
		mac := parseMAC(n.LinkLayerAddress)
		if byIndex[n.InterfaceIndex] == nil || !ok || mac == nil || n.State < neighborStateProbe {
			continue
		}
		if !isLanNeighbor(ip, mac) {
			continue
		}
		snap.neighbors[n.InterfaceIndex] = append(snap.neighbors[n.InterfaceIndex], Neighbor{IP: ip, MAC: mac})
	}
	for idx := range snap.neighbors {
		sortNeighbors(snap.neighbors[idx])
	}
	return snap, nil
}

// IsAdmin reports whether the process runs elevated.
func IsAdmin() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}
