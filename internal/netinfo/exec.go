package netinfo

import (
	"bytes"
	"fmt"
	"net/netip"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// run executes a command and returns its stdout; a missing or failing command is
// an error that names the command.
func run(timeout time.Duration, name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := timeoutRun(cmd, timeout); err != nil {
		msg := strings.Join(strings.Fields(stderr.String()), " ")
		if msg == "" {
			return "", fmt.Errorf("%s: %w", name, err)
		}
		return "", fmt.Errorf("%s: %w: %s", name, err, msg)
	}
	return stdout.String(), nil
}

// timeoutRun runs cmd, killing it when it does not finish in time.
func timeoutRun(cmd *exec.Cmd, timeout time.Duration) error {
	if err := cmd.Start(); err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		return err
	case <-time.After(timeout):
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		<-done
		return fmt.Errorf("timed out after %s", timeout)
	}
}

// sortNeighbors puts IPv4 entries before IPv6 ones, keeping the order otherwise.
func sortNeighbors(ns []Neighbor) {
	sorted := make([]Neighbor, 0, len(ns))
	for _, n := range ns {
		if n.IP.Is4() {
			sorted = append(sorted, n)
		}
	}
	for _, n := range ns {
		if !n.IP.Is4() {
			sorted = append(sorted, n)
		}
	}
	copy(ns, sorted)
}

// prefixLen converts a netmask given as "0xffffff00" (ifconfig) or
// "255.255.255.0" into a prefix length; anything else falls back to /24.
func prefixLen(mask string) int {
	var a netip.Addr
	if strings.HasPrefix(mask, "0x") || strings.HasPrefix(mask, "0X") {
		v, err := strconv.ParseUint(mask[2:], 16, 32)
		if err != nil {
			return 24
		}
		a = netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
	} else {
		parsed, ok := parseAddr(mask)
		if !ok || !parsed.Is4() {
			return 24
		}
		a = parsed
	}
	m := a.As4()
	ones := 0
	for _, b := range m {
		for ; b&0x80 != 0; b <<= 1 {
			ones++
		}
	}
	return ones
}

// isVirtualName recognises tunnel, bridge and hypervisor interface names on
// macOS and Linux, where there is no "Virtual" flag to ask for.
func isVirtualName(name string) bool {
	for _, p := range []string{
		"utun", "tun", "tap", "wg", "zt", "tailscale", "ppp", "docker", "veth", "virbr", "br-", "vnet", "vmnet",
		"bridge", "vmenet", "feth", "p2p", "gif", "stf", "awdl", "llw", "lo", "ip6gre", "gretap", "erspan", "gre", "sit", "ipip", "dummy", "ifb", "nlmon", "lxc", "lxdbr", "zt",
	} {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}
