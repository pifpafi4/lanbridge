package netinfo

import (
	"testing"
)

func TestParseMAC(t *testing.T) {
	valid := map[string]string{
		"2C-F0-5D-74-36-11":   "2c:f0:5d:74:36:11", // Get-NetAdapter
		"d4-b7-09-f2-cb-e6":   "d4:b7:09:f2:cb:e6", // arp -a
		"2c:f0:5d:74:36:11":   "2c:f0:5d:74:36:11",
		"d4:b7:9:f2:cb:e6":    "d4:b7:09:f2:cb:e6", // ndp -an on macOS
		"aabb.ccdd.eeff":      "aa:bb:cc:dd:ee:ff", // Cisco style
		" AA:BB:CC:DD:EE:FF ": "aa:bb:cc:dd:ee:ff",
		"02-00-4C-4F-4F-50":   "02:00:4c:4f:4f:50",
		"00-00-00-00-00-00":   "00:00:00:00:00:00", // parses; callers drop it, see TestIsLanNeighbor
	}
	for in, want := range valid {
		got := parseMAC(in)
		if got == nil || got.String() != want {
			t.Errorf("parseMAC(%q) = %v, want %s", in, got, want)
		}
	}
	for _, in := range []string{"", "255.255.255.255:655", "2c:f0:5d", "2c:f0:5d:74:36:11:99", "incomplete", "02c:f0:5d:74:36:11", "aabb.ccdd.ee", "aabb.ccdd.eeff.00", "aabb.ccdd.eeff.0000"} {
		if got := parseMAC(in); got != nil {
			t.Errorf("parseMAC(%q) = %s, want nil", in, got)
		}
	}
}

func TestPrefixLen(t *testing.T) {
	for in, want := range map[string]int{"0xffffff00": 24, "0xfffffe00": 23, "0xffffffff": 32, "255.255.255.0": 24, "0xfffff000": 20, "0xfff00000": 12, "nonsense": 24} {
		if got := prefixLen(in); got != want {
			t.Errorf("prefixLen(%q) = %d, want %d", in, got, want)
		}
	}
}

func TestIsVirtualName(t *testing.T) {
	for _, n := range []string{"utun4", "tun0", "tap0", "wg0", "tailscale0", "docker0", "veth1234", "virbr0", "br-abc", "bridge0", "vmenet0", "awdl0", "llw0", "lo", "p2p0", "ztqlb3"} {
		if !isVirtualName(n) {
			t.Errorf("%s should be virtual", n)
		}
	}
	for _, n := range []string{"en0", "en5", "eth0", "wlan0", "wlp3s0", "eno1", "enp0s3"} {
		if isVirtualName(n) {
			t.Errorf("%s should be physical", n)
		}
	}
}

func TestIsLanNeighbor(t *testing.T) {
	cases := []struct {
		ip   string
		mac  string
		want bool
	}{
		{"192.168.1.1", "d4-b7-09-f2-cb-e6", true},
		{"fe80::1", "d4-b7-09-f2-cb-e6", true},
		{"224.0.0.251", "01-00-5e-00-00-fb", false},
		{"ff02::1", "33-33-00-00-00-01", false},
		{"255.255.255.255", "ff-ff-ff-ff-ff-ff", false},
		{"192.168.1.5", "00-00-00-00-00-00", false},
		{"192.168.1.5", "", false},
		{"0.0.0.0", "d4-b7-09-f2-cb-e6", false},
	}
	for _, c := range cases {
		ip, _ := parseAddr(c.ip)
		if got := isLanNeighbor(ip, parseMAC(c.mac)); got != c.want {
			t.Errorf("isLanNeighbor(%s, %s) = %v", c.ip, c.mac, got)
		}
	}
}
