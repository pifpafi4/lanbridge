//go:build windows

package netinfo

import (
	"os"
	"strings"
	"testing"

	"net/netip"
)

// Recorded on a Windows 10 machine with v2rayN's sing-tun adapter active: the
// VPN owns the default route, the real LAN is the DHCP-configured Realtek adapter.
func TestParseSnapshotWithVPNTun(t *testing.T) {
	raw, err := os.ReadFile("testdata/powershell_windows.txt")
	if err != nil {
		t.Fatal(err)
	}
	snap, err := parseSnapshot(string(raw))
	if err != nil {
		t.Fatal(err)
	}
	candidates := snap.usable()
	if len(candidates) == 0 {
		t.Fatal("no usable interface")
	}
	lan := candidates[0]
	wantDevice := `\Device\NPF_{84026CDD-D17A-44A6-8659-CD4DF075FF72}`
	if lan.Name != "Ethernet 3" || lan.Device != wantDevice || lan.IPv4.String() != "192.168.1.2" || lan.Prefix != 24 {
		t.Fatalf("LAN = %+v", lan)
	}
	if lan.Gateway.String() != "192.168.1.1" || !lan.DHCP || lan.Virtual || lan.Index != 15 {
		t.Fatalf("LAN gateway/dhcp/virtual/index wrong: %+v", lan)
	}
	if lan.MAC.String() != "2c:f0:5d:74:36:11" {
		t.Fatalf("MAC = %s", lan.MAC)
	}
	if len(lan.IPv6) != 2 {
		t.Fatalf("global IPv6 addresses = %v, want 2", lan.IPv6)
	}
	// The VPN tunnel has the better default route but must not be picked.
	for _, ifc := range candidates[1:] {
		if !ifc.Virtual {
			t.Fatalf("physical interface ranked below the LAN: %+v", ifc)
		}
	}
	if snap.router6[lan.Index].String() != "fe80::1" {
		t.Fatalf("IPv6 router = %v", snap.router6[lan.Index])
	}
	neigh := snap.neighbors[lan.Index]
	if len(neigh) < 2 || neigh[0].IP.String() != "192.168.1.4" || neigh[0].MAC.String() != "d0:66:7b:09:29:93" || !neigh[len(neigh)-1].IP.Is6() {
		t.Fatalf("neighbours = %+v", neigh)
	}
	for _, n := range neigh {
		if n.IP.IsMulticast() || n.IP.String() == "255.255.255.255" || n.MAC[0]&1 != 0 {
			t.Fatalf("multicast/broadcast entry kept: %+v", n)
		}
	}
}

func TestParseSnapshotEmptySections(t *testing.T) {
	snap, err := parseSnapshot("###adapters\n[]\n###ipv4\n[]\n###routes4\n[]\n###routes6\n[]\n###addrs6\n[]\n###neigh\n[]\n")
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.ifaces) != 0 || len(snap.usable()) != 0 {
		t.Fatal("expected an empty snapshot")
	}
	if _, err := parseSnapshot("###adapters\n[{\n"); err == nil {
		t.Fatal("broken JSON accepted")
	}
}

func TestInterfaceMatches(t *testing.T) {
	ifc := &Interface{Name: "Ethernet 3", Description: "Realtek PCIe GbE Family Controller #2", Device: `\Device\NPF_{84026CDD-D17A-44A6-8659-CD4DF075FF72}`}
	for _, name := range []string{"ethernet 3", "Realtek PCIe GbE Family Controller #2", `\Device\NPF_{84026CDD-D17A-44A6-8659-CD4DF075FF72}`, "{84026CDD-D17A-44A6-8659-CD4DF075FF72}", "84026CDD-D17A-44A6-8659-CD4DF075FF72"} {
		if !ifc.matches(name) {
			t.Errorf("matches(%q) = false", name)
		}
	}
	for _, name := range []string{"Ethernet 4", "{84026CDD}", "", "npf_"} {
		if ifc.matches(name) {
			t.Errorf("matches(%q) = true", name)
		}
	}
	if _, ok := parseAddr("fe80::1%15"); !ok {
		t.Fatal("scoped address rejected")
	}
	gw, _ := parseAddr("fe80::1%15")
	if gw.String() != "fe80::1" || gw != netip.MustParseAddr("fe80::1") {
		t.Fatalf("zone not stripped: %s", gw)
	}
}

func TestRanking(t *testing.T) {
	physical := &Interface{Name: "en0", Virtual: false, DHCP: true, Gateway: netip.MustParseAddr("192.168.1.1"), Metric: 100}
	tun := &Interface{Name: "utun3", Virtual: true, DHCP: false, Gateway: netip.MustParseAddr("10.0.0.1"), Metric: 0}
	manual := &Interface{Name: "en1", Virtual: false, DHCP: false, Gateway: netip.MustParseAddr("10.1.1.1"), Metric: 50}
	nogw := &Interface{Name: "en5", Virtual: false, DHCP: true}
	for _, bad := range []struct {
		a, b *Interface
	}{{tun, physical}, {manual, physical}, {nogw, physical}} {
		if !less(bad.b, bad.a) {
			t.Errorf("%s must rank before %s", bad.b.Name, bad.a.Name)
		}
	}
	if !strings.Contains(describe([]*Interface{physical}), "en0 (") {
		t.Fatal("describe output")
	}
}
