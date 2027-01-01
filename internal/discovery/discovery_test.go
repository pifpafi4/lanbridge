package discovery

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/pifpafi4/lanbridge/internal/netinfo"
	"github.com/pifpafi4/lanbridge/internal/wire"
)

var (
	ourMAC = net.HardwareAddr{0x02, 0, 0, 0, 0, 0x01}
	ourIP  = netip.MustParseAddr("192.168.1.2")
	ifc    = &netinfo.Interface{Name: "test", MAC: ourMAC, IPv4: ourIP, Prefix: 24}
)

// pushBackend is an L2 backend whose received frames are queued by the test.
type pushBackend struct {
	mu    sync.Mutex
	queue [][]byte
}

func (p *pushBackend) Recv(timeout time.Duration) ([]byte, error) {
	deadline := time.Now().Add(timeout)
	for {
		p.mu.Lock()
		if len(p.queue) > 0 {
			f := p.queue[0]
			p.queue = p.queue[1:]
			p.mu.Unlock()
			return f, nil
		}
		p.mu.Unlock()
		if !time.Now().Before(deadline) {
			return nil, nil
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func (p *pushBackend) Send([]byte) error { return nil }
func (p *pushBackend) Close() error      { return nil }

func (p *pushBackend) push(frame []byte) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.queue = append(p.queue, frame)
}

// fakeLAN answers ARP requests for the hosts it knows.
type fakeLAN struct {
	*pushBackend
	mu    sync.Mutex
	hosts map[netip.Addr]net.HardwareAddr // IP → MAC
	sent  int
}

func (f *fakeLAN) Send(frame []byte) error {
	f.mu.Lock()
	f.sent++
	f.mu.Unlock()
	fr, ok := wire.ParseEthernet(frame)
	if !ok || fr.EtherType != wire.EtherTypeARP {
		return nil
	}
	arp, _ := wire.ParseARP(fr.Payload)
	mac, ok := f.hosts[arp.TPA]
	if !ok {
		return nil
	}
	f.push(wire.BuildEthernet(arp.SHA, mac, wire.EtherTypeARP,
		wire.BuildARP(wire.ARPReply, mac, arp.TPA, arp.SHA, arp.SPA)))
	return nil
}

func newFakeLAN(hosts map[netip.Addr]net.HardwareAddr) *fakeLAN {
	return &fakeLAN{pushBackend: &pushBackend{}, hosts: hosts}
}

func stubNeighbors() {
	// The real function asks the OS; tests must not depend on the machine they run on.
	neighbors = func(*netinfo.Interface) ([]netinfo.Neighbor, error) { return nil, nil }
}

func TestSweepAddresses(t *testing.T) {
	stubNeighbors()
	addrs := sweepAddresses(ifc)
	if len(addrs) != 255 {
		t.Fatalf("/24 sweep has %d addresses, want 255", len(addrs))
	}
	// It starts right after our address and wraps around to the one before it.
	if addrs[0].String() != "192.168.1.3" || addrs[len(addrs)-1].String() != "192.168.1.1" {
		t.Fatalf("sweep order = %s .. %s", addrs[0], addrs[len(addrs)-1])
	}
	for _, a := range addrs {
		if a == ourIP {
			t.Fatal("sweep asks ourselves")
		}
	}
	cases := []struct {
		ip    string
		prefs int
		want  int
	}{
		{"10.1.2.3", 16, 1023}, // cut to the /22 around us
		{"10.1.2.3", 22, 1023}, // asked completely
		{"10.1.2.3", 30, 3},
		{"10.1.2.3", 8, 1023},
	}
	for _, c := range cases {
		got := len(sweepAddresses(&netinfo.Interface{IPv4: netip.MustParseAddr(c.ip), Prefix: c.prefs}))
		if got != c.want {
			t.Errorf("/%d sweep has %d addresses, want %d", c.prefs, got, c.want)
		}
	}
}

func TestSweepResolveLookup(t *testing.T) {
	stubNeighbors()
	phone := net.HardwareAddr{0xd0, 0x66, 0x7b, 0x09, 0x29, 0x93}
	tv := net.HardwareAddr{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}
	hosts := map[netip.Addr]net.HardwareAddr{
		netip.MustParseAddr("192.168.1.4"):  phone,
		netip.MustParseAddr("192.168.1.77"): tv,
	}
	lan := newFakeLAN(hosts)
	ctx := context.Background()

	ns, err := Sweep(ctx, lan, ifc, 200*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	if len(ns) != 2 || ns[0].IP.String() != "192.168.1.4" || ns[1].IP.String() != "192.168.1.77" {
		t.Fatalf("sweep found %+v, want the two hosts sorted by IP", ns)
	}
	for _, n := range ns {
		if string(n.MAC) != string(hosts[n.IP]) || n.Source != "sweep" {
			t.Errorf("bad neighbour %+v", n)
		}
	}
	lan.mu.Lock()
	sent := lan.sent
	lan.mu.Unlock()
	if sent != 255 {
		t.Errorf("sweep sent %d requests, want 255", sent)
	}

	mac, err := Resolve(ctx, lan, ifc, netip.MustParseAddr("192.168.1.77"), 500*time.Millisecond)
	if err != nil || string(mac) != string(tv) {
		t.Fatalf("Resolve = %s, %v", mac, err)
	}
	if _, err := Resolve(ctx, lan, ifc, netip.MustParseAddr("192.168.1.250"), 200*time.Millisecond); err == nil {
		t.Fatal("Resolve of a silent host succeeded")
	}

	ip, err := Lookup(ctx, lan, ifc, phone, 200*time.Millisecond)
	if err != nil || ip.String() != "192.168.1.4" {
		t.Fatalf("Lookup = %s, %v", ip, err)
	}
	if _, err := Lookup(ctx, lan, ifc, net.HardwareAddr{1, 2, 3, 4, 5, 6}, 200*time.Millisecond); err == nil {
		t.Fatal("Lookup of an absent MAC succeeded")
	}
}

func TestSweepCancelled(t *testing.T) {
	stubNeighbors()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Sweep(ctx, newFakeLAN(nil), ifc, time.Second); err == nil {
		t.Fatal("cancelled sweep succeeded")
	}
}

func TestLearnIgnoresForeignTraffic(t *testing.T) {
	found := map[netip.Addr]net.HardwareAddr{}
	other := netip.MustParseAddr("192.168.1.99")
	// Someone else's ARP reply, not addressed to us.
	learn(found, wire.BuildEthernet(wire.Broadcast, ourMAC, wire.EtherTypeARP,
		wire.BuildARP(wire.ARPReply, ourMAC, other, ourMAC, netip.MustParseAddr("192.168.1.1"))), ourIP)
	// Not ARP.
	learn(found, wire.BuildEthernet(ourMAC, ourMAC, wire.EtherTypeIPv4, make([]byte, 20)), ourIP)
	// An ARP request to us announces its sender.
	learn(found, wire.BuildEthernet(wire.Broadcast, ourMAC, wire.EtherTypeARP,
		wire.BuildARP(wire.ARPRequest, ourMAC, other, wire.ZeroMAC, ourIP)), ourIP)
	if len(found) != 1 || string(found[other]) != string(ourMAC) {
		t.Fatalf("learned %v", found)
	}
}
