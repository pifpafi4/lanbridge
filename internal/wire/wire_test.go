package wire

import (
	"encoding/hex"
	"net"
	"net/netip"
	"testing"
)

// Golden frames come from the frame builders of lite-kit-MITM's mitm.py, the
// implementation that was verified live on hardware.
var (
	ourMAC  = net.HardwareAddr{0x02, 0, 0, 0, 0, 0x01}
	tgtMAC  = net.HardwareAddr{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}
	gwMAC   = net.HardwareAddr{0xd4, 0xb7, 0x09, 0xf2, 0xcb, 0xe6}
	ourIP   = netip.MustParseAddr("192.168.1.2")
	tgtIP   = netip.MustParseAddr("192.168.1.42")
	gwIP    = netip.MustParseAddr("192.168.1.1")
	router  = netip.MustParseAddr("fe80::1")
	tgtLL   = netip.MustParseAddr("fe80::1234:5678")
	tgtGlb  = netip.MustParseAddr("2001:db8::1")
	zeroMAC = net.HardwareAddr{0, 0, 0, 0, 0, 0}
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestARPGolden(t *testing.T) {
	eth := func(payload string) []byte {
		return mustHex(t, "aabbccddeeff0200000000010806"+payload)
	}
	cases := []struct {
		name string
		got  []byte
		want []byte
	}{
		{"poison", BuildEthernet(tgtMAC, ourMAC, EtherTypeARP, BuildARP(ARPReply, ourMAC, gwIP, tgtMAC, tgtIP)),
			eth("0001080006040002020000000001c0a80101aabbccddeeffc0a8012a")},
		{"restore", BuildEthernet(tgtMAC, ourMAC, EtherTypeARP, BuildARP(ARPReply, gwMAC, gwIP, tgtMAC, tgtIP)),
			eth("0001080006040002d4b709f2cbe6c0a80101aabbccddeeffc0a8012a")},
	}
	for _, c := range cases {
		if string(c.got) != string(c.want) {
			t.Errorf("%s:\n got %x\nwant %x", c.name, c.got, c.want)
		}
	}
	req := BuildEthernet(Broadcast, ourMAC, EtherTypeARP, BuildARP(ARPRequest, ourMAC, ourIP, zeroMAC, tgtIP))
	if want := mustHex(t, "ffffffffffff02000000000108060001080006040001020000000001c0a80102000000000000c0a8012a"); string(req) != string(want) {
		t.Errorf("request:\n got %x\nwant %x", req, want)
	}
}

func TestNeighborAdvertisementGolden(t *testing.T) {
	cases := []struct {
		name string
		got  []byte
		want string
	}{
		{"unsolicited", NeighborAdvertisement(router, tgtLL, router, ourMAC, false, true),
			"6000000000203afffe800000000000000000000000000001fe8000000000000000000000123456788800ef7120000000fe8000000000000000000000000000010201020000000001"},
		{"solicited", NeighborAdvertisement(router, tgtLL, router, ourMAC, true, true),
			"6000000000203afffe800000000000000000000000000001fe8000000000000000000000123456788800af7160000000fe8000000000000000000000000000010201020000000001"},
		{"restore", NeighborAdvertisement(router, tgtLL, router, gwMAC, false, true),
			"6000000000203afffe800000000000000000000000000001fe800000000000000000000012345678880046e220000000fe8000000000000000000000000000010201d4b709f2cbe6"},
		{"solicited without override", NeighborAdvertisement(router, tgtGlb, router, ourMAC, true, false),
			"6000000000203afffe80000000000000000000000000000120010db8000000000000000000000001880008e540000000fe8000000000000000000000000000010201020000000001"},
	}
	for _, c := range cases {
		if got := hex.EncodeToString(c.got); got != c.want {
			t.Errorf("%s:\n got %s\nwant %s", c.name, got, c.want)
		}
	}
}

func TestChecksum(t *testing.T) {
	if got := Checksum([]byte{1, 2, 3}); got != 0xfbfd {
		t.Errorf("odd length: got %#04x, want 0xfbfd", got)
	}
	var b [40]byte
	for i := range b {
		b[i] = byte(i + 1)
	}
	if got := Checksum(b[:]); got != 0x6e5a {
		t.Errorf("1..40: got %#04x, want 0x6e5a", got)
	}
}

func TestParseRoundTrip(t *testing.T) {
	frame := BuildEthernet(tgtMAC, ourMAC, EtherTypeARP, BuildARP(ARPRequest, ourMAC, ourIP, zeroMAC, tgtIP))
	fr, ok := ParseEthernet(frame)
	if !ok || string(fr.Dst) != string(tgtMAC) || string(fr.Src) != string(ourMAC) || fr.EtherType != EtherTypeARP {
		t.Fatalf("ParseEthernet = %+v, %v", fr, ok)
	}
	arp, ok := ParseARP(fr.Payload)
	if !ok || arp.Op != ARPRequest || string(arp.SHA) != string(ourMAC) || arp.SPA != ourIP || arp.TPA != tgtIP || string(arp.THA) != string(zeroMAC) {
		t.Fatalf("ParseARP = %+v, %v", arp, ok)
	}
	if _, ok := ParseARP(fr.Payload[:27]); ok {
		t.Fatal("truncated ARP accepted")
	}
	if _, ok := ParseEthernet(frame[:13]); ok {
		t.Fatal("truncated Ethernet accepted")
	}
}

func TestParseIPv4TrimsPadding(t *testing.T) {
	// 20-byte header + 8 bytes of UDP; two trailing padding bytes must be dropped.
	b := []byte{
		0x45, 0, 0, 28, 0, 0, 0, 0, 64, ProtoUDP, 0, 0,
		192, 168, 1, 42, 1, 1, 1, 1,
		0, 53, 0, 53, 0, 8, 0, 0,
		0, 0,
	}
	ip, ok := ParseIPv4(b)
	if !ok {
		t.Fatal("ParseIPv4 failed")
	}
	if ip.Src != tgtIP || ip.Dst != netip.MustParseAddr("1.1.1.1") || ip.Proto != ProtoUDP || len(ip.Payload) != 8 {
		t.Fatalf("got %+v, payload %d bytes", ip, len(ip.Payload))
	}
	if _, _, ok := Ports(ip.Payload); !ok {
		t.Fatal("Ports failed")
	}
	if _, ok := ParseIPv4(b[:19]); ok {
		t.Fatal("truncated IPv4 accepted")
	}
}

func TestNeighborSolicitationGolden(t *testing.T) {
	// An NS has a 4-byte reserved field before the target address (RFC 4861
	// §4.3); the checksum was computed independently of this package.
	got := hex.EncodeToString(NeighborSolicitation(router, tgtLL, tgtLL, ourMAC))
	want := "6000000000203afffe800000000000000000000000000001fe8000000000000000000000123456788700a8c600000000fe8000000000000000000000123456780101020000000001"
	if got != want {
		t.Errorf("NS:\n got %s\nwant %s", got, want)
	}
}

func TestNeighborSolicitationTarget(t *testing.T) {
	pkt := NeighborSolicitation(tgtLL, router, router, tgtMAC)
	h, ok := ParseIPv6(pkt)
	if !ok {
		t.Fatal("ParseIPv6 failed")
	}
	target, ok := NeighborSolicitationTarget(h)
	if !ok || target != router {
		t.Fatalf("got %v, %v", target, ok)
	}
	if _, ok := NeighborSolicitationTarget(IPv6{NextHeader: ProtoICMPv6, Payload: []byte{ICMPv6NeighborAdvertisement}}); ok {
		t.Fatal("NA reported as NS")
	}
	na := NeighborAdvertisement(router, tgtLL, router, ourMAC, true, true)
	naH, _ := ParseIPv6(na)
	if !IsNeighborAdvertisement(naH) {
		t.Fatal("NA not recognized")
	}
	if IsNeighborAdvertisement(h) {
		t.Fatal("NS reported as NA")
	}
	if !Equal(netip.MustParseAddr("fe80::1%en0"), router) {
		t.Fatal("zone should be ignored")
	}
	if IsMulticast(ourMAC) || !IsMulticast(Broadcast) || !IsMulticast(net.HardwareAddr{0x33, 0x33, 0, 0, 0, 1}) {
		t.Fatal("IsMulticast wrong")
	}
	if !IsBroadcast(Broadcast) || IsBroadcast(ourMAC) {
		t.Fatal("IsBroadcast wrong")
	}
}

func TestSolicitedNode(t *testing.T) {
	ll := netip.MustParseAddr("fe80::1")
	if got := SolicitedNodeMulticast(ll).String(); got != "ff02::1:ff00:1" {
		t.Errorf("multicast = %s", got)
	}
	if got := SolicitedNodeMAC(ll).String(); got != "33:33:ff:00:00:01" {
		t.Errorf("MAC = %s", got)
	}
	// 2001:db8::a:b:c:d ends in ...000c:000d: 24 bits 0c000d → ff02::1:ff0c:d, MAC 33:33:ff:0c:00:0d.
	if a := netip.MustParseAddr("2001:db8::a:b:c:d"); SolicitedNodeMulticast(a).String() != "ff02::1:ff0c:d" || SolicitedNodeMAC(a).String() != "33:33:ff:0c:00:0d" {
		t.Errorf("solicited-node of %s = %s / %s", a, SolicitedNodeMulticast(a), SolicitedNodeMAC(a))
	}
}
