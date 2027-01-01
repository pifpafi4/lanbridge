// Package wire builds and parses the Ethernet, ARP and NDP frames the spoofer
// exchanges. The encodings are byte-for-byte those verified on real hardware by
// lite-kit-MITM; wire_test.go pins them to frames produced by that project's code.
package wire

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/netip"
)

const (
	EtherTypeIPv4 uint16 = 0x0800
	EtherTypeARP  uint16 = 0x0806
	EtherTypeIPv6 uint16 = 0x86DD

	ARPRequest uint16 = 1
	ARPReply   uint16 = 2

	ProtoICMP   uint8 = 1
	ProtoTCP    uint8 = 6
	ProtoUDP    uint8 = 17
	ProtoICMPv6 uint8 = 58

	ICMPv6NeighborSolicitation  uint8 = 135
	ICMPv6NeighborAdvertisement uint8 = 136

	flagSolicited uint32 = 1 << 30
	flagOverride  uint32 = 1 << 29
)

// Broadcast is the Ethernet broadcast address.
var Broadcast = net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}

// ZeroMAC is the all-zero hardware address used in ARP requests.
var ZeroMAC = net.HardwareAddr{0, 0, 0, 0, 0, 0}

// Frame is a parsed Ethernet frame. The slices alias the frame bytes.
type Frame struct {
	Dst, Src  net.HardwareAddr
	EtherType uint16
	Payload   []byte
}

// BuildEthernet returns dst | src | EtherType | payload.
func BuildEthernet(dst, src net.HardwareAddr, ethertype uint16, payload []byte) []byte {
	f := make([]byte, 14+len(payload))
	copy(f[0:6], dst)
	copy(f[6:12], src)
	binary.BigEndian.PutUint16(f[12:14], ethertype)
	copy(f[14:], payload)
	return f
}

func ParseEthernet(frame []byte) (Frame, bool) {
	if len(frame) < 14 {
		return Frame{}, false
	}
	return Frame{
		Dst:       net.HardwareAddr(frame[0:6]),
		Src:       net.HardwareAddr(frame[6:12]),
		EtherType: binary.BigEndian.Uint16(frame[12:14]),
		Payload:   frame[14:],
	}, true
}

// ARP is an Ethernet/IPv4 ARP message.
type ARP struct {
	Op       uint16
	SHA, THA net.HardwareAddr
	SPA, TPA netip.Addr
}

func BuildARP(op uint16, sha net.HardwareAddr, spa netip.Addr, tha net.HardwareAddr, tpa netip.Addr) []byte {
	b := make([]byte, 28)
	binary.BigEndian.PutUint16(b[0:2], 1) // hardware type: Ethernet
	binary.BigEndian.PutUint16(b[2:4], EtherTypeIPv4)
	b[4], b[5] = 6, 4 // hardware and protocol address length
	binary.BigEndian.PutUint16(b[6:8], op)
	copy(b[8:14], sha)
	spa4 := must4(spa, "SPA")
	copy(b[14:18], spa4[:])
	copy(b[18:24], tha)
	tpa4 := must4(tpa, "TPA")
	copy(b[24:28], tpa4[:])
	return b
}

// ParseARP accepts only Ethernet/IPv4 ARP (htype 1, ptype 0x0800, 6 and 4 bytes).
func ParseARP(b []byte) (ARP, bool) {
	if len(b) < 28 || b[0] != 0 || b[1] != 1 || b[2] != 8 || b[3] != 0 || b[4] != 6 || b[5] != 4 {
		return ARP{}, false
	}
	return ARP{
		Op:  binary.BigEndian.Uint16(b[6:8]),
		SHA: net.HardwareAddr(b[8:14]),
		SPA: netip.AddrFrom4([4]byte(b[14:18])),
		THA: net.HardwareAddr(b[18:24]),
		TPA: netip.AddrFrom4([4]byte(b[24:28])),
	}, true
}

// IPv4 is a parsed IPv4 datagram. Payload is the transport segment, without options.
type IPv4 struct {
	Src, Dst netip.Addr
	Proto    uint8
	Payload  []byte
}

func ParseIPv4(b []byte) (IPv4, bool) {
	if len(b) < 20 || b[0]>>4 != 4 {
		return IPv4{}, false
	}
	ihl := int(b[0]&0x0f) * 4
	total := int(binary.BigEndian.Uint16(b[2:4]))
	if ihl < 20 || total < ihl || len(b) < ihl {
		return IPv4{}, false
	}
	if total > len(b) {
		total = len(b)
	}
	return IPv4{
		Src:     netip.AddrFrom4([4]byte(b[12:16])),
		Dst:     netip.AddrFrom4([4]byte(b[16:20])),
		Proto:   b[9],
		Payload: b[ihl:total],
	}, true
}

// Ports returns the source and destination ports of a TCP or UDP segment.
func Ports(segment []byte) (sport, dport uint16, ok bool) {
	if len(segment) < 4 {
		return 0, 0, false
	}
	return binary.BigEndian.Uint16(segment[0:2]), binary.BigEndian.Uint16(segment[2:4]), true
}

// IPv6 is a parsed IPv6 packet. Only the base header is interpreted; Payload
// starts at the first extension or upper-layer header.
type IPv6 struct {
	Src, Dst             netip.Addr
	NextHeader, HopLimit uint8
	Payload              []byte
}

func BuildIPv6(src, dst netip.Addr, nextHeader, hopLimit uint8, payload []byte) []byte {
	b := make([]byte, 40+len(payload))
	binary.BigEndian.PutUint32(b[0:4], 0x60000000) // version 6, no traffic class/flow label
	binary.BigEndian.PutUint16(b[4:6], uint16(len(payload)))
	b[6], b[7] = nextHeader, hopLimit
	s, d := src.As16(), dst.As16()
	copy(b[8:24], s[:])
	copy(b[24:40], d[:])
	copy(b[40:], payload)
	return b
}

func ParseIPv6(b []byte) (IPv6, bool) {
	if len(b) < 40 || b[0]>>4 != 6 {
		return IPv6{}, false
	}
	end := len(b)
	if plen := int(binary.BigEndian.Uint16(b[4:6])); plen > 0 && 40+plen <= len(b) {
		end = 40 + plen
	}
	return IPv6{
		Src:        netip.AddrFrom16([16]byte(b[8:24])),
		Dst:        netip.AddrFrom16([16]byte(b[24:40])),
		NextHeader: b[6],
		HopLimit:   b[7],
		Payload:    b[40:end],
	}, true
}

// NeighborAdvertisement returns an IPv6 packet, hop limit 255 as ND requires,
// stating that target lives at mac. It is sent from src to dst.
func NeighborAdvertisement(src, dst, target netip.Addr, mac net.HardwareAddr, solicited, override bool) []byte {
	msg := make([]byte, 32) // header (4), flags (4), target (16), TLLA option (8)
	msg[0] = ICMPv6NeighborAdvertisement
	var flags uint32
	if solicited {
		flags |= flagSolicited
	}
	if override {
		flags |= flagOverride
	}
	binary.BigEndian.PutUint32(msg[4:8], flags)
	t := must16(target, "target")
	copy(msg[8:24], t[:])
	msg[24], msg[25] = 2, 1 // target link-layer address, one 8-byte unit
	copy(msg[26:32], mac)
	binary.BigEndian.PutUint16(msg[2:4], upperLayerChecksum(src, dst, ProtoICMPv6, msg))
	return BuildIPv6(src, dst, ProtoICMPv6, 255, msg)
}

// NeighborSolicitationTarget returns the address a Neighbor Solicitation asks
// about; ok is false for anything else.
func NeighborSolicitationTarget(h IPv6) (netip.Addr, bool) {
	p := h.Payload
	if h.NextHeader != ProtoICMPv6 || len(p) < 24 || p[0] != ICMPv6NeighborSolicitation {
		return netip.Addr{}, false
	}
	return netip.AddrFrom16([16]byte(p[8:24])), true
}

// IsNeighborAdvertisement reports whether h is an ICMPv6 Neighbor
// Advertisement. The target link-layer address option is optional in an
// advertisement (Linux omits it when answering a unicast solicitation), so it
// is not required here.
func IsNeighborAdvertisement(h IPv6) bool {
	return h.NextHeader == ProtoICMPv6 && len(h.Payload) >= 24 && h.Payload[0] == ICMPv6NeighborAdvertisement
}

// upperLayerChecksum is the ICMPv6/UDP/TCP checksum over the IPv6 pseudo-header
// (RFC 8200 §8.1). A zero result is sent as 0xffff: zero is invalid in IPv6.
func upperLayerChecksum(src, dst netip.Addr, proto uint8, payload []byte) uint16 {
	var pseudo [40]byte
	s, d := src.As16(), dst.As16()
	copy(pseudo[0:16], s[:])
	copy(pseudo[16:32], d[:])
	binary.BigEndian.PutUint32(pseudo[32:36], uint32(len(payload)))
	pseudo[39] = proto
	c := fold(onesComplementSum(pseudo[:]) + onesComplementSum(payload))
	if c == 0 {
		return 0xffff
	}
	return c
}

// Checksum is the Internet checksum (RFC 1071).
func Checksum(b []byte) uint16 {
	return fold(onesComplementSum(b))
}

func fold(sum uint32) uint16 {
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

// onesComplementSum adds 16-bit big-endian words; a trailing odd byte counts as the high byte of a word.
func onesComplementSum(b []byte) uint32 {
	var sum uint32
	for len(b) >= 2 {
		sum += uint32(binary.BigEndian.Uint16(b))
		b = b[2:]
	}
	if len(b) == 1 {
		sum += uint32(b[0]) << 8
	}
	return sum
}

func must4(a netip.Addr, what string) [4]byte {
	if !a.Is4() {
		panic("wire: " + what + " must be an IPv4 address, got " + a.String())
	}
	return a.As4()
}

func must16(a netip.Addr, what string) [16]byte {
	if !a.IsValid() || a.Is4() {
		panic("wire: " + what + " must be an IPv6 address, got " + a.String())
	}
	return a.As16()
}

// Equal reports whether two addresses are the same ignoring IPv6 zone and
// IPv4-mapped forms, so fe80::1%en0 equals fe80::1.
func Equal(a, b netip.Addr) bool {
	return a.WithZone("").Unmap() == b.WithZone("").Unmap()
}

// IsMulticast reports whether the MAC is a broadcast or multicast address.
func IsMulticast(mac net.HardwareAddr) bool {
	return len(mac) == 0 || mac[0]&1 != 0
}

// IsBroadcast reports whether the MAC is the Ethernet broadcast address.
func IsBroadcast(mac net.HardwareAddr) bool {
	return bytes.Equal(mac, Broadcast)
}

// SolicitedNodeMulticast returns the solicited-node multicast address of addr
// (RFC 4291 §2.7.1): ff02::1:ff followed by the last 24 bits of addr.
func SolicitedNodeMulticast(addr netip.Addr) netip.Addr {
	a := must16(addr, "addr")
	var m [16]byte
	m[0], m[1], m[11], m[12] = 0xff, 0x02, 0x01, 0xff
	copy(m[13:16], a[13:16])
	return netip.AddrFrom16(m)
}

// SolicitedNodeMAC returns the Ethernet multicast address a solicited-node
// address maps to: 33:33 followed by the address's last 32 bits.
func SolicitedNodeMAC(addr netip.Addr) net.HardwareAddr {
	m := SolicitedNodeMulticast(addr).As16()
	return net.HardwareAddr{0x33, 0x33, m[12], m[13], m[14], m[15]}
}

// NeighborSolicitation returns an IPv6 packet in which src asks where target
// lives, announcing mac as src's own link-layer address. dst is the address
// the question is sent to. Layout (RFC 4861 §4.3): type, code, checksum,
// reserved (4 bytes), target (16), source link-layer address option (8).
func NeighborSolicitation(src, dst, target netip.Addr, mac net.HardwareAddr) []byte {
	msg := make([]byte, 32) // type/code/checksum (4), reserved (4), target (16), SLLA option (8)
	msg[0] = ICMPv6NeighborSolicitation
	t := must16(target, "target")
	copy(msg[8:24], t[:])
	msg[24], msg[25] = 1, 1 // source link-layer address, one 8-byte unit
	copy(msg[26:32], mac)
	binary.BigEndian.PutUint16(msg[2:4], upperLayerChecksum(src, dst, ProtoICMPv6, msg))
	return BuildIPv6(src, dst, ProtoICMPv6, 255, msg)
}
