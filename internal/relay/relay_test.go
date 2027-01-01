package relay

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/pifpafi4/lanbridge/internal/wire"
)

const (
	tcpFIN = 0x01
	tcpSYN = 0x02
	tcpRST = 0x04
	tcpPSH = 0x08
	tcpACK = 0x10
)

var (
	testClientMAC = net.HardwareAddr{0xd0, 0x66, 0x7b, 0x09, 0x29, 0x93}
	testClientIP  = netip.MustParseAddr("192.168.1.5")
	testClientV6  = netip.MustParseAddr("2a00:1370:81ac:2c2d::5")
	testServerV6  = netip.MustParseAddr("2a03:2880:f20a:d7::21ba")
	testAAAAIP    = netip.MustParseAddr("2001:db8::aaaa")
)

func lanOptions(proxyAddr string) Options {
	return Options{
		SOCKS:     proxyAddr,
		OurIP:     netip.MustParseAddr("192.168.1.2"),
		Prefix:    24,
		GatewayIP: netip.MustParseAddr("192.168.1.1"),
	}
}

// ---- test proxy: SOCKS5 CONNECT/UDP ASSOCIATE with canned DNS and echo ----

type testProxy struct {
	ln       net.Listener
	echoTCP  string
	resolver string
	answerIP [4]byte
	answerV6 netip.Addr

	mu        sync.Mutex
	targets   []string
	udpAssocs int
}

func startTestProxy(t *testing.T, echoTCP string, answer [4]byte) *testProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &testProxy{ln: ln, echoTCP: echoTCP, resolver: "1.1.1.1", answerIP: answer, answerV6: testAAAAIP}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go p.serve(c)
		}
	}()
	return p
}

func (p *testProxy) addr() string { return p.ln.Addr().String() }

func (p *testProxy) targetCount(s string) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	n := 0
	for _, x := range p.targets {
		if x == s {
			n++
		}
	}
	return n
}

func (p *testProxy) seenTargets() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.targets...)
}

func (p *testProxy) assocs() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.udpAssocs
}

func (p *testProxy) serve(c net.Conn) {
	defer c.Close()
	var hdr [2]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil || hdr[0] != 5 {
		return
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(c, methods); err != nil {
		return
	}
	if _, err := c.Write([]byte{5, 0}); err != nil {
		return
	}
	var req [4]byte
	if _, err := io.ReadFull(c, req[:]); err != nil || req[0] != 5 {
		return
	}
	host, port, err := readSOCKSAddr(c, req[3])
	if err != nil {
		return
	}
	switch req[1] {
	case 1:
		dst := net.JoinHostPort(host, strconv.Itoa(int(port)))
		p.mu.Lock()
		p.targets = append(p.targets, dst)
		p.mu.Unlock()
		if host == p.resolver && port == 53 {
			if _, err := c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
				return
			}
			p.serveDNS(c)
			return
		}
		up, err := net.Dial("tcp", p.echoTCP)
		if err != nil {
			c.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
			return
		}
		if _, err := c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
			up.Close()
			return
		}
		done := make(chan struct{})
		go func() {
			io.Copy(up, c)
			if tc, ok := up.(*net.TCPConn); ok {
				tc.CloseWrite()
			}
			close(done)
		}()
		io.Copy(c, up)
		c.Close()
		up.Close()
		<-done
	case 3:
		p.mu.Lock()
		p.udpAssocs++
		p.mu.Unlock()
		p.associate(c)
	}
}

func (p *testProxy) associate(c net.Conn) {
	relay, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		c.Write([]byte{5, 1, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	defer relay.Close()
	ua := relay.LocalAddr().(*net.UDPAddr)
	c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, byte(ua.Port >> 8), byte(ua.Port)})
	go func() {
		io.Copy(io.Discard, c) // the association lives as long as the control connection
		relay.Close()
	}()
	buf := make([]byte, 65535)
	for {
		n, client, err := relay.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if n < 4 || buf[2] != 0 {
			continue
		}
		r := bytes.NewReader(buf[4:n])
		host, port, err := readSOCKSAddr(r, buf[3])
		if err != nil {
			continue
		}
		payload := make([]byte, r.Len())
		io.ReadFull(r, payload)
		var out []byte
		out = append(out, 0, 0, 0)
		out = appendSOCKSAddr(out, host, port)
		out = append(out, payload...)
		if _, err := relay.WriteToUDP(out, client); err != nil {
			return
		}
	}
}

func (p *testProxy) serveDNS(c net.Conn) {
	for {
		var l [2]byte
		if _, err := io.ReadFull(c, l[:]); err != nil {
			return
		}
		q := make([]byte, binary.BigEndian.Uint16(l[:]))
		if _, err := io.ReadFull(c, q); err != nil {
			return
		}
		resp := p.dnsReply(q)
		if resp == nil {
			return
		}
		out := binary.BigEndian.AppendUint16(nil, uint16(len(resp)))
		if _, err := c.Write(append(out, resp...)); err != nil {
			return
		}
	}
}

func (p *testProxy) dnsReply(q []byte) []byte {
	name, qtype, _, qend, ok := parseQuestion(q)
	if !ok {
		return nil
	}
	if name == "example.com" {
		switch qtype {
		case dnsTypeA:
			return dnsReplyWithA(q, qend, p.answerIP, 120)
		case dnsTypeAAAA:
			return dnsReplyWithAAAA(q, qend, p.answerV6, 120)
		}
	}
	return dnsNodataReply(q, qend, 0)
}

func readSOCKSAddr(r io.Reader, atyp byte) (string, uint16, error) {
	var host string
	switch atyp {
	case 1:
		var b [4]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return "", 0, err
		}
		host = netip.AddrFrom4(b).String()
	case 3:
		var l [1]byte
		if _, err := io.ReadFull(r, l[:]); err != nil {
			return "", 0, err
		}
		d := make([]byte, l[0])
		if _, err := io.ReadFull(r, d); err != nil {
			return "", 0, err
		}
		host = string(d)
	case 4:
		var b [16]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return "", 0, err
		}
		host = netip.AddrFrom16(b).String()
	default:
		return "", 0, fmt.Errorf("unknown address type %d", atyp)
	}
	var p [2]byte
	if _, err := io.ReadFull(r, p[:]); err != nil {
		return "", 0, err
	}
	return host, binary.BigEndian.Uint16(p[:]), nil
}

func appendSOCKSAddr(b []byte, host string, port uint16) []byte {
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.Is4() {
			a := ip.As4()
			b = append(b, 1)
			b = append(b, a[:]...)
		} else {
			a := ip.As16()
			b = append(b, 4)
			b = append(b, a[:]...)
		}
	} else {
		b = append(b, 3, byte(len(host)))
		b = append(b, host...)
	}
	return binary.BigEndian.AppendUint16(b, port)
}

// ---- echo servers ----

func startEchoTCP(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				io.Copy(c, c)
			}()
		}
	}()
	return ln.Addr().String()
}

func startEchoUDP(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := pc.ReadFromUDP(buf)
			if err != nil {
				return
			}
			pc.WriteToUDP(buf[:n], from)
		}
	}()
	return pc.LocalAddr().String()
}

// ---- harness: feeds packets into the relay and collects what it sends ----

type sentFrame struct {
	mac  net.HardwareAddr
	data []byte
}

type logSink struct {
	mu    sync.Mutex
	lines []string
}

func (l *logSink) logf(format string, args ...any) {
	l.mu.Lock()
	l.lines = append(l.lines, fmt.Sprintf(format, args...))
	l.mu.Unlock()
}

type harness struct {
	t    *testing.T
	r    *Relay
	ch   chan sentFrame
	logs *logSink
}

func newHarness(t *testing.T, opt Options) *harness {
	t.Helper()
	h := &harness{t: t, ch: make(chan sentFrame, 1024), logs: &logSink{}}
	if opt.Log == nil {
		opt.Log = h.logs.logf
	}
	opt.Send = func(mac net.HardwareAddr, ethertype uint16, payload []byte) error {
		if ethertype != wire.EtherTypeIPv4 && ethertype != wire.EtherTypeIPv6 {
			return fmt.Errorf("unexpected ethertype %#x", ethertype)
		}
		f := sentFrame{mac: append(net.HardwareAddr(nil), mac...), data: append([]byte(nil), payload...)}
		if !bytes.Equal(mac, testClientMAC) {
			t.Errorf("relay sent a frame to %s, want the client %s", mac, testClientMAC)
		}
		h.ch <- f
		return nil
	}
	r, err := New(opt)
	if err != nil {
		t.Fatal(err)
	}
	h.r = r
	t.Cleanup(r.Close)
	return h
}

func (h *harness) inject(ethertype uint16, pkt []byte) bool {
	return h.r.Handle(testClientMAC, ethertype, pkt)
}

// injectIP feeds one raw IPv4/IPv6 packet through the relay's hook.
func (h *harness) injectIP(pkt []byte) bool {
	return h.inject(etherTypeOf(pkt), pkt)
}

func (h *harness) nextFrame(timeout time.Duration) (sentFrame, bool) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case f := <-h.ch:
		return f, true
	case <-timer.C:
		return sentFrame{}, false
	}
}

func (h *harness) waitTCP(timeout time.Duration, match func(tcpPacket) bool) tcpPacket {
	h.t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		rem := time.Until(deadline)
		if rem <= 0 {
			h.t.Fatalf("no matching TCP packet within %s; relay logs: %v", timeout, h.logs.lines)
		}
		f, ok := h.nextFrame(rem)
		if !ok {
			h.t.Fatalf("no matching TCP packet within %s; relay logs: %v", timeout, h.logs.lines)
		}
		if p, ok := parseTCPPacket(f.data); ok && match(p) {
			return p
		}
	}
}

func (h *harness) waitUDP(timeout time.Duration, match func(udpPacket) bool) udpPacket {
	h.t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		rem := time.Until(deadline)
		if rem <= 0 {
			h.t.Fatalf("no matching UDP packet within %s; relay logs: %v", timeout, h.logs.lines)
		}
		f, ok := h.nextFrame(rem)
		if !ok {
			h.t.Fatalf("no matching UDP packet within %s; relay logs: %v", timeout, h.logs.lines)
		}
		if p, ok := parseUDPPacket(f.data); ok && match(p) {
			return p
		}
	}
}

// ---- packet builders and parsers ----

func ipv4Packet(src, dst netip.Addr, proto byte, payload []byte) []byte {
	ip := make([]byte, 20+len(payload))
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(len(ip)))
	binary.BigEndian.PutUint16(ip[4:6], 1)
	ip[8] = 64
	ip[9] = proto
	copy(ip[12:16], src.AsSlice())
	copy(ip[16:20], dst.AsSlice())
	binary.BigEndian.PutUint16(ip[10:12], wire.Checksum(ip))
	copy(ip[20:], payload)
	return ip
}

func ipv6Packet(src, dst netip.Addr, next uint8, payload []byte) []byte {
	b := make([]byte, 40+len(payload))
	binary.BigEndian.PutUint32(b[0:4], 0x60000000)
	binary.BigEndian.PutUint16(b[4:6], uint16(len(payload)))
	b[6], b[7] = next, 64
	s, d := src.As16(), dst.As16()
	copy(b[8:24], s[:])
	copy(b[24:40], d[:])
	copy(b[40:], payload)
	return b
}

// ipPacket builds an IPv4 or IPv6 packet depending on src.
func ipPacket(src, dst netip.Addr, proto byte, payload []byte) []byte {
	if src.Is4() {
		return ipv4Packet(src, dst, proto, payload)
	}
	return ipv6Packet(src, dst, proto, payload)
}

// pseudoHeader is the transport checksum pseudo-header (IPv4 §12 bytes, IPv6
// §40 bytes).
func pseudoHeader(src, dst netip.Addr, proto byte, l int) []byte {
	if src.Is4() {
		ph := make([]byte, 12)
		copy(ph[0:4], src.AsSlice())
		copy(ph[4:8], dst.AsSlice())
		ph[9] = proto
		binary.BigEndian.PutUint16(ph[10:12], uint16(l))
		return ph
	}
	ph := make([]byte, 40)
	s, d := src.As16(), dst.As16()
	copy(ph[0:16], s[:])
	copy(ph[16:32], d[:])
	binary.BigEndian.PutUint32(ph[32:36], uint32(l))
	ph[39] = proto
	return ph
}

func buildTCPPacket(src, dst netip.Addr, sport, dport uint16, seq, ack uint32, flags byte, payload []byte) []byte {
	tcp := make([]byte, 20+len(payload))
	binary.BigEndian.PutUint16(tcp[0:2], sport)
	binary.BigEndian.PutUint16(tcp[2:4], dport)
	binary.BigEndian.PutUint32(tcp[4:8], seq)
	binary.BigEndian.PutUint32(tcp[8:12], ack)
	tcp[12] = 5 << 4
	tcp[13] = flags
	binary.BigEndian.PutUint16(tcp[14:16], 65535)
	copy(tcp[20:], payload)
	sum := wire.Checksum(append(pseudoHeader(src, dst, 6, len(tcp)), tcp...))
	binary.BigEndian.PutUint16(tcp[16:18], sum)
	return ipPacket(src, dst, 6, tcp)
}

func buildUDPPacket(src, dst netip.Addr, sport, dport uint16, payload []byte) []byte {
	udp := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint16(udp[0:2], sport)
	binary.BigEndian.PutUint16(udp[2:4], dport)
	binary.BigEndian.PutUint16(udp[4:6], uint16(len(udp)))
	copy(udp[8:], payload)
	sum := wire.Checksum(append(pseudoHeader(src, dst, 17, len(udp)), udp...))
	if sum == 0 {
		sum = 0xffff
	}
	binary.BigEndian.PutUint16(udp[6:8], sum)
	return ipPacket(src, dst, 17, udp)
}

func parseIPPacket(raw []byte) (src, dst netip.Addr, proto byte, payload []byte, ok bool) {
	if len(raw) == 0 {
		return netip.Addr{}, netip.Addr{}, 0, nil, false
	}
	switch raw[0] >> 4 {
	case 4:
		ip, ok := wire.ParseIPv4(raw)
		if !ok {
			return netip.Addr{}, netip.Addr{}, 0, nil, false
		}
		return ip.Src, ip.Dst, ip.Proto, ip.Payload, true
	case 6:
		ip6, ok := wire.ParseIPv6(raw)
		if !ok {
			return netip.Addr{}, netip.Addr{}, 0, nil, false
		}
		return ip6.Src, ip6.Dst, ip6.NextHeader, ip6.Payload, true
	}
	return netip.Addr{}, netip.Addr{}, 0, nil, false
}

type tcpPacket struct {
	src, dst         netip.Addr
	srcPort, dstPort uint16
	seq, ack         uint32
	flags            byte
	payload          []byte
}

func parseTCPPacket(raw []byte) (tcpPacket, bool) {
	src, dst, proto, t, ok := parseIPPacket(raw)
	if !ok || proto != wire.ProtoTCP || len(t) < 20 {
		return tcpPacket{}, false
	}
	off := int(t[12]>>4) * 4
	if off < 20 || off > len(t) {
		return tcpPacket{}, false
	}
	return tcpPacket{
		src: src, dst: dst,
		srcPort: binary.BigEndian.Uint16(t[0:2]), dstPort: binary.BigEndian.Uint16(t[2:4]),
		seq: binary.BigEndian.Uint32(t[4:8]), ack: binary.BigEndian.Uint32(t[8:12]),
		flags: t[13], payload: append([]byte(nil), t[off:]...),
	}, true
}

type udpPacket struct {
	src, dst     netip.Addr
	sport, dport uint16
	payload      []byte
}

func parseUDPPacket(raw []byte) (udpPacket, bool) {
	src, dst, proto, t, ok := parseIPPacket(raw)
	if !ok || proto != wire.ProtoUDP || len(t) < 8 {
		return udpPacket{}, false
	}
	return udpPacket{
		src: src, dst: dst,
		sport: binary.BigEndian.Uint16(t[0:2]), dport: binary.BigEndian.Uint16(t[2:4]),
		payload: append([]byte(nil), t[8:]...),
	}, true
}

func etherTypeOf(pkt []byte) uint16 {
	if len(pkt) > 0 && pkt[0]>>4 == 6 {
		return wire.EtherTypeIPv6
	}
	return wire.EtherTypeIPv4
}

// ---- a TCP client talking to the relay like a target would ----

type tcpSession struct {
	h    *harness
	from netip.AddrPort
	to   netip.AddrPort
	seq  uint32
	ack  uint32
}

func (h *harness) dialTCP(from, to netip.AddrPort) *tcpSession {
	h.t.Helper()
	s := &tcpSession{h: h, from: from, to: to, seq: 1000}
	h.sendTCP(s, tcpSYN, nil)
	p := h.waitTCP(5*time.Second, func(p tcpPacket) bool {
		return p.src == to.Addr() && p.dst == from.Addr() && p.srcPort == to.Port() && p.dstPort == from.Port() &&
			p.flags&tcpSYN != 0 && p.flags&tcpACK != 0
	})
	s.seq++
	s.ack = p.seq + 1
	h.sendTCP(s, tcpACK, nil)
	return s
}

func (h *harness) sendTCP(s *tcpSession, flags byte, payload []byte) {
	pkt := buildTCPPacket(s.from.Addr(), s.to.Addr(), s.from.Port(), s.to.Port(), s.seq, s.ack, flags, payload)
	h.injectIP(pkt)
}

func (s *tcpSession) send(payload []byte) {
	s.h.sendTCP(s, tcpPSH|tcpACK, payload)
	s.seq += uint32(len(payload))
}

func (s *tcpSession) recv(timeout time.Duration) []byte {
	s.h.t.Helper()
	p := s.h.waitTCP(timeout, func(p tcpPacket) bool {
		return p.src == s.to.Addr() && p.dst == s.from.Addr() && p.srcPort == s.to.Port() && p.dstPort == s.from.Port() && len(p.payload) > 0
	})
	s.ack = p.seq + uint32(len(p.payload))
	s.h.sendTCP(s, tcpACK, nil)
	return p.payload
}

func waitFor(t *testing.T, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// ---- tests ----

func TestRelayTCPThroughProxy(t *testing.T) {
	echo := startEchoTCP(t)
	proxy := startTestProxy(t, echo, [4]byte{93, 184, 216, 34})
	h := newHarness(t, lanOptions(proxy.addr()))

	client := netip.AddrPortFrom(testClientIP, 40000)
	server := netip.MustParseAddrPort("203.0.113.10:80")
	s := h.dialTCP(client, server)
	s.send([]byte("hello through the vpn"))
	if got := string(s.recv(5 * time.Second)); got != "hello through the vpn" {
		t.Fatalf("echo = %q", got)
	}
	if n := proxy.targetCount("203.0.113.10:80"); n != 1 {
		t.Fatalf("proxy CONNECT count for the destination = %d, want 1; targets: %v", n, proxy.seenTargets())
	}
	waitFor(t, 2*time.Second, "TCP flow counter", func() bool { return h.r.Stats().TCPFlows == 1 })
	if st := h.r.Stats(); st.ActiveTCP != 1 || st.PacketsIn == 0 || st.PacketsOut == 0 {
		t.Fatalf("stats = %+v", st)
	}

	// Half-close from the target: the echo server sees EOF and closes, the
	// relay passes its FIN back.
	s.h.sendTCP(s, tcpFIN|tcpACK, nil)
	s.seq++
	h.waitTCP(5*time.Second, func(p tcpPacket) bool {
		return p.srcPort == server.Port() && p.dstPort == client.Port() && p.flags&tcpFIN != 0
	})
	waitFor(t, 5*time.Second, "flow to end", func() bool { return h.r.Stats().ActiveTCP == 0 })
}

func TestRelayDomainDialAndDNS(t *testing.T) {
	echo := startEchoTCP(t)
	proxy := startTestProxy(t, echo, [4]byte{93, 184, 216, 34})
	// IPv6Block is the mode where AAAA queries get NODATA from the relay.
	opt := lanOptions(proxy.addr())
	opt.IPv6 = IPv6Block
	h := newHarness(t, opt)

	// DNS query over UDP to the gateway's port 53: intercepted and answered
	// by the relay with the resolver's answer (through the proxy).
	dnsServer := netip.MustParseAddrPort("192.168.1.1:53")
	dnsClient := netip.AddrPortFrom(testClientIP, 5353)
	h.inject(wire.EtherTypeIPv4, buildUDPPacket(dnsClient.Addr(), dnsServer.Addr(), dnsClient.Port(), dnsServer.Port(), dnsQuery(0x1111, "example.com", dnsTypeA)))
	reply := h.waitUDP(5*time.Second, func(p udpPacket) bool {
		return p.sport == 53 && p.dport == dnsClient.Port() && p.src == dnsServer.Addr()
	})
	if binary.BigEndian.Uint16(reply.payload[0:2]) != 0x1111 {
		t.Fatalf("DNS reply ID = %#x", binary.BigEndian.Uint16(reply.payload[0:2]))
	}
	rrs, ok := parseAnswers(reply.payload)
	if !ok || len(rrs) != 1 || netip.AddrFrom4([4]byte(rrs[0].rdata)) != netip.MustParseAddr("93.184.216.34") {
		t.Fatalf("DNS answers = %+v, ok=%v", rrs, ok)
	}
	resolver := "1.1.1.1:53"
	if n := proxy.targetCount(resolver); n != 1 {
		t.Fatalf("resolver CONNECTs = %d, want 1", n)
	}

	// The same query again (another ID) is served from the cache; AAAA is
	// answered with NODATA. Neither goes to the resolver.
	h.inject(wire.EtherTypeIPv4, buildUDPPacket(dnsClient.Addr(), dnsServer.Addr(), dnsClient.Port(), dnsServer.Port(), dnsQuery(0x2222, "example.com", dnsTypeA)))
	reply = h.waitUDP(5*time.Second, func(p udpPacket) bool {
		return p.sport == 53 && binary.BigEndian.Uint16(p.payload[0:2]) == 0x2222
	})
	if rrs, _ := parseAnswers(reply.payload); len(rrs) != 1 {
		t.Fatalf("cached DNS answers = %+v", rrs)
	}
	h.inject(wire.EtherTypeIPv4, buildUDPPacket(dnsClient.Addr(), dnsServer.Addr(), dnsClient.Port(), dnsServer.Port(), dnsQuery(0x3333, "example.com", dnsTypeAAAA)))
	reply = h.waitUDP(5*time.Second, func(p udpPacket) bool {
		return p.sport == 53 && binary.BigEndian.Uint16(p.payload[0:2]) == 0x3333
	})
	if an := binary.BigEndian.Uint16(reply.payload[6:8]); an != 0 {
		t.Fatalf("AAAA reply has %d answers", an)
	}
	if n := proxy.targetCount(resolver); n != 1 {
		t.Fatalf("resolver CONNECTs after cached/AAAA queries = %d, want 1", n)
	}

	// A connection to the resolved address is dialled by name, which lets
	// the VPN client route by domain.
	client := netip.AddrPortFrom(testClientIP, 40001)
	s := h.dialTCP(client, netip.MustParseAddrPort("93.184.216.34:443"))
	waitFor(t, 3*time.Second, "proxy to see the domain CONNECT", func() bool {
		return proxy.targetCount("example.com:443") == 1
	})
	h.sendTCP(s, tcpRST|tcpACK, nil)
}

func TestRelayTCPDNS(t *testing.T) {
	echo := startEchoTCP(t)
	proxy := startTestProxy(t, echo, [4]byte{93, 184, 216, 34})
	h := newHarness(t, lanOptions(proxy.addr()))

	client := netip.AddrPortFrom(testClientIP, 40002)
	server := netip.MustParseAddrPort("192.168.1.1:53")
	s := h.dialTCP(client, server)
	q := dnsQuery(0x7777, "example.com", dnsTypeA)
	s.send(append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...))
	resp := s.recv(5 * time.Second)
	if len(resp) < 2 || int(binary.BigEndian.Uint16(resp[0:2])) != len(resp)-2 {
		t.Fatalf("bad TCP DNS framing: % x", resp)
	}
	rrs, ok := parseAnswers(resp[2:])
	if !ok || len(rrs) != 1 {
		t.Fatalf("TCP DNS answers = %+v ok=%v", rrs, ok)
	}
	// DNS over TCP is answered by the relay itself: no proxy dial to the
	// original DNS server.
	if n := proxy.targetCount("192.168.1.1:53"); n != 0 {
		t.Fatalf("DNS-over-TCP went to the proxy: %v", proxy.seenTargets())
	}
	if n := proxy.targetCount("1.1.1.1:53"); n != 1 {
		t.Fatalf("resolver CONNECTs = %d, want 1", n)
	}
	h.sendTCP(s, tcpRST|tcpACK, nil)
}

func TestRelayUDPEchoThroughProxy(t *testing.T) {
	echo := startEchoTCP(t)
	proxy := startTestProxy(t, echo, [4]byte{93, 184, 216, 34})
	h := newHarness(t, lanOptions(proxy.addr()))

	client := netip.AddrPortFrom(testClientIP, 40003)
	server := netip.MustParseAddrPort("198.51.100.7:9999")
	h.inject(wire.EtherTypeIPv4, buildUDPPacket(client.Addr(), server.Addr(), client.Port(), server.Port(), []byte("ping")))
	reply := h.waitUDP(5*time.Second, func(p udpPacket) bool {
		return p.sport == server.Port() && p.dport == client.Port() && p.src == server.Addr()
	})
	if string(reply.payload) != "ping" {
		t.Fatalf("echoed payload = %q", reply.payload)
	}
	if proxy.assocs() != 1 {
		t.Fatalf("UDP associations = %d, want 1", proxy.assocs())
	}
	waitFor(t, 2*time.Second, "UDP flow counter", func() bool { return h.r.Stats().UDPFlows == 1 && h.r.Stats().ActiveUDP == 1 })

	// The client "forgets" the flow: close it from the relay side.
	h.r.Close()
}

// gVisor's stack drops packets addressed to 127.0.0.0/8 as martian, so the
// direct path for LAN destinations is exercised here at the dial layer: with
// 127.0.0.0/8 configured as "the LAN", dialTCP and openUDP must reach the
// echo servers themselves instead of asking the proxy.
func TestRelayLANDirect(t *testing.T) {
	echoTCP := startEchoTCP(t)
	echoUDP := startEchoUDP(t)
	proxy := startTestProxy(t, echoTCP, [4]byte{93, 184, 216, 34})
	opt := Options{
		SOCKS:     proxy.addr(),
		OurIP:     netip.MustParseAddr("127.0.0.1"),
		Prefix:    8,
		GatewayIP: netip.MustParseAddr("192.168.1.1"),
	}
	h := newHarness(t, opt)

	conn, err := h.r.dialTCP(netip.MustParseAddrPort(echoTCP))
	if err != nil {
		t.Fatalf("direct TCP dial: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte("straight to the LAN")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 32)
	n, err := conn.Read(buf)
	if err != nil || string(buf[:n]) != "straight to the LAN" {
		t.Fatalf("LAN echo = %q, %v", buf[:n], err)
	}

	pipe, err := h.r.openUDP(netip.MustParseAddrPort(echoUDP))
	if err != nil {
		t.Fatalf("direct UDP open: %v", err)
	}
	defer pipe.Close()
	pipe.(*directUDP).c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if err := pipe.Send([]byte("lan udp")); err != nil {
		t.Fatal(err)
	}
	ubuf := make([]byte, 64)
	n, err = pipe.Recv(ubuf)
	if err != nil || string(ubuf[:n]) != "lan udp" {
		t.Fatalf("LAN UDP echo = %q, %v", ubuf[:n], err)
	}

	if got := proxy.seenTargets(); len(got) != 0 || proxy.assocs() != 0 {
		t.Fatalf("LAN traffic went through the proxy: %v, %d associations", got, proxy.assocs())
	}
}

func TestRelayIsLocal(t *testing.T) {
	r := &Relay{opt: Options{
		OurIP:     netip.MustParseAddr("192.168.1.2"),
		Prefix:    24,
		GatewayIP: netip.MustParseAddr("192.168.1.1"),
	}}
	cases := map[string]bool{
		"192.168.1.2":  true,
		"192.168.1.50": true,
		"192.168.1.1":  true, // the gateway itself
		"192.168.2.1":  false,
		"8.8.8.8":      false,
		"203.0.113.10": false,
	}
	for addr, want := range cases {
		if got := r.isLocal(netip.MustParseAddr(addr)); got != want {
			t.Errorf("isLocal(%s) = %v, want %v", addr, got, want)
		}
	}
}

func TestRelayTCPDialFailureSendsRST(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadProxy := ln.Addr().String()
	ln.Close()

	h := newHarness(t, lanOptions(deadProxy))
	client := netip.AddrPortFrom(testClientIP, 40006)
	server := netip.MustParseAddrPort("203.0.113.10:80")
	h.dialTCP(client, server)
	h.waitTCP(5*time.Second, func(p tcpPacket) bool {
		return p.srcPort == server.Port() && p.dstPort == client.Port() && p.flags&tcpRST != 0
	})
	waitFor(t, 2*time.Second, "SOCKS error counter", func() bool { return h.r.Stats().SOCKSErrors >= 1 })
	waitFor(t, 2*time.Second, "flow to end", func() bool { return h.r.Stats().ActiveTCP == 0 })
}

func TestRelayIPv6Policy(t *testing.T) {
	proxy := startTestProxy(t, startEchoTCP(t), [4]byte{93, 184, 216, 34})
	// An IPv6 packet without a next header: enough to classify, nothing to relay.
	ip6 := ipv6Packet(testClientV6, testServerV6, 59, nil)

	// IPv6Block: consumed and counted as dropped.
	blockOpt := lanOptions(proxy.addr())
	blockOpt.IPv6 = IPv6Block
	block := newHarness(t, blockOpt)
	if !block.injectIP(ip6) {
		t.Fatal("IPv6 packet was not consumed in block mode (it would bypass the VPN)")
	}
	if st := block.r.Stats(); st.DroppedIPv6 != 1 || st.PacketsIn != 0 {
		t.Fatalf("block stats = %+v", st)
	}
	if block.inject(0x88b5, []byte{1, 2, 3}) {
		t.Fatal("unknown ethertype consumed")
	}

	// IPv6Bypass: left to the engine, which forwards it to the real router.
	bypassOpt := lanOptions(proxy.addr())
	bypassOpt.IPv6 = IPv6Bypass
	bypass := newHarness(t, bypassOpt)
	if bypass.injectIP(ip6) {
		t.Fatal("IPv6 packet consumed although IPv6Bypass is set")
	}
	if st := bypass.r.Stats(); st.DroppedIPv6 != 0 || st.PacketsIn != 0 {
		t.Fatalf("bypass stats = %+v", st)
	}

	// The default (IPv6Tunnel) feeds it into the stack.
	tunnel := newHarness(t, lanOptions(proxy.addr()))
	if !tunnel.injectIP(ip6) {
		t.Fatal("IPv6 packet not consumed in tunnel mode")
	}
	if st := tunnel.r.Stats(); st.DroppedIPv6 != 0 || st.PacketsIn != 1 {
		t.Fatalf("tunnel stats = %+v", st)
	}
}

func TestRelayIPv6TCPThroughProxy(t *testing.T) {
	echo := startEchoTCP(t)
	proxy := startTestProxy(t, echo, [4]byte{93, 184, 216, 34})
	h := newHarness(t, lanOptions(proxy.addr()))

	client := netip.AddrPortFrom(testClientV6, 40020)
	server := netip.AddrPortFrom(testServerV6, 443)
	s := h.dialTCP(client, server)
	s.send([]byte("hello over ipv6"))
	got := s.recv(5 * time.Second)
	if string(got) != "hello over ipv6" {
		t.Fatalf("echo = %q", got)
	}
	if n := proxy.targetCount("[2a03:2880:f20a:d7::21ba]:443"); n != 1 {
		t.Fatalf("proxy CONNECT count = %d, want 1; targets: %v", n, proxy.seenTargets())
	}
	if st := h.r.Stats(); st.TCPFlows != 1 || st.PacketsIn == 0 || st.PacketsOut == 0 || st.DroppedIPv6 != 0 {
		t.Fatalf("stats = %+v", st)
	}
	s.h.sendTCP(s, tcpFIN|tcpACK, nil)
	s.seq++
	h.waitTCP(5*time.Second, func(p tcpPacket) bool {
		return p.src == server.Addr() && p.dst == client.Addr() && p.srcPort == server.Port() && p.dstPort == client.Port() && p.flags&tcpFIN != 0
	})
	waitFor(t, 5*time.Second, "flow to end", func() bool { return h.r.Stats().ActiveTCP == 0 })
}

func TestRelayIPv6UDPDNSAndNames(t *testing.T) {
	echo := startEchoTCP(t)
	proxy := startTestProxy(t, echo, [4]byte{93, 184, 216, 34})
	h := newHarness(t, lanOptions(proxy.addr()))

	// DNS over IPv6 (query to an IPv6 server): relayed through the relay's DNS
	// handler; AAAA passes through and the name is remembered for later dials.
	dnsServer6 := netip.MustParseAddrPort("[2a00:1370:81ac::53]:53")
	dnsClient6 := netip.AddrPortFrom(testClientV6, 5360)
	h.injectIP(buildUDPPacket(dnsClient6.Addr(), dnsServer6.Addr(), dnsClient6.Port(), dnsServer6.Port(), dnsQuery(0x4444, "example.com", dnsTypeAAAA)))
	reply := h.waitUDP(5*time.Second, func(p udpPacket) bool {
		return p.sport == 53 && p.dport == dnsClient6.Port() && p.src == dnsServer6.Addr() && p.dst == dnsClient6.Addr()
	})
	rrs, ok := parseAnswers(reply.payload)
	if !ok || len(rrs) != 1 || rrs[0].typ != dnsTypeAAAA || netip.AddrFrom16([16]byte(rrs[0].rdata)) != testAAAAIP {
		t.Fatalf("AAAA answers = %+v, ok=%v", rrs, ok)
	}
	if st := h.r.Stats(); st.DNSQueries != 1 || st.DNSFilteredAAAA != 0 || st.DroppedIPv6 != 0 {
		t.Fatalf("stats = %+v", st)
	}
	if name, ok := h.r.dns.Name(testAAAAIP); !ok || name != "example.com" {
		t.Fatalf("Name(%s) = %q, %v", testAAAAIP, name, ok)
	}

	// A connection to the IPv6 address from the AAAA answer is dialled by name.
	client := netip.AddrPortFrom(testClientV6, 40021)
	s := h.dialTCP(client, netip.AddrPortFrom(testAAAAIP, 443))
	waitFor(t, 3*time.Second, "proxy to see the domain CONNECT", func() bool {
		return proxy.targetCount("example.com:443") == 1
	})
	h.sendTCP(s, tcpRST|tcpACK, nil)

	// UDP echo over IPv6 through the SOCKS5 UDP association.
	uclient := netip.AddrPortFrom(testClientV6, 40022)
	userver := netip.AddrPortFrom(testServerV6, 9999)
	h.injectIP(buildUDPPacket(uclient.Addr(), userver.Addr(), uclient.Port(), userver.Port(), []byte("ping6")))
	ureply := h.waitUDP(5*time.Second, func(p udpPacket) bool {
		return p.sport == userver.Port() && p.dport == uclient.Port() && p.src == userver.Addr() && p.dst == uclient.Addr()
	})
	if string(ureply.payload) != "ping6" {
		t.Fatalf("IPv6 UDP echo = %q", ureply.payload)
	}
	if proxy.assocs() != 1 {
		t.Fatalf("UDP associations = %d, want 1", proxy.assocs())
	}
}
