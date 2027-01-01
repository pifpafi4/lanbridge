// Package relay carries the intercepted traffic of the targets to its
// destinations: through the local SOCKS5 proxy of a VPN client, or directly
// for LAN hosts.
//
// It is a userland TCP/IP stack (gVisor netstack) fed with the raw IPv4 and
// IPv6 packets the spoof engine hands over in its Relay hook. TCP flows become
// SOCKS5 CONNECT tunnels, UDP flows become SOCKS5 UDP associations. DNS
// queries (port 53, UDP and TCP) are answered by the relay itself, with the
// upstream resolver reached through the proxy. IPv6 is tunnelled the same way
// as IPv4 unless IPv6Block turns AAAA into NODATA and drops IPv6, or
// IPv6Bypass forwards it to the real router.
package relay

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"

	"github.com/pifpafi4/lanbridge/internal/socks5"
	"github.com/pifpafi4/lanbridge/internal/wire"
)

const (
	defaultSOCKS    = "127.0.0.1:10808"
	defaultResolver = "1.1.1.1:53"
	defaultMTU      = 1500

	channelSize    = 512
	maxInFlightTCP = 2048

	tcpDialTimeout  = 15 * time.Second
	udpSetupTimeout = 10 * time.Second
	udpIdleTimeout  = 120 * time.Second
	dnsFlowTimeout  = 60 * time.Second
	dnsTCPTimeout   = 15 * time.Second
	dnsQueryTimeout = 6 * time.Second
	pipeCloseGrace  = 30 * time.Second
)

// IPv6Mode selects the relay's IPv6 policy.
type IPv6Mode int

const (
	// IPv6Tunnel relays IPv6 through the proxy like IPv4 and answers AAAA
	// queries normally. It is the default.
	IPv6Tunnel IPv6Mode = iota
	// IPv6Block answers AAAA queries with NODATA and drops captured IPv6.
	IPv6Block
	// IPv6Bypass forwards captured IPv6 packets to the real router, which
	// bypasses the VPN (AAAA queries are answered normally).
	IPv6Bypass
)

// Options configures a Relay.
type Options struct {
	// SOCKS is the local SOCKS5 proxy of the VPN client, 127.0.0.1:10808 when empty.
	SOCKS    string
	Username string // optional SOCKS5 credentials
	Password string

	// Resolver answers the intercepted DNS queries through the tunnel;
	// 1.1.1.1:53 when empty.
	Resolver netip.AddrPort

	// IPv6 selects what happens to IPv6; IPv6Tunnel (the zero value) relays
	// it through the proxy.
	IPv6 IPv6Mode

	// LAN addressing: destinations in our subnet and the gateway itself are
	// dialled directly instead of through the proxy.
	OurIP     netip.Addr
	Prefix    int
	GatewayIP netip.Addr

	MTU uint32 // 1500 when zero
	Log func(format string, args ...any)

	// Send emits a frame to a target: dstMAC receives payload.
	Send func(dstMAC net.HardwareAddr, ethertype uint16, payload []byte) error
}

// Relay is the userland stack between the targets and the VPN.
type Relay struct {
	opt    Options
	dialer *socks5.Dialer
	dns    *dnsHandler

	ep     *channel.Endpoint
	st     *stack.Stack
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	mu     sync.Mutex
	macOf  map[netip.Addr]net.HardwareAddr // target IPv4/IPv6 address → MAC
	conns  map[io.Closer]struct{}
	closed bool

	sendMu sync.Mutex
	count  relayCounters
}

type relayCounters struct {
	packetsIn, bytesIn, packetsOut, bytesOut atomic.Uint64
	tcpFlows, udpFlows                       atomic.Uint64
	activeTCP, activeUDP                     atomic.Int64
	droppedIPv6, droppedOther                atomic.Uint64
	socksErrors, sendErrors                  atomic.Uint64
}

// Stats is a point-in-time copy of the relay's counters.
type Stats struct {
	PacketsIn, BytesIn, PacketsOut, BytesOut uint64
	TCPFlows, UDPFlows                       uint64
	ActiveTCP, ActiveUDP                     int64
	DroppedIPv6, DroppedOther                uint64
	SOCKSErrors, SendErrors                  uint64
	DNSQueries, DNSCacheHits                 uint64
	DNSFilteredAAAA, DNSFailures             uint64
}

// New builds a relay and starts feeding packets out of its stack.
func New(opt Options) (*Relay, error) {
	if opt.SOCKS == "" {
		opt.SOCKS = defaultSOCKS
	}
	if !opt.Resolver.IsValid() {
		opt.Resolver = netip.MustParseAddrPort(defaultResolver)
	}
	if opt.MTU == 0 {
		opt.MTU = defaultMTU
	}
	if opt.Send == nil {
		return nil, errors.New("relay: no Send function")
	}
	ctx, cancel := context.WithCancel(context.Background())
	r := &Relay{
		opt:    opt,
		dialer: &socks5.Dialer{Proxy: opt.SOCKS, Username: opt.Username, Password: opt.Password},
		ctx:    ctx,
		cancel: cancel,
		macOf:  map[netip.Addr]net.HardwareAddr{},
		conns:  map[io.Closer]struct{}{},
	}
	r.dns = newDNSHandler(r.exchangeDNS, opt.IPv6 == IPv6Block, opt.Log)

	ep := channel.New(channelSize, opt.MTU, "")
	st := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	const nicID = tcpip.NICID(1)
	fail := func(err tcpip.Error) (*Relay, error) {
		st.Close()
		ep.Close()
		cancel()
		return nil, fmt.Errorf("relay: configuring the stack: %v", err)
	}
	if err := st.CreateNIC(nicID, ep); err != nil {
		return fail(err)
	}
	// Promiscuous: accept packets addressed to any server (the targets' view
	// of the world), not just to an address of this machine.
	if err := st.SetPromiscuousMode(nicID, true); err != nil {
		return fail(err)
	}
	// Spoofing: answer with the server's address as the source.
	if err := st.SetSpoofing(nicID, true); err != nil {
		return fail(err)
	}
	st.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: nicID},
		{Destination: header.IPv6EmptySubnet, NIC: nicID},
	})
	tcpFwd := tcp.NewForwarder(st, 0, maxInFlightTCP, r.handleTCP)
	udpFwd := udp.NewForwarder(st, r.handleUDP)
	st.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpFwd.HandlePacket)
	st.SetTransportProtocolHandler(udp.ProtocolNumber, udpFwd.HandlePacket)
	r.ep, r.st = ep, st

	r.wg.Add(1)
	go r.outboundLoop()
	return r, nil
}

// Handle is the relay's side of the mitm.Relay hook. It consumes every IP
// packet a target sends to our MAC and feeds it into the stack, except IPv6
// in bypass mode, which is left to the engine to forward to the real router.
func (r *Relay) Handle(srcMAC net.HardwareAddr, ethertype uint16, payload []byte) bool {
	switch ethertype {
	case wire.EtherTypeIPv4:
		ip, ok := wire.ParseIPv4(payload)
		if !ok {
			r.count.droppedOther.Add(1)
			return true
		}
		r.learn(srcMAC, ip.Src)
		if ip.Dst.IsMulticast() || ip.Dst.IsUnspecified() || ip.Dst == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
			r.count.droppedOther.Add(1)
			return true
		}
		r.inject(header.IPv4ProtocolNumber, payload)
		return true
	case wire.EtherTypeIPv6:
		switch r.opt.IPv6 {
		case IPv6Bypass:
			return false // the engine forwards it to the real router
		case IPv6Block:
			r.count.droppedIPv6.Add(1)
			return true
		}
		ip6, ok := wire.ParseIPv6(payload)
		if !ok {
			r.count.droppedOther.Add(1)
			return true
		}
		r.learn(srcMAC, ip6.Src)
		if ip6.Dst.IsMulticast() || ip6.Dst.IsUnspecified() {
			r.count.droppedOther.Add(1)
			return true
		}
		r.inject(header.IPv6ProtocolNumber, payload)
		return true
	}
	return false
}

// inject passes one IP packet from a target into the stack.
func (r *Relay) inject(proto tcpip.NetworkProtocolNumber, payload []byte) {
	r.count.packetsIn.Add(1)
	r.count.bytesIn.Add(uint64(len(payload)))
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(payload)})
	r.ep.InjectInbound(proto, pkt)
	pkt.DecRef()
}

// Stats copies the counters.
func (r *Relay) Stats() Stats {
	s := Stats{
		PacketsIn: r.count.packetsIn.Load(), BytesIn: r.count.bytesIn.Load(),
		PacketsOut: r.count.packetsOut.Load(), BytesOut: r.count.bytesOut.Load(),
		TCPFlows: r.count.tcpFlows.Load(), UDPFlows: r.count.udpFlows.Load(),
		ActiveTCP: r.count.activeTCP.Load(), ActiveUDP: r.count.activeUDP.Load(),
		DroppedIPv6: r.count.droppedIPv6.Load(), DroppedOther: r.count.droppedOther.Load(),
		SOCKSErrors: r.count.socksErrors.Load(), SendErrors: r.count.sendErrors.Load(),
	}
	r.dns.mu.Lock()
	s.DNSQueries = r.dns.stats.queries
	s.DNSCacheHits = r.dns.stats.cacheHits
	s.DNSFilteredAAAA = r.dns.stats.filteredAAAA
	s.DNSFailures = r.dns.stats.failures
	r.dns.mu.Unlock()
	return s
}

// Close stops the stack and ends every flow.
func (r *Relay) Close() {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return
	}
	r.closed = true
	conns := make([]io.Closer, 0, len(r.conns))
	for c := range r.conns {
		conns = append(conns, c)
	}
	r.conns = map[io.Closer]struct{}{}
	r.mu.Unlock()

	r.cancel()
	r.ep.Close()
	r.st.Close()
	for _, c := range conns {
		c.Close()
	}
	r.wg.Wait()
}

// learn remembers which MAC belongs to a target address.
func (r *Relay) learn(mac net.HardwareAddr, ip netip.Addr) {
	if !ip.IsValid() || ip.IsUnspecified() || ip.IsMulticast() {
		return
	}
	r.mu.Lock()
	if _, ok := r.macOf[ip]; !ok {
		r.macOf[ip] = append(net.HardwareAddr(nil), mac...)
		r.logf("client %s is at %s", ip, mac)
	}
	r.mu.Unlock()
}

func (r *Relay) macFor(ip netip.Addr) net.HardwareAddr {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.macOf[ip]
}

// track registers a connection so Close can end it; false means the relay is
// already closed.
func (r *Relay) track(c io.Closer) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return false
	}
	r.conns[c] = struct{}{}
	return true
}

func (r *Relay) untrack(c io.Closer) {
	r.mu.Lock()
	delete(r.conns, c)
	r.mu.Unlock()
}

// outboundLoop sends whatever the stack produces to the target it belongs to.
func (r *Relay) outboundLoop() {
	defer r.wg.Done()
	for {
		pkt := r.ep.ReadContext(r.ctx)
		if pkt == nil {
			return
		}
		data := pkt.ToBuffer()
		raw := data.Flatten()
		data.Release()
		pkt.DecRef()
		if len(raw) == 0 {
			r.count.droppedOther.Add(1)
			continue
		}
		var (
			dst netip.Addr
			eth uint16
			ok  bool
		)
		switch raw[0] >> 4 {
		case 4:
			var ip wire.IPv4
			ip, ok = wire.ParseIPv4(raw)
			dst, eth = ip.Dst, wire.EtherTypeIPv4
		case 6:
			var ip6 wire.IPv6
			ip6, ok = wire.ParseIPv6(raw)
			dst, eth = ip6.Dst, wire.EtherTypeIPv6
		}
		if !ok {
			r.count.droppedOther.Add(1)
			continue
		}
		mac := r.macFor(dst)
		if mac == nil {
			r.count.droppedOther.Add(1)
			continue
		}
		r.count.packetsOut.Add(1)
		r.count.bytesOut.Add(uint64(len(raw)))
		r.sendMu.Lock()
		err := r.opt.Send(mac, eth, raw)
		r.sendMu.Unlock()
		if err != nil && r.count.sendErrors.Add(1) == 1 {
			r.logf("sending a packet to %s: %v", mac, err)
		}
	}
}

// isLocal reports whether addr belongs to the LAN this machine sits on (or is
// the gateway): such destinations are dialled directly, not through the VPN.
// Only IPv4 LAN addresses are considered; IPv6 LAN peers stay on-link and do
// not pass through the relay in the first place.
func (r *Relay) isLocal(addr netip.Addr) bool {
	if !addr.Is4() {
		return false
	}
	if r.opt.GatewayIP.IsValid() && addr == r.opt.GatewayIP {
		return true
	}
	if r.opt.OurIP.Is4() && r.opt.Prefix > 0 && r.opt.Prefix <= 32 {
		return netip.PrefixFrom(r.opt.OurIP, r.opt.Prefix).Masked().Contains(addr)
	}
	return false
}

// dialTarget names a destination for the proxy: by its domain name when the
// intercepted DNS knows one (VPN clients route by domain), by address otherwise.
func (r *Relay) dialTarget(ip netip.Addr, port uint16) string {
	host := ip.String()
	if name, ok := r.dns.Name(ip); ok {
		host = name
	}
	return net.JoinHostPort(host, strconv.Itoa(int(port)))
}

func (r *Relay) dialTCP(dst netip.AddrPort) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(r.ctx, tcpDialTimeout)
	defer cancel()
	if r.isLocal(dst.Addr()) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp4", dst.String())
	}
	return r.dialer.DialContext(ctx, r.dialTarget(dst.Addr(), dst.Port()))
}

// addrPort converts a stack endpoint address into netip form.
func addrPort(a tcpip.Address, port uint16) netip.AddrPort {
	switch a.Len() {
	case 4:
		return netip.AddrPortFrom(netip.AddrFrom4(a.As4()), port)
	case 16:
		return netip.AddrPortFrom(netip.AddrFrom16(a.As16()), port)
	}
	return netip.AddrPortFrom(netip.Addr{}, port)
}

// handleTCP runs in the forwarder's goroutine for every new TCP connection.
func (r *Relay) handleTCP(req *tcp.ForwarderRequest) {
	id := req.ID()
	client := addrPort(id.RemoteAddress, id.RemotePort)
	server := addrPort(id.LocalAddress, id.LocalPort)
	var wq waiter.Queue
	ep, terr := req.CreateEndpoint(&wq)
	if terr != nil {
		req.Complete(true)
		return
	}
	req.Complete(false)
	conn := gonet.NewTCPConn(&wq, ep)
	if server.Port() == 53 {
		r.serveTCPDNS(conn)
		return
	}
	r.count.tcpFlows.Add(1)
	r.count.activeTCP.Add(1)
	defer r.count.activeTCP.Add(-1)
	if !r.track(conn) {
		ep.Abort()
		return
	}
	defer r.untrack(conn)
	defer conn.Close()

	up, err := r.dialTCP(server)
	if err != nil {
		r.count.socksErrors.Add(1)
		r.logf("tcp %s → %s: %v", client, server, err)
		ep.Abort() // RST: the target learns at once that this cannot be reached
		return
	}
	if !r.track(up) {
		up.Close()
		ep.Abort()
		return
	}
	defer r.untrack(up)

	pipe(conn, up)
}

// pipe copies between the target's connection and the upstream one, passing
// half-closes through and giving the other direction a grace period to finish.
func pipe(a, b net.Conn) {
	done := make(chan struct{}, 2)
	go func() {
		io.Copy(b, a)
		closeWrite(b)
		done <- struct{}{}
	}()
	go func() {
		io.Copy(a, b)
		closeWrite(a)
		done <- struct{}{}
	}()
	<-done
	select {
	case <-done:
	case <-time.After(pipeCloseGrace):
	}
	a.Close()
	b.Close()
}

type closeWriter interface{ CloseWrite() error }

func closeWrite(c net.Conn) {
	if cw, ok := c.(closeWriter); ok {
		cw.CloseWrite()
	}
}

// handleUDP runs in the stack's goroutine for the first datagram of a flow.
func (r *Relay) handleUDP(req *udp.ForwarderRequest) bool {
	id := req.ID()
	server := addrPort(id.LocalAddress, id.LocalPort)
	var wq waiter.Queue
	ep, terr := req.CreateEndpoint(&wq)
	if terr != nil {
		return true
	}
	conn := gonet.NewUDPConn(&wq, ep)
	if !r.track(conn) {
		conn.Close()
		return true
	}
	if server.Port() == 53 {
		go func() {
			defer r.untrack(conn)
			r.serveUDPDNS(conn)
		}()
		return true
	}
	r.count.udpFlows.Add(1)
	r.count.activeUDP.Add(1)
	go func() {
		defer r.untrack(conn)
		defer r.count.activeUDP.Add(-1)
		r.serveUDP(conn, server)
	}()
	return true
}

// udpPipe is the upstream half of a UDP flow: the proxy's relay socket or a
// direct socket for LAN destinations.
type udpPipe interface {
	io.Closer
	Send(payload []byte) error
	Recv(buf []byte) (int, error)
}

type directUDP struct{ c *net.UDPConn }

func (d *directUDP) Send(b []byte) error {
	_, err := d.c.Write(b)
	return err
}
func (d *directUDP) Recv(b []byte) (int, error) { return d.c.Read(b) }
func (d *directUDP) Close() error               { return d.c.Close() }

type socksUDP struct {
	c      *socks5.UDPConn
	target string
}

func (s *socksUDP) Send(b []byte) error { return s.c.WriteTo(b, s.target) }
func (s *socksUDP) Recv(b []byte) (int, error) {
	n, _, err := s.c.ReadFrom(b)
	return n, err
}
func (s *socksUDP) Close() error { return s.c.Close() }

func (r *Relay) openUDP(dst netip.AddrPort) (udpPipe, error) {
	if r.isLocal(dst.Addr()) {
		c, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(dst))
		if err != nil {
			return nil, err
		}
		return &directUDP{c}, nil
	}
	ctx, cancel := context.WithTimeout(r.ctx, udpSetupTimeout)
	defer cancel()
	c, err := r.dialer.ListenUDP(ctx)
	if err != nil {
		return nil, err
	}
	return &socksUDP{c: c, target: r.dialTarget(dst.Addr(), dst.Port())}, nil
}

func (r *Relay) serveUDP(conn *gonet.UDPConn, dst netip.AddrPort) {
	defer conn.Close()
	pipe, err := r.openUDP(dst)
	if err != nil {
		r.count.socksErrors.Add(1)
		r.logf("udp %s → %s: %v", conn.RemoteAddr(), dst, err)
		return
	}
	if !r.track(pipe) {
		pipe.Close()
		return
	}
	defer r.untrack(pipe)
	defer pipe.Close()

	go func() {
		buf := make([]byte, 65535)
		for {
			conn.SetReadDeadline(time.Now().Add(udpIdleTimeout))
			n, err := conn.Read(buf)
			if err != nil {
				pipe.Close()
				return
			}
			if err := pipe.Send(buf[:n]); err != nil {
				pipe.Close()
				return
			}
		}
	}()
	buf := make([]byte, 65535)
	for {
		n, err := pipe.Recv(buf)
		if err != nil {
			return
		}
		if _, err := conn.Write(buf[:n]); err != nil {
			return
		}
	}
}

// serveUDPDNS answers the datagrams of one client socket asking a DNS server.
func (r *Relay) serveUDPDNS(conn *gonet.UDPConn) {
	defer conn.Close()
	buf := make([]byte, 4096)
	for {
		conn.SetReadDeadline(time.Now().Add(dnsFlowTimeout))
		n, err := conn.Read(buf)
		if err != nil {
			return
		}
		resp := r.dns.answer(r.ctx, append([]byte(nil), buf[:n]...))
		if resp == nil {
			continue
		}
		if _, err := conn.Write(resp); err != nil {
			return
		}
	}
}

// serveTCPDNS answers length-prefixed queries on a connection to port 53.
func (r *Relay) serveTCPDNS(conn *gonet.TCPConn) {
	if !r.track(conn) {
		conn.Close()
		return
	}
	defer r.untrack(conn)
	defer conn.Close()
	for {
		conn.SetReadDeadline(time.Now().Add(dnsTCPTimeout))
		var l [2]byte
		if _, err := io.ReadFull(conn, l[:]); err != nil {
			return
		}
		n := int(binary.BigEndian.Uint16(l[:]))
		if n == 0 {
			return
		}
		query := make([]byte, n)
		if _, err := io.ReadFull(conn, query); err != nil {
			return
		}
		resp := r.dns.answer(r.ctx, query)
		if resp == nil || len(resp) > 65535 {
			return
		}
		out := make([]byte, 2+len(resp))
		binary.BigEndian.PutUint16(out, uint16(len(resp)))
		copy(out[2:], resp)
		conn.SetWriteDeadline(time.Now().Add(dnsTCPTimeout))
		if _, err := conn.Write(out); err != nil {
			return
		}
	}
}

// exchangeDNS sends a query to the resolver over the proxy (SOCKS5 CONNECT +
// TCP DNS), so that lookups travel through the tunnel too.
func (r *Relay) exchangeDNS(ctx context.Context, query []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, dnsQueryTimeout)
	defer cancel()
	if len(query) > 65535 {
		return nil, errors.New("DNS query is too large")
	}
	conn, err := r.dialer.DialContext(ctx, r.opt.Resolver.String())
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(dnsQueryTimeout))
	msg := make([]byte, 2+len(query))
	binary.BigEndian.PutUint16(msg, uint16(len(query)))
	copy(msg[2:], query)
	if _, err := conn.Write(msg); err != nil {
		return nil, err
	}
	var l [2]byte
	if _, err := io.ReadFull(conn, l[:]); err != nil {
		return nil, err
	}
	resp := make([]byte, binary.BigEndian.Uint16(l[:]))
	if _, err := io.ReadFull(conn, resp); err != nil {
		return nil, err
	}
	return resp, nil
}

func (r *Relay) logf(format string, args ...any) {
	if r.opt.Log != nil {
		r.opt.Log(format, args...)
	}
}
