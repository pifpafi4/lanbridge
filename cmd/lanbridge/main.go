// Command lanbridge puts this machine between chosen devices of the local network and
// their gateway, so that their traffic can be sent through a VPN running here.
//
// It only ever changes what the selected devices believe about the gateway; the
// gateway and the other hosts are untouched. Use it on networks you own or
// administer.
package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/pifpafi4/lanbridge/internal/discovery"
	"github.com/pifpafi4/lanbridge/internal/l2"
	"github.com/pifpafi4/lanbridge/internal/mitm"
	"github.com/pifpafi4/lanbridge/internal/netinfo"
	"github.com/pifpafi4/lanbridge/internal/relay"
	"github.com/pifpafi4/lanbridge/internal/socks5"
	"github.com/pifpafi4/lanbridge/internal/vless"
	"github.com/pifpafi4/lanbridge/internal/wire"
)

var version = "0.2.0-dev"

const npcapHint = `Npcap is required on Windows for raw frames and may not be bundled with this program.
  1. Download the installer: https://npcap.com/#download
  2. Keep "WinPcap API-Compatible Mode" enabled during setup.
  3. Run lanbridge again.`

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "info":
		err = cmdInfo(os.Args[2:])
	case "selftest":
		err = cmdSelftest(os.Args[2:])
	case "devices":
		err = cmdDevices(os.Args[2:])
	case "run":
		err = cmdRun(os.Args[2:])
	case "version", "-v", "--version":
		fmt.Printf("lanbridge %s %s/%s\n", version, runtime.GOOS, runtime.GOARCH)
	case "help", "-h", "--help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "lanbridge: unknown command %q\n\n", os.Args[1])
		usage()
		os.Exit(2)
	}
	if err == nil {
		return
	}
	fmt.Fprintln(os.Stderr, "lanbridge:", err)
	switch {
	case errors.Is(err, l2.ErrNotInstalled):
		fmt.Fprintln(os.Stderr, "\n"+npcapHint)
		os.Exit(3)
	case errors.Is(err, errNeedAdmin):
		fmt.Fprintln(os.Stderr, "\n"+adminHint())
		os.Exit(4)
	}
	os.Exit(1)
}

var errNeedAdmin = errors.New("raw frames need elevated privileges")

func adminHint() string {
	if runtime.GOOS == "windows" {
		return `Open the adapter: start lanbridge from a terminal opened "as Administrator".`
	}
	return "Raw frames need root: run lanbridge with sudo."
}

func usage() {
	fmt.Fprint(os.Stderr, `lanbridge — route chosen LAN devices through this machine (ARP/NDP)

Usage:
  lanbridge info                                  prerequisites and the detected LAN
  lanbridge selftest [-iface NAME]                open the adapter, send a frame, ask the gateway
  lanbridge devices [-iface NAME] [-wait 1.5s]    list the LAN hosts (neighbour cache + ARP sweep)
  lanbridge run -target MAC|IP [-target ...]      put the targets' traffic through this machine
       [-mode vpn|forward] [-socks 127.0.0.1:10808 | -vless vless://...] [-dns 1.1.1.1:53] [-ipv6 tunnel|block|bypass]
       [-iface NAME] [-gateway IP] [-interval 2s] [-stats 5s] [-for 30s] [-no-ipv6] [-dry-run]
  lanbridge version

Common flags:
  -iface NAME     interface to use (OS name, Npcap device or adapter GUID); default: detected
  -gateway IP     gateway address; default: detected (DHCP)

Run flags:
  -mode vpn       intercepted traffic goes through the local SOCKS5 of the VPN client (default)
  -mode forward   frames are forwarded on L2 to the real gateway instead (no VPN; connectivity check)
  -socks ADDR     SOCKS5 proxy of the VPN client (vpn mode; default 127.0.0.1:10808)
  -vless URL      VLESS share link (vless://...): run an embedded sing-box client for it
                  instead of using an external SOCKS5 proxy (needs no v2rayN)
  -dns IP:PORT    resolver queried through the proxy for intercepted DNS (vpn mode; default 1.1.1.1:53)
  -ipv6 MODE      tunnel (default): IPv6 is relayed through the proxy too, AAAA answered normally;
                  block: AAAA answered with NODATA and captured IPv6 dropped;
                  bypass: IPv6 forwarded to the real router (bypasses the VPN)
`)
}

// common holds the flags every command shares.
type common struct {
	iface   string
	gateway string
}

func (c *common) add(fs *flag.FlagSet) {
	fs.StringVar(&c.iface, "iface", "", "interface to use (OS name, Npcap device or adapter GUID)")
	fs.StringVar(&c.gateway, "gateway", "", "gateway IPv4 address (default: detected)")
}

// setup is the detected LAN, with the raw-frame backend opened when needed.
type setup struct {
	ifc     *netinfo.Interface
	backend l2.Backend
}

// openLAN detects the LAN and optionally opens its adapter.
func openLAN(c common, needFrames bool) (*setup, error) {
	ifc, err := netinfo.LAN(c.iface, c.gateway)
	if err != nil {
		return nil, err
	}
	s := &setup{ifc: ifc}
	if !needFrames {
		return s, nil
	}
	if runtime.GOOS != "windows" && !netinfo.IsAdmin() {
		// Npcap may admit non-admin users depending on its setup; BPF and
		// AF_PACKET never do.
		return nil, errNeedAdmin
	}
	b, err := l2.Open(ifc.Device)
	if err != nil {
		if errors.Is(err, l2.ErrNeedAdmin) {
			return nil, fmt.Errorf("%w: %v", errNeedAdmin, err)
		}
		return nil, err
	}
	s.backend = b
	return s, nil
}

func (s *setup) close() {
	if s.backend != nil {
		s.backend.Close()
	}
}

// gatewayMAC takes the gateway's MAC from the neighbour cache or asks it.
func (s *setup) gatewayMAC() (net.HardwareAddr, error) {
	if ns, err := netinfo.Neighbors(s.ifc); err == nil {
		for _, n := range ns {
			if n.IP == s.ifc.Gateway && len(n.MAC) == 6 {
				return n.MAC, nil
			}
		}
	}
	return discovery.Resolve(context.Background(), s.backend, s.ifc, s.ifc.Gateway, 2*time.Second)
}

func parse(fs *flag.FlagSet, args []string, c *common) {
	c.add(fs)
	fs.Parse(args)
}

func cmdInfo(args []string) error {
	fs := flag.NewFlagSet("info", flag.ExitOnError)
	var c common
	parse(fs, args, &c)
	s, err := openLAN(c, false)
	if err != nil {
		return err
	}
	fmt.Printf("lanbridge %s %s/%s\n", version, runtime.GOOS, runtime.GOARCH)
	fmt.Printf("Admin:   %s\n", yesNo(netinfo.IsAdmin()))
	if runtime.GOOS == "windows" {
		st := netinfo.Npcap()
		if st.Installed {
			fmt.Printf("Npcap:   %s\n", st.Version)
		} else {
			fmt.Printf("Npcap:   not installed\n%s\n", npcapHint)
		}
	}
	describeLAN(s.ifc, false)
	return nil
}

func describeLAN(ifc *netinfo.Interface, withDevice bool) {
	fmt.Printf("LAN:     %s — %s\n", ifc.Name, ifc.Description)
	fmt.Printf("         MAC %s, IPv4 %s/%d", ifc.MAC, ifc.IPv4, ifc.Prefix)
	if ifc.DHCP {
		fmt.Print(" (DHCP)")
	}
	fmt.Println()
	fmt.Printf("         gateway %s at %s\n", ifc.Gateway, gatewayMACString(ifc))
	if withDevice {
		fmt.Printf("         device %s — opened\n", ifc.Device)
	}
	if ll, mac, ok, _ := netinfo.Router6(ifc); ok {
		fmt.Printf("         IPv6 router %s at %s", ll, macString(mac))
		if mac == nil {
			fmt.Print(" (MAC not cached)")
		}
		fmt.Println()
	} else if len(ifc.IPv6) > 0 {
		fmt.Println("         IPv6 is on the LAN but no router was found: devices could bypass via IPv6")
	}
}

func gatewayMACString(ifc *netinfo.Interface) string {
	if ns, err := netinfo.Neighbors(ifc); err == nil {
		for _, n := range ns {
			if n.IP == ifc.Gateway && len(n.MAC) == 6 {
				return n.MAC.String()
			}
		}
	}
	return "unknown (not in the neighbour cache)"
}

func macString(mac net.HardwareAddr) string {
	if mac == nil {
		return "unknown"
	}
	return mac.String()
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

func cmdSelftest(args []string) error {
	fs := flag.NewFlagSet("selftest", flag.ExitOnError)
	var c common
	parse(fs, args, &c)
	s, err := openLAN(c, true)
	if err != nil {
		return err
	}
	defer s.close()
	ifc := s.ifc
	describeLAN(ifc, true)

	// A gratuitous ARP for our own address is what the OS sends on link-up
	// anyway; it exercises the send path and, where the capture echoes our
	// outgoing frames, the receive path as well.
	garp := wire.BuildEthernet(wire.Broadcast, ifc.MAC, wire.EtherTypeARP,
		wire.BuildARP(wire.ARPRequest, ifc.MAC, ifc.IPv4, wire.ZeroMAC, ifc.IPv4))
	if err := s.backend.Send(garp); err != nil {
		return fmt.Errorf("sending a frame: %w", err)
	}
	fmt.Println("send:    gratuitous ARP for our own address sent")

	seen, total := false, 0
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		frame, err := s.backend.Recv(200 * time.Millisecond)
		if err != nil {
			return fmt.Errorf("receiving frames: %w", err)
		}
		if frame == nil {
			continue
		}
		total++
		if fr, ok := wire.ParseEthernet(frame); ok && fr.EtherType == wire.EtherTypeARP && bytes.Equal(fr.Src, ifc.MAC) {
			seen = true
			break
		}
	}
	fmt.Printf("recv:    %d frame(s) in up to 3 s\n", total)
	if total == 0 {
		return errors.New("no frames received at all: capture does not work on this adapter")
	}
	if seen {
		fmt.Println("recv:    our own frame came back — outgoing frames are injected and captured")
	} else {
		fmt.Println("recv:    our injected frame is not echoed back to the reading handle (expected: the sending handle gets it); frames are received")
	}
	// The gateway answering ARP is the exchange the poison relies on.
	mac, err := discovery.Resolve(context.Background(), s.backend, ifc, ifc.Gateway, 2*time.Second)
	if err != nil {
		return fmt.Errorf("gateway %s did not answer ARP: %w", ifc.Gateway, err)
	}
	fmt.Printf("gateway: %s answered ARP: %s\n", ifc.Gateway, mac)
	fmt.Println("selftest: OK")
	return nil
}

func cmdDevices(args []string) error {
	fs := flag.NewFlagSet("devices", flag.ExitOnError)
	var c common
	c.add(fs)
	wait := fs.Duration("wait", 1500*time.Millisecond, "how long to wait for ARP answers")
	noSweep := fs.Bool("no-sweep", false, "only show the OS neighbour cache")
	if err := fs.Parse(args); err != nil {
		return err
	}
	s, err := openLAN(c, false)
	if err != nil {
		return err
	}
	ifc := s.ifc
	cache, _ := discovery.Table(ifc)
	hosts, swept := cache, false
	if !*noSweep {
		b, err := l2.Open(ifc.Device)
		switch {
		case err == nil:
			fmt.Fprintf(os.Stderr, "sweeping %s/%d on %s...\n", ifc.IPv4, ifc.Prefix, ifc.Name)
			hosts, err = discovery.Sweep(context.Background(), b, ifc, *wait)
			b.Close()
			if err != nil {
				return err
			}
			swept = true
		case errors.Is(err, l2.ErrNotInstalled):
			return err
		default:
			fmt.Fprintf(os.Stderr, "adapter not opened (%v); showing the neighbour cache only\n", err)
		}
	}
	if swept {
		fmt.Fprintf(os.Stderr, "found %d host(s)\n", len(hosts))
	}
	printNeighbors(hosts)
	return nil
}

func printNeighbors(ns []discovery.Neighbor) {
	w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "IPv4\tMAC\tseen by")
	for _, n := range ns {
		fmt.Fprintf(w, "%s\t%s\t%s\n", n.IP, n.MAC, n.Source)
	}
	w.Flush()
}

func cmdRun(args []string) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	var c common
	c.add(fs)
	var specs []string
	fs.Func("target", "device to route through this machine: MAC or IPv4 (repeatable, or comma-separated)", func(s string) error {
		for _, part := range strings.Split(s, ",") {
			if part = strings.TrimSpace(part); part != "" {
				specs = append(specs, part)
			}
		}
		return nil
	})
	mode := fs.String("mode", "vpn", "what to do with intercepted traffic: vpn (through -socks) or forward (on L2 to the real gateway)")
	socksAddr := fs.String("socks", "127.0.0.1:10808", "SOCKS5 proxy of the VPN client (vpn mode)")
	vlessLink := fs.String("vless", "", "VLESS share link (vless://...) to run an embedded sing-box client; replaces -socks")
	dnsServer := fs.String("dns", "1.1.1.1:53", "resolver queried through the proxy for intercepted DNS (vpn mode)")
	ipv6Mode := fs.String("ipv6", "tunnel", "IPv6 policy (vpn mode): tunnel (through the proxy), block (AAAA->NODATA, IPv6 dropped) or bypass (to the real router)")
	interval := fs.Duration("interval", 2*time.Second, "how often to refresh the targets' idea of the gateway")
	statsEvery := fs.Duration("stats", 5*time.Second, "print statistics every so often; 0 disables")
	noIPv6 := fs.Bool("no-ipv6", false, "do not claim the IPv6 router's role")
	dryRun := fs.Bool("dry-run", false, "resolve everything and print the plan, then exit")
	forFor := fs.Duration("for", 0, "stop by itself after this long (e.g. 30s); 0 means until Ctrl+C")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if len(specs) == 0 {
		return errors.New("no -target given; `lanbridge devices` lists the hosts of the LAN")
	}
	if *mode != "vpn" && *mode != "forward" {
		return fmt.Errorf("unknown -mode %q: use vpn or forward", *mode)
	}
	var resolver netip.AddrPort
	var v6 relay.IPv6Mode
	if *mode == "vpn" {
		switch *ipv6Mode {
		case "tunnel":
			v6 = relay.IPv6Tunnel
		case "block":
			v6 = relay.IPv6Block
		case "bypass":
			v6 = relay.IPv6Bypass
		default:
			return fmt.Errorf("unknown -ipv6 %q: use tunnel, block or bypass", *ipv6Mode)
		}
		r, err := netip.ParseAddrPort(*dnsServer)
		if err != nil {
			return fmt.Errorf("-dns %q is not an IP address with a port (e.g. 1.1.1.1:53)", *dnsServer)
		}
		resolver = r
		if *vlessLink == "" {
			if _, _, err := net.SplitHostPort(*socksAddr); err != nil {
				return fmt.Errorf("-socks %q is not host:port (e.g. 127.0.0.1:10808)", *socksAddr)
			}
		}
	}
	s, err := openLAN(c, true)
	if err != nil {
		return err
	}
	defer s.close()
	ifc := s.ifc
	gwMAC, err := s.gatewayMAC()
	if err != nil {
		return err
	}
	opt := mitm.Options{
		Backend: s.backend, OurMAC: ifc.MAC, OurIP: ifc.IPv4, GatewayIP: ifc.Gateway, GatewayMAC: gwMAC,
		OurIPv6: ifc.IPv6, Interval: *interval,
		Log: func(format string, a ...any) { logf(format, a...) },
	}
	if !*noIPv6 {
		if ll, mac, ok, _ := netinfo.Router6(ifc); ok && mac != nil {
			opt.RouterLL, opt.RouterMAC = ll, mac
		}
	}
	var targets []*mitm.Target
	for _, spec := range specs {
		t, err := resolveTarget(s, spec)
		if err != nil {
			return err
		}
		targets = append(targets, t)
	}
	plan := runPlan{mode: *mode, ipv6: v6}
	var probeErr error
	var rl *relay.Relay
	if *mode == "vpn" {
		socksEndpoint := *socksAddr
		if *vlessLink != "" {
			link, err := vless.Parse(*vlessLink)
			if err != nil {
				return err
			}
			eng, err := vless.Start(link)
			if err != nil {
				return err
			}
			defer eng.Close()
			socksEndpoint = eng.SOCKS()
			plan.vpn = "embedded sing-box (" + link.Summary() + ")"
			logf("embedded sing-box: %s — local SOCKS5 %s", link.Summary(), socksEndpoint)
		} else {
			plan.vpn = "SOCKS5 " + *socksAddr
		}
		rl, err = relay.New(relay.Options{
			SOCKS: socksEndpoint, Resolver: resolver, IPv6: plan.ipv6,
			OurIP: ifc.IPv4, Prefix: ifc.Prefix, GatewayIP: ifc.Gateway,
			Log: func(format string, a ...any) { logf(format, a...) },
			Send: func(mac net.HardwareAddr, et uint16, payload []byte) error {
				return s.backend.Send(wire.BuildEthernet(mac, ifc.MAC, et, payload))
			},
		})
		if err != nil {
			return err
		}
		defer rl.Close()
		opt.Relay = rl.Handle

		probeCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		ip, perr := relay.ExitIP(probeCtx, &socks5.Dialer{Proxy: socksEndpoint, Timeout: 8 * time.Second})
		cancel()
		probeErr = perr
		if perr != nil {
			logf("warning: could not check the exit IP through %s: %v", plan.vpn, perr)
		} else {
			plan.exitIP = ip
		}
	}
	e, err := mitm.New(opt, targets...)
	if err != nil {
		return err
	}
	printPlan(ifc, gwMAC, e, plan)
	if *dryRun {
		if probeErr != nil {
			return fmt.Errorf("the tunnel through %s does not answer: %w", plan.vpn, probeErr)
		}
		return nil
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if *forFor > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, *forFor)
		defer cancel()
	}
	if *statsEvery > 0 {
		go func() {
			t := time.NewTicker(*statsEvery)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
					printStats(e.Snapshot(), "stats")
					if rl != nil {
						printRelayStats(rl.Stats(), "stats")
					}
				}
			}
		}()
	}
	if *forFor > 0 {
		fmt.Printf("running for %s; the targets' caches are restored afterwards\n", *forFor)
	} else {
		fmt.Println("press Ctrl+C to stop; the targets' caches are restored on exit")
	}
	err = e.Run(ctx)
	printStats(e.Snapshot(), "final")
	if rl != nil {
		printRelayStats(rl.Stats(), "final")
	}
	return err
}

// resolveTarget turns a MAC or an IPv4 address into a target, asking the LAN
// for the missing half.
func resolveTarget(s *setup, spec string) (*mitm.Target, error) {
	if mac, err := net.ParseMAC(normalizeMAC(spec)); err == nil && len(mac) == 6 {
		var addrs []netip.Addr
		if ns, err := netinfo.Neighbors(s.ifc); err == nil {
			for _, n := range ns {
				if n.IP.Is4() && string(n.MAC) == string(mac) {
					addrs = append(addrs, n.IP)
				}
			}
		}
		if len(addrs) == 0 {
			ip, err := discovery.Lookup(context.Background(), s.backend, s.ifc, mac, 2*time.Second)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", spec, err)
			}
			addrs = append(addrs, ip)
		}
		sort.Slice(addrs, func(i, j int) bool { return addrs[i].Less(addrs[j]) })
		return mitm.NewTarget(mac, strings.Join(addrsText(addrs), " "), addrs...), nil
	}
	ip, err := netip.ParseAddr(spec)
	if err != nil || !ip.Is4() {
		return nil, fmt.Errorf("%q is neither a MAC nor an IPv4 address", spec)
	}
	mac, err := discovery.Resolve(context.Background(), s.backend, s.ifc, ip, 2*time.Second)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", spec, err)
	}
	return mitm.NewTarget(mac, spec, ip), nil
}

// normalizeMAC turns "d0-66-7b-09-29-93" into net.ParseMAC's colon form.
func normalizeMAC(s string) string {
	if strings.Contains(s, "-") {
		return strings.ReplaceAll(s, "-", ":")
	}
	return s
}

func addrsText(addrs []netip.Addr) []string {
	out := make([]string, len(addrs))
	for i, a := range addrs {
		out[i] = a.String()
	}
	return out
}

// runPlan describes how intercepted traffic is handled, for the plan printout.
type runPlan struct {
	mode   string
	vpn    string // human description of the tunnel: "SOCKS5 127.0.0.1:10808" or "embedded sing-box (...)"
	exitIP string
	ipv6   relay.IPv6Mode
}

func printPlan(ifc *netinfo.Interface, gwMAC net.HardwareAddr, e *mitm.Engine, plan runPlan) {
	fmt.Printf("LAN:     %s — %s (%s %s/%d), gateway %s at %s\n", ifc.Name, ifc.Description, ifc.MAC, ifc.IPv4, ifc.Prefix, ifc.Gateway, gwMAC)
	switch {
	case e.IPv6():
		fmt.Println("IPv6:    the router's role is claimed too (NDP)")
	case len(ifc.IPv6) > 0:
		fmt.Println("IPv6:    NOT claimed — devices may bypass via IPv6 (disable it on the router, or pass -no-ipv6 to acknowledge)")
	default:
		fmt.Println("IPv6:    none on this LAN")
	}
	if plan.mode == "forward" {
		fmt.Println("mode:    frames are forwarded on L2 to the real gateway (connectivity check; no VPN)")
	} else {
		dns := "DNS intercepted and answered through the proxy"
		var v6 string
		switch plan.ipv6 {
		case relay.IPv6Block:
			dns += " (AAAA filtered to NODATA)"
			v6 = "IPv6 from the targets is dropped"
		case relay.IPv6Bypass:
			v6 = "IPv4 is relayed, IPv6 from the targets is forwarded to the real router (bypasses the VPN)"
		default:
			v6 = "IPv4 and IPv6 from the targets are relayed through the proxy"
		}
		fmt.Printf("mode:    VPN relay through %s — %s; %s\n", plan.vpn, dns, v6)
		if plan.exitIP != "" {
			fmt.Printf("exit:    %s — what the proxy looks like from outside\n", plan.exitIP)
		}
	}
	fmt.Println("targets:")
	for _, t := range e.Targets() {
		fmt.Printf("  %s  %s\n", t.MAC, strings.Join(addrsText(t.Addrs()), ", "))
	}
}

func printStats(stats []mitm.Stats, tag string) {
	for _, s := range stats {
		name := strings.Join(addrsText(s.Target.Addrs()), ",")
		logf("[%s] %s: fwd %s/%d pkt, relay %s/%d pkt, bypass %d, to-pc %d, kernel-icmp %d | poison %d, holds: arp %d ndp %d, asks: arp %d ndp %d, mcast %d",
			tag, name, humanBytes(s.ForwardedBytes), s.Forwarded, humanBytes(s.RelayedBytes), s.Relayed,
			s.Bypassed, s.ToPC, s.KernelICMP, s.Poison, s.ConfirmedARP, s.ConfirmedNDP, s.AskedARP, s.AskedNDP, s.Multicast)
		if len(s.Top) > 0 {
			parts := make([]string, 0, len(s.Top))
			for _, d := range s.Top[:min(len(s.Top), 5)] {
				proto := "ip"
				switch d.Proto {
				case wire.ProtoTCP:
					proto = "tcp"
				case wire.ProtoUDP:
					proto = "udp"
				}
				parts = append(parts, fmt.Sprintf("%s:%d/%s×%d", d.Addr, d.Port, proto, d.Count))
			}
			logf("[%s] %s top: %s", tag, name, strings.Join(parts, ", "))
		}
	}
}

func printRelayStats(st relay.Stats, tag string) {
	logf("[%s] relay: tcp %d flows (%d active), udp %d (%d active), dns %d queries (%d cached, %d AAAA filtered, %d failed) | ipv6 dropped %d, socks errors %d, send errors %d | in %d pkt/%s, out %d pkt/%s",
		tag, st.TCPFlows, st.ActiveTCP, st.UDPFlows, st.ActiveUDP, st.DNSQueries, st.DNSCacheHits, st.DNSFilteredAAAA, st.DNSFailures,
		st.DroppedIPv6, st.SOCKSErrors, st.SendErrors, st.PacketsIn, humanBytes(st.BytesIn), st.PacketsOut, humanBytes(st.BytesOut))
}

func humanBytes(n uint64) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KB", float64(n)/(1<<10))
	}
	return fmt.Sprintf("%d B", n)
}

func logf(format string, a ...any) {
	fmt.Printf(time.Now().Format("15:04:05")+" "+format+"\n", a...)
}
