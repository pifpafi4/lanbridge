package vless

import (
	"bytes"
	"context"
	"encoding/hex"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/pifpafi4/lanbridge/internal/socks5"
	"github.com/sagernet/sing-box/option"
	sjson "github.com/sagernet/sing/common/json"
)

func parseSBOptions(t *testing.T, cfg Config, socksPort int) option.Options {
	t.Helper()
	content, err := cfg.singBoxJSON(socksPort)
	if err != nil {
		t.Fatal(err)
	}
	opts, err := sjson.UnmarshalExtendedContext[option.Options](singContext(context.Background()), content)
	if err != nil {
		t.Fatalf("sing-box cannot parse the generated config: %v\n%s", err, content)
	}
	return opts
}

func outboundOf(t *testing.T, opts option.Options) (option.VLESSOutboundOptions, *option.V2RayTransportOptions) {
	t.Helper()
	if len(opts.Outbounds) != 1 || opts.Outbounds[0].Type != "vless" {
		t.Fatalf("outbounds = %+v", opts.Outbounds)
	}
	o, ok := opts.Outbounds[0].Options.(*option.VLESSOutboundOptions)
	if !ok {
		t.Fatalf("outbound options are %T", opts.Outbounds[0].Options)
	}
	return *o, o.Transport
}

func TestSingBoxConfigReality(t *testing.T) {
	cfg, err := Parse("vless://" + testUUID + "@203.0.113.10:43000?encryption=none&flow=xtls-rprx-vision&security=reality&fp=chrome&pbk=" + testKey + "&sid=a1b2c3d4&spx=%2F&type=tcp&headerType=none#test")
	if err != nil {
		t.Fatal(err)
	}
	opts := parseSBOptions(t, cfg, 23456)

	if len(opts.Inbounds) != 1 || opts.Inbounds[0].Type != "socks" {
		t.Fatalf("inbounds = %+v", opts.Inbounds)
	}
	in, ok := opts.Inbounds[0].Options.(*option.SocksInboundOptions)
	if !ok {
		t.Fatalf("inbound options are %T", opts.Inbounds[0].Options)
	}
	if in.ListenPort != 23456 || in.Listen == nil || in.Listen.Build(netip.Addr{}).String() != "127.0.0.1" {
		t.Fatalf("inbound = %+v", in)
	}

	o, tr := outboundOf(t, opts)
	if o.Server != "203.0.113.10" || o.ServerPort != 43000 || o.UUID != testUUID || o.Flow != "xtls-rprx-vision" {
		t.Fatalf("outbound = %+v", o)
	}
	if tr != nil {
		t.Fatalf("tcp link must not have a transport: %+v", tr)
	}
	if o.TLS == nil || !o.TLS.Enabled || o.TLS.ServerName != "203.0.113.10" {
		t.Fatalf("tls = %+v", o.TLS)
	}
	if o.TLS.UTLS == nil || !o.TLS.UTLS.Enabled || o.TLS.UTLS.Fingerprint != "chrome" {
		t.Fatalf("utls = %+v", o.TLS.UTLS)
	}
	if o.TLS.Reality == nil || !o.TLS.Reality.Enabled || o.TLS.Reality.PublicKey != testKey || o.TLS.Reality.ShortID != "a1b2c3d4" {
		t.Fatalf("reality = %+v", o.TLS.Reality)
	}
	if opts.Route == nil || opts.Route.Final != "proxy" || opts.Route.DefaultDomainResolver == nil || opts.Route.DefaultDomainResolver.Server != "local" {
		t.Fatalf("route = %+v", opts.Route)
	}
}

func TestSingBoxConfigTLSAndTransports(t *testing.T) {
	// ws
	cfg, err := Parse("vless://" + testUUID + "@vpn.example.com:443?security=tls&sni=a.example&type=ws&host=a.example&path=%2Fws")
	if err != nil {
		t.Fatal(err)
	}
	o, tr := outboundOf(t, parseSBOptions(t, cfg, 1234))
	if o.TLS == nil || !o.TLS.Enabled || o.TLS.ServerName != "a.example" || o.TLS.UTLS != nil || o.TLS.Reality != nil {
		t.Fatalf("tls = %+v", o.TLS)
	}
	if tr == nil || tr.Type != "ws" || tr.WebsocketOptions.Path != "/ws" || len(tr.WebsocketOptions.Headers["Host"]) != 1 || tr.WebsocketOptions.Headers["Host"][0] != "a.example" {
		t.Fatalf("ws transport = %+v", tr)
	}

	// grpc
	cfg, err = Parse("vless://" + testUUID + "@vpn.example.com:443?security=tls&type=grpc&serviceName=svc")
	if err != nil {
		t.Fatal(err)
	}
	_, tr = outboundOf(t, parseSBOptions(t, cfg, 1234))
	if tr == nil || tr.Type != "grpc" || tr.GRPCOptions.ServiceName != "svc" {
		t.Fatalf("grpc transport = %+v", tr)
	}

	// h2 → http
	cfg, err = Parse("vless://" + testUUID + "@vpn.example.com:443?security=tls&type=h2&host=b.example&path=/h2")
	if err != nil {
		t.Fatal(err)
	}
	_, tr = outboundOf(t, parseSBOptions(t, cfg, 1234))
	if tr == nil || tr.Type != "http" || tr.HTTPOptions.Path != "/h2" || len(tr.HTTPOptions.Host) != 1 || tr.HTTPOptions.Host[0] != "b.example" {
		t.Fatalf("http transport = %+v", tr)
	}

	// httpupgrade
	cfg, err = Parse("vless://" + testUUID + "@vpn.example.com:443?security=tls&type=httpupgrade&host=c.example&path=/up")
	if err != nil {
		t.Fatal(err)
	}
	_, tr = outboundOf(t, parseSBOptions(t, cfg, 1234))
	if tr == nil || tr.Type != "httpupgrade" || tr.HTTPUpgradeOptions.Host != "c.example" || tr.HTTPUpgradeOptions.Path != "/up" {
		t.Fatalf("httpupgrade transport = %+v", tr)
	}

	// allowInsecure maps to tls.insecure; fp enables uTLS for plain TLS.
	cfg, err = Parse("vless://" + testUUID + "@vpn.example.com:443?security=tls&sni=x.example&allowInsecure=1&fp=firefox")
	if err != nil {
		t.Fatal(err)
	}
	o, _ = outboundOf(t, parseSBOptions(t, cfg, 1234))
	if o.TLS == nil || !o.TLS.Insecure || o.TLS.ServerName != "x.example" || o.TLS.UTLS == nil || o.TLS.UTLS.Fingerprint != "firefox" {
		t.Fatalf("tls = %+v", o.TLS)
	}

	// security=none has no tls block at all.
	cfg, err = Parse("vless://" + testUUID + "@127.0.0.1:443")
	if err != nil {
		t.Fatal(err)
	}
	o, _ = outboundOf(t, parseSBOptions(t, cfg, 1234))
	if o.TLS != nil {
		t.Fatalf("tls without security: %+v", o.TLS)
	}
}

// fakeVLESSServer speaks enough of the VLESS protocol (version, UUID, command
// and destination header) to pipe the stream to a real echo server.
func fakeVLESSServer(t *testing.T, uuid string, echoAddr string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	u, err := hex.DecodeString(strings.ReplaceAll(uuid, "-", ""))
	if err != nil || len(u) != 16 {
		t.Fatalf("bad uuid %q: %v", uuid, err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				// version(1) + uuid(16)
				var head [17]byte
				if _, err := io.ReadFull(c, head[:]); err != nil {
					return
				}
				if head[0] != 0 || !bytes.Equal(head[1:], u) {
					return
				}
				var addLen [1]byte
				if _, err := io.ReadFull(c, addLen[:]); err != nil {
					return
				}
				if addLen[0] > 0 {
					if _, err := io.ReadFull(c, make([]byte, addLen[0])); err != nil {
						return
					}
				}
				var cmd [1]byte
				var port [2]byte
				var atyp [1]byte
				if _, err := io.ReadFull(c, cmd[:]); err != nil || cmd[0] != 1 { // 1 = TCP
					return
				}
				if _, err := io.ReadFull(c, port[:]); err != nil {
					return
				}
				if _, err := io.ReadFull(c, atyp[:]); err != nil {
					return
				}
				switch atyp[0] {
				case 1:
					_, err = io.ReadFull(c, make([]byte, 4))
				case 2:
					var l [1]byte
					if _, err = io.ReadFull(c, l[:]); err == nil {
						_, err = io.ReadFull(c, make([]byte, l[0]))
					}
				case 3:
					_, err = io.ReadFull(c, make([]byte, 16))
				default:
					return
				}
				if err != nil {
					return
				}
				up, err := net.Dial("tcp", echoAddr)
				if err != nil {
					return
				}
				defer up.Close()
				if _, err := c.Write([]byte{0, 0}); err != nil { // version + empty addons
					return
				}
				go func() {
					io.Copy(c, up)
					c.Close()
				}()
				io.Copy(up, c)
			}(c)
		}
	}()
	return ln.Addr().String()
}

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

func TestEngineFakeVLESS(t *testing.T) {
	echo := startEchoTCP(t)
	server := fakeVLESSServer(t, testUUID, echo)
	host, portStr, _ := net.SplitHostPort(server)
	port, _ := strconv.Atoi(portStr)

	cfg, err := Parse("vless://" + testUUID + "@" + server + "?security=none&type=tcp")
	if err != nil {
		t.Fatal(err)
	}
	eng, err := Start(cfg)
	if err != nil {
		t.Fatalf("start embedded sing-box: %v", err)
	}
	defer eng.Close()
	if eng.SOCKS() == "" || !strings.HasPrefix(eng.SOCKS(), "127.0.0.1:") {
		t.Fatalf("SOCKS = %q", eng.SOCKS())
	}
	if eng.Config().Server != host || eng.Config().Port != uint16(port) {
		t.Fatalf("engine config = %+v", eng.Config())
	}

	d := &socks5.Dialer{Proxy: eng.SOCKS(), Timeout: 5 * time.Second}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := d.DialContext(ctx, "example.test:80")
	if err != nil {
		t.Fatalf("dial through embedded sing-box: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte("hello through vless")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 32)
	n, err := conn.Read(buf)
	if err != nil || string(buf[:n]) != "hello through vless" {
		t.Fatalf("echo = %q, %v", buf[:n], err)
	}
	if err := eng.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
}

func TestEngineWrongUUIDGetsNothing(t *testing.T) {
	echo := startEchoTCP(t)
	server := fakeVLESSServer(t, "99999999-2222-3333-4444-555555555555", echo) // expects another UUID
	cfg, err := Parse("vless://" + testUUID + "@" + server + "?security=none")
	if err != nil {
		t.Fatal(err)
	}
	eng, err := Start(cfg)
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	defer eng.Close()
	d := &socks5.Dialer{Proxy: eng.SOCKS(), Timeout: 3 * time.Second}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	// VLESS has no acknowledgment, so the SOCKS dial itself may succeed; the
	// stream must not carry any data when the server rejects the UUID.
	conn, err := d.DialContext(ctx, "example.test:80")
	if err != nil {
		return // rejected at connect time: fine
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write([]byte("hello")); err != nil {
		return
	}
	buf := make([]byte, 8)
	if n, err := conn.Read(buf); err == nil {
		t.Fatalf("server with another UUID echoed %q", buf[:n])
	}
}
