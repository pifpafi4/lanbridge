package vless

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"strconv"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter/certificate"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/adapter/service"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/dns/transport/local"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/block"
	"github.com/sagernet/sing-box/protocol/direct"
	"github.com/sagernet/sing-box/protocol/socks"
	"github.com/sagernet/sing-box/protocol/vless"
	sjson "github.com/sagernet/sing/common/json"
)

// Engine is a running embedded sing-box instance: a SOCKS5 server on a free
// loopback port that dials the VLESS server of the link.
type Engine struct {
	cfg    Config
	socks  string
	box    *box.Box
	cancel context.CancelFunc
}

// Start builds the sing-box configuration for cfg and starts it. The SOCKS5
// inbound listens on 127.0.0.1 with an OS-assigned port.
func Start(cfg Config) (*Engine, error) {
	port, err := freeLoopbackPort()
	if err != nil {
		return nil, fmt.Errorf("vless: %w", err)
	}
	content, err := cfg.singBoxJSON(port)
	if err != nil {
		return nil, fmt.Errorf("vless: %w", err)
	}
	ctx := singContext(context.Background())
	options, err := sjson.UnmarshalExtendedContext[option.Options](ctx, content)
	if err != nil {
		return nil, fmt.Errorf("vless: sing-box configuration: %w", err)
	}
	ctx, cancel := context.WithCancel(ctx)
	instance, err := box.New(box.Options{Context: ctx, Options: options})
	if err != nil {
		cancel()
		return nil, fmt.Errorf("vless: sing-box: %w", err)
	}
	if err := instance.Start(); err != nil {
		instance.Close()
		cancel()
		return nil, fmt.Errorf("vless: sing-box: %w", err)
	}
	return &Engine{
		cfg:    cfg,
		socks:  net.JoinHostPort("127.0.0.1", strconv.Itoa(port)),
		box:    instance,
		cancel: cancel,
	}, nil
}

// Config returns the link the engine was started from.
func (e *Engine) Config() Config { return e.cfg }

// SOCKS returns the "127.0.0.1:port" address of the engine's SOCKS5 inbound.
func (e *Engine) SOCKS() string { return e.socks }

// Close stops sing-box and ends all of its connections.
func (e *Engine) Close() error {
	if e == nil {
		return nil
	}
	err := e.box.Close()
	e.cancel()
	return err
}

// singContext registers only what this program needs — the SOCKS inbound, the
// VLESS outbound, the direct/block outbounds and the local DNS transport —
// instead of pulling every protocol of sing-box into the binary.
func singContext(ctx context.Context) context.Context {
	inboundRegistry := inbound.NewRegistry()
	socks.RegisterInbound(inboundRegistry)
	outboundRegistry := outbound.NewRegistry()
	vless.RegisterOutbound(outboundRegistry)
	direct.RegisterOutbound(outboundRegistry)
	block.RegisterOutbound(outboundRegistry)
	dnsRegistry := dns.NewTransportRegistry()
	local.RegisterTransport(dnsRegistry)
	return box.Context(
		ctx,
		inboundRegistry,
		outboundRegistry,
		endpoint.NewRegistry(),
		dnsRegistry,
		service.NewRegistry(),
		certificate.NewRegistry(),
	)
}

// singBoxJSON renders the sing-box configuration for the link: a loopback
// SOCKS5 inbound and one VLESS outbound, with every destination routed to it.
func (c Config) singBoxJSON(socksPort int) ([]byte, error) {
	outbound := map[string]any{
		"type":        "vless",
		"tag":         "proxy",
		"server":      c.Server,
		"server_port": c.Port,
		"uuid":        c.UUID,
	}
	if c.Flow != "" {
		outbound["flow"] = c.Flow
	}
	if tls := c.tlsJSON(); tls != nil {
		outbound["tls"] = tls
	}
	if tr := c.transportJSON(); tr != nil {
		outbound["transport"] = tr
	}
	cfg := map[string]any{
		"log": map[string]any{"disabled": true},
		"inbounds": []any{
			map[string]any{
				"type":        "socks",
				"tag":         "socks-in",
				"listen":      "127.0.0.1",
				"listen_port": socksPort,
			},
		},
		"outbounds": []any{outbound},
		"route": map[string]any{
			"final":                   "proxy",
			"default_domain_resolver": "local",
		},
	}
	return json.Marshal(cfg)
}

func (c Config) tlsJSON() map[string]any {
	switch c.Security {
	case "reality":
		name := c.SNI
		if name == "" {
			// sing-box uses the server address as the SNI when none is given.
			name = c.Server
		}
		return map[string]any{
			"enabled":     true,
			"server_name": name,
			"utls": map[string]any{
				"enabled":     true,
				"fingerprint": c.FP,
			},
			"reality": map[string]any{
				"enabled":    true,
				"public_key": c.PublicKey,
				"short_id":   c.ShortID,
			},
		}
	case "tls":
		tls := map[string]any{"enabled": true}
		if c.SNI != "" {
			tls["server_name"] = c.SNI
		}
		if c.FP != "" {
			tls["utls"] = map[string]any{"enabled": true, "fingerprint": c.FP}
		}
		if c.Insecure {
			tls["insecure"] = true
		}
		return tls
	default:
		return nil
	}
}

func (c Config) transportJSON() map[string]any {
	path := c.Path
	if path == "" {
		path = "/"
	}
	switch c.Transport {
	case "ws":
		tr := map[string]any{"type": "ws", "path": path}
		if c.Host != "" {
			tr["headers"] = map[string]any{"Host": c.Host}
		}
		return tr
	case "grpc":
		tr := map[string]any{"type": "grpc"}
		if c.ServiceName != "" {
			tr["service_name"] = c.ServiceName
		}
		return tr
	case "http":
		tr := map[string]any{"type": "http", "path": path}
		if c.Host != "" {
			tr["host"] = []string{c.Host}
		}
		return tr
	case "httpupgrade":
		tr := map[string]any{"type": "httpupgrade", "path": path}
		if c.Host != "" {
			tr["host"] = c.Host
		}
		return tr
	default:
		return nil
	}
}

// freeLoopbackPort asks the OS for a free TCP port on 127.0.0.1.
func freeLoopbackPort() (int, error) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	port := l.Addr().(*net.TCPAddr).Port
	if err := l.Close(); err != nil {
		return 0, err
	}
	return port, nil
}
