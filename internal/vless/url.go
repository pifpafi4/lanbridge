// Package vless turns a vless:// share link into a local SOCKS5 proxy backed by
// an embedded sing-box instance (VLESS over TLS or REALITY with uTLS, the
// xtls-rprx-vision flow and the common V2Ray transports), so that lanbridge
// does not need an external VPN client.
package vless

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

// Config is a parsed vless:// share link.
type Config struct {
	Raw string // the original link, credentials included: do not log it

	UUID   string
	Server string // host name or IP address of the VPN server
	Port   uint16

	Flow       string // "", "xtls-rprx-vision"
	Encryption string // must be "none" (or empty)

	// Security is "none", "tls" or "reality".
	Security string
	SNI      string
	FP       string // uTLS fingerprint, e.g. "chrome"
	Insecure bool   // allowInsecure=1 (skip certificate verification for tls)

	// REALITY parameters.
	PublicKey string // base64url, 32 bytes (pbk)
	ShortID   string // hex, up to 8 bytes (sid)
	SpiderX   string // spx, informational: sing-box has no such knob

	// Transport is "tcp", "ws", "grpc", "http" (h2) or "httpupgrade".
	Transport   string
	HeaderType  string // headerType of the link, "none" when unsupported
	Host        string
	Path        string
	ServiceName string
	Mode        string // grpc mode

	Name string // fragment: human-readable remark
}

// Parse reads a vless:// share link (the format v2rayN, Xray and sing-box
// clients use for import) and validates what the embedded engine can carry.
func Parse(raw string) (Config, error) {
	raw = strings.TrimSpace(raw)
	u, err := url.Parse(raw)
	if err != nil {
		return Config{}, fmt.Errorf("vless: %w", err)
	}
	if !strings.EqualFold(u.Scheme, "vless") {
		return Config{}, fmt.Errorf("vless: expected a vless:// link, got %q", u.Scheme+"://")
	}
	if u.User == nil {
		return Config{}, errors.New("vless: the link has no UUID")
	}
	cfg := Config{
		Raw:         raw,
		UUID:        strings.ToLower(u.User.Username()),
		Server:      u.Hostname(),
		Flow:        strings.TrimSpace(q(u, "flow")),
		Encryption:  strings.ToLower(strings.TrimSpace(q(u, "encryption"))),
		Security:    strings.ToLower(strings.TrimSpace(q(u, "security"))),
		SNI:         strings.TrimSpace(firstNonEmpty(q(u, "sni"), q(u, "peer"))),
		FP:          strings.TrimSpace(q(u, "fp")),
		PublicKey:   strings.TrimSpace(q(u, "pbk")),
		ShortID:     strings.ToLower(strings.TrimSpace(q(u, "sid"))),
		SpiderX:     q(u, "spx"),
		Transport:   strings.ToLower(strings.TrimSpace(q(u, "type"))),
		HeaderType:  strings.ToLower(strings.TrimSpace(q(u, "headerType"))),
		Host:        strings.TrimSpace(q(u, "host")),
		Path:        q(u, "path"),
		ServiceName: strings.TrimSpace(q(u, "serviceName")),
		Mode:        strings.ToLower(strings.TrimSpace(q(u, "mode"))),
		Name:        u.Fragment,
	}
	cfg.Insecure = q(u, "allowInsecure") == "1" || q(u, "allowInsecure") == "true" || q(u, "insecure") == "1"

	portStr := u.Port()
	if portStr == "" {
		return Config{}, errors.New("vless: the link has no port")
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || port == 0 {
		return Config{}, fmt.Errorf("vless: bad port %q", portStr)
	}
	cfg.Port = uint16(port)

	if err := cfg.validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// Redacted returns a description without the UUID and the REALITY key, safe to log.
func (c Config) Redacted() string {
	return "vless://***@" + netJoinHostPort(c.Server, c.Port)
}

// ServerAddr returns "host:port" (bracketed for IPv6).
func (c Config) ServerAddr() string {
	return netJoinHostPort(c.Server, c.Port)
}

// Summary is a one-line description for the plan printout.
func (c Config) Summary() string {
	var parts []string
	parts = append(parts, "VLESS", c.ServerAddr())
	switch c.Security {
	case "reality":
		parts = append(parts, "REALITY")
	case "tls":
		parts = append(parts, "TLS")
	}
	if c.Transport != "tcp" {
		parts = append(parts, c.Transport)
	}
	if c.Flow != "" {
		parts = append(parts, c.Flow)
	}
	return strings.Join(parts, " · ")
}

func (c *Config) validate() error {
	if !validUUID(c.UUID) {
		return errors.New("vless: the link's UUID is malformed")
	}
	if c.Server == "" {
		return errors.New("vless: the link has no server address")
	}
	if c.Encryption != "" && c.Encryption != "none" {
		return fmt.Errorf("vless: unsupported encryption %q (only none is supported)", c.Encryption)
	}
	if c.Flow != "" && c.Flow != "xtls-rprx-vision" {
		return fmt.Errorf("vless: unsupported flow %q (only xtls-rprx-vision is supported)", c.Flow)
	}

	switch c.Transport {
	case "":
		c.Transport = "tcp"
	case "tcp":
		if c.HeaderType != "" && c.HeaderType != "none" {
			return fmt.Errorf("vless: tcp headerType=%q is not supported", c.HeaderType)
		}
	case "ws", "grpc", "http", "h2", "httpupgrade":
		if c.Transport == "h2" {
			c.Transport = "http"
		}
		if c.Transport == "grpc" && c.Mode != "" && c.Mode != "gun" {
			return fmt.Errorf("vless: grpc mode=%q is not supported (only gun)", c.Mode)
		}
	default:
		return fmt.Errorf("vless: transport %q is not supported (use tcp, ws, grpc, http or httpupgrade)", c.Transport)
	}

	switch c.Security {
	case "":
		c.Security = "none"
	case "none":
	case "tls":
		if c.FP == "" {
			// Standard Go TLS is fine for plain TLS; no fingerprint needed.
		}
	case "reality":
		if c.PublicKey == "" {
			return errors.New("vless: REALITY link has no public key (pbk)")
		}
		key, err := decodeKey(c.PublicKey)
		if err != nil {
			return fmt.Errorf("vless: bad REALITY public key: %w", err)
		}
		c.PublicKey = base64.RawURLEncoding.EncodeToString(key)
		if c.ShortID != "" {
			sid, err := hex.DecodeString(c.ShortID)
			if err != nil || len(sid) > 8 {
				return errors.New("vless: bad REALITY short id (sid): expected up to 16 hex digits")
			}
		}
		if c.FP == "" {
			c.FP = "chrome" // REALITY needs a uTLS fingerprint; chrome is what links usually carry
		}
	default:
		return fmt.Errorf("vless: unsupported security %q (use reality, tls or none)", c.Security)
	}
	return nil
}

func q(u *url.URL, key string) string {
	return u.Query().Get(key)
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

// decodeKey accepts the base64 flavours REALITY public keys come in.
func decodeKey(s string) ([]byte, error) {
	for _, enc := range []*base64.Encoding{
		base64.RawURLEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.StdEncoding,
	} {
		if b, err := enc.DecodeString(s); err == nil {
			if len(b) != 32 {
				return nil, fmt.Errorf("expected 32 bytes, got %d", len(b))
			}
			return b, nil
		}
	}
	return nil, errors.New("not valid base64")
}

func validUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
				return false
			}
		}
	}
	return true
}

// netJoinHostPort avoids importing net just for one JoinHostPort call.
func netJoinHostPort(host string, port uint16) string {
	p := strconv.Itoa(int(port))
	if strings.Contains(host, ":") {
		return "[" + host + "]:" + p
	}
	return host + ":" + p
}
