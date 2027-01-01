package vless

import (
	"strings"
	"testing"
)

const (
	testUUID = "11111111-2222-3333-4444-555555555555"
	// 32 zero bytes in unpadded base64url: a syntactically valid, fake REALITY key.
	testKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
)

func TestParseRealityLink(t *testing.T) {
	// The shape of a real share link: no sni, vision flow, REALITY, tcp.
	raw := "vless://" + testUUID + "@203.0.113.10:43000?encryption=none&flow=xtls-rprx-vision&security=reality&fp=chrome&pbk=" + testKey + "&sid=a1b2c3d4&spx=%2F&type=tcp&headerType=none#vless%20test%20%F0%9F%87%B1%F0%9F%87%B9"
	cfg, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.UUID != testUUID || cfg.Server != "203.0.113.10" || cfg.Port != 43000 {
		t.Fatalf("endpoint = %+v", cfg)
	}
	if cfg.Flow != "xtls-rprx-vision" || cfg.Security != "reality" || cfg.FP != "chrome" || cfg.Transport != "tcp" {
		t.Fatalf("cfg = %+v", cfg)
	}
	if cfg.PublicKey != testKey || cfg.ShortID != "a1b2c3d4" || cfg.SpiderX != "/" {
		t.Fatalf("reality = %q %q %q", cfg.PublicKey, cfg.ShortID, cfg.SpiderX)
	}
	if cfg.Name != "vless test 🇱🇹" {
		t.Fatalf("name = %q", cfg.Name)
	}
	if strings.Contains(cfg.Redacted(), testUUID) || strings.Contains(cfg.Redacted(), testKey) {
		t.Fatalf("Redacted leaks credentials: %s", cfg.Redacted())
	}
	if cfg.ServerAddr() != "203.0.113.10:43000" {
		t.Fatalf("ServerAddr = %s", cfg.ServerAddr())
	}
}

func TestParseDefaultsAndVariants(t *testing.T) {
	// security=none: plain VLESS (used by tests and local servers).
	cfg, err := Parse("vless://" + testUUID + "@127.0.0.1:443?type=tcp")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Security != "none" || cfg.Transport != "tcp" || cfg.Flow != "" {
		t.Fatalf("cfg = %+v", cfg)
	}

	// TLS with SNI and ws, padded standard base64 public key is accepted for reality too.
	cfg, err = Parse("vless://" + testUUID + "@vpn.example.com:443?security=tls&sni=cdn.example.com&type=ws&host=cdn.example.com&path=%2Fws%3Fed%3D2048&fp=firefox")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Security != "tls" || cfg.SNI != "cdn.example.com" || cfg.Transport != "ws" || cfg.Host != "cdn.example.com" || cfg.Path != "/ws?ed=2048" || cfg.FP != "firefox" {
		t.Fatalf("cfg = %+v", cfg)
	}

	// h2 is the share-link name of the http transport; grpc carries serviceName.
	cfg, err = Parse("vless://" + testUUID + "@vpn.example.com:443?security=tls&type=h2&host=a.example&path=/h2")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Transport != "http" || cfg.Host != "a.example" || cfg.Path != "/h2" {
		t.Fatalf("cfg = %+v", cfg)
	}
	cfg, err = Parse("vless://" + testUUID + "@vpn.example.com:443?security=tls&type=grpc&serviceName=svc&mode=gun")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Transport != "grpc" || cfg.ServiceName != "svc" {
		t.Fatalf("cfg = %+v", cfg)
	}

	// REALITY without fp gets the chrome fingerprint; sid is lower-cased.
	cfg, err = Parse("vless://" + testUUID + "@[2001:db8::1]:443?security=reality&pbk=" + testKey + "&sid=A1B2")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.FP != "chrome" || cfg.ShortID != "a1b2" || cfg.Server != "2001:db8::1" || cfg.ServerAddr() != "[2001:db8::1]:443" {
		t.Fatalf("cfg = %+v", cfg)
	}

	if cfg, err = Parse("Vless://" + strings.ToUpper(testUUID) + "@vpn.example.com:443?security=tls&allowInsecure=1"); err != nil || cfg.UUID != testUUID || !cfg.Insecure {
		t.Fatalf("upper-case scheme/uuid: %+v, %v", cfg, err)
	}
}

func TestParseRejects(t *testing.T) {
	good := "vless://" + testUUID + "@vpn.example.com:443?security=reality&pbk=" + testKey
	bad := []struct {
		name string
		link string
		want string
	}{
		{"scheme", "vmess://" + testUUID + "@vpn.example.com:443", "vless://"},
		{"no uuid", "vless://vpn.example.com:443", "UUID"},
		{"bad uuid", "vless://not-a-uuid@vpn.example.com:443", "UUID"},
		{"no port", "vless://" + testUUID + "@vpn.example.com", "port"},
		{"bad port", "vless://" + testUUID + "@vpn.example.com:99999", "port"},
		{"encryption", "vless://" + testUUID + "@vpn.example.com:443?encryption=aes-128-gcm", "encryption"},
		{"flow", good + "&flow=xtls-rprx-direct", "flow"},
		{"transport", "vless://" + testUUID + "@vpn.example.com:443?type=kcp", "transport"},
		{"tcp http header", "vless://" + testUUID + "@vpn.example.com:443?type=tcp&headerType=http", "headerType"},
		{"grpc multi", "vless://" + testUUID + "@vpn.example.com:443?type=grpc&mode=multi", "grpc mode"},
		{"security", "vless://" + testUUID + "@vpn.example.com:443?security=xtls", "security"},
		{"reality without key", "vless://" + testUUID + "@vpn.example.com:443?security=reality", "public key"},
		{"reality short key", "vless://" + testUUID + "@vpn.example.com:443?security=reality&pbk=AAAA", "public key"},
		{"bad sid", "vless://" + testUUID + "@vpn.example.com:443?security=reality&pbk=" + testKey + "&sid=zzzz", "short id"},
		{"long sid", "vless://" + testUUID + "@vpn.example.com:443?security=reality&pbk=" + testKey + "&sid=001122334455667788", "short id"},
	}
	for _, c := range bad {
		_, err := Parse(c.link)
		if err == nil {
			t.Errorf("%s: accepted", c.name)
			continue
		}
		if !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(c.want)) {
			t.Errorf("%s: err = %v, want it to mention %q", c.name, err, c.want)
		}
	}
}
