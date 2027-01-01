package socks5

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

// TestLiveSOCKS talks to a real proxy. Set LANBRIDGE_LIVE_SOCKS=127.0.0.1:10808
// (the local SOCKS5 of a running VPN client) to run it.
func TestLiveSOCKS(t *testing.T) {
	proxy := os.Getenv("LANBRIDGE_LIVE_SOCKS")
	if proxy == "" {
		t.Skip("set LANBRIDGE_LIVE_SOCKS to run against a real SOCKS5 proxy")
	}
	d := &Dialer{Proxy: proxy, Timeout: 10 * time.Second}

	// TCP CONNECT by domain name, then a plain HTTP request for the exit IP.
	conn, err := d.DialContext(context.Background(), "api.ipify.org:80")
	if err != nil {
		t.Fatalf("CONNECT api.ipify.org:80: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	io.WriteString(conn, "GET / HTTP/1.0\r\nHost: api.ipify.org\r\n\r\n")
	body, err := io.ReadAll(io.LimitReader(conn, 4096))
	if err != nil {
		t.Fatalf("reading HTTP reply: %v", err)
	}
	parts := strings.SplitN(string(body), "\r\n\r\n", 2)
	if len(parts) != 2 || !strings.Contains(parts[0], "200") {
		t.Fatalf("unexpected HTTP reply: %q", body)
	}
	exitIP := strings.TrimSpace(parts[1])
	if net.ParseIP(exitIP) == nil {
		t.Fatalf("exit IP reply is not an IP: %q", exitIP)
	}
	t.Logf("exit IP through %s: %s", proxy, exitIP)

	// UDP ASSOCIATE: a DNS query to 1.1.1.1 through the proxy.
	u, err := d.ListenUDP(context.Background())
	if err != nil {
		t.Fatalf("UDP ASSOCIATE: %v", err)
	}
	defer u.Close()
	query := dnsQuery("example.com")
	if err := u.WriteTo(query, "1.1.1.1:53"); err != nil {
		t.Fatalf("UDP write: %v", err)
	}
	u.SetReadDeadline(time.Now().Add(10 * time.Second))
	buf := make([]byte, 2048)
	n, from, err := u.ReadFrom(buf)
	if err != nil {
		t.Fatalf("UDP read: %v", err)
	}
	if n < 12 || binary.BigEndian.Uint16(buf[:2]) != 0x1234 {
		t.Fatalf("not a DNS reply to our query: % x", buf[:min(n, 16)])
	}
	if an := binary.BigEndian.Uint16(buf[6:8]); an == 0 {
		t.Fatalf("DNS reply from %s has no answers: % x", from, buf[:n])
	}
	t.Logf("UDP DNS through %s: %d bytes from %s", proxy, n, from)
}

func dnsQuery(name string) []byte {
	msg := []byte{0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, label := range strings.Split(name, ".") {
		msg = append(msg, byte(len(label)))
		msg = append(msg, label...)
	}
	msg = append(msg, 0, 0, 1, 0, 1)
	return msg
}
