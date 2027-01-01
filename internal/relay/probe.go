package relay

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"time"

	"github.com/pifpafi4/lanbridge/internal/socks5"
)

// ExitIP asks public "what is my IP" services, through the proxy, which
// address they see: the one the targets' traffic will appear to come from.
func ExitIP(ctx context.Context, d *socks5.Dialer) (string, error) {
	var last error
	for _, host := range []string{"api.ipify.org:80", "checkip.amazonaws.com:80"} {
		ip, err := probeExit(ctx, d, host)
		if err == nil {
			return ip, nil
		}
		last = err
	}
	if last == nil {
		last = ErrNoExitIP
	}
	return "", last
}

func probeExit(ctx context.Context, d *socks5.Dialer, hostport string) (string, error) {
	conn, err := d.DialContext(ctx, hostport)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(8 * time.Second))
	host, _, _ := strings.Cut(hostport, ":")
	if _, err := io.WriteString(conn, "GET / HTTP/1.0\r\nHost: "+host+"\r\nUser-Agent: lanbridge\r\n\r\n"); err != nil {
		return "", err
	}
	body, err := io.ReadAll(io.LimitReader(conn, 512))
	if err != nil {
		return "", err
	}
	text := string(body)
	if i := strings.Index(text, "\r\n\r\n"); i >= 0 {
		text = text[i+4:]
	}
	text = strings.TrimSpace(text)
	ip, err := netip.ParseAddr(text)
	if err != nil {
		return "", fmt.Errorf("%s: unexpected reply %q", hostport, text)
	}
	return ip.String(), nil
}

// ErrNoExitIP is returned when no probe host could be reached.
var ErrNoExitIP = errors.New("no exit IP could be determined")
