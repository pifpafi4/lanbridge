// Package socks5 is a small SOCKS5 client: TCP CONNECT and UDP ASSOCIATE with
// optional username/password authentication. It covers what lanbridge needs
// from the local SOCKS5 server of a VPN client such as v2rayN (sing-box core).
package socks5

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"time"
)

const (
	Version         = 5
	CmdConnect      = 1
	CmdUDPAssociate = 3

	AtypIPv4   = 1
	AtypDomain = 3
	AtypIPv6   = 4

	defaultTimeout = 10 * time.Second
	maxUDPDatagram = 65535
)

// ReplyError is a SOCKS5 reply with a non-zero status code.
type ReplyError struct {
	Code byte
}

func (e *ReplyError) Error() string {
	return "socks5: proxy replied " + replyText(e.Code)
}

func replyText(code byte) string {
	switch code {
	case 0x01:
		return "general failure (0x01)"
	case 0x02:
		return "connection not allowed by ruleset (0x02)"
	case 0x03:
		return "network unreachable (0x03)"
	case 0x04:
		return "host unreachable (0x04)"
	case 0x05:
		return "connection refused (0x05)"
	case 0x06:
		return "TTL expired (0x06)"
	case 0x07:
		return "command not supported (0x07)"
	case 0x08:
		return "address type not supported (0x08)"
	}
	return fmt.Sprintf("code 0x%02x", code)
}

// Dialer dials through a SOCKS5 proxy. The zero value is not usable; set
// Proxy at least.
type Dialer struct {
	Proxy    string // host:port of the SOCKS5 server, e.g. 127.0.0.1:10808
	Username string
	Password string
	Timeout  time.Duration // dial and handshake timeout; 10 s when zero
}

func (d *Dialer) timeout() time.Duration {
	if d.Timeout > 0 {
		return d.Timeout
	}
	return defaultTimeout
}

// DialContext opens a TCP connection to address ("host:port"; host may be a
// domain name, which the proxy resolves) through the proxy.
func (d *Dialer) DialContext(ctx context.Context, address string) (net.Conn, error) {
	host, port, err := splitHostPort(address)
	if err != nil {
		return nil, err
	}
	conn, err := d.open(ctx)
	if err != nil {
		return nil, err
	}
	req := []byte{Version, CmdConnect, 0}
	req, err = appendAddr(req, host, port)
	if err != nil {
		conn.Close()
		return nil, err
	}
	if _, err := conn.Write(req); err != nil {
		conn.Close()
		return nil, fmt.Errorf("socks5: CONNECT %s: %w", address, err)
	}
	if _, _, err := readReply(conn); err != nil {
		conn.Close()
		return nil, fmt.Errorf("socks5: CONNECT %s: %w", address, err)
	}
	return conn, nil
}

// open dials the proxy and completes the method negotiation.
func (d *Dialer) open(ctx context.Context) (net.Conn, error) {
	if d.Proxy == "" {
		return nil, errors.New("socks5: proxy address is not set")
	}
	nd := net.Dialer{Timeout: d.timeout()}
	conn, err := nd.DialContext(ctx, "tcp", d.Proxy)
	if err != nil {
		return nil, fmt.Errorf("socks5: dialing proxy %s: %w", d.Proxy, err)
	}
	if err := conn.SetDeadline(time.Now().Add(d.timeout())); err != nil {
		conn.Close()
		return nil, err
	}
	if err := d.negotiate(conn); err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

func (d *Dialer) negotiate(conn net.Conn) error {
	methods := []byte{0x00}
	if d.Username != "" || d.Password != "" {
		methods = append(methods, 0x02)
	}
	if _, err := conn.Write(append([]byte{Version, byte(len(methods))}, methods...)); err != nil {
		return fmt.Errorf("socks5: greeting: %w", err)
	}
	var resp [2]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		return fmt.Errorf("socks5: greeting: %w", err)
	}
	if resp[0] != Version {
		return fmt.Errorf("socks5: proxy speaks version %d, not 5", resp[0])
	}
	switch resp[1] {
	case 0x00:
		return nil
	case 0x02:
		return d.authenticate(conn)
	case 0xff:
		return errors.New("socks5: proxy accepts none of the offered authentication methods")
	}
	return fmt.Errorf("socks5: proxy chose unsupported authentication method 0x%02x", resp[1])
}

func (d *Dialer) authenticate(conn net.Conn) error {
	if len(d.Username) > 255 || len(d.Password) > 255 {
		return errors.New("socks5: username and password are limited to 255 bytes")
	}
	msg := []byte{0x01, byte(len(d.Username))}
	msg = append(msg, d.Username...)
	msg = append(msg, byte(len(d.Password)))
	msg = append(msg, d.Password...)
	if _, err := conn.Write(msg); err != nil {
		return fmt.Errorf("socks5: authentication: %w", err)
	}
	var resp [2]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		return fmt.Errorf("socks5: authentication: %w", err)
	}
	if resp[1] != 0x00 {
		return errors.New("socks5: authentication failed")
	}
	return nil
}

// ListenUDP asks the proxy for a UDP relay (UDP ASSOCIATE). Send datagrams
// with (*UDPConn).WriteTo and receive them with ReadFrom.
func (d *Dialer) ListenUDP(ctx context.Context) (*UDPConn, error) {
	conn, err := d.open(ctx)
	if err != nil {
		return nil, err
	}
	// The address a client should send from is not known in advance (NAT);
	// the unspecified address is what RFC 1928 suggests.
	req := []byte{Version, CmdUDPAssociate, 0, AtypIPv4, 0, 0, 0, 0, 0, 0}
	if _, err := conn.Write(req); err != nil {
		conn.Close()
		return nil, fmt.Errorf("socks5: UDP ASSOCIATE: %w", err)
	}
	host, port, err := readReply(conn)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("socks5: UDP ASSOCIATE: %w", err)
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		conn.Close()
		return nil, err
	}
	// Servers commonly answer 0.0.0.0:port; the relay lives on the proxy host.
	if ip, err := netip.ParseAddr(host); err == nil && ip.IsUnspecified() {
		phost, _, err := net.SplitHostPort(d.Proxy)
		if err != nil {
			conn.Close()
			return nil, fmt.Errorf("socks5: proxy address %q: %w", d.Proxy, err)
		}
		host = phost
	}
	relay, err := net.ResolveUDPAddr("udp", net.JoinHostPort(host, strconv.Itoa(int(port))))
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("socks5: UDP relay address: %w", err)
	}
	udp, err := net.DialUDP("udp", nil, relay)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("socks5: UDP relay %s: %w", relay, err)
	}
	return &UDPConn{control: conn, conn: udp, buf: make([]byte, maxUDPDatagram)}, nil
}

// UDPConn is a UDP association with a SOCKS5 proxy. It is not safe for
// concurrent use by several writers; concurrent WriteTo and ReadFrom are fine.
type UDPConn struct {
	control net.Conn
	conn    *net.UDPConn
	buf     []byte
}

// WriteTo sends one datagram to address ("host:port"; host may be a domain
// name, which the proxy resolves).
func (c *UDPConn) WriteTo(payload []byte, address string) error {
	host, port, err := splitHostPort(address)
	if err != nil {
		return err
	}
	hdr := make([]byte, 0, 4+1+len(host)+2)
	hdr = append(hdr, 0, 0, 0) // RSV RSV FRAG: no fragmentation
	hdr, err = appendAddr(hdr, host, port)
	if err != nil {
		return err
	}
	if len(hdr)+len(payload) > maxUDPDatagram {
		return errors.New("socks5: datagram too large")
	}
	buf := make([]byte, len(hdr)+len(payload))
	copy(buf, hdr)
	copy(buf[len(hdr):], payload)
	if _, err := c.conn.Write(buf); err != nil {
		return fmt.Errorf("socks5: UDP write: %w", err)
	}
	return nil
}

// ReadFrom receives one datagram into p and returns its payload and source
// address. Fragmented datagrams (unused in practice) are skipped.
func (c *UDPConn) ReadFrom(p []byte) (int, string, error) {
	for {
		n, err := c.conn.Read(c.buf)
		if err != nil {
			return 0, "", err
		}
		b := c.buf[:n]
		if len(b) < 4 {
			continue
		}
		if b[2] != 0 {
			continue // FRAG: only unfragmented datagrams are supported
		}
		r := bytes.NewReader(b[4:])
		host, port, err := readAddr(r, b[3])
		if err != nil {
			continue
		}
		payload := b[len(b)-r.Len():]
		k := copy(p, payload)
		return k, net.JoinHostPort(host, strconv.Itoa(int(port))), nil
	}
}

// Close ends the association and closes the relay socket.
func (c *UDPConn) Close() error {
	err := c.conn.Close()
	if cerr := c.control.Close(); err == nil {
		err = cerr
	}
	return err
}

// SetReadDeadline sets the deadline of the relay socket.
func (c *UDPConn) SetReadDeadline(t time.Time) error { return c.conn.SetReadDeadline(t) }

// appendAddr encodes a host and port in SOCKS5 address form. A host that is
// not an IP address is sent as a domain name for the proxy to resolve.
func appendAddr(b []byte, host string, port uint16) ([]byte, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.Is4() {
			a := ip.As4()
			b = append(b, AtypIPv4)
			b = append(b, a[:]...)
		} else {
			a := ip.As16()
			b = append(b, AtypIPv6)
			b = append(b, a[:]...)
		}
	} else {
		if host == "" || len(host) > 255 {
			return nil, fmt.Errorf("socks5: invalid host name %q", host)
		}
		b = append(b, AtypDomain, byte(len(host)))
		b = append(b, host...)
	}
	return binary.BigEndian.AppendUint16(b, port), nil
}

// readReply reads a SOCKS5 reply from the control connection and returns the
// address the proxy reports in it.
func readReply(r io.Reader) (string, uint16, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return "", 0, err
	}
	if hdr[0] != Version {
		return "", 0, fmt.Errorf("socks5: reply has version %d", hdr[0])
	}
	if hdr[1] != 0 {
		return "", 0, &ReplyError{Code: hdr[1]}
	}
	return readAddr(r, hdr[3])
}

func readAddr(r io.Reader, atyp byte) (string, uint16, error) {
	var host string
	switch atyp {
	case AtypIPv4:
		var b [4]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return "", 0, err
		}
		host = netip.AddrFrom4(b).String()
	case AtypIPv6:
		var b [16]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return "", 0, err
		}
		host = netip.AddrFrom16(b).String()
	case AtypDomain:
		var l [1]byte
		if _, err := io.ReadFull(r, l[:]); err != nil {
			return "", 0, err
		}
		d := make([]byte, l[0])
		if _, err := io.ReadFull(r, d); err != nil {
			return "", 0, err
		}
		host = string(d)
	default:
		return "", 0, fmt.Errorf("socks5: unknown address type 0x%02x", atyp)
	}
	var p [2]byte
	if _, err := io.ReadFull(r, p[:]); err != nil {
		return "", 0, err
	}
	return host, binary.BigEndian.Uint16(p[:]), nil
}

func splitHostPort(address string) (string, uint16, error) {
	host, portStr, err := net.SplitHostPort(address)
	if err != nil {
		return "", 0, fmt.Errorf("socks5: %q: %w", address, err)
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		return "", 0, fmt.Errorf("socks5: %q: bad port", address)
	}
	if host == "" {
		return "", 0, fmt.Errorf("socks5: %q: missing host", address)
	}
	return host, uint16(port), nil
}
