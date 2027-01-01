package socks5

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeProxy is a minimal SOCKS5 server for tests: CONNECT and UDP ASSOCIATE,
// optional username/password, and a host map that stands in for DNS.
type fakeProxy struct {
	ln      net.Listener
	user    string
	pass    string
	domains map[string]string // host name -> host to actually connect to
	blocked map[string]byte   // host name -> reply code
	mu      sync.Mutex
	atyp    []byte
	cmds    []byte
}

func startFakeProxy(t *testing.T, user, pass string, domains map[string]string, blocked map[string]byte) *fakeProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &fakeProxy{ln: ln, user: user, pass: pass, domains: domains, blocked: blocked}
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

func (p *fakeProxy) addr() string { return p.ln.Addr().String() }

func (p *fakeProxy) seen() (atyp, cmds []byte) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]byte(nil), p.atyp...), append([]byte(nil), p.cmds...)
}

func (p *fakeProxy) record(atyp, cmd byte) {
	p.mu.Lock()
	p.atyp = append(p.atyp, atyp)
	p.cmds = append(p.cmds, cmd)
	p.mu.Unlock()
}

func (p *fakeProxy) serve(c net.Conn) {
	defer c.Close()
	var hdr [2]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil || hdr[0] != Version {
		return
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(c, methods); err != nil {
		return
	}
	if p.user != "" {
		ok := false
		for _, m := range methods {
			ok = ok || m == 0x02
		}
		if !ok {
			c.Write([]byte{Version, 0xff})
			return
		}
		c.Write([]byte{Version, 0x02})
		var v [2]byte
		if _, err := io.ReadFull(c, v[:]); err != nil {
			return
		}
		u := make([]byte, v[1])
		if _, err := io.ReadFull(c, u); err != nil {
			return
		}
		var pl [1]byte
		if _, err := io.ReadFull(c, pl[:]); err != nil {
			return
		}
		pw := make([]byte, pl[0])
		if _, err := io.ReadFull(c, pw); err != nil {
			return
		}
		if string(u) != p.user || string(pw) != p.pass {
			c.Write([]byte{0x01, 0x01})
			return
		}
		c.Write([]byte{0x01, 0x00})
	} else {
		c.Write([]byte{Version, 0x00})
	}

	var req [4]byte
	if _, err := io.ReadFull(c, req[:]); err != nil || req[0] != Version {
		return
	}
	atyp, cmd := req[3], req[1]
	p.record(atyp, cmd)
	host, port, err := readAddr(c, atyp)
	if err != nil {
		return
	}
	if cmd == CmdConnect {
		p.connect(c, host, port)
		return
	}
	if cmd == CmdUDPAssociate {
		p.associate(c, host, port)
	}
}

func (p *fakeProxy) connect(c net.Conn, host string, port uint16) {
	if code, ok := p.blocked[host]; ok {
		c.Write([]byte{Version, code, 0, AtypIPv4, 0, 0, 0, 0, 0, 0})
		return
	}
	if real, ok := p.domains[host]; ok {
		host = real
	}
	target, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(int(port))), 2*time.Second)
	if err != nil {
		c.Write([]byte{Version, 0x05, 0, AtypIPv4, 0, 0, 0, 0, 0, 0})
		return
	}
	defer target.Close()
	c.Write([]byte{Version, 0x00, 0, AtypIPv4, 0, 0, 0, 0, 0, 0})
	done := make(chan struct{})
	go func() { io.Copy(target, c); target.(*net.TCPConn).CloseWrite(); close(done) }()
	io.Copy(c, target)
	<-done
}

func (p *fakeProxy) associate(c net.Conn, _ string, _ uint16) {
	relay, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		c.Write([]byte{Version, 0x01, 0, AtypIPv4, 0, 0, 0, 0, 0, 0})
		return
	}
	defer relay.Close()
	// Reply with 0.0.0.0:port, as real proxies tend to; the client has to use
	// the proxy's host.
	ua := relay.LocalAddr().(*net.UDPAddr)
	var reply []byte
	reply = append(reply, Version, 0x00, 0, AtypIPv4, 0, 0, 0, 0)
	reply = binary.BigEndian.AppendUint16(reply, uint16(ua.Port))
	c.Write(reply)

	go func() {
		// The association lives as long as the control connection.
		io.Copy(io.Discard, c)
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
		host, port, err := readAddr(r, buf[3])
		if err != nil {
			continue
		}
		if real, ok := p.domains[host]; ok {
			host = real
		}
		payload := make([]byte, r.Len())
		io.ReadFull(r, payload)
		go func() {
			up, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: net.ParseIP(host), Port: int(port)})
			if err != nil {
				return
			}
			defer up.Close()
			up.SetDeadline(time.Now().Add(2 * time.Second))
			if _, err := up.Write(payload); err != nil {
				return
			}
			resp := make([]byte, 65535)
			n, err := up.Read(resp)
			if err != nil {
				return
			}
			hdr := []byte{0, 0, 0}
			hdr, _ = appendAddr(hdr, up.RemoteAddr().(*net.UDPAddr).IP.String(), port)
			out := append(hdr, resp[:n]...)
			relay.WriteToUDP(out, client)
		}()
	}
}

func startTCPEcho(t *testing.T) string {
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

func startUDPEcho(t *testing.T) string {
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

func TestConnectIPv4(t *testing.T) {
	echo := startTCPEcho(t)
	p := startFakeProxy(t, "", "", nil, nil)
	d := &Dialer{Proxy: p.addr(), Timeout: 2 * time.Second}
	conn, err := d.DialContext(context.Background(), echo)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 5)
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "hello" {
		t.Fatalf("echo = %q", buf)
	}
	atyp, cmds := p.seen()
	if len(atyp) != 1 || atyp[0] != AtypIPv4 || cmds[0] != CmdConnect {
		t.Fatalf("asked atyp %v cmds %v", atyp, cmds)
	}
}

func TestConnectDomain(t *testing.T) {
	echo := startTCPEcho(t)
	_, port, _ := net.SplitHostPort(echo)
	p := startFakeProxy(t, "", "", map[string]string{"echo.test": "127.0.0.1"}, nil)
	d := &Dialer{Proxy: p.addr(), Timeout: 2 * time.Second}
	conn, err := d.DialContext(context.Background(), net.JoinHostPort("echo.test", port))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.Write([]byte("hi"))
	buf := make([]byte, 2)
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "hi" {
		t.Fatalf("echo = %q, %v", buf, err)
	}
	atyp, _ := p.seen()
	if len(atyp) != 1 || atyp[0] != AtypDomain {
		t.Fatalf("asked atyp %v, want domain", atyp)
	}
}

func TestConnectReplyError(t *testing.T) {
	p := startFakeProxy(t, "", "", nil, map[string]byte{"blocked.test": 0x02})
	d := &Dialer{Proxy: p.addr(), Timeout: 2 * time.Second}
	_, err := d.DialContext(context.Background(), "blocked.test:80")
	if err == nil {
		t.Fatal("expected an error")
	}
	var re *ReplyError
	if !errors.As(err, &re) || re.Code != 0x02 {
		t.Fatalf("err = %v, want reply code 2", err)
	}
	if !strings.Contains(err.Error(), "ruleset") {
		t.Fatalf("err = %v", err)
	}
}

func TestAuth(t *testing.T) {
	echo := startTCPEcho(t)
	p := startFakeProxy(t, "user", "secret", nil, nil)

	good := &Dialer{Proxy: p.addr(), Username: "user", Password: "secret", Timeout: 2 * time.Second}
	conn, err := good.DialContext(context.Background(), echo)
	if err != nil {
		t.Fatalf("good creds: %v", err)
	}
	conn.Close()

	bad := &Dialer{Proxy: p.addr(), Username: "user", Password: "wrong", Timeout: 2 * time.Second}
	if _, err := bad.DialContext(context.Background(), echo); err == nil || !strings.Contains(err.Error(), "authentication") {
		t.Fatalf("bad creds: %v", err)
	}

	none := &Dialer{Proxy: p.addr(), Timeout: 2 * time.Second}
	if _, err := none.DialContext(context.Background(), echo); err == nil || !strings.Contains(err.Error(), "authentication methods") {
		t.Fatalf("no creds: %v", err)
	}
}

func TestUDPAssociate(t *testing.T) {
	echo := startUDPEcho(t)
	host, port, _ := net.SplitHostPort(echo)
	p := startFakeProxy(t, "", "", map[string]string{"echo.test": "127.0.0.1"}, nil)
	d := &Dialer{Proxy: p.addr(), Timeout: 2 * time.Second}
	u, err := d.ListenUDP(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()

	for _, dst := range []string{echo, net.JoinHostPort("echo.test", port)} {
		if err := u.WriteTo([]byte("ping"), dst); err != nil {
			t.Fatalf("%s: %v", dst, err)
		}
		buf := make([]byte, 64)
		u.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, from, err := u.ReadFrom(buf)
		if err != nil {
			t.Fatalf("%s: %v", dst, err)
		}
		if string(buf[:n]) != "ping" {
			t.Fatalf("%s: payload %q", dst, buf[:n])
		}
		if want := net.JoinHostPort(host, port); from != want {
			t.Fatalf("%s: from = %q, want %q", dst, from, want)
		}
	}
	atyp, cmds := p.seen()
	if len(cmds) != 1 || cmds[0] != CmdUDPAssociate {
		t.Fatalf("cmds %v", cmds)
	}
	if len(atyp) != 1 || atyp[0] != AtypIPv4 {
		t.Fatalf("associate request atyp %v", atyp)
	}
}

func TestProxyDown(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	d := &Dialer{Proxy: addr, Timeout: time.Second}
	if _, err := d.DialContext(context.Background(), "127.0.0.1:80"); err == nil {
		t.Fatal("expected an error")
	}
}

func TestBadProxyAddress(t *testing.T) {
	if _, err := (&Dialer{}).DialContext(context.Background(), "127.0.0.1:80"); err == nil {
		t.Fatal("empty proxy address must fail")
	}
	if _, err := (&Dialer{Proxy: "127.0.0.1:1"}).DialContext(context.Background(), "nohost"); err == nil {
		t.Fatal("address without a port must fail")
	}
}
