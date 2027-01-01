//go:build linux

package l2

import (
	"errors"
	"net"
	"os"
	"time"

	"github.com/mdlayher/packet"
)

// Open returns a raw-frame handle on an interface such as "eth0" or "wlan0".
// It needs CAP_NET_RAW, which root has.
func Open(ifname string) (Backend, error) {
	ifi, err := net.InterfaceByName(ifname)
	if err != nil {
		return nil, err
	}
	// ETH_P_ALL in host byte order: every frame received by and sent from the interface.
	c, err := packet.Listen(ifi, packet.Raw, 0x0003, nil)
	if err != nil {
		return nil, err
	}
	return &packetBackend{c: c}, nil
}

type packetBackend struct{ c *packet.Conn }

func (b *packetBackend) Recv(timeout time.Duration) ([]byte, error) {
	buf := make([]byte, 65535)
	if err := b.c.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		return nil, err
	}
	n, _, err := b.c.ReadFrom(buf)
	if err != nil {
		if errors.Is(err, os.ErrDeadlineExceeded) {
			return nil, nil
		}
		return nil, err
	}
	return buf[:n], nil
}

func (b *packetBackend) Send(frame []byte) error {
	if len(frame) < 14 {
		return errors.New("l2: frame shorter than an Ethernet header")
	}
	_, err := b.c.WriteTo(frame, &packet.Addr{HardwareAddr: net.HardwareAddr(frame[0:6])})
	return err
}

func (b *packetBackend) Close() error { return b.c.Close() }
