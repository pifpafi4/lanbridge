// Package l2 provides raw Ethernet frame access on a single network interface.
//
// It is the only platform-specific layer of the spoofer: Npcap's wpcap.dll on
// Windows, a BPF device on macOS, an AF_PACKET socket on Linux. Everything
// above it speaks complete Ethernet frames.
package l2

import (
	"errors"
	"time"
)

// ErrNotInstalled is returned when Npcap is missing on Windows. Its license
// does not allow bundling it with other software, so users install it
// themselves from https://npcap.com/#download keeping the default "WinPcap
// API-Compatible Mode" option, which is what publishes wpcap.dll for raw frames.
var ErrNotInstalled = errors.New(`Npcap is not installed: download it from https://npcap.com/#download and keep "WinPcap API-Compatible Mode" enabled`)

// ErrNeedAdmin is returned when Npcap is present but the adapter cannot be opened.
var ErrNeedAdmin = errors.New("Npcap could not open the adapter: Administrator rights are required (Npcap keeps adapters admin-only by default)")

// Backend is a raw Ethernet handle bound to one interface.
type Backend interface {
	// Recv returns the next frame, or (nil, nil) when the timeout expires.
	// Frames are complete Ethernet frames, including the 14-byte header.
	Recv(timeout time.Duration) ([]byte, error)
	// Send writes one complete Ethernet frame to the interface.
	Send(frame []byte) error
	Close() error
}
