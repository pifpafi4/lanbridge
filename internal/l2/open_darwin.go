//go:build darwin

package l2

import (
	"errors"
	"fmt"
	"runtime"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Open returns a raw-frame handle on a BPF device bound to an interface such as
// "en0". Wi-Fi shows up as Ethernet (DLT_EN10MB). It needs root: /dev/bpf is
// root-only by default.
func Open(ifname string) (Backend, error) {
	return openBPF(ifname)
}

// ioctl requests from <sys/bpf.h>; the record header layout is in bpf_record.go.
// Both were verified on Apple Silicon in lite-kit-MITM.
const (
	biocSBufLen   = 0xc0044266
	biocGBufLen   = 0x40044266
	biocGDLT      = 0x4004426a
	biocSetIf     = 0x8020426c
	biocFlush     = 0x20004268
	biocSSeeSent  = 0x80044277
	biocImmediate = 0x80044270
	dltEn10MB     = 1

	ifreqSize = 32 // struct ifreq: ifr_name[16] + 16 bytes of union
)

type bpfBackend struct {
	fd      int
	bufsize int
	rest    []byte // parsed but not yet consumed part of the last read
}

func openBPF(ifname string) (*bpfBackend, error) {
	var lastErr error
	for _, path := range bpfDevices() {
		fd, err := unix.Open(path, unix.O_RDWR, 0)
		if err != nil {
			lastErr = err
			continue
		}
		// The buffer size must be set before the bind; a refused request is not fatal.
		_ = unix.IoctlSetInt(fd, biocSBufLen, 1<<16)
		if err := bindBPF(fd, ifname); err != nil {
			unix.Close(fd)
			lastErr = err
			continue
		}
		b, err := newBPFBackend(fd, ifname)
		if err != nil {
			unix.Close(fd)
			return nil, err
		}
		return b, nil
	}
	if lastErr == nil {
		lastErr = errors.New("no /dev/bpf device could be opened")
	}
	return nil, fmt.Errorf("l2: BPF on %s: %w (root is required to open /dev/bpf)", ifname, lastErr)
}

func bpfDevices() []string {
	paths := []string{"/dev/bpf"}
	for i := 0; i < 16; i++ {
		paths = append(paths, fmt.Sprintf("/dev/bpf%d", i))
	}
	return paths
}

func bindBPF(fd int, ifname string) error {
	if len(ifname) >= 16 {
		return fmt.Errorf("interface name %q is too long", ifname)
	}
	var ifr [ifreqSize]byte
	copy(ifr[:], ifname)
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), biocSetIf, uintptr(unsafe.Pointer(&ifr[0])))
	runtime.KeepAlive(&ifr)
	if errno != 0 {
		return errno
	}
	return nil
}

func newBPFBackend(fd int, ifname string) (*bpfBackend, error) {
	dlt, err := unix.IoctlGetInt(fd, biocGDLT)
	if err != nil {
		return nil, err
	}
	if dlt != dltEn10MB {
		return nil, fmt.Errorf("l2: %s: datalink type %d, want Ethernet (1)", ifname, dlt)
	}
	size, err := unix.IoctlGetInt(fd, biocGBufLen)
	if err != nil || size <= 0 {
		size = 1 << 16
	}
	// Immediate mode: a frame is delivered at once instead of waiting for the buffer to fill.
	_ = unix.IoctlSetInt(fd, biocImmediate, 1)
	// Do not loop our own outgoing frames back to us.
	_ = unix.IoctlSetInt(fd, biocSSeeSent, 0)
	_ = unix.IoctlSetInt(fd, biocFlush, 1)
	if err := unix.SetNonblock(fd, true); err != nil {
		return nil, err
	}
	return &bpfBackend{fd: fd, bufsize: size}, nil
}

func (b *bpfBackend) Recv(timeout time.Duration) ([]byte, error) {
	for {
		if frame, rest, ok := bpfRecord(b.rest); ok {
			b.rest = rest
			return frame, nil
		}
		fds := []unix.PollFd{{Fd: int32(b.fd), Events: unix.POLLIN}}
		_, err := unix.Poll(fds, int(timeout.Milliseconds()))
		if err != nil {
			if err == unix.EINTR {
				return nil, nil
			}
			return nil, err
		}
		if fds[0].Revents&unix.POLLIN == 0 {
			return nil, nil
		}
		buf := make([]byte, b.bufsize+len(b.rest))
		copy(buf, b.rest)
		n, err := unix.Read(b.fd, buf[len(b.rest):])
		if err != nil {
			if err == unix.EAGAIN {
				return nil, nil
			}
			return nil, err
		}
		b.rest = buf[:len(b.rest)+n]
	}
}

func (b *bpfBackend) Send(frame []byte) error {
	for len(frame) > 0 {
		n, err := unix.Write(b.fd, frame)
		if err != nil {
			if err == unix.EINTR {
				continue
			}
			return err
		}
		frame = frame[n:]
	}
	return nil
}

func (b *bpfBackend) Close() error {
	return unix.Close(b.fd)
}
