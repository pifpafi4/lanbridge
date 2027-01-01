//go:build windows

package l2

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	dltEn10MB = 1 // Ethernet; Npcap reports it for Wi-Fi adapters too
	afINET    = 2
	afINET6   = 23
	errbufLen = 256 // PCAP_ERRBUF_SIZE
)

var (
	loadOnce sync.Once
	lib      *pcap
	loadErr  error
)

// pcap is the loaded wpcap.dll with the functions the backend needs.
type pcap struct {
	dll *windows.DLL

	libVersion, geterr, findalldevs, freealldevs  *windows.Proc
	setSnaplen, setPromisc, setTimeout, activate  *windows.Proc
	openLive, close, datalink, nextEx, sendpacket *windows.Proc

	// Only Npcap's libpcap has these; the old WinPcap takes the pcap_open_live fallback.
	create, setImmediate, setMinCopy *windows.Proc
}

// Load loads wpcap.dll (once per process) and returns it.
func Load() (*pcap, error) {
	loadOnce.Do(func() { lib, loadErr = loadLib() })
	return lib, loadErr
}

// Installed reports whether Npcap's wpcap.dll is in place. Needs no privileges.
func Installed() bool {
	_, err := os.Stat(wpcapPath())
	return err == nil
}

// Version returns the Npcap/libpcap version string, or "" when it is not installed.
func Version() string {
	p, err := Load()
	if err != nil {
		return ""
	}
	return p.Version()
}

func wpcapPath() string {
	sysdir, err := windows.GetSystemDirectory()
	if err != nil || sysdir == "" {
		return ""
	}
	return sysdir + `\Npcap\wpcap.dll`
}

var (
	kernel32           = windows.NewLazySystemDLL("kernel32.dll")
	procLoadLibraryExW = kernel32.NewProc("LoadLibraryExW")

	loadLibrarySearchDLLLoadDir  uintptr = 0x00000100
	loadLibrarySearchDefaultDirs uintptr = 0x00001000
)

// loadDLL loads a DLL by full path in a way that also searches the DLL's own
// directory for its dependencies: wpcap.dll imports Packet.dll from
// System32\Npcap, which the default search order does not cover.
func loadDLL(path string) (*windows.DLL, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, _, errno := syscall.SyscallN(procLoadLibraryExW.Addr(), uintptr(unsafe.Pointer(p)), 0,
		loadLibrarySearchDLLLoadDir|loadLibrarySearchDefaultDirs)
	runtime.KeepAlive(p)
	if h == 0 {
		return nil, errno
	}
	return &windows.DLL{Name: path, Handle: windows.Handle(h)}, nil
}

func loadLib() (*pcap, error) {
	path := wpcapPath()
	if !Installed() {
		return nil, ErrNotInstalled
	}
	dll, err := loadDLL(path)
	if err != nil {
		if errors.Is(err, windows.ERROR_BAD_EXE_FORMAT) {
			return nil, fmt.Errorf("%w (%s does not match this process: reinstall Npcap for its bitness)", ErrNotInstalled, path)
		}
		return nil, fmt.Errorf("loading %s: %w", path, err)
	}
	p := &pcap{dll: dll}
	required := []struct {
		name string
		dst  **windows.Proc
	}{
		{"pcap_geterr", &p.geterr}, {"pcap_findalldevs", &p.findalldevs}, {"pcap_freealldevs", &p.freealldevs},
		{"pcap_set_snaplen", &p.setSnaplen}, {"pcap_set_promisc", &p.setPromisc}, {"pcap_set_timeout", &p.setTimeout},
		{"pcap_activate", &p.activate}, {"pcap_open_live", &p.openLive}, {"pcap_close", &p.close},
		{"pcap_datalink", &p.datalink}, {"pcap_next_ex", &p.nextEx}, {"pcap_sendpacket", &p.sendpacket},
	}
	for _, f := range required {
		proc, err := dll.FindProc(f.name)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		*f.dst = proc
	}
	p.libVersion, _ = dll.FindProc("pcap_lib_version")
	p.create, _ = dll.FindProc("pcap_create")
	p.setImmediate, _ = dll.FindProc("pcap_set_immediate_mode")
	p.setMinCopy, _ = dll.FindProc("pcap_setmintocopy")
	return p, nil
}

// Version returns the pcap_lib_version() string, e.g. "Npcap version 1.79, based on libpcap ...".
// The calls whose result is turned back into a pointer use syscall.Syscall: go
// vet's unsafeptr check only accepts the fixed-arity syscall entry points there.
func (p *pcap) Version() string {
	if p.libVersion == nil {
		return ""
	}
	r, _, _ := syscall.Syscall(p.libVersion.Addr(), 0, 0, 0, 0)
	if r == 0 {
		return ""
	}
	return windows.BytePtrToString((*byte)(unsafe.Pointer(r)))
}

// WinPcap ABI, mirrored field for field. `long` is 32-bit on Windows.
type pcapPkthdr struct {
	Sec, Usec   int32
	Caplen, Len uint32
}

type pcapAddr struct {
	Next                              *pcapAddr
	Addr, Netmask, Broadaddr, Dstaddr *byte
}

type pcapIf struct {
	Next        *pcapIf
	Name        *byte
	Description *byte
	Addresses   *pcapAddr
	Flags       uint32
}

// Device is one adapter as Npcap names it.
type Device struct {
	Name        string // e.g. \Device\NPF_{84026CDD-...}
	Description string
	Addresses   []netip.Addr
}

// FindDevices lists the adapters Npcap can open. Needs no privileges.
func (p *pcap) FindDevices() ([]Device, error) {
	var head *pcapIf
	var errbuf [errbufLen]byte
	r, _, _ := syscall.SyscallN(p.findalldevs.Addr(), uintptr(unsafe.Pointer(&head)), uintptr(unsafe.Pointer(&errbuf[0])))
	if int32(r) != 0 {
		return nil, fmt.Errorf("pcap_findalldevs: %s", cstr(&errbuf[0]))
	}
	// The list is freed before every return rather than in a defer: a defer
	// evaluates its arguments on the spot, and &head would go stale if the
	// goroutine's stack moved before the deferred call ran.
	devices, err := p.collectDevices(head)
	syscall.SyscallN(p.freealldevs.Addr(), uintptr(unsafe.Pointer(head)))
	return devices, err
}

func (p *pcap) collectDevices(head *pcapIf) ([]Device, error) {
	var out []Device
	for d := head; d != nil; d = d.Next {
		dev := Device{}
		if d.Name != nil {
			dev.Name = cstr(d.Name)
		}
		if d.Description != nil {
			dev.Description = cstr(d.Description)
		}
		for a := d.Addresses; a != nil; a = a.Next {
			if a.Addr == nil {
				continue
			}
			// sockaddr_in: family (2), port (2), address (4); sockaddr_in6:
			// family, port, flowinfo (4), then the address (16) at offset 8.
			raw := unsafe.Slice((*byte)(unsafe.Pointer(a.Addr)), 16)
			switch binary.LittleEndian.Uint16(raw) {
			case afINET:
				dev.Addresses = append(dev.Addresses, netip.AddrFrom4([4]byte(raw[4:8])))
			case afINET6:
				raw = unsafe.Slice((*byte)(unsafe.Pointer(a.Addr)), 24)
				dev.Addresses = append(dev.Addresses, netip.AddrFrom16([16]byte(raw[8:24])).Unmap())
			}
		}
		out = append(out, dev)
	}
	return out, nil
}

// openHandle activates the device in immediate mode: pcap_open_live alone holds
// frames for ~30 ms, which shows on handshakes.
func (p *pcap) openHandle(dev string) (uintptr, error) {
	name, err := windows.BytePtrFromString(dev)
	if err != nil {
		return 0, err
	}
	var errbuf [errbufLen]byte
	ebp := uintptr(unsafe.Pointer(&errbuf[0]))
	var h uintptr
	if p.create != nil && p.setImmediate != nil {
		h, _, _ = syscall.SyscallN(p.create.Addr(), uintptr(unsafe.Pointer(name)), ebp)
		runtime.KeepAlive(name)
		if h == 0 {
			return 0, errors.New(cstr(&errbuf[0]))
		}
		steps := []struct {
			proc *windows.Proc
			arg  uintptr
		}{
			{p.setSnaplen, 65535}, {p.setPromisc, 0}, {p.setTimeout, 50}, {p.setImmediate, 1},
		}
		for _, s := range steps {
			r, _, _ := syscall.SyscallN(s.proc.Addr(), h, s.arg)
			if int32(r) < 0 {
				err := errors.New(p.errText(h))
				p.closeHandle(h)
				return 0, err
			}
		}
		r, _, _ := syscall.SyscallN(p.activate.Addr(), h)
		if int32(r) < 0 {
			err := errors.New(p.errText(h))
			p.closeHandle(h)
			return 0, err
		}
	} else {
		h, _, _ = syscall.SyscallN(p.openLive.Addr(), uintptr(unsafe.Pointer(name)), 65535, 0, 50, ebp)
		runtime.KeepAlive(name)
		if h == 0 {
			return 0, errors.New(cstr(&errbuf[0]))
		}
		if p.setMinCopy != nil {
			syscall.SyscallN(p.setMinCopy.Addr(), h, 1)
		}
	}
	r, _, _ := syscall.SyscallN(p.datalink.Addr(), h)
	if int32(r) != dltEn10MB {
		p.closeHandle(h)
		return 0, fmt.Errorf("%s: datalink type %d, want Ethernet (1)", dev, int32(r))
	}
	return h, nil
}

func (p *pcap) closeHandle(h uintptr) {
	syscall.SyscallN(p.close.Addr(), h)
}

func (p *pcap) errText(h uintptr) string {
	r, _, _ := syscall.Syscall(p.geterr.Addr(), 1, h, 0, 0)
	if r == 0 {
		return ""
	}
	return windows.BytePtrToString((*byte)(unsafe.Pointer(r)))
}

func cstr(p *byte) string {
	if p == nil {
		return ""
	}
	return windows.BytePtrToString(p)
}

func openNpcap(dev string) (Backend, error) {
	p, err := Load()
	if err != nil {
		return nil, err
	}
	rd, err := p.openHandle(dev)
	if err != nil {
		return nil, permissionHint(err)
	}
	wr, err := p.openHandle(dev)
	if err != nil {
		p.closeHandle(rd)
		return nil, permissionHint(err)
	}
	return &npcapBackend{p: p, rd: rd, wr: wr}, nil
}

// permissionHint names the usual reason for a failed open.
func permissionHint(err error) error {
	msg := strings.ToLower(err.Error())
	for _, s := range []string{"administrator", "access is denied", "permission", "администрат", "отказано"} {
		if strings.Contains(msg, s) {
			return fmt.Errorf("%w: %v", ErrNeedAdmin, err)
		}
	}
	return err
}

// npcapBackend reads on one Npcap handle and writes on another, so a write never
// waits behind a blocking read. Npcap also shows our own outgoing frames; the
// engine drops them by source MAC.
type npcapBackend struct {
	p    *pcap
	rd   uintptr
	wr   uintptr
	hdr  *pcapPkthdr // pcap_next_ex points both into libpcap's buffer
	data unsafe.Pointer
	mu   sync.Mutex // serialises Send
}

func (b *npcapBackend) Recv(timeout time.Duration) ([]byte, error) {
	deadline := time.Now().Add(timeout)
	for {
		r, _, _ := syscall.SyscallN(b.p.nextEx.Addr(), b.rd,
			uintptr(unsafe.Pointer(&b.hdr)), uintptr(unsafe.Pointer(&b.data)))
		switch int32(r) {
		case 1:
			n := int(b.hdr.Caplen)
			if n == 0 || b.data == nil {
				return nil, nil
			}
			buf := make([]byte, n)
			copy(buf, unsafe.Slice((*byte)(b.data), n))
			return buf, nil
		case 0: // timeout
			if !time.Now().Before(deadline) {
				return nil, nil
			}
		default:
			return nil, fmt.Errorf("pcap_next_ex: %s", b.p.errText(b.rd))
		}
	}
}

func (b *npcapBackend) Send(frame []byte) error {
	if len(frame) == 0 {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	r, _, _ := syscall.SyscallN(b.p.sendpacket.Addr(), b.wr, uintptr(unsafe.Pointer(&frame[0])), uintptr(len(frame)))
	runtime.KeepAlive(frame)
	if int32(r) != 0 {
		return fmt.Errorf("pcap_sendpacket: %s", b.p.errText(b.wr))
	}
	return nil
}

func (b *npcapBackend) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.p.closeHandle(b.rd)
	b.p.closeHandle(b.wr)
	return nil
}
