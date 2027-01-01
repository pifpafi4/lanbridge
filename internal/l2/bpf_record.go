package l2

import "encoding/binary"

// bpfRecord extracts the first frame from a BPF read buffer and returns what is
// left of it. The macOS kernel prefixes every frame with struct bpf_hdr:
//
//	timeval32 (8) | bh_caplen (4) | bh_datalen (4) | bh_hdrlen (2) | padding
//
// bh_hdrlen is the offset of the frame inside the record, and the next record
// starts at bh_hdrlen+bh_caplen rounded up to 4 bytes. The layout lives here,
// without a build tag, so that it can be unit-tested on any OS.
func bpfRecord(buf []byte) (frame, rest []byte, ok bool) {
	if len(buf) < 18 {
		return nil, buf, false
	}
	caplen := int(binary.LittleEndian.Uint32(buf[8:12]))
	hdrlen := int(binary.LittleEndian.Uint16(buf[16:18]))
	end := hdrlen + caplen
	if hdrlen < 18 || end > len(buf) {
		return nil, buf, false
	}
	next := (end + 3) &^ 3
	if next > len(buf) {
		next = len(buf)
	}
	return buf[hdrlen:end], buf[next:], true
}
