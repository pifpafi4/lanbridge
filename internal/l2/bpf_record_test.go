package l2

import (
	"bytes"
	"encoding/binary"
	"testing"
)

// bpfRecordBuf packs frames the way the macOS BPF device does: for each frame
// timeval32 (8) | caplen (4) | datalen (4) | hdrlen (2) | pad (2), then the
// frame, then padding to a 4-byte boundary.
func bpfRecordBuf(frames ...[]byte) []byte {
	var out []byte
	for _, f := range frames {
		hdr := make([]byte, 20)
		binary.LittleEndian.PutUint32(hdr[8:12], uint32(len(f)))
		binary.LittleEndian.PutUint32(hdr[12:16], uint32(len(f)))
		binary.LittleEndian.PutUint16(hdr[16:18], 20)
		out = append(out, hdr...)
		out = append(out, f...)
		for len(out)%4 != 0 {
			out = append(out, 0)
		}
	}
	return out
}

func TestBPFRecord(t *testing.T) {
	a := bytes.Repeat([]byte{0xaa}, 42) // odd length: needs padding before the next record
	b := bytes.Repeat([]byte{0xbb}, 60)
	buf := bpfRecordBuf(a, b)
	f1, rest, ok := bpfRecord(buf)
	if !ok || !bytes.Equal(f1, a) {
		t.Fatalf("first record: ok=%v len=%d", ok, len(f1))
	}
	f2, rest, ok := bpfRecord(rest)
	if !ok || !bytes.Equal(f2, b) || len(rest) != 0 {
		t.Fatalf("second record: ok=%v len=%d rest=%d", ok, len(f2), len(rest))
	}
	if _, _, ok := bpfRecord(rest); ok {
		t.Fatal("empty buffer yielded a record")
	}
	// A header claiming more than the buffer holds is a partial read, not a frame.
	one := bpfRecordBuf(b)
	if _, _, ok := bpfRecord(one[:len(one)-1]); ok {
		t.Fatal("truncated record accepted")
	}
	if _, _, ok := bpfRecord(buf[:10]); ok {
		t.Fatal("short header accepted")
	}
	// hdrlen below the header size is refused.
	bad := bpfRecordBuf(a)
	binary.LittleEndian.PutUint16(bad[16:18], 8)
	if _, _, ok := bpfRecord(bad); ok {
		t.Fatal("record with hdrlen 8 accepted")
	}
}
