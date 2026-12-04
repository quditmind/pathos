package proto

import (
	"bytes"
	"crypto/sha256"
	"io"
	"strings"
	"testing"
)

func TestInputRoundTrip(t *testing.T) {
	art := []byte("\x7fELF sample bytes")
	sum := sha256.Sum256(art)
	var b bytes.Buffer
	cfg := GuestConfig{ArtifactName: "svc", SampleSeconds: 30, Tools: []string{ToolStrace}, MaxEvents: 10}
	if err := WriteInput(&b, cfg, bytes.NewReader(art), int64(len(art)), sum); err != nil {
		t.Fatal(err)
	}
	if b.Len()%512 != 0 {
		t.Fatalf("input disk is not sector aligned: %d", b.Len())
	}
	got, r, n, s, err := ReadInput(&b)
	if err != nil {
		t.Fatal(err)
	}
	data, _ := io.ReadAll(r)
	if got.ArtifactName != "svc" || n != int64(len(art)) || s != sum || !bytes.Equal(data, art) {
		t.Fatalf("round trip mismatch: %+v %d %q", got, n, data)
	}
}

func TestInputRefusesBadHeader(t *testing.T) {
	if _, _, _, _, err := ReadInput(strings.NewReader(strings.Repeat("x", 600))); err == nil {
		t.Fatal("bad magic accepted")
	}
	var h [inputHeaderLen]byte
	copy(h[:], InputMagic[:])
	h[8], h[9], h[10] = 0xff, 0xff, 0xff // config length beyond MaxConfig
	if _, _, _, _, err := ReadInput(bytes.NewReader(h[:])); err == nil {
		t.Fatal("oversized configuration accepted")
	}
}

func disk(b []byte, size int) *bytes.Reader {
	d := make([]byte, size)
	copy(d, b)
	return bytes.NewReader(d)
}

func TestResultFraming(t *testing.T) {
	frame, err := EncodeResult([]byte(`{"schema":"x"}`))
	if err != nil {
		t.Fatal(err)
	}
	p, err := DecodeResult(disk(frame, 4096), 4096)
	if err != nil || string(p) != `{"schema":"x"}` {
		t.Fatalf("decode: %q %v", p, err)
	}
	if _, err := DecodeResult(disk(nil, 4096), 4096); err != ErrNoResult {
		t.Fatalf("empty disk: %v", err)
	}
	// A guest cannot make the host read more than the disk or MaxResult.
	bad := append([]byte{}, frame...)
	bad[8], bad[9], bad[10], bad[11] = 0xff, 0xff, 0xff, 0x7f
	if _, err := DecodeResult(disk(bad, 4096), 4096); err == nil {
		t.Fatal("oversized length accepted")
	}
	// Tampered payload.
	bad = append([]byte{}, frame...)
	bad[len(bad)-2] = 'y'
	if _, err := DecodeResult(disk(bad, 4096), 4096); err == nil {
		t.Fatal("checksum mismatch accepted")
	}
	// Not JSON.
	frame, _ = EncodeResult([]byte("not json"))
	if _, err := DecodeResult(disk(frame, 4096), 4096); err == nil {
		t.Fatal("non-JSON payload accepted")
	}
}
