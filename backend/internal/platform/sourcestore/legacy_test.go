package sourcestore

import (
	"bytes"
	"errors"
	"io"
	"testing"
)

// Objects written by PATHOS 3.x (legacy labels) stay readable, and a header
// under one label family cannot be combined with chunks of the other.
func TestLegacyLabelObjectsReadable(t *testing.T) {
	kr := keyring(t, 1)
	for _, n := range []int{0, 5, chunkSize, 2*chunkSize + 3} {
		data := random(t, n)
		var buf bytes.Buffer
		if _, err := encryptLabels(&buf, "uploads/u/legacy", bytes.NewReader(data), kr, legacyHeaderLabel, legacyChunkLabel); err != nil {
			t.Fatal(err)
		}
		r, err := newDecrypter("uploads/u/legacy", bytes.NewReader(buf.Bytes()), kr)
		if err != nil {
			t.Fatalf("open legacy object (%d bytes): %v", n, err)
		}
		got, err := io.ReadAll(r)
		if err != nil || !bytes.Equal(got, data) {
			t.Fatalf("legacy round trip %d: len=%d err=%v", n, len(got), err)
		}
	}
	// Mixed labels: legacy header, current chunk label.
	var mixed bytes.Buffer
	if _, err := encryptLabels(&mixed, "k", bytes.NewReader([]byte("data")), kr, legacyHeaderLabel, chunkLabel); err != nil {
		t.Fatal(err)
	}
	r, err := newDecrypter("k", bytes.NewReader(mixed.Bytes()), kr)
	if err == nil {
		_, err = io.ReadAll(r)
	}
	if !errors.Is(err, ErrCorrupt) {
		t.Fatalf("mixed labels must be refused, got %v", err)
	}
	// A legacy object does not open under another key name.
	var other bytes.Buffer
	if _, err := encryptLabels(&other, "a", bytes.NewReader([]byte("data")), kr, legacyHeaderLabel, legacyChunkLabel); err != nil {
		t.Fatal(err)
	}
	if _, err := newDecrypter("b", bytes.NewReader(other.Bytes()), kr); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("legacy object under another key must be refused, got %v", err)
	}
}
