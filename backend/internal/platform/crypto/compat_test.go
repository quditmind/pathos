package crypto

import (
	"bytes"
	"errors"
	"testing"
)

func TestOpenAnyAndRewrapAny(t *testing.T) {
	k1, k2 := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	old, _ := NewKeyring(map[int][]byte{1: k1})
	legacyAAD, newAAD := []byte("pathos:secret:scm:x"), []byte("governedcode:secret:scm:x")
	s, err := old.Seal([]byte("token"), legacyAAD)
	if err != nil {
		t.Fatal(err)
	}
	pt, idx, err := old.OpenAny(s, newAAD, legacyAAD)
	if err != nil || idx != 1 || string(pt) != "token" {
		t.Fatalf("OpenAny = %q %d %v", pt, idx, err)
	}
	if _, _, err := old.OpenAny(s, newAAD, []byte("other")); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("wrong labels must fail with ErrDecrypt, got %v", err)
	}
	// Same key version: RewrapAny must still report the label that opens.
	if _, idx, err := old.RewrapAny(s, newAAD, legacyAAD); err != nil || idx != 1 {
		t.Fatalf("RewrapAny (current version) = %d %v", idx, err)
	}
	// Rotation to a new master key keeps the legacy label.
	rot, _ := NewKeyring(map[int][]byte{1: k1, 2: k2})
	ns, idx, err := rot.RewrapAny(s, newAAD, legacyAAD)
	if err != nil || idx != 1 || ns.KeyVersion != 2 {
		t.Fatalf("RewrapAny (rotation) = %+v %d %v", ns, idx, err)
	}
	if pt, idx, err := rot.OpenAny(ns, newAAD, legacyAAD); err != nil || idx != 1 || string(pt) != "token" {
		t.Fatalf("after rotation: %q %d %v", pt, idx, err)
	}
	unknown, _ := NewKeyring(map[int][]byte{3: k2})
	if _, _, err := unknown.OpenAny(s, newAAD, legacyAAD); !errors.Is(err, ErrUnknownKeyVersion) {
		t.Fatalf("unknown key version: %v", err)
	}
}
