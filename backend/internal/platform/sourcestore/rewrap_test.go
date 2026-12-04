package sourcestore

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"governedcode/internal/platform/crypto"
)

// rotStores returns, per backend, a constructor that opens the same
// underlying storage with a given keyring.
func rotStores(t *testing.T) map[string]func(*crypto.Keyring) interface {
	Store
	Rewrapper
} {
	dir := t.TempDir()
	blobs := &memBlobs{m: map[string][]byte{}}
	tmp := t.TempDir()
	return map[string]func(*crypto.Keyring) interface {
		Store
		Rewrapper
	}{
		"fs": func(kr *crypto.Keyring) interface {
			Store
			Rewrapper
		} {
			s, err := NewFS(dir, kr)
			if err != nil {
				t.Fatal(err)
			}
			return s
		},
		"s3": func(kr *crypto.Keyring) interface {
			Store
			Rewrapper
		} {
			s := newS3(blobs, "sources", kr)
			s.TempDir = tmp
			return s
		},
	}
}

func TestRewrapRotatesAndOldKeyCanBeRemoved(t *testing.T) {
	ctx := context.Background()
	for name, open := range rotStores(t) {
		t.Run(name, func(t *testing.T) {
			old := open(keyring(t, 1))
			want := map[string][]byte{}
			for i := range 7 {
				k := fmt.Sprintf("snapshots/org/%02d.tar.gz", i)
				want[k] = random(t, i*chunkSize/2+3)
				if _, err := old.Put(ctx, k, bytes.NewReader(want[k])); err != nil {
					t.Fatal(err)
				}
			}
			rotated := open(keyring(t, 1, 2))

			dry, err := RunRewrap(ctx, rotated, 2, RewrapOptions{DryRun: true})
			if err != nil || dry.Rewrapped != 7 || dry.Remaining[1] != 7 {
				t.Fatalf("dry run: %+v %v", dry, err)
			}
			var checkpoints int
			st, err := RunRewrap(ctx, rotated, 2, RewrapOptions{BatchSize: 3, Checkpoint: func(context.Context, RewrapStats) error {
				checkpoints++
				return nil
			}})
			if err != nil || st.Rewrapped != 7 || st.Failed != 0 || len(st.Remaining) != 0 || st.Scanned != 7 {
				t.Fatalf("run: %+v %v", st, err)
			}
			if checkpoints != 3 { // 3 + 3 + final 1
				t.Fatalf("checkpoints = %d", checkpoints)
			}
			// Version 1 is gone: everything still opens with v2 only.
			only2 := open(keyring(t, 2))
			for k, data := range want {
				got, err := readAll(only2, k)
				if err != nil || !bytes.Equal(got, data) {
					t.Fatalf("%s after rotation: len=%d err=%v", k, len(got), err)
				}
			}
			again, err := RunRewrap(ctx, only2, 2, RewrapOptions{})
			if err != nil || again.Current != 7 || again.Rewrapped != 0 {
				t.Fatalf("second run: %+v %v", again, err)
			}
		})
	}
}

func TestRewrapResumesFromCheckpoint(t *testing.T) {
	ctx := context.Background()
	for name, open := range rotStores(t) {
		t.Run(name, func(t *testing.T) {
			old := open(keyring(t, 1))
			for i := range 5 {
				if _, err := old.Put(ctx, fmt.Sprintf("uploads/o/u/%06d", i), bytes.NewReader([]byte("part"))); err != nil {
					t.Fatal(err)
				}
			}
			rotated := open(keyring(t, 1, 2))
			stop := errors.New("interrupted")
			var last string
			_, err := RunRewrap(ctx, rotated, 2, RewrapOptions{BatchSize: 2, Checkpoint: func(_ context.Context, st RewrapStats) error {
				last = st.LastKey
				return stop
			}})
			if !errors.Is(err, stop) || last != "uploads/o/u/000001" {
				t.Fatalf("first run: last=%q err=%v", last, err)
			}
			st, err := RunRewrap(ctx, rotated, 2, RewrapOptions{After: last, BatchSize: 2})
			if err != nil || st.Scanned != 3 || st.Rewrapped != 3 {
				t.Fatalf("resumed run: %+v %v", st, err)
			}
			full, err := RunRewrap(ctx, rotated, 2, RewrapOptions{DryRun: true})
			if err != nil || full.Current != 5 || len(full.Remaining) != 0 {
				t.Fatalf("after resume: %+v %v", full, err)
			}
		})
	}
}

func TestRewrapReportsUnreadableObjects(t *testing.T) {
	ctx := context.Background()
	for name, open := range rotStores(t) {
		t.Run(name, func(t *testing.T) {
			// Sealed with a version the rotated keyring does not have.
			if _, err := open(keyring(t, 3)).Put(ctx, "evidence/o/r/a", bytes.NewReader([]byte("x"))); err != nil {
				t.Fatal(err)
			}
			if _, err := open(keyring(t, 1)).Put(ctx, "evidence/o/r/b", bytes.NewReader([]byte("y"))); err != nil {
				t.Fatal(err)
			}
			var reported []string
			st, err := RunRewrap(ctx, open(keyring(t, 1, 2)), 2, RewrapOptions{OnObjectError: func(key string, v int, err error) {
				if !errors.Is(err, ErrKeyUnavailable) || v != 3 {
					t.Errorf("object error %s v%d: %v", key, v, err)
				}
				reported = append(reported, key)
			}})
			if err != nil || st.Failed != 1 || st.Rewrapped != 1 || st.Remaining[3] != 1 || len(reported) != 1 {
				t.Fatalf("stats: %+v reported=%v err=%v", st, reported, err)
			}
		})
	}
}

func TestRewrapSkipsForeignAndTemporaryObjects(t *testing.T) {
	ctx := context.Background()
	kr := keyring(t, 1, 2)
	blobs := &memBlobs{m: map[string][]byte{"sources/artifact": []byte("{}"), "other/x": []byte("y")}}
	s3 := newS3(blobs, "sources", kr)
	s3.TempDir = t.TempDir()
	st, err := RunRewrap(ctx, s3, 2, RewrapOptions{})
	if err != nil || st.Scanned != 1 || st.Foreign != 1 || st.Failed != 0 {
		t.Fatalf("s3: %+v %v", st, err)
	}

	dir := t.TempDir()
	fsStore, err := NewFS(dir, kr)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".put-123"), []byte("partial"), 0o600); err != nil {
		t.Fatal(err)
	}
	st, err = RunRewrap(ctx, fsStore, 2, RewrapOptions{})
	if err != nil || st.Scanned != 0 {
		t.Fatalf("fs: %+v %v", st, err)
	}
}

func TestRewrapDetectsTamperedHeader(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	old, err := NewFS(dir, keyring(t, 1))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := old.Put(ctx, "a/b", bytes.NewReader([]byte("data"))); err != nil {
		t.Fatal(err)
	}
	// An object moved to another key fails the header binding.
	if err := os.MkdirAll(filepath.Join(dir, "c"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(dir, "a", "b"), filepath.Join(dir, "c", "d")); err != nil {
		t.Fatal(err)
	}
	rot, err := NewFS(dir, keyring(t, 1, 2))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rot.Rewrap(ctx, "c/d", false); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("err = %v", err)
	}
}
