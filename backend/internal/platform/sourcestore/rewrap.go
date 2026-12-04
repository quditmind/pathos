package sourcestore

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"governedcode/internal/platform/crypto"
	"governedcode/internal/platform/objstore"
)

// Master key rotation for stored objects.
//
// An object's data key (DEK) is sealed in the object header with a master
// key version (format.go). Rotating the master key does not change existing
// objects, so they keep needing the old version. Rewrap re-seals only the
// header's DEK under the current master key and copies the encrypted chunks
// unchanged: the object key, the DEK and the plaintext stay the same, and
// nothing is decrypted beyond the DEK. Once every object reports the current
// version, previous master keys can be removed (RunRewrap reports what is
// left).

var (
	// ErrKeyUnavailable means the object was sealed with a master key
	// version that is not configured (GOVERNED_CODE_MASTER_KEYS_PREVIOUS).
	ErrKeyUnavailable = errors.New("sourcestore: object sealed with a master key version that is not configured")
	// ErrForeignObject means the key holds something that is not a
	// store object (no PSRC1 header), e.g. a scan artifact in a shared
	// bucket without a source prefix.
	ErrForeignObject = errors.New("sourcestore: not a source store object")
)

// RewrapResult describes one object.
type RewrapResult struct {
	From    int  // key version found in the header
	To      int  // key version after the call (From when unchanged)
	Changed bool // the object was (dry run: would be) re-sealed
	// Replaced means the object was rewritten by Governed Code while it was
	// being rewrapped; the new copy is sealed with the current key and
	// was left as it is.
	Replaced bool
}

// Rewrapper is implemented by stores that support key rotation.
type Rewrapper interface {
	// Walk calls fn for every object key greater than after, in
	// ascending byte order.
	Walk(ctx context.Context, after string, fn func(key string) error) error
	// Rewrap re-seals the object's DEK under the current master key. With
	// dryRun it only reads the header.
	Rewrap(ctx context.Context, key string, dryRun bool) (RewrapResult, error)
}

// rewrapObject reads an object from r. When its DEK is sealed with an
// older key version (and not dryRun), it writes the re-sealed header and
// the unchanged chunks to the writer returned by create.
func rewrapObject(key string, r io.Reader, keys *crypto.Keyring, dryRun bool, create func() (io.Writer, error)) (RewrapResult, error) {
	sealed, err := readHeader(r)
	if err != nil {
		if errors.Is(err, errBadMagic) {
			return RewrapResult{}, ErrForeignObject
		}
		return RewrapResult{}, err
	}
	cur := keys.CurrentVersion()
	res := RewrapResult{From: sealed.KeyVersion, To: sealed.KeyVersion}
	if sealed.KeyVersion == cur {
		return res, nil
	}
	if !slices.Contains(keys.Versions(), sealed.KeyVersion) {
		return res, fmt.Errorf("%w (v%d)", ErrKeyUnavailable, sealed.KeyVersion)
	}
	// A PATHOS 3.x object keeps its legacy label: only the header is
	// re-sealed and its chunks are bound to the label family.
	aads := [][]byte{headerAAD(key), legacyHeaderAAD(key)}
	next, which, err := keys.RewrapAny(sealed, aads...)
	if err != nil {
		return res, fmt.Errorf("%w: %v", ErrCorrupt, err)
	}
	aad := aads[which]
	// Prove the new header opens (DEK and its binding to the key).
	dek, err := keys.Open(next, aad)
	if err != nil {
		return res, fmt.Errorf("%w: %v", ErrCorrupt, err)
	}
	clear(dek)
	res.Changed = true
	res.To = next.KeyVersion
	if dryRun {
		res.To = res.From
		return res, nil
	}
	hdr, err := marshalHeader(next)
	if err != nil {
		return res, err
	}
	w, err := create()
	if err != nil {
		return res, err
	}
	if _, err := w.Write(hdr); err != nil {
		return res, err
	}
	if _, err := io.Copy(w, r); err != nil {
		return res, err
	}
	return res, nil
}

// Walk implements Rewrapper. Temporary files of interrupted writes are
// skipped.
func (s *FS) Walk(ctx context.Context, after string, fn func(key string) error) error {
	var keys []string
	err := filepath.WalkDir(s.dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if !d.Type().IsRegular() || strings.HasPrefix(d.Name(), ".put-") {
			return nil
		}
		rel, err := filepath.Rel(s.dir, p)
		if err != nil {
			return err
		}
		k := filepath.ToSlash(rel)
		if k > after && ValidateKey(k) == nil {
			keys = append(keys, k)
		}
		return nil
	})
	if err != nil {
		return err
	}
	slices.Sort(keys)
	for _, k := range keys {
		if err := fn(k); err != nil {
			return err
		}
	}
	return nil
}

// Rewrap implements Rewrapper. The new copy is written next to the object
// and renamed over it only if the object was not replaced in the meantime.
func (s *FS) Rewrap(_ context.Context, key string, dryRun bool) (RewrapResult, error) {
	p, err := s.path(key)
	if err != nil {
		return RewrapResult{}, err
	}
	// #nosec G304 -- p is a validated key below the store root
	f, err := os.Open(p)
	if errors.Is(err, fs.ErrNotExist) {
		return RewrapResult{}, ErrNotFound
	}
	if err != nil {
		return RewrapResult{}, err
	}
	defer f.Close()
	before, err := f.Stat()
	if err != nil || !before.Mode().IsRegular() {
		return RewrapResult{}, ErrNotFound
	}
	var tmp *os.File
	defer func() {
		if tmp != nil {
			_ = tmp.Close()
			_ = os.Remove(tmp.Name())
		}
	}()
	res, err := rewrapObject(key, f, s.keys, dryRun, func() (io.Writer, error) {
		t, err := os.CreateTemp(filepath.Dir(p), ".put-*") // mode 0600
		tmp = t
		return t, err
	})
	if err != nil || tmp == nil {
		return res, err
	}
	if err := tmp.Sync(); err != nil {
		return res, err
	}
	if err := tmp.Close(); err != nil {
		return res, err
	}
	if now, err := os.Lstat(p); err != nil || !os.SameFile(before, now) {
		return RewrapResult{From: res.From, To: res.From, Replaced: true}, nil
	}
	if err := os.Rename(tmp.Name(), p); err != nil {
		return res, err
	}
	tmp = nil
	return res, nil
}

// Walk implements Rewrapper.
func (s *S3) Walk(ctx context.Context, after string, fn func(key string) error) error {
	return s.api.List(ctx, s.prefix, s.prefix+after, func(full string) error {
		k := strings.TrimPrefix(full, s.prefix)
		if k == full && s.prefix != "" || k <= after || ValidateKey(k) != nil {
			return nil
		}
		return fn(k)
	})
}

// Rewrap implements Rewrapper. The new copy is spooled to a temporary file
// and uploaded only if the object's ETag is unchanged (it was not replaced
// in the meantime).
func (s *S3) Rewrap(ctx context.Context, key string, dryRun bool) (RewrapResult, error) {
	ok, err := s.objectKey(key)
	if err != nil {
		return RewrapResult{}, err
	}
	etag, err := s.api.ETag(ctx, ok)
	if err != nil {
		return RewrapResult{}, mapNotFound(err)
	}
	body, err := s.api.GetStream(ctx, ok)
	if err != nil {
		return RewrapResult{}, mapNotFound(err)
	}
	defer body.Close()
	var tmp *os.File
	defer func() {
		if tmp != nil {
			_ = tmp.Close()
			_ = os.Remove(tmp.Name())
		}
	}()
	res, err := rewrapObject(key, body, s.keys, dryRun, func() (io.Writer, error) {
		t, err := os.CreateTemp(s.TempDir, "governedcode-rewrap-*") // mode 0600
		tmp = t
		return t, err
	})
	if err != nil || tmp == nil {
		return res, err
	}
	size, err := tmp.Seek(0, io.SeekCurrent)
	if err != nil {
		return res, err
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		return res, err
	}
	if now, err := s.api.ETag(ctx, ok); err != nil || now != etag {
		return RewrapResult{From: res.From, To: res.From, Replaced: true}, nil
	}
	if err := s.api.PutStream(ctx, ok, tmp, size, "application/octet-stream"); err != nil {
		return res, err
	}
	return res, nil
}

// RewrapStats summarises a rewrap run.
type RewrapStats struct {
	Scanned   int64 `json:"scanned"`
	Rewrapped int64 `json:"rewrapped"` // dry run: would be rewrapped
	Current   int64 `json:"current"`   // already on the current key (or replaced meanwhile)
	Vanished  int64 `json:"vanished"`  // deleted while the run was going on
	Foreign   int64 `json:"foreign"`   // not store objects (left alone)
	Failed    int64 `json:"failed"`    // unreadable: unknown key version or integrity error
	// Remaining counts objects left on a non-current key version, by
	// version (dry run: everything not yet on the current key). Previous
	// master keys can be removed when it is empty after a full run.
	Remaining map[int]int64 `json:"remaining"`
	LastKey   string        `json:"last_key"`
}

// RewrapOptions controls RunRewrap.
type RewrapOptions struct {
	// After resumes a run after this key (the LastKey of a checkpoint).
	After string
	// Initial carries the counters of the interrupted run being resumed,
	// so the final stats cover the whole store.
	Initial *RewrapStats
	// BatchSize is the number of objects between checkpoints (default 200).
	BatchSize int
	DryRun    bool
	// Checkpoint is called after every batch with the cumulative stats;
	// returning an error stops the run. It is not called for an empty
	// batch at the end.
	Checkpoint func(ctx context.Context, st RewrapStats) error
	// OnObjectError is called for an object that cannot be rewrapped
	// (it is counted in Failed and the run continues).
	OnObjectError func(key string, version int, err error)
}

// RunRewrap rewraps every object of st (after opts.After) under the
// current master key, in batches. Per-object integrity problems are counted
// and reported; store or context errors stop the run, which can be resumed
// from the last checkpoint.
func RunRewrap(ctx context.Context, st Rewrapper, current int, opts RewrapOptions) (RewrapStats, error) {
	if opts.BatchSize <= 0 {
		opts.BatchSize = 200
	}
	stats := RewrapStats{Remaining: map[int]int64{}}
	if opts.Initial != nil {
		stats = *opts.Initial
		stats.Remaining = maps.Clone(opts.Initial.Remaining)
		if stats.Remaining == nil {
			stats.Remaining = map[int]int64{}
		}
	}
	stats.LastKey = opts.After
	inBatch := 0
	err := st.Walk(ctx, opts.After, func(key string) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		res, err := st.Rewrap(ctx, key, opts.DryRun)
		stats.Scanned++
		switch {
		case errors.Is(err, ErrNotFound):
			stats.Vanished++
		case errors.Is(err, ErrForeignObject):
			stats.Foreign++
		case errors.Is(err, ErrKeyUnavailable), errors.Is(err, ErrCorrupt):
			stats.Failed++
			if errors.Is(err, ErrKeyUnavailable) {
				stats.Remaining[res.From]++
			}
			if opts.OnObjectError != nil {
				opts.OnObjectError(key, res.From, err)
			}
		case err != nil:
			stats.Scanned--
			return fmt.Errorf("rewrap %s: %w", key, err)
		case res.Changed && !opts.DryRun:
			stats.Rewrapped++
		case res.Changed:
			stats.Rewrapped++
			stats.Remaining[res.From]++
		default:
			stats.Current++
		}
		stats.LastKey = key
		inBatch++
		if inBatch >= opts.BatchSize && opts.Checkpoint != nil {
			inBatch = 0
			return opts.Checkpoint(ctx, stats)
		}
		return nil
	})
	if err != nil {
		return stats, err
	}
	if inBatch > 0 && opts.Checkpoint != nil {
		if err := opts.Checkpoint(ctx, stats); err != nil {
			return stats, err
		}
	}
	return stats, nil
}

func mapNotFound(err error) error {
	if errors.Is(err, objstore.ErrNotFound) {
		return ErrNotFound
	}
	return err
}
