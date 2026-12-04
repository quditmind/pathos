package worker

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// Scanner cache ownership (3.0.3). The scanner cache (vulnerability
// databases, tool caches, the {cache} directory of manifest tools) is
// written by the tools a worker runs, so a cache shared between
// organizations or worker families would let a scan of one poison or read
// what another relies on. docker-compose.yml gives every worker family its
// own volume, and the workers of another organization run as another
// Compose project (their own volumes). As a guard against a volume shared
// by mistake (an edited Compose file, one PersistentVolumeClaim for several
// deployments), a worker records which organization and family own its
// cache the first time it uses it, and refuses a cache that belongs to
// another organization or family.
//
// This detects a misconfiguration; it is not a boundary against a worker
// that already writes to the shared volume (it could rewrite the record).
// The boundary is the separate volume.

const cacheOwnerFile = ".governedcode-cache-owner"

// ErrCacheOwner means the cache directory belongs to another organization
// or worker family (GC-WORK-1010).
var ErrCacheOwner = errors.New("GC-WORK-1010: the scanner cache belongs to another organization or worker family")

// cacheOwner is the record's content.
func cacheOwner(org, family string) string {
	if org == "" {
		org = "default"
	}
	if family == "" {
		family = "core"
	}
	return "organization=" + org + "\nfamily=" + family + "\n"
}

// ClaimCache checks or records the owner of the cache directory dir. It
// returns nil when the cache is this worker's (or there is no writable
// cache at all: the tools then work without a persistent cache, as
// before), and ErrCacheOwner when another organization or family owns it.
func ClaimCache(dir, org, family string) error {
	want := cacheOwner(org, family)
	p := filepath.Join(dir, cacheOwnerFile)
	// #nosec G304 -- fixed file name in the worker's cache directory
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	switch {
	case err == nil:
		_, werr := f.WriteString(want)
		if cerr := f.Close(); werr == nil {
			werr = cerr
		}
		return werr
	case errors.Is(err, fs.ErrExist):
	case errors.Is(err, syscall.EROFS), errors.Is(err, fs.ErrPermission), errors.Is(err, fs.ErrNotExist):
		return nil // no writable cache volume
	default:
		return err
	}
	// #nosec G304 -- fixed file name in the worker's cache directory
	got, err := os.ReadFile(p)
	if err != nil {
		return fmt.Errorf("%w (its owner record %s cannot be read: %v)", ErrCacheOwner, p, err)
	}
	if string(got) != want {
		return fmt.Errorf("%w: %s records %q, this worker is %q", ErrCacheOwner, p,
			strings.ReplaceAll(strings.TrimSpace(string(got)), "\n", " "), strings.ReplaceAll(strings.TrimSpace(want), "\n", " "))
	}
	return nil
}
