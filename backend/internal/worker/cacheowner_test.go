package worker

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestClaimCache(t *testing.T) {
	dir := t.TempDir()
	if err := ClaimCache(dir, "", "core"); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, cacheOwnerFile))
	if string(b) != "organization=default\nfamily=core\n" {
		t.Fatalf("record %q", b)
	}
	// Same owner (another replica, a restart): accepted.
	if err := ClaimCache(dir, "default", "core"); err != nil {
		t.Fatalf("same owner: %v", err)
	}
	// Another family or organization: refused.
	for _, o := range [][2]string{{"", "sast"}, {"acme", "core"}} {
		if err := ClaimCache(dir, o[0], o[1]); !errors.Is(err, ErrCacheOwner) {
			t.Errorf("%v: err = %v, want ErrCacheOwner", o, err)
		}
	}
	// No cache volume (missing or read-only directory): nothing to claim.
	if err := ClaimCache(filepath.Join(dir, "missing"), "", "core"); err != nil {
		t.Fatalf("missing dir: %v", err)
	}
	ro := t.TempDir()
	if err := os.Chmod(ro, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(ro, 0o700) })
	if os.Getuid() != 0 {
		if err := ClaimCache(ro, "", "core"); err != nil {
			t.Fatalf("read-only dir: %v", err)
		}
	}
}
