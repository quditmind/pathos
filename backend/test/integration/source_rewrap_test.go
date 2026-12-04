//go:build integration

package integration

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"testing"

	"github.com/google/uuid"

	"governedcode/internal/keyrotation"
	"governedcode/internal/platform/crypto"
	"governedcode/internal/platform/sourcestore"
	"governedcode/internal/platform/tenant"
)

// failAfter wraps a store and fails the n-th Rewrap (simulating a crash or
// an unreachable object store in the middle of a run).
type failAfter struct {
	*sourcestore.FS
	n, calls int
}

func (f *failAfter) Rewrap(ctx context.Context, key string, dry bool) (sourcestore.RewrapResult, error) {
	f.calls++
	if f.calls == f.n {
		return sourcestore.RewrapResult{}, errors.New("store unavailable")
	}
	return f.FS.Rewrap(ctx, key, dry)
}

// The source store rewrap checkpoints to the installation audit log as the
// application role, resumes after an interruption, and leaves every object
// readable with the new master key alone.
func TestSourceStoreRewrapResumableAndAudited(t *testing.T) {
	ctx := t.Context()
	k1, k2 := bytes.Repeat([]byte{0x11}, 32), bytes.Repeat([]byte{0x22}, 32)
	kr1, _ := crypto.NewKeyring(map[int][]byte{1: k1})
	kr12, _ := crypto.NewKeyring(map[int][]byte{1: k1, 2: k2})
	kr2, _ := crypto.NewKeyring(map[int][]byte{2: k2})
	dir := t.TempDir()
	old, err := sourcestore.NewFS(dir, kr1)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][]byte{}
	for i := range 9 {
		k := fmt.Sprintf("snapshots/%s/%02d.tar.gz", orgID, i)
		want[k] = []byte(fmt.Sprintf("snapshot %d", i))
		if _, err := old.Put(ctx, k, bytes.NewReader(want[k])); err != nil {
			t.Fatal(err)
		}
	}
	// A unique store name per test run keeps checkpoints of other runs out.
	name := "it-" + uuid.NewString()[:8]
	fsStore, err := sourcestore.NewFS(dir, kr12)
	if err != nil {
		t.Fatal(err)
	}

	// First run stops at the 7th object, after two checkpoints of 3.
	broken := &failAfter{FS: fsStore, n: 7}
	_, err = keyrotation.RewrapSources(ctx, appPool, []keyrotation.Store{{Name: name, Store: broken}}, kr12,
		keyrotation.Options{BatchSize: 3, Actor: "integration-test"}, log)
	if err == nil {
		t.Fatal("first run should stop")
	}
	cp, ok, err := keyrotation.LastCheckpoint(ctx, appPool, name, 2)
	if err != nil || !ok || cp.Rewrapped != 6 || cp.LastKey != fmt.Sprintf("snapshots/%s/05.tar.gz", orgID) {
		t.Fatalf("checkpoint: %+v ok=%v err=%v", cp, ok, err)
	}

	// The second run resumes after the checkpoint and covers the rest.
	res, err := keyrotation.RewrapSources(ctx, appPool, []keyrotation.Store{{Name: name, Store: fsStore}}, kr12,
		keyrotation.Options{BatchSize: 3, Actor: "integration-test"}, log)
	if err != nil || len(res) != 1 || res[0].ResumedAfter != cp.LastKey || res[0].Stats.Rewrapped != 9 ||
		res[0].Stats.Scanned != 9 || !res[0].Done() {
		t.Fatalf("resumed run: %+v err=%v", res, err)
	}
	if _, ok, _ := keyrotation.LastCheckpoint(ctx, appPool, name, 2); ok {
		t.Fatal("a completed run leaves no resume point")
	}

	// Every object opens without key version 1.
	only2, _ := sourcestore.NewFS(dir, kr2)
	for k, data := range want {
		rc, err := only2.Open(ctx, k)
		if err != nil {
			t.Fatalf("%s: %v", k, err)
		}
		got, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil || !bytes.Equal(got, data) {
			t.Fatalf("%s: %q %v", k, got, err)
		}
	}

	// Audit trail: started, batches, failed, started, batches, completed.
	var actions []string
	rows, err := ownerPool.Query(tenant.WithSystem(ctx), `SELECT action, outcome FROM installation_audit_logs
		WHERE metadata->>'store' = $1 ORDER BY created_at, id`, name)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var a, o string
		if err := rows.Scan(&a, &o); err != nil {
			t.Fatal(err)
		}
		actions = append(actions, a+"/"+o)
	}
	wantActions := []string{
		keyrotation.ActionStarted + "/success", keyrotation.ActionBatch + "/success", keyrotation.ActionBatch + "/success",
		keyrotation.ActionFailed + "/failure",
		keyrotation.ActionStarted + "/success", keyrotation.ActionBatch + "/success", keyrotation.ActionCompleted + "/success",
	}
	if fmt.Sprint(actions) != fmt.Sprint(wantActions) {
		t.Fatalf("audit actions:\n got %v\nwant %v", actions, wantActions)
	}

	// A dry run writes nothing and reports nothing remaining.
	dry, err := keyrotation.RewrapSources(ctx, appPool, []keyrotation.Store{{Name: name, Store: only2}}, kr2,
		keyrotation.Options{DryRun: true}, log)
	if err != nil || dry[0].Stats.Current != 9 || !dry[0].Done() {
		t.Fatalf("dry run: %+v %v", dry, err)
	}
	var n int
	_ = ownerPool.QueryRow(tenant.WithSystem(ctx), `SELECT count(*) FROM installation_audit_logs WHERE metadata->>'store' = $1`, name).Scan(&n)
	if n != len(wantActions) {
		t.Fatalf("dry run wrote audit entries: %d", n)
	}
}
