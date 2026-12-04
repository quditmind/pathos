//go:build integration

package integration

import (
	"fmt"
	"strings"
	"testing"

	"github.com/google/uuid"

	"governedcode/internal/platform/tenant"
	"governedcode/internal/scans"
	"governedcode/internal/tenancy"
)

// Worker registration tokens (3.0.3): per organization, the installation
// bootstrap token for the default organization only.
func TestWorkerRegistrationTokens(t *testing.T) {
	h := newScanHarness(t)
	admin := reviewUser(t, "platform_admin")
	viewer := principalWithRole(t, "viewer")
	ctx := t.Context()
	tag := uuid.NewString()[:6]

	var defaultSlug string
	if err := ownerPool.QueryRow(ctx, `SELECT slug FROM organizations WHERE id = $1`, orgID).Scan(&defaultSlug); err != nil {
		t.Fatal(err)
	}
	// A second organization (as with multi-tenancy).
	other, _, err := tenancy.CreateOrganization(ctx, appPool, "Tokens "+tag, "tok-"+tag, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = ownerPool.Exec(ctx, `DELETE FROM organizations WHERE id = $1`, other.ID) })

	// The installation bootstrap token: the default organization, named or
	// not, and no other.
	if code, reg := h.worker(bootstrap, "POST", "/internal/worker/v1/register", map[string]any{"name": "tok-def-" + tag, "family": "core"}); code != 200 || reg["token"] == nil {
		t.Fatalf("installation token, default organization: %d %v", code, reg)
	}
	if code, reg := h.worker(bootstrap, "POST", "/internal/worker/v1/register", map[string]any{"name": "tok-def2-" + tag, "family": "core", "organization": defaultSlug}); code != 200 {
		t.Fatalf("installation token, default organization by slug: %d %v", code, reg)
	}
	code, out := h.worker(bootstrap, "POST", "/internal/worker/v1/register", map[string]any{"name": "tok-x-" + tag, "family": "core", "organization": other.Slug})
	if code != 403 || !strings.Contains(fmt.Sprint(out), "GC-WORK-1007") {
		t.Fatalf("installation token registered a worker for another organization: %d %v", code, out)
	}

	// Administrators of an organization manage its tokens; others cannot.
	if code, _ := h.user(viewer, "GET", "/api/v1/worker-registration-tokens", nil); code != 403 {
		t.Errorf("viewer lists registration tokens: %d", code)
	}
	if code, _ := h.user(viewer, "POST", "/api/v1/worker-registration-tokens", map[string]any{"name": "v"}); code != 403 {
		t.Errorf("viewer creates a registration token: %d", code)
	}
	code, created := h.user(admin, "POST", "/api/v1/worker-registration-tokens", map[string]any{"name": "ci-" + tag, "expires_in_days": 30})
	if code != 201 || !strings.HasPrefix(created["token"].(string), scans.RegistrationTokenPrefix) || created["expires_at"] == nil {
		t.Fatalf("create: %d %v", code, created)
	}
	orgTok := created["token"].(string)
	tokID := created["id"].(string)
	if code, _ := h.user(admin, "POST", "/api/v1/worker-registration-tokens", map[string]any{"name": "ci-" + tag}); code != 409 {
		t.Errorf("duplicate token name: %d", code)
	}
	_, list := h.user(admin, "GET", "/api/v1/worker-registration-tokens", nil)
	found := false
	for _, it := range list["items"].([]any) {
		m := it.(map[string]any)
		if m["id"] == tokID {
			found = true
			if _, leaked := m["token"]; leaked {
				t.Error("the list returns the token secret")
			}
		}
	}
	if !found {
		t.Fatalf("token not listed: %v", list)
	}

	// The default organization's token cannot register for the other one.
	if code, out := h.worker(orgTok, "POST", "/internal/worker/v1/register", map[string]any{"name": "tok-o-" + tag, "family": "core", "organization": other.Slug}); code != 403 {
		t.Fatalf("organization token registered for another organization: %d %v", code, out)
	}
	// The other organization's own token registers its workers, which see
	// only its jobs.
	otok, err := scans.CreateRegistrationToken(tenant.WithOrg(ctx, other.ID), appPool, other.ID, "w", 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	code, reg := h.worker(otok.Token, "POST", "/internal/worker/v1/register", map[string]any{"name": "tok-other-" + tag, "family": "core"})
	if code != 200 {
		t.Fatalf("other organization's token: %d %v", code, reg)
	}
	var wOrg uuid.UUID
	if err := ownerPool.QueryRow(ctx, `SELECT organization_id FROM workers WHERE name = $1`, "tok-other-"+tag).Scan(&wOrg); err != nil || wOrg != other.ID {
		t.Fatalf("worker registered with the other organization's token belongs to %v (%v)", wOrg, err)
	}
	if code, out := h.worker(otok.Token, "POST", "/internal/worker/v1/register", map[string]any{"name": "tok-def3-" + tag, "family": "core", "organization": defaultSlug}); code != 403 {
		t.Fatalf("other organization's token registered for the default organization: %d %v", code, out)
	}
	// A job of the default organization is not leased by it.
	repo := createRepo(t, "tok-"+tag)
	_, q := h.user(admin, "POST", "/api/v1/repositories/"+repo.String()+"/scan", nil)
	for range 3 {
		if _, job := h.worker(reg["token"].(string), "POST", "/internal/worker/v1/lease", map[string]any{}); job["job_id"] != nil && job["job_id"] == q["job_id"] {
			t.Fatal("a worker of another organization leased the default organization's job")
		}
	}

	// A worker registered with the default organization's token is recorded
	// with it; revoking the token with revoke_workers revokes the worker.
	code, wreg := h.worker(orgTok, "POST", "/internal/worker/v1/register", map[string]any{"name": "tok-org-" + tag, "family": "core"})
	if code != 200 {
		t.Fatalf("organization token: %d %v", code, wreg)
	}
	if code, _ := h.user(admin, "POST", "/api/v1/worker-registration-tokens/"+uuid.NewString()+"/revoke", nil); code != 404 {
		t.Errorf("revoke unknown token: %d", code)
	}
	if code, _ := h.user(admin, "POST", "/api/v1/worker-registration-tokens/"+otok.ID.String()+"/revoke", nil); code != 404 {
		t.Errorf("revoke another organization's token: %d", code)
	}
	if code, _ := h.user(admin, "POST", "/api/v1/worker-registration-tokens/"+tokID+"/revoke?revoke_workers=true", nil); code != 204 {
		t.Fatalf("revoke: %d", code)
	}
	if code, _ := h.worker(wreg["token"].(string), "POST", "/internal/worker/v1/lease", map[string]any{}); code != 401 {
		t.Errorf("worker of a revoked registration token still authenticates: %d", code)
	}
	if code, _ := h.worker(orgTok, "POST", "/internal/worker/v1/register", map[string]any{"name": "tok-new-" + tag, "family": "core"}); code != 401 {
		t.Errorf("revoked registration token registers: %d", code)
	}
	// Expired tokens are refused.
	if _, err := ownerPool.Exec(ctx, `UPDATE worker_registration_tokens SET created_at = now() - interval '2 days', expires_at = now() - interval '1 day' WHERE id = $1`, otok.ID); err != nil {
		t.Fatal(err)
	}
	if code, _ := h.worker(otok.Token, "POST", "/internal/worker/v1/register", map[string]any{"name": "tok-exp-" + tag, "family": "core"}); code != 401 {
		t.Errorf("expired registration token registers: %d", code)
	}
	// Audit trail.
	var n int
	_ = ownerPool.QueryRow(ctx, `SELECT count(*) FROM audit_logs WHERE organization_id = $1 AND action IN ('worker_registration_token.create', 'worker_registration_token.revoke')
		AND target_id = $2`, orgID, tokID).Scan(&n)
	if n != 2 {
		t.Errorf("audit entries for the token: %d", n)
	}
}
