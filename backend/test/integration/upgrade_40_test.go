//go:build integration

package integration

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"governedcode/internal/auth"
	"governedcode/internal/authz"
	"governedcode/internal/identity"
	"governedcode/internal/mcp"
	"governedcode/internal/platform/config"
	"governedcode/internal/platform/crypto"
	"governedcode/internal/secrets"
	"governedcode/internal/upgrade"
)

// A secret sealed by PATHOS 3.x (old associated data) is readable at once
// and re-encrypted by the 4.0 job, which records an audit entry.
func TestUpgrade40ReencryptLegacySecret(t *testing.T) {
	ctx := context.Background()
	kr, _ := crypto.NewKeyring(map[int][]byte{1: testKey})
	st := &secrets.Store{Keys: kr}
	id, err := st.Create(ctx, appPool, orgID, secrets.KindIntegration, "legacy-"+uuid.NewString()[:6], []byte("signing-value"), nil)
	if err != nil {
		t.Fatal(err)
	}
	// What 3.x stored: sealed with the old label, aad_version 1.
	old, err := kr.Seal([]byte("signing-value"), secrets.LegacyAAD(secrets.KindIntegration, id))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ownerPool.Exec(ctx, `UPDATE secrets SET ciphertext = $2, wrapped_dek = $3, key_version = $4, aad_version = 1 WHERE id = $1`,
		id, old.Ciphertext, old.WrappedDEK, old.KeyVersion); err != nil {
		t.Fatal(err)
	}
	if pt, err := st.Reveal(ctx, appPool, orgID, id, secrets.KindIntegration); err != nil || string(pt) != "signing-value" {
		t.Fatalf("3.x secret must be readable before re-encryption: %q %v", pt, err)
	}
	s0, err := upgrade.GetStatus(ctx, appPool)
	if err != nil || s0.LegacySecrets < 1 {
		t.Fatalf("status: %+v %v", s0, err)
	}
	dry, ok, err := upgrade.Reencrypt(ctx, appPool, kr, 100, true)
	if err != nil || !ok || dry.SecretsDone < 1 {
		t.Fatalf("dry run: %+v %v %v", dry, ok, err)
	}
	var ver int
	_ = ownerPool.QueryRow(ctx, `SELECT aad_version FROM secrets WHERE id = $1`, id).Scan(&ver)
	if ver != 1 {
		t.Fatal("a dry run must not change rows")
	}
	since := time.Now().Add(-time.Second)
	rep, ok, err := upgrade.Reencrypt(ctx, appPool, kr, 100, false)
	if err != nil || !ok || rep.SecretsDone < 1 || len(rep.Failed) != 0 {
		t.Fatalf("reencrypt: %+v %v %v", rep, ok, err)
	}
	_ = ownerPool.QueryRow(ctx, `SELECT aad_version FROM secrets WHERE id = $1`, id).Scan(&ver)
	if ver != 2 {
		t.Fatalf("aad_version after re-encryption: %d", ver)
	}
	// Now sealed with the new label only.
	var sealed crypto.Sealed
	_ = ownerPool.QueryRow(ctx, `SELECT ciphertext, wrapped_dek, key_version FROM secrets WHERE id = $1`, id).Scan(&sealed.Ciphertext, &sealed.WrappedDEK, &sealed.KeyVersion)
	if pt, err := kr.Open(sealed, secrets.AAD(secrets.KindIntegration, id)); err != nil || string(pt) != "signing-value" {
		t.Fatalf("new label: %q %v", pt, err)
	}
	var n int
	_ = ownerPool.QueryRow(ctx, `SELECT count(*) FROM installation_audit_logs WHERE action = 'upgrade.reencrypt' AND created_at >= $1`, since).Scan(&n)
	if n < 1 {
		t.Fatal("re-encryption must be audited")
	}
	if s1, _ := upgrade.GetStatus(ctx, appPool); s1.LegacySecrets != 0 {
		t.Fatalf("legacy rows left: %+v", s1)
	}
}

// A pathos_pat_ token keeps working, is listed as legacy and can be rotated
// to a governedcode_pat_ token; the old one stops working.
func TestUpgrade40LegacyTokenAndRotate(t *testing.T) {
	ctx := t.Context()
	pub, _ := url.Parse("https://governedcode.example")
	as := &auth.Service{Cfg: &config.Config{PublicURL: pub}, DB: appPool, Log: log, OrgID: orgID}
	ms := &mcp.Service{DB: appPool, Log: log, Principal: auth.PrincipalFrom, PublicURL: "https://governedcode.example"}
	api := http.NewServeMux()
	ms.Register(api)
	api.HandleFunc("GET /api/v1/whoami", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"email": auth.PrincipalFrom(r.Context()).Email})
	})
	h := as.Authenticate(as.RequireAuth(api))

	u, err := identity.CreateUser(ctx, appPool, identity.User{OrganizationID: orgID, Email: "legacytok-" + uuid.NewString()[:6] + "@acme.test", Status: identity.StatusActive})
	if err != nil {
		t.Fatal(err)
	}
	role, _ := identity.GetRoleByKey(ctx, appPool, orgID, "viewer")
	if _, err := identity.CreateAssignment(ctx, appPool, orgID, u.ID, role.ID, authz.Scope{Type: authz.ScopeOrganization, ID: orgID}, nil); err != nil {
		t.Fatal(err)
	}
	grants, _ := identity.LoadGrants(ctx, appPool, u.ID)
	owner := &authz.Principal{UserID: u.ID, OrganizationID: orgID, Email: u.Email, Grants: grants}
	asOwner := func(method, path string, body any) (int, map[string]any) {
		raw, _ := json.Marshal(body)
		req := httptest.NewRequest(method, path, bytes.NewReader(raw)).WithContext(auth.WithPrincipal(ctx, owner))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		api.ServeHTTP(rec, req)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}
	bearer := func(tok string) int {
		req := httptest.NewRequest("GET", "/api/v1/whoami", nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}

	// A token as PATHOS 3.x created it (prefix pathos_pat_, SHA-256 stored).
	code, out := asOwner("POST", "/api/v1/me/tokens", map[string]any{"name": "from 3.x", "days": 7, "scopes": []string{"api:read"}})
	if code != 201 {
		t.Fatalf("mint: %d %v", code, out)
	}
	tokID := out["token"].(map[string]any)["id"].(string)
	legacy := mcp.LegacyTokenPrefix + strings.TrimPrefix(out["secret"].(string), mcp.TokenPrefix)
	sum := sha256Hex(legacy)
	if _, err := ownerPool.Exec(ctx, `UPDATE api_tokens SET prefix = $2, token_sha256 = $3 WHERE id = $1`, tokID, legacy[:len(mcp.LegacyTokenPrefix)+6], sum); err != nil {
		t.Fatal(err)
	}
	if c := bearer(legacy); c != 200 {
		t.Fatalf("3.x token must keep working: %d", c)
	}
	_, list := asOwner("GET", "/api/v1/me/tokens", nil)
	found := false
	for _, it := range list["items"].([]any) {
		m := it.(map[string]any)
		if m["id"] == tokID {
			found = m["legacy_prefix"] == true
		}
	}
	if !found {
		t.Fatal("the 3.x token must be listed with legacy_prefix")
	}
	code, rot := asOwner("POST", "/api/v1/me/tokens/"+tokID+"/rotate", nil)
	if code != 201 && code != 200 {
		t.Fatalf("rotate: %d %v", code, rot)
	}
	fresh := rot["secret"].(string)
	if !strings.HasPrefix(fresh, mcp.TokenPrefix) {
		t.Fatalf("rotated token prefix: %s", fresh[:12])
	}
	if c := bearer(fresh); c != 200 {
		t.Fatalf("rotated token: %d", c)
	}
	if c := bearer(legacy); c != 401 {
		t.Fatalf("the replaced token must stop working: %d", c)
	}
	var n int
	_ = ownerPool.QueryRow(ctx, `SELECT count(*) FROM audit_logs WHERE action = 'api_token.rotate' AND target_id = $1`, rot["token"].(map[string]any)["id"]).Scan(&n)
	if n != 1 {
		t.Fatalf("rotation audit entries: %d", n)
	}
}

func sha256Hex(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}
