//go:build integration

package integration

// 3.0.3: exports, lifecycle evidence, gates and review visibility honour
// the scope of each permission. A user who holds a permission on one
// repository only must not see or export another repository's data because
// they hold that permission "somewhere".

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"

	"governedcode/internal/auth"
	"governedcode/internal/authz"
	"governedcode/internal/compliance"
	"governedcode/internal/gates"
	"governedcode/internal/identity"
	"governedcode/internal/monitoring"
	"governedcode/internal/org"
	"governedcode/internal/reporting"
	"governedcode/internal/review"
)

// mixedPrincipal is a real user holding orgWide permissions on the
// organization and repoPerms on one repository only.
func mixedPrincipal(t *testing.T, orgWide []authz.Permission, repo uuid.UUID, repoPerms []authz.Permission) *authz.Principal {
	t.Helper()
	u, err := identity.CreateUser(t.Context(), appPool, identity.User{OrganizationID: orgID,
		Email: "scoped-" + uuid.NewString()[:8] + "@scope.test", Status: identity.StatusActive})
	if err != nil {
		t.Fatal(err)
	}
	p := &authz.Principal{UserID: u.ID, OrganizationID: orgID, Email: u.Email}
	for _, perm := range orgWide {
		p.Grants = append(p.Grants, authz.Grant{Permission: perm, Scope: authz.Scope{Type: authz.ScopeOrganization, ID: orgID}})
	}
	for _, perm := range repoPerms {
		p.Grants = append(p.Grants, authz.Grant{Permission: perm, Scope: authz.Scope{Type: authz.ScopeRepository, ID: repo}})
	}
	return p
}

func scopedCall(t *testing.T, mux http.Handler, p *authz.Principal, method, path string, body any) (int, []byte) {
	t.Helper()
	var rd *bytes.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		rd = bytes.NewReader(raw)
	} else {
		rd = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, path, rd).WithContext(auth.WithPrincipal(t.Context(), p))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec.Code, rec.Body.Bytes()
}

func asMap(b []byte) map[string]any {
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	return m
}

func TestScopedAccessOneRepository(t *testing.T) {
	ctx := t.Context()
	m9Flags(t, gates.Flag, monitoring.Flag, "onboarding")
	tag := uuid.NewString()[:6]
	appA, repoA := m9App(t, "scope-a")
	appB, repoB := m9App(t, "scope-b")
	_ = appA

	// Data in both repositories.
	for _, x := range []struct {
		repo   uuid.UUID
		marker string
	}{{repoA, "alpha-" + tag}, {repoB, "bravo-" + tag}} {
		seedFinding(t, x.repo, "critical", "sast", "scope."+x.marker, "app/"+x.marker+".py", []string{"opengrep"}, nil)
		if _, err := appPool.Exec(ctx, `INSERT INTO monitoring_events (id, organization_id, repository_id, event_type, severity, title, evidence_label)
			VALUES ($1, $2, $3, 'findings.new', 'high', $4, 'verified')`, uuid.Must(uuid.NewV7()), orgID, x.repo, "event "+x.marker); err != nil {
			t.Fatal(err)
		}
	}
	// Remediation: an item in repository A, an application-level item and
	// decision of application B.
	itemA, itemB, decisionB := uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7())
	policyID, gateB := uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7())
	// Later tests (tenant isolation) seed these tables only when the
	// organization has no rows yet: leave none behind.
	t.Cleanup(func() {
		for _, q := range []string{
			`DELETE FROM human_reviews WHERE organization_id = $1 AND (repository_id = ANY($2) OR $3::uuid[] IS NULL)`,
			`DELETE FROM monitoring_events WHERE organization_id = $1 AND (repository_id = ANY($2) OR application_id = ANY($3))`,
			`DELETE FROM remediation_items WHERE organization_id = $1 AND (repository_id = ANY($2) OR application_id = ANY($3))`,
			`DELETE FROM gate_decisions WHERE organization_id = $1 AND (repository_id = ANY($2) OR application_id = ANY($3))`,
			`DELETE FROM security_gates WHERE organization_id = $1 AND (repository_id = ANY($2) OR application_id = ANY($3))`,
		} {
			if _, err := ownerPool.Exec(context.Background(), q, orgID, []uuid.UUID{repoA, repoB}, []uuid.UUID{appA, appB}); err != nil {
				t.Errorf("cleanup: %v", err)
			}
		}
		if _, err := ownerPool.Exec(context.Background(), `DELETE FROM saved_reports WHERE organization_id = $1 AND name = $2`, orgID, "scope "+tag); err != nil {
			t.Errorf("cleanup report: %v", err)
		}
		if _, err := ownerPool.Exec(context.Background(), `DELETE FROM security_policies WHERE id = $1`, policyID); err != nil {
			t.Errorf("cleanup policy: %v", err)
		}
	})
	if _, err := appPool.Exec(ctx, `INSERT INTO remediation_items (id, organization_id, repository_id, application_id, title, kind)
		VALUES ($1, $2, $3, $4, 'A item', 'code_fix'), ($5, $2, NULL, $6, 'B app item', 'design_change')`,
		itemA, orgID, repoA, appA, itemB, appB); err != nil {
		t.Fatal(err)
	}
	if _, err := appPool.Exec(ctx, `INSERT INTO gate_decisions (id, organization_id, stage, application_id, outcome) VALUES ($1, $2, 'deploy', $3, 'warn')`,
		decisionB, orgID, appB); err != nil {
		t.Fatal(err)
	}
	if _, err := appPool.Exec(ctx, `INSERT INTO security_policies (id, organization_id, name, conditions, actions) VALUES ($1, $2, $3, '{"min_severity":"critical"}', '{"block":true}')`,
		policyID, orgID, "scope policy "+tag); err != nil {
		t.Fatal(err)
	}
	if _, err := appPool.Exec(ctx, `INSERT INTO security_gates (id, organization_id, name, stage, policy_id, mode, application_id) VALUES ($1, $2, $3, 'deploy', $4, 'block', $5)`,
		gateB, orgID, "scope gate B "+tag, policyID, appB); err != nil {
		t.Fatal(err)
	}

	az := &authz.Authorizer{H: &org.Hierarchy{DB: appPool, OrgID: orgID}}
	mux := http.NewServeMux()
	(&compliance.Service{DB: appPool, Log: log, Principal: auth.PrincipalFrom}).Register(mux)
	(&reporting.Service{DB: appPool, Log: log, Principal: auth.PrincipalFrom}).Register(mux)
	(&monitoring.Service{DB: appPool, Authz: az, Log: log, Principal: auth.PrincipalFrom}).Register(mux)
	(&gates.Service{DB: appPool, Authz: az, Log: log, Principal: auth.PrincipalFrom}).Register(mux)

	// Reads everything, exports and sees remediation in repository A only.
	u := mixedPrincipal(t, []authz.Permission{authz.PermFindingsRead, authz.PermReposRead}, repoA,
		[]authz.Permission{authz.PermFindingsExport, authz.PermRemediationRead})

	t.Run("compliance export covers export scope only", func(t *testing.T) {
		code, b := scopedCall(t, mux, u, "GET", "/api/v1/compliance/frameworks/owasp_top10_2021", nil)
		if code != 200 || asMap(b)["repositories_in_scope"].(float64) < 2 {
			t.Fatalf("detail (read scope, whole organization): %d %s", code, truncateBody(b))
		}
		code, b = scopedCall(t, mux, u, "GET", "/api/v1/compliance/frameworks/owasp_top10_2021/export?format=json", nil)
		fw, _ := asMap(b)["framework"].(map[string]any)
		if code != 200 || fw == nil || fw["repositories_in_scope"].(float64) != 1 {
			t.Fatalf("export must cover only the repository with findings.export: %d %s", code, truncateBody(b))
		}
		// Lifecycle evidence: remediation figures from repository A only
		// (the application-level item of B is out of remediation.read scope).
		for _, s := range fw["lifecycle_evidence"].([]any) {
			sec := s.(map[string]any)
			if sec["key"] == "remediation" {
				if sec["available"] != true || sec["metrics"].(map[string]any)["open_items"].(float64) != 1 {
					t.Errorf("remediation section beyond remediation.read scope: %v", sec)
				}
			}
			if sec["key"] == "gates" && sec["available"] == true && sec["metrics"].(map[string]any)["decisions_90_days"].(float64) != 0 {
				t.Errorf("gate decisions of application B counted: %v", sec)
			}
		}
		noExport := mixedPrincipal(t, []authz.Permission{authz.PermFindingsRead}, repoA, nil)
		if code, _ := scopedCall(t, mux, noExport, "GET", "/api/v1/compliance/frameworks/owasp_top10_2021/export?format=csv", nil); code != 403 {
			t.Errorf("export without findings.export: %d", code)
		}
	})

	t.Run("monitoring CSV covers export scope only", func(t *testing.T) {
		code, b := scopedCall(t, mux, u, "GET", "/api/v1/monitoring/events?type=findings.new&limit=200", nil)
		if code != 200 || !strings.Contains(string(b), "event bravo-"+tag) {
			t.Fatalf("feed (read scope) shows both: %d %s", code, truncateBody(b))
		}
		code, b = scopedCall(t, mux, u, "GET", "/api/v1/monitoring/events?format=csv&type=findings.new", nil)
		if code != 200 || !strings.Contains(string(b), "event alpha-"+tag) || strings.Contains(string(b), "event bravo-"+tag) {
			t.Errorf("CSV must hold only exportable events: %d %s", code, truncateBody(b))
		}
	})

	t.Run("report CSV covers export scope only", func(t *testing.T) {
		code, b := scopedCall(t, mux, u, "POST", "/api/v1/reports", map[string]any{"name": "scope " + tag,
			"definition": map[string]any{"filters": map[string]any{"category": "sast", "severity": "critical"}, "columns": []string{"title"}}})
		if code != 201 {
			t.Fatalf("create: %d %s", code, b)
		}
		id := asMap(b)["id"].(string)
		code, b = scopedCall(t, mux, u, "GET", "/api/v1/reports/"+id+"/run", nil)
		if code != 200 || !strings.Contains(string(b), "bravo-"+tag) {
			t.Fatalf("run (read scope): %d %s", code, truncateBody(b))
		}
		code, b = scopedCall(t, mux, u, "GET", "/api/v1/reports/"+id+"/run?format=csv", nil)
		if code != 200 || !strings.Contains(string(b), "alpha-"+tag) || strings.Contains(string(b), "bravo-"+tag) {
			t.Errorf("CSV must hold only exportable findings: %d %s", code, truncateBody(b))
		}
	})

	t.Run("application gates need the application", func(t *testing.T) {
		code, b := scopedCall(t, mux, u, "GET", "/api/v1/gates", nil)
		if code != 200 || strings.Contains(string(b), gateB.String()) {
			t.Errorf("gate of application B listed: %d %s", code, truncateBody(b))
		}
		if code, _ := scopedCall(t, mux, u, "GET", "/api/v1/gates/"+gateB.String(), nil); code != 404 {
			t.Errorf("gate of application B readable: %d", code)
		}
		admin := principalWithRole(t, authz.RoleSuperAdmin)
		if code, b := scopedCall(t, mux, admin, "GET", "/api/v1/gates", nil); code != 200 || !strings.Contains(string(b), gateB.String()) {
			t.Errorf("admin sees the gate: %d", code)
		}
	})

	t.Run("lifecycle counts per permission", func(t *testing.T) {
		inv := newInventoryAPI(t)
		// Sees every application, findings and remediation of A only.
		v := mixedPrincipal(t, []authz.Permission{authz.PermReposRead}, repoA, []authz.Permission{authz.PermFindingsRead, authz.PermRemediationRead})
		phase := func(app uuid.UUID, key string) map[string]any {
			code, b := inv(v, "GET", "/api/v1/applications/"+app.String()+"/lifecycle")
			if code != 200 {
				t.Fatalf("lifecycle %s: %d %v", app, code, b)
			}
			for _, x := range b["phases"].([]any) {
				if ph := x.(map[string]any); ph["key"] == key {
					return ph
				}
			}
			t.Fatalf("no phase %s", key)
			return nil
		}
		if a := phase(appA, "assess"); a["metrics"].(map[string]any)["open_findings"] == nil || a["metrics"].(map[string]any)["open_findings"].(float64) < 1 {
			t.Errorf("A assess: %v", a)
		}
		if b := phase(appB, "assess"); b["metrics"].(map[string]any)["open_findings"] != nil {
			t.Errorf("B findings counted without findings.read on B: %v", b)
		}
		if b := phase(appB, "remediate"); b["restricted"] != true {
			t.Errorf("B remediate phase without findings.read on B: %v", b)
		}
		// Findings on B, remediation on A only: B's application-level item is hidden.
		w := mixedPrincipal(t, []authz.Permission{authz.PermReposRead, authz.PermFindingsRead}, repoA, []authz.Permission{authz.PermRemediationRead})
		code, b := inv(w, "GET", "/api/v1/applications/"+appB.String()+"/lifecycle")
		if code != 200 {
			t.Fatalf("lifecycle B: %d %v", code, b)
		}
		for _, x := range b["phases"].([]any) {
			ph := x.(map[string]any)
			if ph["key"] == "remediate" && ph["metrics"].(map[string]any)["remediation_items"] != nil {
				t.Errorf("remediation items of B without remediation.read on B: %v", ph)
			}
		}
	})

	t.Run("reviews in progress need a review role on the repository", func(t *testing.T) {
		rmux := http.NewServeMux()
		(&review.Service{DB: appPool, Authz: az, Log: log, Principal: auth.PrincipalFrom}).Register(rmux)
		reviews := map[uuid.UUID]uuid.UUID{}
		for _, repo := range []uuid.UUID{repoA, repoB} {
			f := seedFinding(t, repo, "high", "sast", "scope.review", "app/r.py", []string{"opengrep"}, nil)
			id := uuid.Must(uuid.NewV7())
			if _, err := appPool.Exec(ctx, `INSERT INTO human_reviews (id, organization_id, review_key, finding_id, repository_id, original_severity, source, due_at)
				VALUES ($1, $2, $3, $4, $5, 'high', 'manual', now() + interval '30 days')`, id, orgID, "SCOPE-"+tag+"-"+repo.String()[:4], f, repo); err != nil {
				t.Fatal(err)
			}
			reviews[repo] = id
		}
		// Reads reviews everywhere, assesses in repository A only.
		r := mixedPrincipal(t, []authz.Permission{authz.PermReviewsRead}, repoA, []authz.Permission{authz.PermReviewsAssess})
		if code, _ := scopedCall(t, rmux, r, "GET", "/api/v1/human-reviews/"+reviews[repoA].String(), nil); code != 200 {
			t.Errorf("pending review in A: %d", code)
		}
		if code, _ := scopedCall(t, rmux, r, "GET", "/api/v1/human-reviews/"+reviews[repoB].String(), nil); code != 404 {
			t.Errorf("pending review in B visible to a reader of B: %d", code)
		}
		code, b := scopedCall(t, rmux, r, "GET", "/api/v1/human-reviews?limit=200", nil)
		if code != 200 || !strings.Contains(string(b), reviews[repoA].String()) || strings.Contains(string(b), reviews[repoB].String()) {
			t.Errorf("queue: %d %s", code, truncateBody(b))
		}
	})
}
