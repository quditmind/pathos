//go:build integration

package integration

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"governedcode/internal/auth"
	"governedcode/internal/authz"
	"governedcode/internal/dashboard"
	"governedcode/internal/inventory"
	"governedcode/internal/org"
	"governedcode/internal/platform/db"
	"governedcode/internal/platform/httpx"
	"governedcode/internal/platform/tenant"
	"governedcode/internal/posture"
	"governedcode/internal/reporting"
	"governedcode/internal/rollup"
	"governedcode/internal/scans"
)

// rollupFixture is a small organization slice with every case the
// rollups must count like the live queries: severities, statuses
// (including reopened, accepted, false positive), categories (secrets,
// SCA packages), KEV, risk scores with decimals and none, first-seen dates
// over a year, resolutions before first seen, SLA due dates in past,
// current and future months, two business units, two applications, a
// repository without application and one that gets archived.
type rollupFixture struct {
	bu1, bu2, app1, app2 uuid.UUID
	repos                [4]uuid.UUID // bu1/app1, bu2/app1, bu1/app2, bu2/no app (archived later)
	findings             []uuid.UUID
}

func newRollupFixture(t *testing.T) *rollupFixture {
	t.Helper()
	ctx := t.Context()
	fx := &rollupFixture{bu1: uuid.Must(uuid.NewV7()), bu2: uuid.Must(uuid.NewV7()), app1: uuid.Must(uuid.NewV7()), app2: uuid.Must(uuid.NewV7())}
	sfx := uuid.NewString()[:6]
	for i, bu := range []uuid.UUID{fx.bu1, fx.bu2} {
		if _, err := appPool.Exec(ctx, `INSERT INTO business_units (id, organization_id, name) VALUES ($1, $2, $3)`, bu, orgID, fmt.Sprintf("Rollup BU %d %s", i, sfx)); err != nil {
			t.Fatal(err)
		}
	}
	for i, app := range []uuid.UUID{fx.app1, fx.app2} {
		if _, err := appPool.Exec(ctx, `INSERT INTO applications (id, organization_id, name, criticality, business_unit_id) VALUES ($1, $2, $3, 'high', $4)`,
			app, orgID, fmt.Sprintf("Rollup app %d %s", i, sfx), fx.bu1); err != nil {
			t.Fatal(err)
		}
	}
	for i := range fx.repos {
		fx.repos[i] = createRepo(t, fmt.Sprintf("rollup-%d-%s", i, sfx))
		bu := []uuid.UUID{fx.bu1, fx.bu2, fx.bu1, fx.bu2}[i]
		app := []*uuid.UUID{&fx.app1, &fx.app1, &fx.app2, nil}[i]
		if _, err := appPool.Exec(ctx, `UPDATE repositories SET business_unit_id = $2, application_id = $3 WHERE id = $1`, fx.repos[i], bu, app); err != nil {
			t.Fatal(err)
		}
	}
	// 160 findings; the INSERT ... SELECT exercises the statement trigger
	// with many rows at once.
	rows, err := appPool.Query(ctx, `INSERT INTO findings (id, organization_id, repository_id, fingerprint, category, scanner_keys, rule_id, title,
		  severity, status, kev, risk_score, package_name, package_version, first_seen_at, last_seen_at)
		SELECT gen_random_uuid(), $1, ($2::uuid[])[1 + g % 4], 'rollup-' || $3 || '-' || g,
		       (ARRAY['sast', 'sca', 'secrets', 'iac', 'sca'])[1 + g % 5], '{opengrep}', 'rule-' || (g % 7), 'Finding ' || g,
		       (ARRAY['critical', 'high', 'medium', 'low', 'info'])[1 + (g / 3) % 5],
		       (ARRAY['open', 'in_progress', 'needs_review', 'open', 'open', 'open'])[1 + (g / 2) % 6],
		       g % 11 = 0, CASE WHEN g % 9 = 0 THEN NULL ELSE round((g * 7.31) % 100, 2) END,
		       CASE WHEN g % 5 IN (1, 4) THEN 'pkg-' || (g % 6) ELSE '' END, CASE WHEN g % 5 IN (1, 4) THEN '1.' || (g % 3) ELSE '' END,
		       now() - (g * 2.3) * interval '1 day' - (g % 24) * interval '1 hour', now()
		FROM generate_series(1, 160) g RETURNING id`, orgID, fx.repos[:], sfx)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var id uuid.UUID
		_ = rows.Scan(&id)
		fx.findings = append(fx.findings, id)
	}
	rows.Close()
	// SLA due dates in earlier, the current and later months (some in the
	// current month already past, some still ahead).
	if _, err := appPool.Exec(ctx, `UPDATE findings SET sla_due_at = CASE WHEN fingerprint LIKE '%0' THEN now() - interval '2 hours'
		  WHEN fingerprint LIKE '%1' THEN date_trunc('month', now()) + interval '1 minute' WHEN fingerprint LIKE '%2' THEN now() + interval '40 days'
		  ELSE first_seen_at + interval '30 days' END WHERE fingerprint LIKE 'rollup-' || $1 || '-%'`, sfx); err != nil {
		t.Fatal(err)
	}
	return fx
}

// mutate changes the fixture the way triage, scans, the intelligence feeds
// and administrators do; step selects the change.
func (fx *rollupFixture) mutate(t *testing.T, step int) {
	t.Helper()
	ctx := t.Context()
	ids := fx.findings
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := appPool.Exec(ctx, sql, args...); err != nil {
			t.Fatalf("step %d: %v", step, err)
		}
	}
	switch step {
	case 0: // triage: fixed (resolved now), accepted risk, false positive
		exec(`UPDATE findings SET status = 'fixed' WHERE id = ANY($1)`, ids[0:40])
		exec(`UPDATE findings SET status = 'accepted_risk' WHERE id = ANY($1)`, ids[40:50])
		exec(`UPDATE findings SET status = 'false_positive' WHERE id = ANY($1)`, ids[50:58])
	case 1: // resolution dates in the past (some before first seen, some today), reopen
		exec(`UPDATE findings SET resolved_at = first_seen_at + ((random() * 80 - 5) * interval '1 day') WHERE id = ANY($1)`, ids[0:30])
		exec(`UPDATE findings SET resolved_at = now() - interval '3 hours' WHERE id = ANY($1)`, ids[30:35])
		exec(`UPDATE findings SET status = 'open' WHERE id = ANY($1)`, ids[35:38])
	case 2: // severity (moves the SLA), KEV feed, risk re-scoring
		exec(`UPDATE findings SET severity = 'critical' WHERE id = ANY($1)`, ids[60:70])
		exec(`UPDATE findings SET kev = NOT kev WHERE id = ANY($1)`, ids[70:90])
		exec(`UPDATE findings SET risk_score = CASE WHEN risk_score IS NULL THEN 88.15 ELSE NULL END WHERE id = ANY($1)`, ids[90:110])
	case 3: // deletion, a new scan's findings, archiving a repository
		exec(`DELETE FROM findings WHERE id = ANY($1)`, ids[110:118])
		exec(`INSERT INTO findings (id, organization_id, repository_id, fingerprint, category, scanner_keys, rule_id, title, severity, first_seen_at)
			SELECT gen_random_uuid(), $1, $2, 'rollup-new-' || gen_random_uuid(), 'sast', '{opengrep}', 'r', 't', 'high', now() - interval '1 hour'
			FROM generate_series(1, 12)`, orgID, fx.repos[2])
		exec(`UPDATE repositories SET archived_at = now() WHERE id = $1`, fx.repos[3])
	case 4: // a finding moves between repositories, upsert on conflict
		exec(`UPDATE findings SET repository_id = $2 WHERE id = ANY($1)`, ids[120:124], fx.repos[1])
		exec(`INSERT INTO findings (id, organization_id, repository_id, fingerprint, category, scanner_keys, rule_id, title, severity)
			SELECT gen_random_uuid(), organization_id, repository_id, fingerprint, category, scanner_keys, rule_id, title, 'low'
			FROM findings WHERE id = ANY($1)
			ON CONFLICT (repository_id, fingerprint) DO UPDATE SET severity = EXCLUDED.severity, status = 'fixed'`, ids[124:130])
	}
}

type rollupEndpoint struct {
	name, path string
}

func rollupEndpoints(fx *rollupFixture) []rollupEndpoint {
	var eps []rollupEndpoint
	for _, d := range []int{7, 30, 90, 365} {
		eps = append(eps, rollupEndpoint{fmt.Sprintf("dashboard %d", d), fmt.Sprintf("/api/v1/dashboard?days=%d", d)})
	}
	eps = append(eps, rollupEndpoint{"dashboard bu filter", "/api/v1/dashboard?business_unit_id=" + fx.bu1.String()})
	for _, d := range []int{30, 90, 180, 365} {
		eps = append(eps, rollupEndpoint{fmt.Sprintf("executive %d", d), fmt.Sprintf("/api/v1/executive?days=%d", d)})
	}
	for _, by := range []string{"application", "business_unit", "owner"} {
		eps = append(eps, rollupEndpoint{"posture " + by, "/api/v1/posture/aggregate?days=30&by=" + by})
	}
	eps = append(eps,
		rollupEndpoint{"posture applications", "/api/v1/posture/applications"},
		rollupEndpoint{"posture benchmark", "/api/v1/posture/benchmark?by=business_unit"},
		rollupEndpoint{"summary", "/api/v1/findings/summary"},
		rollupEndpoint{"summary all", "/api/v1/findings/summary?status=all"},
		rollupEndpoint{"summary fixed", "/api/v1/findings/summary?status=fixed"},
		rollupEndpoint{"summary severity", "/api/v1/findings/summary?severity=critical,high&sort=risk"},
		rollupEndpoint{"summary repository", "/api/v1/findings/summary?repository_id=" + fx.repos[0].String()},
		rollupEndpoint{"summary application", "/api/v1/findings/summary?application_id=" + fx.app1.String() + "&status=all"},
		rollupEndpoint{"summary kev", "/api/v1/findings/summary?kev=true"},
		rollupEndpoint{"summary not kev", "/api/v1/findings/summary?kev=false&status=all"},
		rollupEndpoint{"lifecycle overview", "/api/v1/lifecycle/overview"},
		rollupEndpoint{"application lifecycle", "/api/v1/applications/" + fx.app1.String() + "/lifecycle"},
	)
	return eps
}

func rollupPrincipals(fx *rollupFixture) map[string]*authz.Principal {
	mk := func(scopes ...authz.Scope) *authz.Principal {
		p := &authz.Principal{UserID: uuid.New(), OrganizationID: orgID}
		for _, info := range authz.Permissions {
			for _, s := range scopes {
				if s.Type == authz.ScopeOrganization || strings.HasSuffix(string(info.Key), ".read") {
					p.Grants = append(p.Grants, authz.Grant{Permission: info.Key, Scope: s})
				}
			}
		}
		return p
	}
	return map[string]*authz.Principal{
		"org":   mk(authz.Scope{Type: authz.ScopeOrganization, ID: orgID}),
		"bu":    mk(authz.Scope{Type: authz.ScopeBusinessUnit, ID: fx.bu1}),
		"repos": mk(authz.Scope{Type: authz.ScopeRepository, ID: fx.repos[0]}, authz.Scope{Type: authz.ScopeRepository, ID: fx.repos[3]}),
	}
}

func rollupMux() http.Handler {
	az := &authz.Authorizer{H: &org.Hierarchy{DB: appPool, OrgID: orgID}}
	mux := http.NewServeMux()
	(&dashboard.Handlers{DB: appPool, Log: log, Principal: auth.PrincipalFrom}).Register(mux)
	(&reporting.Service{DB: appPool, Log: log, Principal: auth.PrincipalFrom}).Register(mux)
	(&posture.Service{DB: appPool, Authz: az, Log: log, Principal: auth.PrincipalFrom}).Register(mux)
	(&scans.Service{DB: appPool, Authz: az, Log: log, Principal: auth.PrincipalFrom}).Register(mux)
	(&inventory.Service{DB: appPool, Authz: az, Log: log, Principal: auth.PrincipalFrom}).Register(mux)
	return mux
}

// normalized decodes a response and drops the fields that hold the time of
// the request.
func normalized(t *testing.T, body []byte) any {
	t.Helper()
	var v any
	if err := json.Unmarshal(body, &v); err != nil {
		t.Fatalf("invalid JSON %q: %v", body, err)
	}
	var strip func(any)
	strip = func(x any) {
		switch m := x.(type) {
		case map[string]any:
			for _, k := range []string{"generated_at", "period_start", "period_end"} {
				delete(m, k)
			}
			for _, c := range m {
				strip(c)
			}
		case []any:
			for _, c := range m {
				strip(c)
			}
		}
	}
	strip(v)
	return v
}

// compareRollups requests every endpoint as every principal with the
// rollups off (the live queries) and on, and fails on any difference.
func compareRollups(t *testing.T, fx *rollupFixture, label string) {
	t.Helper()
	defer rollup.SetEnabled(true)
	mux := rollupMux()
	get := func(p *authz.Principal, path string, on bool) (int, []byte) {
		rollup.SetEnabled(on)
		req := httptest.NewRequest("GET", path, nil).WithContext(auth.WithPrincipal(context.Background(), p))
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec.Code, rec.Body.Bytes()
	}
	for pn, p := range rollupPrincipals(fx) {
		for _, ep := range rollupEndpoints(fx) {
			// Live, rollups, live again: other tests' background workers
			// (risk re-scoring, the review queue) may change findings
			// between two requests, so a difference counts only when both
			// live responses agree.
			var diff string
			for attempt := 0; attempt < 5; attempt++ {
				lc, lb := get(p, ep.path, false)
				rc, rb := get(p, ep.path, true)
				lc2, lb2 := get(p, ep.path, false)
				if lc != rc || lc != lc2 {
					diff = fmt.Sprintf("HTTP %d live, %d with rollups, %d live: %s", lc, rc, lc2, rb)
					continue
				}
				if lc != http.StatusOK {
					diff = ""
					if pn == "org" || !strings.Contains(ep.name, "lifecycle") {
						diff = fmt.Sprintf("HTTP %d: %s", lc, lb)
					}
					break
				}
				l, r, l2 := normalized(t, lb), normalized(t, rb), normalized(t, lb2)
				if !reflect.DeepEqual(l, l2) {
					diff = "the live response changed between requests: " + strings.Join(jsonDiff("", l, l2), "; ")
					continue
				}
				diff = strings.Join(jsonDiff("", l, r), "; ")
				break
			}
			if diff != "" {
				t.Errorf("%s: %s as %s differs: %s", label, ep.name, pn, diff)
			}
		}
	}
}

func TestFindingRollupsMatchLiveQueries(t *testing.T) {
	ctx := t.Context()
	fx := newRollupFixture(t)
	for _, flag := range []string{"onboarding", "lifecycle_overview"} {
		if _, err := ownerPool.Exec(ctx, `INSERT INTO feature_flags (id, organization_id, name, enabled, updated_at) VALUES ($1, $2, $3, true, now())
			ON CONFLICT (organization_id, name) DO UPDATE SET enabled = true`, uuid.Must(uuid.NewV7()), orgID, flag); err != nil {
			t.Fatal(err)
		}
	}
	if !rollup.UTCSession(ctx, appPool) {
		t.Fatal("the test database sessions are expected to use UTC (the per-day rollup path would not be exercised)")
	}
	verify := func(label string) {
		t.Helper()
		diffs, err := rollup.Verify(ctx, appPool)
		if err != nil || len(diffs) > 0 {
			t.Fatalf("%s: verify: %v %v", label, err, diffs)
		}
	}
	compareRollups(t, fx, "initial, log not folded")
	verify("initial")
	for step := range 5 {
		fx.mutate(t, step)
		label := fmt.Sprintf("after change %d", step)
		compareRollups(t, fx, label+", log not folded")
		verify(label)
		// Fold in tiny batches first: a batch then holds one half of an
		// update without the other, which the readers must still sum right.
		if _, err := rollup.Compact(ctx, appPool, 3); err != nil {
			t.Fatal(err)
		}
		compareRollups(t, fx, label+", log partly folded")
		if _, err := rollup.CompactAll(ctx, appPool, 1000); err != nil {
			t.Fatal(err)
		}
		compareRollups(t, fx, label+", log folded")
		verify(label + ", folded")
	}
	var pending int
	if err := appPool.QueryRow(ctx, `SELECT count(*) FROM finding_rollup_log`).Scan(&pending); err != nil || pending != 0 {
		t.Fatalf("log should be empty after folding: %d %v", pending, err)
	}
	// A rebuild from the findings table gives the same numbers.
	if _, err := rollup.Rebuild(ctx, ownerPool); err != nil {
		t.Fatal(err)
	}
	compareRollups(t, fx, "after rebuild")
	verify("rebuild")
	// Deleting a repository drops its rollup rows; the fold discards the log
	// rows of its findings.
	if _, err := appPool.Exec(ctx, `DELETE FROM repositories WHERE id = $1`, fx.repos[3]); err != nil {
		t.Fatal(err)
	}
	if _, err := rollup.CompactAll(ctx, appPool, 1000); err != nil {
		t.Fatal(err)
	}
	compareRollups(t, fx, "after repository deletion")
	verify("repository deletion")
}

// TestFindingRollupsTenantIsolation checks that the rollup tables follow
// the tenant policy like the findings they count.
func TestFindingRollupsTenantIsolation(t *testing.T) {
	ctx := t.Context()
	var gaps []string
	rows, err := ownerPool.Query(ctx, `SELECT * FROM governedcode_tenant_rls_gaps()`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var s string
		_ = rows.Scan(&s)
		gaps = append(gaps, s)
	}
	rows.Close()
	for _, g := range gaps {
		if strings.HasPrefix(g, "finding_rollup") {
			t.Errorf("table %s is not isolated", g)
		}
	}
	other, _, err := org.EnsureOrganization(ctx, ownerPool, "Rollup other", "rollup-other-"+uuid.NewString()[:6])
	if err != nil {
		t.Fatal(err)
	}
	var n int
	if err := appPool.QueryRow(tenant.WithOrg(ctx, other), `SELECT (SELECT count(*) FROM finding_rollup_repo_v) + (SELECT count(*) FROM finding_rollup_daily_v)
		+ (SELECT count(*) FROM finding_rollup_sla_v) + (SELECT count(*) FROM finding_rollup_log)`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("another organization sees %d rollup rows of the test organization", n)
	}
}

// TestStatementTimeoutContext checks db.WithStatementTimeout: the server
// cancels a slow statement, the error maps to GC-PLAT-1017, and the next
// user of the connection gets the default back.
func TestStatementTimeoutContext(t *testing.T) {
	ctx := t.Context()
	tctx := db.WithStatementTimeout(ctx, 200*time.Millisecond)
	_, err := appPool.Exec(tctx, `SELECT pg_sleep(2)`)
	if !db.IsStatementTimeout(err) {
		t.Fatalf("expected a statement timeout, got %v", err)
	}
	rec := httptest.NewRecorder()
	httpx.WriteError(rec, httptest.NewRequest("GET", "/api/v1/dashboard", nil), log, err)
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "GC-PLAT-1017") {
		t.Fatalf("timeout response: %d %s", rec.Code, rec.Body.String())
	}
	// Every connection of the pool is back to the default afterwards.
	for range 8 {
		var v string
		if err := appPool.QueryRow(ctx, `SHOW statement_timeout`).Scan(&v); err != nil || v != "0" {
			t.Fatalf("statement_timeout leaked to a later checkout: %q %v", v, err)
		}
	}
}

// jsonDiff lists the paths where two decoded JSON values differ.
func jsonDiff(path string, a, b any) []string {
	switch av := a.(type) {
	case map[string]any:
		bv, ok := b.(map[string]any)
		if !ok {
			break
		}
		var out []string
		for k := range av {
			out = append(out, jsonDiff(path+"."+k, av[k], bv[k])...)
		}
		for k := range bv {
			if _, ok := av[k]; !ok {
				out = append(out, fmt.Sprintf("%s.%s: missing live", path, k))
			}
		}
		return out
	case []any:
		bv, ok := b.([]any)
		if !ok || len(av) != len(bv) {
			break
		}
		var out []string
		for i := range av {
			out = append(out, jsonDiff(fmt.Sprintf("%s[%d]", path, i), av[i], bv[i])...)
		}
		return out
	default:
		if reflect.DeepEqual(a, b) {
			return nil
		}
	}
	if reflect.DeepEqual(a, b) {
		return nil
	}
	return []string{fmt.Sprintf("%s: live %v, rollups %v", path, a, b)}
}
