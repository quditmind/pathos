package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"governedcode/internal/authz"
	"governedcode/internal/dashboard"
	"governedcode/internal/inventory"
	"governedcode/internal/org"
	"governedcode/internal/platform/admission"
	"governedcode/internal/platform/db"
	"governedcode/internal/posture"
	"governedcode/internal/reporting"
	"governedcode/internal/rollup"
	"governedcode/internal/scans"
)

// aggbench times the aggregate read endpoints (dashboard, executive report,
// posture, findings summary, lifecycle) in process: the real handlers behind
// a loopback HTTP server, on the least-privilege runtime role, with
// principals of three scopes. It complements scripts/load/scale.sh when no
// complete stack (proxy, Keycloak) is running; session handling and the
// proxy are not included in the times.
type aggbenchOptions struct {
	Iter, Warm int
	Only       string
	Principals string
	Out        string
	// Rollups selects the finding rollups (true) or the live queries.
	Rollups bool
	// Compare requests every endpoint once with and once without the
	// rollups and reports any difference in the responses.
	Compare bool
	// Burst sends this many concurrent requests to each selected endpoint
	// through the admission limiter (Concurrency, QueueWait, Timeout) and
	// reports latency and responses by status and error code.
	Burst     int
	Admission admission.Config
}

type benchPrincipal struct {
	name string
	p    *authz.Principal
}

type benchResult struct {
	Endpoint  string    `json:"endpoint"`
	Principal string    `json:"principal"`
	Samples   []float64 `json:"samples_ms"`
	P50       float64   `json:"p50_ms"`
	P95       float64   `json:"p95_ms"`
	Max       float64   `json:"max_ms"`
	Status    int       `json:"status"`
	Bytes     int       `json:"bytes"`
}

// benchEndpoints are the aggregate pages of docs/PERFORMANCE.md.
func benchEndpoints(app uuid.UUID) [][2]string {
	return [][2]string{
		{"dashboard_30d", "/api/v1/dashboard"},
		{"dashboard_365d", "/api/v1/dashboard?days=365"},
		{"executive_90d", "/api/v1/executive"},
		{"executive_365d", "/api/v1/executive?days=365"},
		{"posture_aggregate", "/api/v1/posture/aggregate"},
		{"posture_applications", "/api/v1/posture/applications"},
		{"posture_benchmark_bu", "/api/v1/posture/benchmark?by=business_unit"},
		{"findings_summary", "/api/v1/findings/summary"},
		{"findings_summary_all", "/api/v1/findings/summary?status=all"},
		{"lifecycle_overview", "/api/v1/lifecycle/overview"},
		{"application_lifecycle", "/api/v1/applications/" + app.String() + "/lifecycle"},
	}
}

// benchServer mounts the handlers of the aggregate pages with a fixed
// principal taken from the request header X-Bench-Principal.
func benchServer(pool *pgxpool.Pool, principals map[string]*authz.Principal) http.Handler {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	pf := func(ctx context.Context) *authz.Principal { p, _ := ctx.Value(benchKey{}).(*authz.Principal); return p }
	az := &authz.Authorizer{H: &org.Hierarchy{DB: pool}}
	mux := http.NewServeMux()
	(&dashboard.Handlers{DB: pool, Log: log, Principal: pf}).Register(mux)
	(&reporting.Service{DB: pool, Log: log, Principal: pf}).Register(mux)
	(&posture.Service{DB: pool, Authz: az, Log: log, Principal: pf}).Register(mux)
	(&scans.Service{DB: pool, Authz: az, Log: log, Principal: pf}).Register(mux)
	(&inventory.Service{DB: pool, Authz: az, Log: log, Principal: pf}).Register(mux)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := principals[r.Header.Get("X-Bench-Principal")]
		if p == nil {
			http.Error(w, "unknown principal", http.StatusBadRequest)
			return
		}
		mux.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), benchKey{}, p)))
	})
}

type benchKey struct{}

// benchPrincipals: "admin" holds every permission organization-wide, "bu"
// every read permission on one business unit (about a twelfth of the
// synthetic repositories), "repos" every read permission on 50
// repositories.
func benchPrincipals(ctx context.Context, pool *pgxpool.Pool) (map[string]*authz.Principal, uuid.UUID, error) {
	var orgID, userID, bu, app uuid.UUID
	if err := pool.QueryRow(ctx, `SELECT o.id, (SELECT id FROM users WHERE organization_id = o.id ORDER BY created_at LIMIT 1),
		  (SELECT id FROM business_units WHERE organization_id = o.id ORDER BY name LIMIT 1),
		  (SELECT application_id FROM repositories WHERE organization_id = o.id AND application_id IS NOT NULL
		   GROUP BY 1 ORDER BY count(*) DESC, 1 LIMIT 1)
		FROM organizations o ORDER BY o.created_at LIMIT 1`).Scan(&orgID, &userID, &bu, &app); err != nil {
		return nil, uuid.Nil, fmt.Errorf("seed the database first: %w", err)
	}
	rows, err := pool.Query(ctx, `SELECT id FROM repositories WHERE organization_id = $1 AND archived_at IS NULL
		ORDER BY application_id IS NOT DISTINCT FROM $2 DESC, id LIMIT 50`, orgID, app)
	if err != nil {
		return nil, uuid.Nil, err
	}
	repos, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		return nil, uuid.Nil, err
	}
	mk := func(scopes ...authz.Scope) *authz.Principal {
		p := &authz.Principal{UserID: userID, OrganizationID: orgID, Email: "bench@example.invalid"}
		for _, info := range authz.Permissions {
			for _, s := range scopes {
				if s.Type != authz.ScopeOrganization && !strings.HasSuffix(string(info.Key), ".read") {
					continue
				}
				p.Grants = append(p.Grants, authz.Grant{Permission: info.Key, Scope: s})
			}
		}
		return p
	}
	repoScopes := make([]authz.Scope, 0, len(repos))
	for _, id := range repos {
		repoScopes = append(repoScopes, authz.Scope{Type: authz.ScopeRepository, ID: id})
	}
	return map[string]*authz.Principal{
		"admin": mk(authz.Scope{Type: authz.ScopeOrganization, ID: orgID}),
		"bu":    mk(authz.Scope{Type: authz.ScopeBusinessUnit, ID: bu}),
		"repos": mk(repoScopes...),
	}, app, nil
}

func aggbench(ctx context.Context, dsn string, o aggbenchOptions) error {
	if dsn == "" {
		return errors.New("-db is required (the governedcode_app role, as the API connects)")
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	pool, err := db.Connect(ctx, dsn, log)
	if err != nil {
		return err
	}
	defer pool.Close()
	principals, app, err := benchPrincipals(ctx, pool)
	if err != nil {
		return err
	}
	db.SetDefaultOrganization(pool, principals["admin"].OrganizationID)
	if _, err := pool.Exec(ctx, `INSERT INTO feature_flags (id, organization_id, name, enabled, updated_at)
		SELECT gen_random_uuid(), $1, n, true, now() FROM unnest(ARRAY['onboarding', 'lifecycle_overview']) n
		ON CONFLICT (organization_id, name) DO UPDATE SET enabled = true`, principals["admin"].OrganizationID); err != nil {
		return fmt.Errorf("enable the lifecycle flags: %w", err)
	}
	handler := benchServer(pool, principals)
	if o.Burst > 0 {
		handler = admission.New(o.Admission, log).Middleware(handler)
	}
	srv := httptest.NewServer(handler)
	defer srv.Close()
	rollup.SetEnabled(o.Rollups)
	if o.Compare {
		return aggCompare(ctx, srv.URL, app, o)
	}
	if o.Burst > 0 {
		return aggBurst(ctx, srv.URL, app, o)
	}
	var results []benchResult
	only := strings.Split(o.Only, ",")
	for _, pn := range strings.Split(o.Principals, ",") {
		for _, ep := range benchEndpoints(app) {
			if o.Only != "" && !slices.Contains(only, ep[0]) {
				continue
			}
			res := benchResult{Endpoint: ep[0], Principal: pn}
			for i := 0; i < o.Warm+o.Iter; i++ {
				req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+ep[1], nil)
				req.Header.Set("X-Bench-Principal", pn)
				t := time.Now()
				resp, err := http.DefaultClient.Do(req)
				if err != nil {
					return err
				}
				body, _ := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				ms := float64(time.Since(t).Microseconds()) / 1000
				res.Status, res.Bytes = resp.StatusCode, len(body)
				if resp.StatusCode != http.StatusOK {
					fmt.Fprintf(os.Stderr, "%s %s: HTTP %d %s\n", pn, ep[0], resp.StatusCode, strings.TrimSpace(string(body)))
				}
				if i >= o.Warm {
					res.Samples = append(res.Samples, ms)
				}
			}
			res.P50, res.P95, res.Max = percentile(res.Samples, 50), percentile(res.Samples, 95), slices.Max(res.Samples)
			fmt.Printf("%-6s %-24s p50 %9.1f ms  p95 %9.1f ms  max %9.1f ms  HTTP %d  %d bytes\n",
				pn, ep[0], res.P50, res.P95, res.Max, res.Status, res.Bytes)
			results = append(results, res)
		}
	}
	if o.Out != "" {
		b, _ := json.MarshalIndent(results, "", "  ")
		return os.WriteFile(o.Out, b, 0o600)
	}
	return nil
}

func benchGet(ctx context.Context, base, path, principal string) (int, []byte, error) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, base+path, nil)
	req.Header.Set("X-Bench-Principal", principal)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	return resp.StatusCode, body, err
}

// aggCompare checks that the rollups give the same responses as the live
// queries on this dataset (times of the request excluded).
func aggCompare(ctx context.Context, base string, app uuid.UUID, o aggbenchOptions) error {
	defer rollup.SetEnabled(true)
	only := strings.Split(o.Only, ",")
	diffs := 0
	for _, pn := range strings.Split(o.Principals, ",") {
		for _, ep := range benchEndpoints(app) {
			if o.Only != "" && !slices.Contains(only, ep[0]) {
				continue
			}
			// Live, rollups, live again. "now" moves between the requests
			// (several seconds each on large data), so findings cross SLA
			// and period boundaries meanwhile; a response that is not
			// identical passes only if every value of the rollup response
			// lies between the two live ones.
			var res [3][]byte
			var codes [3]int
			var ms [3]float64
			for i, on := range []bool{false, true, false} {
				rollup.SetEnabled(on)
				t := time.Now()
				code, body, err := benchGet(ctx, base, ep[1], pn)
				if err != nil {
					return err
				}
				ms[i] = float64(time.Since(t).Microseconds()) / 1000
				res[i], codes[i] = body, code
			}
			l1, r, l2 := stripTimes(res[0]), stripTimes(res[1]), stripTimes(res[2])
			verdict := "identical"
			switch {
			case codes[0] == codes[1] && reflect.DeepEqual(l1, r):
			case codes[0] == codes[1] && codes[1] == codes[2] && between(l1, r, l2):
				verdict = "between the two live responses (time moved)"
			default:
				verdict = "DIFFERENT"
				diffs++
				_ = os.WriteFile(fmt.Sprintf("compare-%s-%s-live.json", pn, ep[0]), res[0], 0o600)
				_ = os.WriteFile(fmt.Sprintf("compare-%s-%s-rollups.json", pn, ep[0]), res[1], 0o600)
				_ = os.WriteFile(fmt.Sprintf("compare-%s-%s-live2.json", pn, ep[0]), res[2], 0o600)
			}
			fmt.Printf("%-6s %-24s live %9.1f ms (HTTP %d)  rollups %9.1f ms (HTTP %d)  %s\n", pn, ep[0], ms[0], codes[0], ms[1], codes[1], verdict)
		}
	}
	if diffs > 0 {
		return fmt.Errorf("%d responses differ (written to compare-*.json)", diffs)
	}
	return nil
}

// between reports whether every value of r lies between the values of a
// and b at the same place (numbers in the closed interval, anything else
// equal to one of them).
func between(a, r, b any) bool {
	switch rv := r.(type) {
	case map[string]any:
		av, ok1 := a.(map[string]any)
		bv, ok2 := b.(map[string]any)
		if !ok1 || !ok2 || len(av) != len(rv) || len(bv) != len(rv) {
			return false
		}
		for k := range rv {
			if !between(av[k], rv[k], bv[k]) {
				return false
			}
		}
		return true
	case []any:
		av, ok1 := a.([]any)
		bv, ok2 := b.([]any)
		if !ok1 || !ok2 || len(av) != len(rv) || len(bv) != len(rv) {
			return false
		}
		for i := range rv {
			if !between(av[i], rv[i], bv[i]) {
				return false
			}
		}
		return true
	case float64:
		x, ok1 := a.(float64)
		y, ok2 := b.(float64)
		return ok1 && ok2 && min(x, y) <= rv && rv <= max(x, y)
	}
	return reflect.DeepEqual(a, r) || reflect.DeepEqual(b, r)
}

// aggBurst fires o.Burst concurrent requests per endpoint (first
// principal) and summarizes them.
func aggBurst(ctx context.Context, base string, app uuid.UUID, o aggbenchOptions) error {
	only := strings.Split(o.Only, ",")
	pn := strings.Split(o.Principals, ",")[0]
	for _, ep := range benchEndpoints(app) {
		if o.Only != "" && !slices.Contains(only, ep[0]) {
			continue
		}
		type res struct {
			ms   float64
			code int
			pth  string
		}
		out := make(chan res, o.Burst)
		t0 := time.Now()
		for range o.Burst {
			go func() {
				t := time.Now()
				code, body, err := benchGet(ctx, base, ep[1], pn)
				r := res{ms: float64(time.Since(t).Microseconds()) / 1000, code: code}
				if err != nil {
					r.pth = err.Error()
				} else if code != http.StatusOK {
					var e struct {
						Error struct {
							ErrorCode string `json:"error_code"`
						} `json:"error"`
					}
					_ = json.Unmarshal(body, &e)
					r.pth = e.Error.ErrorCode
				}
				out <- r
			}()
		}
		byOutcome := map[string][]float64{}
		for range o.Burst {
			r := <-out
			k := fmt.Sprintf("HTTP %d %s", r.code, r.pth)
			byOutcome[k] = append(byOutcome[k], r.ms)
		}
		fmt.Printf("%s %s: %d concurrent requests in %.1f s (limiter: %d at a time, wait %v, timeout %v)\n", pn, ep[0], o.Burst,
			time.Since(t0).Seconds(), o.Admission.Concurrency, o.Admission.QueueWait, o.Admission.Timeout)
		keys := make([]string, 0, len(byOutcome))
		for k := range byOutcome {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			v := byOutcome[k]
			fmt.Printf("  %-28s %4d  p50 %9.1f ms  p95 %9.1f ms  max %9.1f ms\n", strings.TrimSpace(k), len(v), percentile(v, 50), percentile(v, 95), slices.Max(v))
		}
	}
	return nil
}

// stripTimes decodes a response without the fields holding the time of
// the request.
func stripTimes(body []byte) any {
	var v any
	if json.Unmarshal(body, &v) != nil {
		return string(body)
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

// percentile uses the nearest-rank method on a copy of v.
func percentile(v []float64, p float64) float64 {
	if len(v) == 0 {
		return 0
	}
	s := slices.Clone(v)
	sort.Float64s(s)
	rank := int(float64(len(s))*p/100+0.999999) - 1
	return s[max(0, min(rank, len(s)-1))]
}
