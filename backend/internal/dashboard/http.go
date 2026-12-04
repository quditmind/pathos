package dashboard

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"governedcode/internal/authz"
	"governedcode/internal/org"
	"governedcode/internal/platform/httpx"
	"governedcode/internal/rollup"
)

// Handlers serves /api/v1/dashboard/*.
type Handlers struct {
	DB        *pgxpool.Pool
	Log       *slog.Logger
	Principal func(context.Context) *authz.Principal
	Now       func() time.Time
}

func (h *Handlers) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/dashboard", h.summary)
}

// Filters are the dashboard filter-bar values.
type Filters struct {
	Days           int        `json:"days"`
	RegionID       *uuid.UUID `json:"region_id,omitempty"`
	CountryID      *uuid.UUID `json:"country_id,omitempty"`
	BusinessUnitID *uuid.UUID `json:"business_unit_id,omitempty"`
}

func (f Filters) geo() bool {
	return f.RegionID != nil || f.CountryID != nil || f.BusinessUnitID != nil
}

// Point is one sparkline/series value.
type Point struct {
	Date  string  `json:"date"`
	Value float64 `json:"value"`
}

// KPI is one rendered card.
type KPI struct {
	Key         string   `json:"key"`
	Label       string   `json:"label"`
	Group       string   `json:"group"`
	Description string   `json:"description"`
	Unit        Unit     `json:"unit"`
	Polarity    Polarity `json:"polarity"`
	Drill       string   `json:"drill"`
	// Status: ok | not_yet_available | restricted
	Status    string   `json:"status"`
	Phase     int      `json:"phase"`
	Value     *float64 `json:"value"`
	Previous  *float64 `json:"previous"`
	Sparkline []Point  `json:"sparkline,omitempty"`
	// OrgWide is set when geo filters are active but this KPI is not
	// geo-scoped, so the UI can label it.
	OrgWide bool `json:"org_wide,omitempty"`
}

// Category is one labelled value in a bar or donut chart.
type Category struct {
	Label string  `json:"label"`
	Value float64 `json:"value"`
}

// Series is one chart series.
type Series struct {
	Name   string  `json:"name"`
	Points []Point `json:"points"`
}

// Chart is one rendered chart panel.
type Chart struct {
	Key    string   `json:"key"`
	Title  string   `json:"title"`
	Kind   string   `json:"kind"`
	Status string   `json:"status"`
	Phase  int      `json:"phase"`
	Drill  string   `json:"drill"`
	Series []Series `json:"series,omitempty"`
	// Categories is used by bar and donut charts.
	Categories []Category `json:"categories,omitempty"`
}

type Response struct {
	Filters     Filters   `json:"filters"`
	PeriodStart time.Time `json:"period_start"`
	PeriodEnd   time.Time `json:"period_end"`
	Groups      []string  `json:"groups"`
	KPIs        []KPI     `json:"kpis"`
	Charts      []Chart   `json:"charts"`
}

func parseUUIDParam(r *http.Request, name string) (*uuid.UUID, error) {
	v := r.URL.Query().Get(name)
	if v == "" {
		return nil, nil
	}
	id, err := uuid.Parse(v)
	if err != nil {
		return nil, httpx.BadRequest("invalid " + name)
	}
	return &id, nil
}

// ParseFilters validates filter query parameters.
func ParseFilters(r *http.Request) (Filters, error) {
	f := Filters{Days: 30}
	if d := r.URL.Query().Get("days"); d != "" {
		n, err := strconv.Atoi(d)
		if err != nil || (n != 7 && n != 30 && n != 90 && n != 365) {
			return f, httpx.BadRequest("days must be 7, 30, 90 or 365")
		}
		f.Days = n
	}
	var err error
	if f.RegionID, err = parseUUIDParam(r, "region_id"); err != nil {
		return f, err
	}
	if f.CountryID, err = parseUUIDParam(r, "country_id"); err != nil {
		return f, err
	}
	if f.BusinessUnitID, err = parseUUIDParam(r, "business_unit_id"); err != nil {
		return f, err
	}
	return f, nil
}

func (h *Handlers) now() time.Time {
	if h.Now != nil {
		return h.Now()
	}
	return time.Now()
}

// visible reports whether p may see a value gated by perm. Org-only
// permissions need an org-wide grant; others need the permission anywhere
// (values are then filtered to the caller's scope in SQL).
func visible(p *authz.Principal, perm authz.Permission) bool {
	if info, ok := authz.LookupPermission(perm); ok && info.OrgOnly {
		return p.HasOrgWide(perm)
	}
	return p.HasAnywhere(perm)
}

func (h *Handlers) summary(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p := h.Principal(ctx)
	if !p.HasAnywhere(authz.PermDashboardRead) {
		httpx.WriteError(w, r, h.Log, httpx.ErrForbidden)
		return
	}
	f, err := ParseFilters(r)
	if err != nil {
		httpx.WriteError(w, r, h.Log, err)
		return
	}
	end := h.now().UTC()
	start := end.AddDate(0, 0, -f.Days)
	resp := Response{Filters: f, PeriodStart: start, PeriodEnd: end, Groups: Groups}

	q := &queries{db: h.DB, org: p.OrganizationID, start: start, end: end, p: p, f: f, rollups: rollup.Enabled()}
	q.useDaily = q.rollups && !f.geo() && authz.FilterFor(p, authz.PermFindingsRead).All && rollup.UTCSession(ctx, h.DB)
	q.repoWhere, q.repoArgs = repoFilter(p, f, authz.PermReposRead)
	// The KPI and chart queries are independent: up to queryParallelism
	// of them run at once (the response is the same as running them in
	// turn; with 1 million findings the page took 3.8 s sequentially).
	var tasks []func(context.Context) error
	resp.KPIs = make([]KPI, len(KPIs))
	for i, def := range KPIs {
		k := &resp.KPIs[i]
		*k = KPI{Key: def.Key, Label: def.Label, Group: def.Group, Description: def.Description, Unit: def.Unit,
			Polarity: def.Polarity, Drill: def.Drill, Phase: def.Phase, OrgWide: f.geo() && !def.GeoScoped}
		switch {
		case def.Phase > CurrentPhase:
			k.Status = "not_yet_available"
		case !visible(p, def.Requires):
			k.Status = "restricted"
		default:
			k.Status = "ok"
			tasks = append(tasks, func(ctx context.Context) error { return q.kpi(ctx, k) })
		}
	}
	resp.Charts = make([]Chart, len(Charts))
	for i, def := range Charts {
		c := &resp.Charts[i]
		*c = Chart{Key: def.Key, Title: def.Title, Kind: def.Kind, Phase: def.Phase, Drill: def.Drill}
		switch {
		case def.Phase > CurrentPhase:
			c.Status = "not_yet_available"
		case !visible(p, def.Requires):
			c.Status = "restricted"
		default:
			c.Status = "ok"
			tasks = append(tasks, func(ctx context.Context) error { return q.chart(ctx, c) })
		}
	}
	if err := runParallel(ctx, queryParallelism, tasks); err != nil {
		httpx.WriteError(w, r, h.Log, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, resp)
}

// queryParallelism bounds the database connections one dashboard request
// uses at a time.
const queryParallelism = 4

// runParallel runs tasks with at most n at a time and returns the first
// error (the remaining tasks are cancelled).
func runParallel(ctx context.Context, n int, tasks []func(context.Context) error) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var (
		wg    sync.WaitGroup
		once  sync.Once
		first error
	)
	sem := make(chan struct{}, n)
	for _, t := range tasks {
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
		}
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		go func() {
			defer func() { <-sem; wg.Done() }()
			if err := t(ctx); err != nil {
				once.Do(func() { first = err; cancel() })
			}
		}()
	}
	wg.Wait()
	if first == nil && ctx.Err() != nil {
		return ctx.Err()
	}
	return first
}

type queries struct {
	db         *pgxpool.Pool
	org        uuid.UUID
	start, end time.Time
	// repoWhere restricts repositories (alias r, countries alias co) to the
	// caller's scope and the geo filters; placeholders start at $2.
	repoWhere string
	repoArgs  []any
	p         *authz.Principal
	f         Filters
	// rollups: read the per-repository finding rollups (any caller);
	// useDaily: also the per-day rollup (organization-wide findings scope, no
	// geo filter, UTC sessions). See internal/rollup.
	rollups, useDaily bool
	// Results shared by several KPIs and charts, computed once per request
	// (KPIs run concurrently: the mutexes serialize the first computation).
	openMu, resolvedMu sync.Mutex
	open               *openStats
	resolved           *resolvedStats
}

// openStats are the counts over open findings in scope that several KPIs
// and the severity chart need: one pass over the findings instead of one
// per KPI.
type openStats struct {
	total, secrets, slaBreached, vulnerableDeps float64
	bySeverity                                  map[string]float64
}

func (q *queries) openFindings(ctx context.Context) (*openStats, error) {
	q.openMu.Lock()
	defer q.openMu.Unlock()
	if q.open != nil {
		return q.open, nil
	}
	w, args := q.scoped(authz.PermFindingsRead)
	st := &openStats{bySeverity: map[string]float64{}}
	var c, h, m, l, i float64
	var err error
	if q.rollups {
		// Counts from the per-repository rollup, SLA breaches from the
		// per-month rollup plus the current month, distinct vulnerable
		// packages from the open-SCA package index (not additive).
		err = q.db.QueryRow(ctx, `SELECT COALESCE(sum(v.n), 0)::float8, COALESCE(sum(v.n) FILTER (WHERE v.severity = 'critical'), 0)::float8,
			  COALESCE(sum(v.n) FILTER (WHERE v.severity = 'high'), 0)::float8, COALESCE(sum(v.n) FILTER (WHERE v.severity = 'medium'), 0)::float8,
			  COALESCE(sum(v.n) FILTER (WHERE v.severity = 'low'), 0)::float8, COALESCE(sum(v.n) FILTER (WHERE v.severity = 'info'), 0)::float8,
			  COALESCE(sum(v.secrets), 0)::float8,
			  (SELECT n FROM `+rollup.SLABreached("$1", "LEFT JOIN countries co ON co.id = r.country_id", w)+` sla)::float8,
			  (SELECT count(*) FROM (SELECT DISTINCT lower(f.package_name || '@' || f.package_version) FROM findings f
			     JOIN repositories r ON r.id = f.repository_id LEFT JOIN countries co ON co.id = r.country_id
			     WHERE r.organization_id = $1 AND `+w+` AND `+openStatuses+` AND f.category = 'sca' AND f.package_name <> '') d)::float8
			FROM finding_rollup_repo_v v JOIN repositories r ON r.id = v.repository_id LEFT JOIN countries co ON co.id = r.country_id
			WHERE v.organization_id = $1 AND `+w+` AND v.status IN `+rollup.OpenStatuses, args...).
			Scan(&st.total, &c, &h, &m, &l, &i, &st.secrets, &st.slaBreached, &st.vulnerableDeps)
	} else {
		err = q.db.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE f.severity = 'critical'), count(*) FILTER (WHERE f.severity = 'high'),
		  count(*) FILTER (WHERE f.severity = 'medium'), count(*) FILTER (WHERE f.severity = 'low'), count(*) FILTER (WHERE f.severity = 'info'),
		  count(*) FILTER (WHERE f.category = 'secrets'), count(*) FILTER (WHERE f.sla_due_at < now()),
		  count(DISTINCT lower(f.package_name || '@' || f.package_version)) FILTER (WHERE f.category = 'sca' AND f.package_name <> '')`+
			strings.ReplaceAll(findingsFrom, "{scope}", w), args...).Scan(&st.total, &c, &h, &m, &l, &i, &st.secrets, &st.slaBreached, &st.vulnerableDeps)
	}
	if err != nil {
		return nil, err
	}
	st.bySeverity = map[string]float64{"critical": c, "high": h, "medium": m, "low": l, "info": i}
	q.open = st
	return st, nil
}

// resolvedStats back the "resolved" and "mean time to remediate" KPIs.
type resolvedStats struct {
	cur, prev      float64
	mttr, mttrPrev *float64
}

func (q *queries) resolvedFindings(ctx context.Context) (*resolvedStats, error) {
	q.resolvedMu.Lock()
	defer q.resolvedMu.Unlock()
	if q.resolved != nil {
		return q.resolved, nil
	}
	w, args := q.scoped(authz.PermFindingsRead)
	prevStart := q.start.Add(-q.end.Sub(q.start))
	args = append(args, q.start, prevStart)
	n := len(args)
	st := &resolvedStats{}
	// Mean time to remediate: total seconds / count / 86400, rounded to a
	// tenth of a day (the same expression on both paths).
	var err error
	if q.useDaily {
		// Fixed since start and since prevStart from the per-day rollup;
		// the previous period is the difference.
		err = q.db.QueryRow(ctx, fmt.Sprintf(`WITH cur AS (SELECT COALESCE(sum(fixed), 0)::bigint AS n, sum(ttr) AS ttr FROM %s x),
			  pre AS (SELECT COALESCE(sum(fixed), 0)::bigint AS n, sum(ttr) AS ttr FROM %s x)
			SELECT cur.n, pre.n - cur.n, round(cur.ttr / NULLIF(cur.n, 0) / 86400, 1)::float8,
			       round((pre.ttr - COALESCE(cur.ttr, 0)) / NULLIF(pre.n - cur.n, 0) / 86400, 1)::float8
			FROM cur, pre`, rollup.FixedSince("$1", "$2::timestamptz"), rollup.FixedSince("$1", "$3::timestamptz")),
			q.org, q.start, prevStart).Scan(&st.cur, &st.prev, &st.mttr, &st.mttrPrev)
	} else {
		err = q.db.QueryRow(ctx, fmt.Sprintf(`SELECT count(*) FILTER (WHERE f.resolved_at >= $%[1]d), count(*) FILTER (WHERE f.resolved_at < $%[1]d),
		  round(sum(extract(epoch FROM f.resolved_at - f.first_seen_at)) FILTER (WHERE f.resolved_at >= $%[1]d)
		        / NULLIF(count(*) FILTER (WHERE f.resolved_at >= $%[1]d), 0) / 86400, 1)::float8,
		  round(sum(extract(epoch FROM f.resolved_at - f.first_seen_at)) FILTER (WHERE f.resolved_at < $%[1]d)
		        / NULLIF(count(*) FILTER (WHERE f.resolved_at < $%[1]d), 0) / 86400, 1)::float8
		FROM findings f JOIN repositories r ON r.id = f.repository_id LEFT JOIN countries co ON co.id = r.country_id
		WHERE f.organization_id = $1 AND `+w+` AND f.status = 'fixed' AND f.resolved_at >= $%[2]d`, n-1, n), args...).Scan(&st.cur, &st.prev, &st.mttr, &st.mttrPrev)
	}
	if err != nil {
		return nil, err
	}
	q.resolved = st
	return st, nil
}

// scoped returns the repository filter for perm with $1 = organization.
func (q *queries) scoped(perm authz.Permission) (string, []any) {
	w, a := repoFilter(q.p, q.f, perm)
	return w, append([]any{q.org}, a...)
}

const openStatuses = "f.status IN ('open', 'in_progress', 'needs_review')"
const findingsFrom = ` FROM findings f JOIN repositories r ON r.id = f.repository_id LEFT JOIN countries co ON co.id = r.country_id
	WHERE f.organization_id = $1 AND {scope} AND ` + openStatuses

// repoFilter combines the caller's repos.read scope with the dashboard's
// region / country / business unit filters.
func repoFilter(p *authz.Principal, f Filters, perm authz.Permission) (string, []any) {
	scope, args := org.ScopeSQL(authz.FilterFor(p, perm), "r.id", "r.business_unit_id", "r.country_id", 2)
	where := []string{"r.archived_at IS NULL", scope}
	add := func(cond string, v any) {
		args = append(args, v)
		where = append(where, strings.ReplaceAll(cond, "?", "$"+strconv.Itoa(len(args)+1)))
	}
	if f.RegionID != nil {
		add("co.region_id = ?", *f.RegionID)
	}
	if f.CountryID != nil {
		add("r.country_id = ?", *f.CountryID)
	}
	if f.BusinessUnitID != nil {
		add(`r.business_unit_id IN (WITH RECURSIVE d AS (SELECT id FROM business_units WHERE id = ?
			UNION ALL SELECT b.id FROM business_units b JOIN d ON b.parent_id = d.id) SELECT id FROM d)`, *f.BusinessUnitID)
	}
	return strings.Join(where, " AND "), args
}

func (q *queries) repoCount(ctx context.Context, extra string) (int64, error) {
	var n int64
	err := q.db.QueryRow(ctx, `SELECT count(*) FROM repositories r LEFT JOIN countries co ON co.id = r.country_id
		WHERE r.organization_id = $1 AND `+q.repoWhere+extra, append([]any{q.org}, q.repoArgs...)...).Scan(&n)
	return n, err
}

func f64(v int64) *float64 { x := float64(v); return &x }

func (q *queries) kpi(ctx context.Context, k *KPI) error {
	prevStart := q.start.Add(-q.end.Sub(q.start))
	setF := func(v float64, err error) error {
		if err == nil {
			k.Value = &v
		}
		return err
	}
	switch k.Key {
	case "sla_breaches":
		st, err := q.openFindings(ctx)
		if err != nil {
			return err
		}
		return setF(st.slaBreached, nil)
	case "accepted_risks":
		w, args := q.scoped(authz.PermFindingsRead)
		var n float64
		sql := `SELECT count(*) FROM findings f JOIN repositories r ON r.id = f.repository_id LEFT JOIN countries co ON co.id = r.country_id
			WHERE f.organization_id = $1 AND f.status = 'accepted_risk' AND ` + w
		if q.rollups {
			sql = `SELECT COALESCE(sum(v.n), 0) FROM finding_rollup_repo_v v JOIN repositories r ON r.id = v.repository_id
				LEFT JOIN countries co ON co.id = r.country_id WHERE v.organization_id = $1 AND v.status = 'accepted_risk' AND ` + w
		}
		err := q.db.QueryRow(ctx, sql, args...).Scan(&n)
		return setF(n, err)
	case "findings_resolved", "mttr_days":
		st, err := q.resolvedFindings(ctx)
		if err != nil {
			return err
		}
		cur, prev, mttr := st.cur, st.prev, st.mttr
		if k.Key == "findings_resolved" {
			k.Value, k.Previous = &cur, &prev
		} else {
			if mttr == nil {
				z := 0.0
				mttr = &z
			}
			k.Value, k.Previous = mttr, st.mttrPrev
		}
		return nil
	case "sbom_components", "license_violations":
		w, args := q.scoped(authz.PermSBOMRead)
		extra := ""
		if k.Key == "license_violations" {
			extra = ` AND EXISTS (SELECT 1 FROM license_policies lp WHERE lp.organization_id = $1 AND lp.decision = 'deny' AND lp.spdx_id = ANY(sc.licenses))`
		}
		var n float64
		// count(*) over a DISTINCT subquery: the same number as
		// count(DISTINCT ...), but hashed instead of sorted.
		err := q.db.QueryRow(ctx, `SELECT count(*) FROM (SELECT DISTINCT lower(sc.name) || '@' || sc.version FROM sbom_components sc
			JOIN repositories r ON r.id = sc.repository_id LEFT JOIN countries co ON co.id = r.country_id
			WHERE sc.organization_id = $1 AND `+w+extra+`) d`, args...).Scan(&n)
		return setF(n, err)
	case "ai_reviews", "ai_false_positive_rate", "pending_human_review":
		w, args := q.scoped(authz.PermFindingsRead)
		args = append(args, q.start)
		var total, fp, pending float64
		err := q.db.QueryRow(ctx, fmt.Sprintf(`SELECT count(*) FILTER (WHERE ar.created_at >= $%[1]d),
			  count(*) FILTER (WHERE ar.created_at >= $%[1]d AND ar.verdict = 'false_positive'),
			  count(*) FILTER (WHERE ar.status = 'pending_approval')
			FROM ai_reviews ar JOIN findings f ON f.id = ar.finding_id JOIN repositories r ON r.id = f.repository_id
			LEFT JOIN countries co ON co.id = r.country_id WHERE ar.organization_id = $1 AND `+w, len(args)), args...).Scan(&total, &fp, &pending)
		if err != nil {
			return err
		}
		switch k.Key {
		case "ai_reviews":
			k.Value = &total
		case "pending_human_review":
			k.Value = &pending
		default:
			rate := 0.0
			if total > 0 {
				rate = float64(int(1000*fp/total)) / 10
			}
			k.Value = &rate
		}
		return nil
	case "open_findings", "critical_findings", "high_findings", "secrets_exposed", "vulnerable_dependencies":
		st, err := q.openFindings(ctx)
		if err != nil {
			return err
		}
		return setF(map[string]float64{"open_findings": st.total, "critical_findings": st.bySeverity["critical"], "high_findings": st.bySeverity["high"],
			"secrets_exposed": st.secrets, "vulnerable_dependencies": st.vulnerableDeps}[k.Key], nil)
	case "risk_score":
		w, args := q.scoped(authz.PermFindingsRead)
		var score float64
		weighted := `SELECT sum(CASE f.severity WHEN 'critical' THEN 10 WHEN 'high' THEN 5 WHEN 'medium' THEN 2 WHEN 'low' THEN 0.5 ELSE 0 END)
			  FROM findings f JOIN repositories r ON r.id = f.repository_id LEFT JOIN countries co ON co.id = r.country_id
			  WHERE f.organization_id = $1 AND ` + w + ` AND ` + openStatuses
		if q.rollups {
			weighted = `SELECT sum(v.n * CASE v.severity WHEN 'critical' THEN 10 WHEN 'high' THEN 5 WHEN 'medium' THEN 2 WHEN 'low' THEN 0.5 ELSE 0 END)
			  FROM finding_rollup_repo_v v JOIN repositories r ON r.id = v.repository_id LEFT JOIN countries co ON co.id = r.country_id
			  WHERE v.organization_id = $1 AND ` + w + ` AND v.status IN ` + rollup.OpenStatuses
		}
		err := q.db.QueryRow(ctx, `SELECT COALESCE(round((`+weighted+`)::numeric
			/ NULLIF((SELECT count(*) FROM repositories r LEFT JOIN countries co ON co.id = r.country_id
			          WHERE r.organization_id = $1 AND `+w+`), 0), 1), 0)`, args...).Scan(&score)
		return setF(score, err)
	case "scan_coverage":
		w, args := q.scoped(authz.PermReposRead)
		args = append(args, q.start)
		var pct float64
		err := q.db.QueryRow(ctx, fmt.Sprintf(`SELECT COALESCE(round(100.0 * count(*) FILTER (WHERE EXISTS (
			  SELECT 1 FROM scan_jobs j WHERE j.repository_id = r.id AND j.status IN ('succeeded', 'partial') AND j.finished_at >= $%d))
			/ NULLIF(count(*), 0), 1), 0)
			FROM repositories r LEFT JOIN countries co ON co.id = r.country_id
			WHERE r.organization_id = $1 AND r.scan_enabled AND `+w, len(args)), args...).Scan(&pct)
		return setF(pct, err)
	case "scans_completed", "scan_success_rate":
		w, args := q.scoped(authz.PermScansRead)
		prevStart := q.start.Add(-q.end.Sub(q.start))
		args = append(args, q.start, prevStart)
		n := len(args)
		var cur, curOK, prev, prevOK float64
		err := q.db.QueryRow(ctx, fmt.Sprintf(`SELECT
			  count(*) FILTER (WHERE j.finished_at >= $%[1]d),
			  count(*) FILTER (WHERE j.finished_at >= $%[1]d AND j.status IN ('succeeded', 'partial')),
			  count(*) FILTER (WHERE j.finished_at < $%[1]d),
			  count(*) FILTER (WHERE j.finished_at < $%[1]d AND j.status IN ('succeeded', 'partial'))
			FROM scan_jobs j JOIN repositories r ON r.id = j.repository_id LEFT JOIN countries co ON co.id = r.country_id
			WHERE j.organization_id = $1 AND `+w+` AND j.status IN ('succeeded', 'partial', 'failed') AND j.finished_at >= $%[2]d`, n-1, n),
			args...).Scan(&cur, &curOK, &prev, &prevOK)
		if err != nil {
			return err
		}
		if k.Key == "scans_completed" {
			k.Value, k.Previous = &cur, &prev
			return nil
		}
		rate := func(ok, all float64) *float64 {
			if all == 0 {
				return nil
			}
			v := float64(int(1000*ok/all)) / 10
			return &v
		}
		k.Value, k.Previous = rate(curOK, cur), rate(prevOK, prev)
		if k.Value == nil {
			z := 0.0
			k.Value = &z
		}
		return nil
	case "repositories":
		n, err := q.repoCount(ctx, "")
		k.Value = f64(n)
		return err
	case "unowned_repositories":
		n, err := q.repoCount(ctx, " AND r.application_id IS NULL")
		k.Value = f64(n)
		return err
	case "applications":
		var n int64
		err := q.db.QueryRow(ctx, `SELECT count(DISTINCT r.application_id) FROM repositories r LEFT JOIN countries co ON co.id = r.country_id
			WHERE r.organization_id = $1 AND r.application_id IS NOT NULL AND `+q.repoWhere, append([]any{q.org}, q.repoArgs...)...).Scan(&n)
		k.Value = f64(n)
		return err
	case "active_users":
		var now, before int64
		err := q.db.QueryRow(ctx, `
			SELECT count(*) FILTER (WHERE status = 'active'),
			       count(*) FILTER (WHERE last_login_at IS NOT NULL AND created_at < $2
			                        AND (deactivated_at IS NULL OR deactivated_at >= $2))
			FROM users WHERE organization_id = $1`, q.org, q.start).Scan(&now, &before)
		if err != nil {
			return err
		}
		k.Value, k.Previous = f64(now), f64(before)
		spark, err := q.daily(ctx, `
			SELECT d::date, (SELECT count(*) FROM users u WHERE u.organization_id = $1 AND u.last_login_at IS NOT NULL
			                   AND u.created_at < d + interval '1 day'
			                   AND (u.deactivated_at IS NULL OR u.deactivated_at >= d + interval '1 day'))
			FROM generate_series($2::date, $3::date, interval '1 day') d ORDER BY 1`)
		k.Sparkline = spark
		return err
	case "pending_invitations":
		var n int64
		err := q.db.QueryRow(ctx, `SELECT count(*) FROM users WHERE organization_id = $1 AND status = 'invited'`, q.org).Scan(&n)
		k.Value = f64(n)
		return err
	case "security_events":
		var cur, prev int64
		err := q.db.QueryRow(ctx, `
			SELECT count(*) FILTER (WHERE created_at >= $2),
			       count(*) FILTER (WHERE created_at < $2)
			FROM audit_logs WHERE organization_id = $1 AND outcome IN ('denied', 'failure')
			  AND created_at >= $3 AND created_at < $4`, q.org, q.start, prevStart, q.end).Scan(&cur, &prev)
		if err != nil {
			return err
		}
		k.Value, k.Previous = f64(cur), f64(prev)
		spark, err := q.daily(ctx, `
			SELECT d::date, count(a.id) FROM generate_series($2::date, $3::date, interval '1 day') d
			LEFT JOIN audit_logs a ON a.organization_id = $1 AND a.outcome IN ('denied', 'failure')
			  AND a.created_at >= d AND a.created_at < d + interval '1 day'
			GROUP BY 1 ORDER BY 1`)
		k.Sparkline = spark
		return err
	}
	return nil
}

func (q *queries) daily(ctx context.Context, sql string) ([]Point, error) {
	rows, err := q.db.Query(ctx, sql, q.org, q.start, q.end)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Point, error) {
		var d time.Time
		var v int64
		err := r.Scan(&d, &v)
		return Point{Date: d.Format("2006-01-02"), Value: float64(v)}, err
	})
}

func (q *queries) chart(ctx context.Context, c *Chart) error {
	switch c.Key {
	case "severity_distribution":
		// Severities with open findings, most severe first.
		st, err := q.openFindings(ctx)
		if err != nil {
			return err
		}
		for _, sev := range []string{"critical", "high", "medium", "low", "info"} {
			if n := st.bySeverity[sev]; n > 0 {
				c.Categories = append(c.Categories, Category{Label: sev, Value: n})
			}
		}
		return nil
	case "top_repositories":
		w, args := q.scoped(authz.PermFindingsRead)
		// Ties are ordered by name (both paths).
		sql := `SELECT r.full_name,
			  sum(CASE f.severity WHEN 'critical' THEN 10 WHEN 'high' THEN 5 WHEN 'medium' THEN 2 WHEN 'low' THEN 0.5 ELSE 0 END)::bigint
			FROM findings f JOIN repositories r ON r.id = f.repository_id LEFT JOIN countries co ON co.id = r.country_id
			WHERE f.organization_id = $1 AND ` + w + ` AND ` + openStatuses + `
			GROUP BY r.full_name HAVING sum(CASE f.severity WHEN 'critical' THEN 10 WHEN 'high' THEN 5 WHEN 'medium' THEN 2 WHEN 'low' THEN 0.5 ELSE 0 END) > 0
			ORDER BY 2 DESC, 1 LIMIT 8`
		if q.rollups {
			sql = `SELECT r.full_name,
			  sum(v.n * CASE v.severity WHEN 'critical' THEN 10 WHEN 'high' THEN 5 WHEN 'medium' THEN 2 WHEN 'low' THEN 0.5 ELSE 0 END)::bigint
			FROM finding_rollup_repo_v v JOIN repositories r ON r.id = v.repository_id LEFT JOIN countries co ON co.id = r.country_id
			WHERE v.organization_id = $1 AND ` + w + ` AND v.status IN ` + rollup.OpenStatuses + `
			GROUP BY r.full_name HAVING sum(v.n * CASE v.severity WHEN 'critical' THEN 10 WHEN 'high' THEN 5 WHEN 'medium' THEN 2 WHEN 'low' THEN 0.5 ELSE 0 END) > 0
			ORDER BY 2 DESC, 1 LIMIT 8`
		}
		rows, err := q.db.Query(ctx, sql, args...)
		if err != nil {
			return err
		}
		c.Categories, err = collectCategories(rows)
		return err
	case "scanner_activity":
		w, args := q.scoped(authz.PermScansRead)
		args = append(args, q.start)
		rows, err := q.db.Query(ctx, fmt.Sprintf(`SELECT sr.scanner_key, count(*) FROM scan_results sr
			JOIN scan_jobs j ON j.id = sr.scan_job_id JOIN repositories r ON r.id = j.repository_id LEFT JOIN countries co ON co.id = r.country_id
			WHERE j.organization_id = $1 AND `+w+` AND sr.created_at >= $%d GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT 10`, len(args)), args...)
		if err != nil {
			return err
		}
		c.Categories, err = collectCategories(rows)
		return err
	case "findings_trend":
		// Open findings at the end of each day, per severity. One pass over
		// the findings: +1 on the day first seen, -1 on the day resolved,
		// then running totals. (Equivalent to counting, per day, findings
		// with first_seen_at < day+1 and resolved_at null or >= day+1.)
		w, args := q.scoped(authz.PermFindingsRead)
		args = append(args, q.start, q.end)
		n := len(args)
		trend := fmt.Sprintf(`
			WITH base AS (
			  SELECT f.severity, f.first_seen_at, f.resolved_at FROM findings f JOIN repositories r ON r.id = f.repository_id
			  LEFT JOIN countries co ON co.id = r.country_id
			  WHERE f.organization_id = $1 AND `+w+` AND f.severity IN ('critical', 'high', 'medium', 'low')
			    AND f.status NOT IN ('false_positive', 'accepted_risk')
			    AND f.first_seen_at < $%[2]d::date + interval '1 day'
			), ev AS (
			  SELECT severity, GREATEST(first_seen_at::date, $%[1]d::date) AS day, 1 AS delta FROM base
			  UNION ALL
			  SELECT severity, GREATEST(GREATEST(resolved_at, first_seen_at)::date, $%[1]d::date), -1 FROM base
			  WHERE resolved_at IS NOT NULL AND resolved_at < $%[2]d::date + interval '1 day'
			), daily AS (SELECT severity, day, sum(delta) AS delta FROM ev GROUP BY 1, 2)
			SELECT d::date, s.sev, COALESCE(sum(dl.delta), 0)::bigint
			FROM generate_series($%[1]d::date, $%[2]d::date, interval '1 day') d
			CROSS JOIN unnest(ARRAY['critical', 'high', 'medium', 'low']) s(sev)
			LEFT JOIN daily dl ON dl.severity = s.sev AND dl.day <= d::date
			GROUP BY 1, 2 ORDER BY 1`, n-1, n)
		if q.useDaily {
			// The same running sum over the per-day rollup: +1 on the day
			// first seen, -1 on the day resolved (not before first seen),
			// for findings that are not false positives or accepted risks.
			args = []any{q.org, q.start, q.end}
			trend = `
			WITH daily AS (
			  SELECT severity, GREATEST(day, $2::date) AS day, sum(active_plus - active_minus) AS delta
			  FROM ` + rollup.DailySource("$1") + ` src
			  WHERE severity IN ('critical', 'high', 'medium', 'low') AND day <= $3::date GROUP BY 1, 2)
			SELECT d::date, s.sev, COALESCE(sum(dl.delta), 0)::bigint
			FROM generate_series($2::date, $3::date, interval '1 day') d
			CROSS JOIN unnest(ARRAY['critical', 'high', 'medium', 'low']) s(sev)
			LEFT JOIN daily dl ON dl.severity = s.sev AND dl.day <= d::date
			GROUP BY 1, 2 ORDER BY 1`
		}
		rows, err := q.db.Query(ctx, trend, args...)
		if err != nil {
			return err
		}
		series := map[string][]Point{}
		for rows.Next() {
			var d time.Time
			var sev string
			var v int64
			if err := rows.Scan(&d, &sev, &v); err != nil {
				rows.Close()
				return err
			}
			series[sev] = append(series[sev], Point{Date: d.Format("2006-01-02"), Value: float64(v)})
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for _, sev := range []string{"critical", "high", "medium", "low"} {
			c.Series = append(c.Series, Series{Name: sev, Points: series[sev]})
		}
		return nil
	case "repos_by_criticality":
		rows, err := q.db.Query(ctx, `SELECT r.criticality, count(*) FROM repositories r LEFT JOIN countries co ON co.id = r.country_id
			WHERE r.organization_id = $1 AND `+q.repoWhere+` GROUP BY 1
			ORDER BY array_position(ARRAY['critical','high','medium','low'], r.criticality)`, append([]any{q.org}, q.repoArgs...)...)
		if err != nil {
			return err
		}
		c.Categories, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (Category, error) {
			var cat Category
			var n int64
			err := r.Scan(&cat.Label, &n)
			cat.Value = float64(n)
			return cat, err
		})
		return err
	case "sign_ins":
		ok, err := q.daily(ctx, `
			SELECT d::date, count(a.id) FROM generate_series($2::date, $3::date, interval '1 day') d
			LEFT JOIN audit_logs a ON a.organization_id = $1 AND a.action = 'auth.login' AND a.outcome = 'success'
			  AND a.created_at >= d AND a.created_at < d + interval '1 day'
			GROUP BY 1 ORDER BY 1`)
		if err != nil {
			return err
		}
		denied, err := q.daily(ctx, `
			SELECT d::date, count(a.id) FROM generate_series($2::date, $3::date, interval '1 day') d
			LEFT JOIN audit_logs a ON a.organization_id = $1 AND a.action = 'auth.login' AND a.outcome <> 'success'
			  AND a.created_at >= d AND a.created_at < d + interval '1 day'
			GROUP BY 1 ORDER BY 1`)
		if err != nil {
			return err
		}
		c.Series = []Series{{Name: "Successful", Points: ok}, {Name: "Rejected", Points: denied}}
	case "admin_activity":
		rows, err := q.db.Query(ctx, `
			SELECT split_part(action, '.', 1) AS category, count(*)
			FROM audit_logs
			WHERE organization_id = $1 AND created_at >= $2 AND created_at < $3
			  AND action NOT LIKE 'auth.%' AND action <> 'authz.denied' AND outcome = 'success'
			GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT 8`, q.org, q.start, q.end)
		if err != nil {
			return err
		}
		c.Categories, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (Category, error) {
			var cat Category
			var n int64
			err := r.Scan(&cat.Label, &n)
			cat.Value = float64(n)
			return cat, err
		})
		return err
	}
	return nil
}

func collectCategories(rows pgx.Rows) ([]Category, error) {
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Category, error) {
		var cat Category
		var n int64
		err := r.Scan(&cat.Label, &n)
		cat.Value = float64(n)
		return cat, err
	})
}
