// Package reporting serves the executive dashboard and custom reports.
// Every figure is computed from the caller's findings in scope; nothing is
// estimated or invented.
package reporting

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"governedcode/internal/authz"
	"governedcode/internal/org"
	"governedcode/internal/platform/httpx"
	"governedcode/internal/rollup"
)

// Service serves reporting endpoints.
type Service struct {
	DB        *pgxpool.Pool
	Log       *slog.Logger
	Principal func(context.Context) *authz.Principal
}

// Register mounts the API.
func (s *Service) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/executive", s.executive)
	s.registerReports(mux)
}

func (s *Service) fail(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, authz.ErrForbidden):
		err = httpx.ErrForbidden
	case errors.Is(err, pgx.ErrNoRows):
		err = httpx.ErrNotFound
	}
	httpx.WriteError(w, r, s.Log, err)
}

// Executive is the executive dashboard.
type Executive struct {
	GeneratedAt   time.Time           `json:"generated_at"`
	Days          int                 `json:"days"`
	Scope         string              `json:"scope"`
	Open          map[string]int      `json:"open_by_severity"`
	OpenKEV       int                 `json:"open_actively_exploited"`
	OpenCritRisk  int                 `json:"open_critical_risk"`
	Overdue       int                 `json:"open_past_sla"`
	New           int                 `json:"new_in_period"`
	Fixed         int                 `json:"fixed_in_period"`
	MTTR          map[string]*float64 `json:"mean_days_to_fix"`
	SLACompliance *float64            `json:"fixed_within_sla_percent"`
	Repositories  int                 `json:"repositories"`
	Scanned30     int                 `json:"repositories_scanned_30_days"`
	Trend         []TrendPoint        `json:"trend"`
	Applications  []GroupRisk         `json:"top_applications"`
	Units         []GroupRisk         `json:"business_units"`
}

// TrendPoint is one week of the trend.
type TrendPoint struct {
	Week  string `json:"week"`
	New   int    `json:"new"`
	Fixed int    `json:"fixed"`
	Open  int    `json:"open_at_end"`
}

// GroupRisk summarizes open findings of an application or business unit.
type GroupRisk struct {
	ID       *string `json:"id"`
	Name     string  `json:"name"`
	Critical int     `json:"critical"`
	High     int     `json:"high"`
	Open     int     `json:"open"`
	KEV      int     `json:"kev"`
	MaxRisk  *int    `json:"max_risk"`
}

const openCond = `f.status IN ('open', 'in_progress', 'needs_review')`

func round1(v *float64) *float64 {
	if v == nil {
		return nil
	}
	x := float64(int(*v*10+0.5)) / 10
	return &x
}

func (s *Service) executive(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p := s.Principal(ctx)
	f := authz.FilterFor(p, authz.PermFindingsRead)
	if p == nil || f.None() {
		s.fail(w, r, authz.ErrForbidden)
		return
	}
	days := 90
	if v, err := strconv.Atoi(r.URL.Query().Get("days")); err == nil {
		days = v
	}
	if days != 30 && days != 90 && days != 180 && days != 365 {
		s.fail(w, r, httpx.BadRequest("days must be 30, 90, 180 or 365"))
		return
	}
	cond, sargs := org.ScopeSQL(f, "r.id", "r.business_unit_id", "r.country_id", 3)
	args := append([]any{p.OrganizationID, days}, sargs...)
	from := ` FROM findings f JOIN repositories r ON r.id = f.repository_id WHERE f.organization_id = $1 AND r.archived_at IS NULL AND ` + cond
	ex := Executive{GeneratedAt: time.Now().UTC(), Days: days, Scope: "Organization", MTTR: map[string]*float64{}}
	if !p.HasOrgWide(authz.PermFindingsRead) {
		ex.Scope = "Repositories you can access"
	}
	var c, h, m, l int
	var mc, mh, mm, ml, sla *float64
	useRollups := rollup.Enabled()
	useDaily := useRollups && f.All && rollup.UTCSession(ctx, s.DB)
	// Windowed figures (new, fixed, mean days to fix: total seconds /
	// count / 86400, fixed within SLA) and, without rollups, the open
	// counts.
	windowed := `count(*) FILTER (WHERE f.first_seen_at >= now() - make_interval(days => $2)),
		  count(*) FILTER (WHERE f.status = 'fixed' AND f.resolved_at >= now() - make_interval(days => $2)),
		  (sum(EXTRACT(EPOCH FROM (f.resolved_at - f.first_seen_at))) FILTER (WHERE f.status = 'fixed' AND f.resolved_at >= now() - make_interval(days => $2) AND f.severity = 'critical')
		     / NULLIF(count(*) FILTER (WHERE f.status = 'fixed' AND f.resolved_at >= now() - make_interval(days => $2) AND f.severity = 'critical'), 0) / 86400)::float8,
		  (sum(EXTRACT(EPOCH FROM (f.resolved_at - f.first_seen_at))) FILTER (WHERE f.status = 'fixed' AND f.resolved_at >= now() - make_interval(days => $2) AND f.severity = 'high')
		     / NULLIF(count(*) FILTER (WHERE f.status = 'fixed' AND f.resolved_at >= now() - make_interval(days => $2) AND f.severity = 'high'), 0) / 86400)::float8,
		  (sum(EXTRACT(EPOCH FROM (f.resolved_at - f.first_seen_at))) FILTER (WHERE f.status = 'fixed' AND f.resolved_at >= now() - make_interval(days => $2) AND f.severity = 'medium')
		     / NULLIF(count(*) FILTER (WHERE f.status = 'fixed' AND f.resolved_at >= now() - make_interval(days => $2) AND f.severity = 'medium'), 0) / 86400)::float8,
		  (sum(EXTRACT(EPOCH FROM (f.resolved_at - f.first_seen_at))) FILTER (WHERE f.status = 'fixed' AND f.resolved_at >= now() - make_interval(days => $2) AND f.severity = 'low')
		     / NULLIF(count(*) FILTER (WHERE f.status = 'fixed' AND f.resolved_at >= now() - make_interval(days => $2) AND f.severity = 'low'), 0) / 86400)::float8,
		  (100.0 * count(*) FILTER (WHERE f.status = 'fixed' AND f.resolved_at >= now() - make_interval(days => $2) AND (f.sla_due_at IS NULL OR f.resolved_at <= f.sla_due_at))
		     / NULLIF(count(*) FILTER (WHERE f.status = 'fixed' AND f.resolved_at >= now() - make_interval(days => $2)), 0))::float8`
	var err error
	if !useRollups {
		// #nosec G202 -- cond is built from placeholders
		err = s.DB.QueryRow(ctx, `SELECT
		  count(*) FILTER (WHERE `+openCond+` AND f.severity = 'critical'), count(*) FILTER (WHERE `+openCond+` AND f.severity = 'high'),
		  count(*) FILTER (WHERE `+openCond+` AND f.severity = 'medium'), count(*) FILTER (WHERE `+openCond+` AND f.severity = 'low'),
		  count(*) FILTER (WHERE `+openCond+` AND f.kev), count(*) FILTER (WHERE `+openCond+` AND f.risk_score >= 75),
		  count(*) FILTER (WHERE `+openCond+` AND f.sla_due_at < now()), `+windowed+from, args...).
			Scan(&c, &h, &m, &l, &ex.OpenKEV, &ex.OpenCritRisk, &ex.Overdue, &ex.New, &ex.Fixed, &mc, &mh, &mm, &ml, &sla)
	} else {
		// Open counts from the per-repository rollups (any scope).
		// #nosec G202 -- cond is built from placeholders
		err = s.DB.QueryRow(ctx, `SELECT
		  COALESCE(sum(v.n) FILTER (WHERE v.severity = 'critical'), 0)::bigint, COALESCE(sum(v.n) FILTER (WHERE v.severity = 'high'), 0)::bigint,
		  COALESCE(sum(v.n) FILTER (WHERE v.severity = 'medium'), 0)::bigint, COALESCE(sum(v.n) FILTER (WHERE v.severity = 'low'), 0)::bigint,
		  COALESCE(sum(v.kev), 0)::bigint, COALESCE(sum(v.risk75), 0)::bigint,
		  (SELECT n FROM `+rollup.SLABreached("$1", "", "r.archived_at IS NULL AND $2::int > 0 AND "+cond)+` sla)
		FROM finding_rollup_repo_v v JOIN repositories r ON r.id = v.repository_id
		WHERE v.organization_id = $1 AND r.archived_at IS NULL AND $2::int > 0 AND v.status IN `+rollup.OpenStatuses+` AND `+cond, args...).
			Scan(&c, &h, &m, &l, &ex.OpenKEV, &ex.OpenCritRisk, &ex.Overdue)
		if err == nil && useDaily {
			// Windowed figures from the per-day rollup (whole days after
			// the window start, the rest of its first day live).
			t := "now() - make_interval(days => $2)"
			err = s.DB.QueryRow(ctx, `WITH fx AS `+rollup.FixedSince("$1", t)+`, tot AS (SELECT COALESCE(sum(fixed), 0)::bigint AS n, sum(in_sla)::bigint AS in_sla FROM fx)
			SELECT (SELECT n FROM `+rollup.FirstSeenSince("$1", t)+` fs), tot.n,
			  (SELECT (ttr / NULLIF(fixed, 0) / 86400)::float8 FROM fx WHERE severity = 'critical'),
			  (SELECT (ttr / NULLIF(fixed, 0) / 86400)::float8 FROM fx WHERE severity = 'high'),
			  (SELECT (ttr / NULLIF(fixed, 0) / 86400)::float8 FROM fx WHERE severity = 'medium'),
			  (SELECT (ttr / NULLIF(fixed, 0) / 86400)::float8 FROM fx WHERE severity = 'low'),
			  (100.0 * tot.in_sla / NULLIF(tot.n, 0))::float8
			FROM tot`, p.OrganizationID, days).Scan(&ex.New, &ex.Fixed, &mc, &mh, &mm, &ml, &sla)
		} else if err == nil {
			// #nosec G202 -- cond is built from placeholders
			err = s.DB.QueryRow(ctx, `SELECT `+windowed+from+` AND (f.first_seen_at >= now() - make_interval(days => $2)
			  OR (f.status = 'fixed' AND f.resolved_at >= now() - make_interval(days => $2)))`, args...).
				Scan(&ex.New, &ex.Fixed, &mc, &mh, &mm, &ml, &sla)
		}
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	ex.Open = map[string]int{"critical": c, "high": h, "medium": m, "low": l}
	ex.MTTR = map[string]*float64{"critical": round1(mc), "high": round1(mh), "medium": round1(mm), "low": round1(ml)}
	ex.SLACompliance = round1(sla)
	// #nosec G202 -- cond is built from placeholders
	if err := s.DB.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE EXISTS (SELECT 1 FROM scan_jobs j WHERE j.repository_id = r.id
		  AND j.status IN ('succeeded', 'partial') AND j.finished_at >= now() - interval '30 days'))
		FROM repositories r WHERE r.organization_id = $1 AND r.archived_at IS NULL AND $2::int > 0 AND `+cond, args...).Scan(&ex.Repositories, &ex.Scanned30); err != nil {
		s.fail(w, r, err)
		return
	}
	// Weekly trend: new and fixed per week, and findings open at week end
	// (first seen before it and not resolved by then; false positives and
	// accepted risks excluded). One pass over the findings: each one is
	// bucketed by week (a timestamp t is in week w exactly when
	// date_trunc('week', t) = w), and the open count is a running sum of +1
	// in the week first seen and -1 in the week resolved (never before the
	// week first seen), with earlier weeks folded into the first one.
	// TestExecutiveTrendMatchesDefinition checks it against the per-week
	// definition.
	trend := `WITH weeks AS (
		  SELECT generate_series(date_trunc('week', now() - make_interval(days => $2)), date_trunc('week', now()), interval '1 week') AS w),
		lo AS (SELECT min(w) AS w FROM weeks),
		base AS (SELECT f.status, f.first_seen_at, f.resolved_at` + from + `),
		ev AS (
		  SELECT date_trunc('week', b.first_seen_at) AS wk, 1 AS new, 0 AS fixed, 0 AS delta FROM base b
		  UNION ALL
		  SELECT date_trunc('week', b.resolved_at), 0, 1, 0 FROM base b WHERE b.status = 'fixed' AND b.resolved_at IS NOT NULL
		  UNION ALL
		  SELECT GREATEST(date_trunc('week', b.first_seen_at), lo.w), 0, 0, 1 FROM base b, lo
		  WHERE b.status NOT IN ('false_positive', 'accepted_risk')
		  UNION ALL
		  SELECT GREATEST(date_trunc('week', GREATEST(b.resolved_at, b.first_seen_at)), lo.w), 0, 0, -1 FROM base b, lo
		  WHERE b.status NOT IN ('false_positive', 'accepted_risk') AND b.resolved_at IS NOT NULL),
		agg AS (SELECT wk, sum(new) AS new, sum(fixed) AS fixed, sum(delta) AS delta FROM ev GROUP BY wk)
		SELECT to_char(weeks.w, 'YYYY-MM-DD'), COALESCE(a.new, 0)::bigint, COALESCE(a.fixed, 0)::bigint,
		  (SELECT COALESCE(sum(x.delta), 0) FROM agg x WHERE x.wk <= weeks.w)::bigint
		FROM weeks LEFT JOIN agg a ON a.wk = weeks.w ORDER BY weeks.w`
	targs := args
	if useDaily {
		// The same weeks from the per-day rollup: new by the day first
		// seen, fixed by the day resolved, and the running sum of the
		// open deltas (days are UTC days; useDaily requires UTC sessions).
		targs = []any{p.OrganizationID, days}
		trend = `WITH weeks AS (
		  SELECT generate_series(date_trunc('week', now() - make_interval(days => $2)), date_trunc('week', now()), interval '1 week') AS w),
		agg AS (SELECT date_trunc('week', src.day::timestamptz) AS wk, sum(src.first_seen_n) AS new, sum(src.fixed_n) AS fixed,
		          sum(src.active_plus - src.active_minus) AS delta
		        FROM ` + rollup.DailySource("$1") + ` src GROUP BY 1)
		SELECT to_char(weeks.w, 'YYYY-MM-DD'), COALESCE(a.new, 0)::bigint, COALESCE(a.fixed, 0)::bigint,
		  (SELECT COALESCE(sum(x.delta), 0) FROM agg x WHERE x.wk <= weeks.w)::bigint
		FROM weeks LEFT JOIN agg a ON a.wk = weeks.w ORDER BY weeks.w`
	}
	// #nosec G202 -- cond is built from placeholders
	rows, err := s.DB.Query(ctx, trend, targs...)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	ex.Trend, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (TrendPoint, error) {
		var t TrendPoint
		return t, r.Scan(&t.Week, &t.New, &t.Fixed, &t.Open)
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	group := func(idExpr, nameExpr, join string) ([]GroupRisk, error) {
		// Ties are ordered by name and id (both paths).
		// #nosec G202 -- expressions are constants; cond is built from placeholders
		sql := `SELECT ` + idExpr + `::text, ` + nameExpr + `,
			  count(*) FILTER (WHERE f.severity = 'critical'), count(*) FILTER (WHERE f.severity = 'high'), count(*), count(*) FILTER (WHERE f.kev),
			  round(max(f.risk_score))::int
			FROM findings f JOIN repositories r ON r.id = f.repository_id ` + join + `
			WHERE f.organization_id = $1 AND r.archived_at IS NULL AND $2::int > 0 AND ` + openCond + ` AND ` + cond + `
			GROUP BY 1, 2 ORDER BY 3 DESC, 4 DESC, max(f.risk_score) DESC NULLS LAST, 2, 1 LIMIT 10`
		if useRollups {
			// Counts from the per-repository rollup; the highest risk per
			// repository from the open-findings risk index.
			// #nosec G202 -- expressions are constants; cond is built from placeholders
			sql = `WITH rv AS (
			  SELECT r.id AS repo, ` + idExpr + `::text AS gid, ` + nameExpr + ` AS gname,
			    sum(v.n) FILTER (WHERE v.severity = 'critical') AS c, sum(v.n) FILTER (WHERE v.severity = 'high') AS h,
			    sum(v.n) AS n, sum(v.kev) AS kev
			  FROM finding_rollup_repo_v v JOIN repositories r ON r.id = v.repository_id ` + join + `
			  WHERE v.organization_id = $1 AND r.archived_at IS NULL AND $2::int > 0 AND v.status IN ` + rollup.OpenStatuses + ` AND ` + cond + `
			  GROUP BY 1, 2, 3 HAVING sum(v.n) > 0),
			mr AS (SELECT rv.*, (SELECT f.risk_score FROM findings f WHERE f.repository_id = rv.repo AND ` + openCond + `
			          AND f.risk_score IS NOT NULL ORDER BY f.risk_score DESC NULLS LAST LIMIT 1) AS risk FROM rv)
			SELECT gid, gname, COALESCE(sum(c), 0)::bigint, COALESCE(sum(h), 0)::bigint, sum(n)::bigint, COALESCE(sum(kev), 0)::bigint,
			  round(max(risk))::int
			FROM mr GROUP BY 1, 2 ORDER BY 3 DESC, 4 DESC, max(risk) DESC NULLS LAST, 2, 1 LIMIT 10`
		}
		rows, err := s.DB.Query(ctx, sql, args...)
		if err != nil {
			return nil, err
		}
		return pgx.CollectRows(rows, func(r pgx.CollectableRow) (GroupRisk, error) {
			var g GroupRisk
			return g, r.Scan(&g.ID, &g.Name, &g.Critical, &g.High, &g.Open, &g.KEV, &g.MaxRisk)
		})
	}
	if ex.Applications, err = group("a.id", "COALESCE(a.name, 'No application')", "LEFT JOIN applications a ON a.id = r.application_id"); err != nil {
		s.fail(w, r, err)
		return
	}
	if ex.Units, err = group("b.id", "COALESCE(b.name, 'No business unit')", "LEFT JOIN business_units b ON b.id = r.business_unit_id"); err != nil {
		s.fail(w, r, err)
		return
	}
	for _, g := range []*[]GroupRisk{&ex.Applications, &ex.Units} {
		if *g == nil {
			*g = []GroupRisk{}
		}
	}
	httpx.WriteJSON(w, http.StatusOK, ex)
}
