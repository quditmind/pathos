// Package rollup reads the finding rollups of migration 00072: pre-counted
// findings per repository (status, severity), open findings per repository
// and SLA due month, and per organization and UTC day (first seen, open
// deltas, fixed). The triggers on findings keep them exact in the same
// transaction as every change (the not yet folded part is in
// finding_rollup_log, which the *_v views add); the jobs service folds the
// log (Compact) and governedcodectl rollups rebuild recomputes them.
//
// Readers join the per-repository rollups to repositories with the same
// scope and filter conditions as the live queries, so the numbers are
// identical for every principal. The per-day rollup covers every
// repository of the organization; it is used only for callers with an
// organization-wide scope and no repository filter, with the findings of
// archived repositories subtracted live (DailySource).
package rollup

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"governedcode/internal/platform/db"
)

var disabled atomic.Bool

// Enabled reports whether the aggregate pages read the rollups (default)
// rather than the findings table (GOVERNED_CODE_FINDING_ROLLUPS=off; the
// equivalence tests compare both).
func Enabled() bool { return !disabled.Load() }

// SetEnabled switches the readers between rollups and live queries.
func SetEnabled(on bool) { disabled.Store(!on) }

// OpenStatuses is the SQL list of open statuses.
const OpenStatuses = "('open', 'in_progress', 'needs_review')"

// utcCache remembers, per database handle, whether its sessions use UTC.
var utcCache sync.Map

// UTCSession reports whether q's sessions run with a UTC time zone. The
// per-day rollup is bucketed by UTC day while the live trend queries bucket
// by the session's day, so the per-day rollup is only used when they agree
// (the Governed Code PostgreSQL image runs in UTC).
func UTCSession(ctx context.Context, q db.Querier) bool {
	if v, ok := utcCache.Load(q); ok {
		return v.(bool)
	}
	var tz string
	if err := q.QueryRow(ctx, `SELECT current_setting('TimeZone')`).Scan(&tz); err != nil {
		return false
	}
	utc := false
	switch strings.ToLower(tz) {
	case "utc", "etc/utc", "uct", "etc/uct", "gmt", "etc/gmt", "gmt0", "etc/gmt0", "etc/gmt+0", "etc/gmt-0",
		"universal", "etc/universal", "zulu", "etc/zulu", "greenwich", "etc/greenwich":
		utc = true
	}
	utcCache.Store(q, utc)
	return utc
}

// DailySource is a subquery (columns day, severity, first_seen_n,
// active_plus, active_minus, fixed_n, fixed_ttr, fixed_in_sla) with the
// per-day contributions of the findings of the organization in parameter
// org whose repository is not archived: the per-day rollup minus the live
// contributions of archived repositories.
func DailySource(org string) string {
	return `(SELECT day, severity, first_seen_n, active_plus, active_minus, fixed_n, fixed_ttr, fixed_in_sla
		FROM finding_rollup_daily_v WHERE organization_id = ` + org + `
		UNION ALL
		SELECT d.day, f.severity, d.first_seen_n, d.active_plus, d.active_minus, d.fixed_n, d.fixed_ttr, d.fixed_in_sla
		FROM repositories ar JOIN findings f ON f.repository_id = ar.id
		CROSS JOIN LATERAL governedcode_rollup_daily_rows(-1, f.status, f.first_seen_at, f.resolved_at, f.sla_due_at) d
		WHERE ar.organization_id = ` + org + ` AND ar.archived_at IS NOT NULL AND f.organization_id = ` + org + `)`
}

// utcDay is the UTC day of the timestamp expression t, and nextDayStart the
// start of the next one.
func utcDay(t string) string       { return "((" + t + ") AT TIME ZONE 'UTC')::date" }
func nextDayStart(t string) string { return "((" + utcDay(t) + " + 1)::timestamp AT TIME ZONE 'UTC')" }

// FixedSince is a subquery (columns fixed bigint, ttr numeric, in_sla
// bigint, by severity) counting the fixed findings of organization org in
// non-archived repositories with resolved_at >= t (an SQL timestamptz
// expression): whole UTC days after t's day from the rollup, the rest of
// t's day live (index findings_fixed_resolved_idx).
func FixedSince(org, t string) string {
	return fmt.Sprintf(`(SELECT severity, sum(fixed_n)::bigint AS fixed, sum(fixed_ttr) AS ttr, sum(fixed_in_sla)::bigint AS in_sla FROM (
		SELECT s.severity, s.fixed_n, s.fixed_ttr, s.fixed_in_sla FROM %[1]s s WHERE s.day > %[2]s
		UNION ALL
		SELECT f.severity, 1, EXTRACT(EPOCH FROM f.resolved_at - f.first_seen_at),
		       CASE WHEN f.sla_due_at IS NULL OR f.resolved_at <= f.sla_due_at THEN 1 ELSE 0 END
		FROM findings f JOIN repositories r ON r.id = f.repository_id
		WHERE f.organization_id = %[4]s AND r.archived_at IS NULL AND f.status = 'fixed'
		  AND f.resolved_at >= (%[5]s) AND f.resolved_at < %[3]s) x GROUP BY 1)`,
		DailySource(org), utcDay(t), nextDayStart(t), org, t)
}

// FirstSeenSince is a subquery (column n) counting the findings of
// organization org in non-archived repositories first seen at or after t,
// like FixedSince.
func FirstSeenSince(org, t string) string {
	return fmt.Sprintf(`(SELECT COALESCE(sum(n), 0)::bigint AS n FROM (
		SELECT s.first_seen_n AS n FROM %[1]s s WHERE s.day > %[2]s
		UNION ALL
		SELECT count(*) FROM findings f JOIN repositories r ON r.id = f.repository_id
		WHERE f.organization_id = %[4]s AND r.archived_at IS NULL AND f.first_seen_at >= (%[5]s) AND f.first_seen_at < %[3]s) x)`,
		DailySource(org), utcDay(t), nextDayStart(t), org, t)
}

// SLABreached is a subquery (column n) counting open findings past their
// SLA due date (sla_due_at < now()) in the repositories selected by the
// condition repoCond on alias r: whole UTC months before the current one
// from the rollup, the current month live (index findings_open_sla_idx).
// fromExtra is joined after "repositories r" (for example the countries
// join of the dashboard filters).
func SLABreached(org, fromExtra, repoCond string) string {
	return `(SELECT COALESCE(sum(n), 0)::bigint AS n FROM (
		SELECT s.n FROM finding_rollup_sla_v s JOIN repositories r ON r.id = s.repository_id ` + fromExtra + `
		WHERE s.organization_id = ` + org + ` AND ` + repoCond + ` AND s.due_month < date_trunc('month', now() AT TIME ZONE 'UTC')::date
		UNION ALL
		SELECT count(*) FROM findings f JOIN repositories r ON r.id = f.repository_id ` + fromExtra + `
		WHERE f.organization_id = ` + org + ` AND ` + repoCond + ` AND f.status IN ` + OpenStatuses + `
		  AND f.sla_due_at >= (date_trunc('month', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC') AND f.sla_due_at < now()) x)`
}

// Compact folds up to batch log rows into the rollup tables and returns
// how many were folded (0 when another caller is folding).
func Compact(ctx context.Context, q db.Querier, batch int) (int64, error) {
	var n int64
	err := q.QueryRow(ctx, `SELECT governedcode_compact_finding_rollups($1)`, batch).Scan(&n)
	return n, err
}

// CompactAll folds the log until it is empty or ctx ends.
func CompactAll(ctx context.Context, q db.Querier, batch int) (int64, error) {
	var total int64
	for ctx.Err() == nil {
		n, err := Compact(ctx, q, batch)
		total += n
		if err != nil || n < int64(batch) {
			return total, err
		}
	}
	return total, ctx.Err()
}

// Rebuild recomputes every rollup from the findings table (owner role;
// writes to findings wait until it commits) and returns the number of
// findings counted.
func Rebuild(ctx context.Context, q db.Querier) (int64, error) {
	var n int64
	err := q.QueryRow(ctx, `SELECT governedcode_rebuild_finding_rollups()`).Scan(&n)
	return n, err
}

// Logger is the part of slog.Logger RunBackground uses.
type Logger interface {
	Warn(msg string, args ...any)
	Debug(msg string, args ...any)
}

// RunBackground folds the log every interval until ctx ends (jobs
// service).
func RunBackground(ctx context.Context, q db.Querier, log Logger, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		if n, err := CompactAll(ctx, q, 50000); err != nil && ctx.Err() == nil {
			log.Warn("finding rollup fold failed", "err", err)
		} else if n > 0 {
			log.Debug("finding rollups folded", "rows", n)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// verifyQueries compare each rollup (with its pending log rows) with the
// same aggregate computed from the findings table; each returns the keys
// that differ, as text.
var verifyQueries = []struct{ name, sql string }{
	{"finding_rollup_repo", `
		WITH v AS (
		  SELECT organization_id, repository_id, status, severity, sum(n) AS n, sum(kev) AS kev, sum(secrets) AS secrets,
		         sum(risk50) AS risk50, sum(risk75) AS risk75, sum(risk_sum) AS risk_sum, sum(risk_n) AS risk_n
		  FROM finding_rollup_repo_v x WHERE EXISTS (SELECT 1 FROM repositories r WHERE r.id = x.repository_id)
		  GROUP BY 1, 2, 3, 4
		  HAVING sum(n) <> 0 OR sum(kev) <> 0 OR sum(secrets) <> 0 OR sum(risk50) <> 0 OR sum(risk75) <> 0 OR sum(risk_sum) <> 0 OR sum(risk_n) <> 0),
		f AS (
		  SELECT organization_id, repository_id, status, severity, count(*)::numeric AS n, count(*) FILTER (WHERE kev)::numeric,
		         count(*) FILTER (WHERE category = 'secrets')::numeric, count(*) FILTER (WHERE risk_score >= 50)::numeric,
		         count(*) FILTER (WHERE risk_score >= 75)::numeric, COALESCE(sum(risk_score), 0), count(risk_score)::numeric
		  FROM findings GROUP BY 1, 2, 3, 4)
		SELECT 'rollup ' || row(d.*)::text FROM (SELECT * FROM v EXCEPT SELECT * FROM f) d
		UNION ALL SELECT 'findings ' || row(d.*)::text FROM (SELECT * FROM f EXCEPT SELECT * FROM v) d LIMIT 50`},
	{"finding_rollup_sla", `
		WITH v AS (
		  SELECT organization_id, repository_id, due_month, sum(n) AS n FROM finding_rollup_sla_v x
		  WHERE EXISTS (SELECT 1 FROM repositories r WHERE r.id = x.repository_id) GROUP BY 1, 2, 3 HAVING sum(n) <> 0),
		f AS (
		  SELECT organization_id, repository_id, date_trunc('month', sla_due_at AT TIME ZONE 'UTC')::date, count(*)::numeric
		  FROM findings WHERE status IN ` + OpenStatuses + ` AND sla_due_at IS NOT NULL GROUP BY 1, 2, 3)
		SELECT 'rollup ' || row(d.*)::text FROM (SELECT * FROM v EXCEPT SELECT * FROM f) d
		UNION ALL SELECT 'findings ' || row(d.*)::text FROM (SELECT * FROM f EXCEPT SELECT * FROM v) d LIMIT 50`},
	{"finding_rollup_daily", `
		WITH v AS (
		  SELECT organization_id, day, severity, sum(first_seen_n) AS a, sum(active_plus) AS b, sum(active_minus) AS c,
		         sum(fixed_n) AS d, sum(fixed_ttr) AS e, sum(fixed_in_sla) AS g
		  FROM finding_rollup_daily_v GROUP BY 1, 2, 3
		  HAVING sum(first_seen_n) <> 0 OR sum(active_plus) <> 0 OR sum(active_minus) <> 0 OR sum(fixed_n) <> 0
		      OR sum(fixed_ttr) <> 0 OR sum(fixed_in_sla) <> 0),
		f AS (
		  SELECT f.organization_id, d.day, f.severity, sum(d.first_seen_n), sum(d.active_plus), sum(d.active_minus),
		         sum(d.fixed_n), sum(d.fixed_ttr), sum(d.fixed_in_sla)
		  FROM findings f CROSS JOIN LATERAL governedcode_rollup_daily_rows(1, f.status, f.first_seen_at, f.resolved_at, f.sla_due_at) d
		  GROUP BY 1, 2, 3
		  HAVING sum(d.first_seen_n) <> 0 OR sum(d.active_plus) <> 0 OR sum(d.active_minus) <> 0 OR sum(d.fixed_n) <> 0
		      OR sum(d.fixed_ttr) <> 0 OR sum(d.fixed_in_sla) <> 0)
		SELECT 'rollup ' || row(d.*)::text FROM (SELECT * FROM v EXCEPT SELECT * FROM f) d
		UNION ALL SELECT 'findings ' || row(d.*)::text FROM (SELECT * FROM f EXCEPT SELECT * FROM v) d LIMIT 50`},
}

// Verify compares every rollup with the findings table (a full read of
// findings per rollup) and returns the differing rows, at most 50 per
// rollup ("rollup (...)": counted only by the rollup, "findings (...)":
// only by the findings table).
func Verify(ctx context.Context, q db.Querier) ([]string, error) {
	var out []string
	for _, v := range verifyQueries {
		rows, err := q.Query(ctx, v.sql)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", v.name, err)
		}
		for rows.Next() {
			var s string
			if err := rows.Scan(&s); err != nil {
				rows.Close()
				return nil, err
			}
			out = append(out, v.name+": "+s)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, fmt.Errorf("%s: %w", v.name, err)
		}
	}
	return out, nil
}
