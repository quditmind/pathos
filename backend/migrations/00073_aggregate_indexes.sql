-- +goose NO TRANSACTION
-- +goose Up
-- Indexes for the parts of the aggregate pages that the finding rollups
-- (00072) do not hold, found with EXPLAIN on 10 million findings
-- (docs/PERFORMANCE.md, "Aggregate pages at 10 million findings"). Built
-- concurrently, so an upgrade does not block scans writing findings.
--
-- The highest risk of a repository's open findings (posture and executive
-- groups): one index probe per repository instead of reading its findings.
CREATE INDEX CONCURRENTLY IF NOT EXISTS findings_open_repo_risk_idx ON findings
    (repository_id, risk_score DESC NULLS LAST)
    WHERE status IN ('open', 'in_progress', 'needs_review');
-- Fixed findings by resolution time, with what the remediation figures
-- read (posture "fixed in the period", the first day of a window of the
-- dashboard and executive report): an index-only range scan.
CREATE INDEX CONCURRENTLY IF NOT EXISTS findings_fixed_resolved_idx ON findings
    (organization_id, resolved_at) INCLUDE (repository_id, severity, first_seen_at, sla_due_at)
    WHERE status = 'fixed';
-- Findings by first-seen time (the first day of the executive report's
-- "new" window; scoped callers' windowed figures).
CREATE INDEX CONCURRENTLY IF NOT EXISTS findings_first_seen_idx ON findings
    (organization_id, first_seen_at) INCLUDE (repository_id);
-- Open findings by SLA due date with their repository: the SLA breaches of
-- the current month (the earlier months come from the rollup), the
-- "breached" and "due soon" list filters. Replaces findings_sla_idx (same
-- key, no repository).
CREATE INDEX CONCURRENTLY IF NOT EXISTS findings_open_sla_idx ON findings
    (organization_id, sla_due_at) INCLUDE (repository_id)
    WHERE status IN ('open', 'in_progress', 'needs_review');
DROP INDEX CONCURRENTLY IF EXISTS findings_sla_idx;
-- The time line of a repository's findings: callers limited to business
-- units or repositories get the trends and period figures of the dashboard
-- and executive report from the live findings (the per-day rollup is
-- organization-wide), and these read only the columns included here, so
-- they become index-only scans of their repositories instead of reading
-- every finding's heap page (16 s -> 1.3 s for a unit with 800,000
-- findings).
CREATE INDEX CONCURRENTLY IF NOT EXISTS findings_repo_timeline_idx ON findings
    (repository_id) INCLUDE (organization_id, status, severity, first_seen_at, resolved_at, sla_due_at);

-- +goose Down
DROP INDEX CONCURRENTLY IF EXISTS findings_repo_timeline_idx;
CREATE INDEX CONCURRENTLY IF NOT EXISTS findings_sla_idx ON findings (organization_id, sla_due_at)
    WHERE status IN ('open', 'in_progress', 'needs_review');
DROP INDEX CONCURRENTLY IF EXISTS findings_open_sla_idx;
DROP INDEX CONCURRENTLY IF EXISTS findings_first_seen_idx;
DROP INDEX CONCURRENTLY IF EXISTS findings_fixed_resolved_idx;
DROP INDEX CONCURRENTLY IF EXISTS findings_open_repo_risk_idx;
