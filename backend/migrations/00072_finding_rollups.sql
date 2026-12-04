-- +goose Up
-- Finding rollups for the aggregate pages (dashboard, executive report,
-- posture, findings summary, lifecycle). With millions of findings these
-- pages read most of the findings table on every request
-- (docs/PERFORMANCE.md); the rollups hold the same numbers pre-counted.
--
-- How they stay exact:
--   * Every change of a finding that matters to a rollup appends the old
--     and the new state of the row (sign -1 and +1) to finding_rollup_log,
--     from triggers on findings, in the same transaction as the change.
--     Statement triggers handle INSERT and DELETE (one INSERT ... SELECT
--     from the transition table); a row trigger with a WHEN clause handles
--     UPDATE, so updates that touch none of the rolled-up columns (last
--     seen, risk_dirty, snippets) cost nothing.
--   * Readers sum the rollup tables and the not yet folded log rows
--     (the *_v views), so a committed change is visible at once.
--   * The jobs service folds the log into the rollup tables every few
--     seconds (governedcode_compact_finding_rollups); readers see either the log
--     rows or their folded sum, never both, because the fold is one
--     transaction.
--   * governedcode_rebuild_finding_rollups() recomputes everything from the
--     findings table (governedcodectl rollups rebuild); this migration runs it
--     once.
--
-- Tables:
--   finding_rollup_repo   per repository, status and severity: counts,
--                         KEV, secrets, risk >= 50 / >= 75, risk sum
--   finding_rollup_sla    per repository and UTC month of the SLA due
--                         date, open findings with a due date
--   finding_rollup_daily  per organization, UTC day and severity: first
--                         seen, open-count deltas (the trends), fixed,
--                         time to fix and fixed within SLA, over all
--                         repositories including archived ones (readers
--                         subtract archived repositories live)
-- Per-repository rows are joined to repositories by readers, so the
-- caller's scope, the geo filters and archiving apply exactly as on the
-- live queries. Tenant isolation follows docs/MULTI_TENANCY.md: every
-- table has organization_id and gets the standard tenant policy from
-- governedcode_apply_app_grants(); the views are security_invoker, so the
-- policies of the tables apply to their readers.

CREATE TABLE finding_rollup_log (
    organization_id uuid NOT NULL,
    repository_id   uuid NOT NULL,
    sign            smallint NOT NULL CHECK (sign IN (-1, 1)),
    status          text NOT NULL,
    severity        text NOT NULL,
    category        text NOT NULL,
    kev             boolean NOT NULL,
    risk_score      numeric(5,2),
    first_seen_at   timestamptz NOT NULL,
    resolved_at     timestamptz,
    sla_due_at      timestamptz
);
-- No foreign keys: the log is written by the triggers of a finding delete
-- that may cascade from its repository or organization; the fold drops
-- rows whose repository or organization no longer exists.

CREATE TABLE finding_rollup_repo (
    organization_id uuid NOT NULL,
    repository_id   uuid NOT NULL,
    status          text NOT NULL,
    severity        text NOT NULL,
    n               bigint NOT NULL,
    kev             bigint NOT NULL,
    secrets         bigint NOT NULL,
    risk50          bigint NOT NULL,
    risk75          bigint NOT NULL,
    risk_sum        numeric NOT NULL,
    risk_n          bigint NOT NULL,
    PRIMARY KEY (organization_id, repository_id, status, severity),
    FOREIGN KEY (organization_id, repository_id) REFERENCES repositories (organization_id, id) ON DELETE CASCADE
);
CREATE INDEX finding_rollup_repo_repo_idx ON finding_rollup_repo (repository_id);

CREATE TABLE finding_rollup_sla (
    organization_id uuid NOT NULL,
    repository_id   uuid NOT NULL,
    due_month       date NOT NULL,
    n               bigint NOT NULL,
    PRIMARY KEY (organization_id, repository_id, due_month),
    FOREIGN KEY (organization_id, repository_id) REFERENCES repositories (organization_id, id) ON DELETE CASCADE
);

CREATE TABLE finding_rollup_daily (
    organization_id uuid NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
    day             date NOT NULL,
    severity        text NOT NULL,
    first_seen_n    bigint NOT NULL,
    active_plus     bigint NOT NULL,
    active_minus    bigint NOT NULL,
    fixed_n         bigint NOT NULL,
    fixed_ttr       numeric NOT NULL,
    fixed_in_sla    bigint NOT NULL,
    PRIMARY KEY (organization_id, day, severity)
);

-- The daily contributions of one finding state (sign +1 or -1):
--   first_seen_n  on the UTC day first seen (every status)
--   active_plus   on the day first seen, active_minus on the day resolved
--                 (never before first seen), for findings that are not
--                 false positives or accepted risks: the running sum is
--                 the number open at the end of a day (the trends)
--   fixed_*       on the day resolved, for fixed findings: count, seconds
--                 from first seen to resolved, fixed by the SLA due date
-- +goose StatementBegin
CREATE FUNCTION governedcode_rollup_daily_rows(sgn int, st text, first_seen timestamptz, resolved timestamptz, sla_due timestamptz)
RETURNS TABLE (day date, first_seen_n int, active_plus int, active_minus int, fixed_n int, fixed_ttr numeric, fixed_in_sla int)
LANGUAGE sql IMMUTABLE AS $$
    SELECT (first_seen AT TIME ZONE 'UTC')::date, sgn,
           CASE WHEN st NOT IN ('false_positive', 'accepted_risk') THEN sgn ELSE 0 END, 0, 0, 0::numeric, 0
    UNION ALL
    SELECT (GREATEST(resolved, first_seen) AT TIME ZONE 'UTC')::date, 0, 0, sgn, 0, 0::numeric, 0
    WHERE st NOT IN ('false_positive', 'accepted_risk') AND resolved IS NOT NULL
    UNION ALL
    SELECT (resolved AT TIME ZONE 'UTC')::date, 0, 0, 0, sgn, sgn * EXTRACT(EPOCH FROM resolved - first_seen),
           CASE WHEN sla_due IS NULL OR resolved <= sla_due THEN sgn ELSE 0 END
    WHERE st = 'fixed' AND resolved IS NOT NULL
$$;
-- +goose StatementEnd

-- Readers: the folded rows plus the log rows not yet folded.
CREATE VIEW finding_rollup_repo_v WITH (security_invoker = true) AS
    SELECT organization_id, repository_id, status, severity, n, kev, secrets, risk50, risk75, risk_sum, risk_n
    FROM finding_rollup_repo
    UNION ALL
    SELECT organization_id, repository_id, status, severity, sign, CASE WHEN kev THEN sign ELSE 0 END,
           CASE WHEN category = 'secrets' THEN sign ELSE 0 END,
           CASE WHEN risk_score >= 50 THEN sign ELSE 0 END, CASE WHEN risk_score >= 75 THEN sign ELSE 0 END,
           sign * COALESCE(risk_score, 0), CASE WHEN risk_score IS NOT NULL THEN sign ELSE 0 END
    FROM finding_rollup_log;

CREATE VIEW finding_rollup_sla_v WITH (security_invoker = true) AS
    SELECT organization_id, repository_id, due_month, n FROM finding_rollup_sla
    UNION ALL
    SELECT organization_id, repository_id, date_trunc('month', sla_due_at AT TIME ZONE 'UTC')::date, sign
    FROM finding_rollup_log
    WHERE status IN ('open', 'in_progress', 'needs_review') AND sla_due_at IS NOT NULL;

CREATE VIEW finding_rollup_daily_v WITH (security_invoker = true) AS
    SELECT organization_id, day, severity, first_seen_n, active_plus, active_minus, fixed_n, fixed_ttr, fixed_in_sla
    FROM finding_rollup_daily
    UNION ALL
    SELECT l.organization_id, d.day, l.severity, d.first_seen_n, d.active_plus, d.active_minus, d.fixed_n, d.fixed_ttr, d.fixed_in_sla
    FROM finding_rollup_log l
    CROSS JOIN LATERAL governedcode_rollup_daily_rows(l.sign, l.status, l.first_seen_at, l.resolved_at, l.sla_due_at) d;

-- Triggers: append the old and new states.
-- +goose StatementBegin
CREATE FUNCTION governedcode_finding_rollup_log_ins() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO finding_rollup_log (organization_id, repository_id, sign, status, severity, category, kev, risk_score,
                                    first_seen_at, resolved_at, sla_due_at)
    SELECT organization_id, repository_id, 1, status, severity, category, kev, risk_score, first_seen_at, resolved_at, sla_due_at
    FROM rollup_new;
    RETURN NULL;
END;
$$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION governedcode_finding_rollup_log_del() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO finding_rollup_log (organization_id, repository_id, sign, status, severity, category, kev, risk_score,
                                    first_seen_at, resolved_at, sla_due_at)
    SELECT organization_id, repository_id, -1, status, severity, category, kev, risk_score, first_seen_at, resolved_at, sla_due_at
    FROM rollup_old;
    RETURN NULL;
END;
$$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION governedcode_finding_rollup_log_upd() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO finding_rollup_log (organization_id, repository_id, sign, status, severity, category, kev, risk_score,
                                    first_seen_at, resolved_at, sla_due_at)
    VALUES (OLD.organization_id, OLD.repository_id, -1, OLD.status, OLD.severity, OLD.category, OLD.kev, OLD.risk_score,
            OLD.first_seen_at, OLD.resolved_at, OLD.sla_due_at),
           (NEW.organization_id, NEW.repository_id, 1, NEW.status, NEW.severity, NEW.category, NEW.kev, NEW.risk_score,
            NEW.first_seen_at, NEW.resolved_at, NEW.sla_due_at);
    RETURN NULL;
END;
$$;
-- +goose StatementEnd

CREATE TRIGGER findings_rollup_ins AFTER INSERT ON findings REFERENCING NEW TABLE AS rollup_new
    FOR EACH STATEMENT EXECUTE FUNCTION governedcode_finding_rollup_log_ins();
CREATE TRIGGER findings_rollup_del AFTER DELETE ON findings REFERENCING OLD TABLE AS rollup_old
    FOR EACH STATEMENT EXECUTE FUNCTION governedcode_finding_rollup_log_del();
CREATE TRIGGER findings_rollup_upd AFTER UPDATE ON findings FOR EACH ROW
    WHEN (OLD.status IS DISTINCT FROM NEW.status OR OLD.severity IS DISTINCT FROM NEW.severity
       OR OLD.category IS DISTINCT FROM NEW.category OR OLD.kev IS DISTINCT FROM NEW.kev
       OR OLD.risk_score IS DISTINCT FROM NEW.risk_score OR OLD.first_seen_at IS DISTINCT FROM NEW.first_seen_at
       OR OLD.resolved_at IS DISTINCT FROM NEW.resolved_at OR OLD.sla_due_at IS DISTINCT FROM NEW.sla_due_at
       OR OLD.repository_id IS DISTINCT FROM NEW.repository_id OR OLD.organization_id IS DISTINCT FROM NEW.organization_id)
    EXECUTE FUNCTION governedcode_finding_rollup_log_upd();

-- Folds up to batch log rows into the rollup tables; returns the number
-- folded. One caller at a time (advisory lock; others return 0). Rows of
-- deleted repositories or organizations are dropped (their rollup rows
-- went with them), rows that sum to zero are removed. A batch may hold one
-- half of an update (old state) without the other: the rollup tables alone
-- are then not a valid count, only together with the log, which is what
-- the views read.
-- The fold stages a batch in a temporary table, run by the jobs service as
-- governedcode_app. deploy/postgres/init/00-governedcode.sh revokes every database
-- privilege from PUBLIC (TEMPORARY included), so grant it here for existing
-- installations; the init script grants it to new ones.
-- +goose StatementBegin
DO $grant$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'governedcode_app') THEN
        EXECUTE format('GRANT TEMPORARY ON DATABASE %I TO governedcode_app', current_database());
    END IF;
END
$grant$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION governedcode_compact_finding_rollups(batch int) RETURNS bigint LANGUAGE plpgsql AS $$
DECLARE
    moved bigint;
BEGIN
    IF NOT pg_try_advisory_xact_lock(hashtext('governedcode_compact_finding_rollups')) THEN
        RETURN 0;
    END IF;
    CREATE TEMP TABLE IF NOT EXISTS pg_temp.rollup_batch (LIKE finding_rollup_log) ON COMMIT DELETE ROWS;
    WITH b AS (SELECT ctid FROM finding_rollup_log LIMIT batch),
         d AS (DELETE FROM finding_rollup_log l WHERE l.ctid IN (SELECT ctid FROM b) RETURNING l.*)
    INSERT INTO pg_temp.rollup_batch SELECT * FROM d;
    GET DIAGNOSTICS moved = ROW_COUNT;
    IF moved = 0 THEN
        RETURN 0;
    END IF;

    INSERT INTO finding_rollup_repo AS t (organization_id, repository_id, status, severity, n, kev, secrets, risk50, risk75, risk_sum, risk_n)
    SELECT m.organization_id, m.repository_id, m.status, m.severity, sum(m.sign),
           sum(CASE WHEN m.kev THEN m.sign ELSE 0 END), sum(CASE WHEN m.category = 'secrets' THEN m.sign ELSE 0 END),
           sum(CASE WHEN m.risk_score >= 50 THEN m.sign ELSE 0 END), sum(CASE WHEN m.risk_score >= 75 THEN m.sign ELSE 0 END),
           sum(m.sign * COALESCE(m.risk_score, 0)), sum(CASE WHEN m.risk_score IS NOT NULL THEN m.sign ELSE 0 END)
    FROM pg_temp.rollup_batch m
    WHERE EXISTS (SELECT 1 FROM repositories r WHERE r.id = m.repository_id AND r.organization_id = m.organization_id)
    GROUP BY 1, 2, 3, 4
    ON CONFLICT (organization_id, repository_id, status, severity) DO UPDATE SET
        n = t.n + EXCLUDED.n, kev = t.kev + EXCLUDED.kev, secrets = t.secrets + EXCLUDED.secrets,
        risk50 = t.risk50 + EXCLUDED.risk50, risk75 = t.risk75 + EXCLUDED.risk75,
        risk_sum = t.risk_sum + EXCLUDED.risk_sum, risk_n = t.risk_n + EXCLUDED.risk_n;

    INSERT INTO finding_rollup_sla AS t (organization_id, repository_id, due_month, n)
    SELECT m.organization_id, m.repository_id, date_trunc('month', m.sla_due_at AT TIME ZONE 'UTC')::date, sum(m.sign)
    FROM pg_temp.rollup_batch m
    WHERE m.status IN ('open', 'in_progress', 'needs_review') AND m.sla_due_at IS NOT NULL
      AND EXISTS (SELECT 1 FROM repositories r WHERE r.id = m.repository_id AND r.organization_id = m.organization_id)
    GROUP BY 1, 2, 3
    ON CONFLICT (organization_id, repository_id, due_month) DO UPDATE SET n = t.n + EXCLUDED.n;

    INSERT INTO finding_rollup_daily AS t (organization_id, day, severity, first_seen_n, active_plus, active_minus, fixed_n, fixed_ttr, fixed_in_sla)
    SELECT m.organization_id, d.day, m.severity, sum(d.first_seen_n), sum(d.active_plus), sum(d.active_minus),
           sum(d.fixed_n), sum(d.fixed_ttr), sum(d.fixed_in_sla)
    FROM pg_temp.rollup_batch m
    CROSS JOIN LATERAL governedcode_rollup_daily_rows(m.sign, m.status, m.first_seen_at, m.resolved_at, m.sla_due_at) d
    WHERE EXISTS (SELECT 1 FROM organizations o WHERE o.id = m.organization_id)
    GROUP BY 1, 2, 3
    ON CONFLICT (organization_id, day, severity) DO UPDATE SET
        first_seen_n = t.first_seen_n + EXCLUDED.first_seen_n, active_plus = t.active_plus + EXCLUDED.active_plus,
        active_minus = t.active_minus + EXCLUDED.active_minus, fixed_n = t.fixed_n + EXCLUDED.fixed_n,
        fixed_ttr = t.fixed_ttr + EXCLUDED.fixed_ttr, fixed_in_sla = t.fixed_in_sla + EXCLUDED.fixed_in_sla;

    DELETE FROM finding_rollup_repo t USING (SELECT DISTINCT organization_id, repository_id FROM pg_temp.rollup_batch) k
    WHERE t.organization_id = k.organization_id AND t.repository_id = k.repository_id AND t.n = 0 AND t.kev = 0
      AND t.secrets = 0 AND t.risk50 = 0 AND t.risk75 = 0 AND t.risk_sum = 0 AND t.risk_n = 0;
    DELETE FROM finding_rollup_sla t USING (SELECT DISTINCT organization_id, repository_id FROM pg_temp.rollup_batch) k
    WHERE t.organization_id = k.organization_id AND t.repository_id = k.repository_id AND t.n = 0;
    DELETE FROM finding_rollup_daily t USING (SELECT DISTINCT organization_id FROM pg_temp.rollup_batch) k
    WHERE t.organization_id = k.organization_id AND t.first_seen_n = 0 AND t.active_plus = 0 AND t.active_minus = 0
      AND t.fixed_n = 0 AND t.fixed_in_sla = 0 AND t.fixed_ttr = 0;
    RETURN moved;
END;
$$;
-- +goose StatementEnd

-- Recomputes every rollup from the findings table. Takes a SHARE lock on
-- findings: writes to findings wait until it commits (about a minute per
-- 10 million findings, docs/OPERATIONS.md); reads continue and see the old
-- rollups until then.
-- +goose StatementBegin
CREATE FUNCTION governedcode_rebuild_finding_rollups() RETURNS bigint LANGUAGE plpgsql AS $$
DECLARE
    total bigint;
BEGIN
    PERFORM pg_advisory_xact_lock(hashtext('governedcode_compact_finding_rollups'));
    LOCK TABLE findings IN SHARE MODE;
    DELETE FROM finding_rollup_log;
    DELETE FROM finding_rollup_repo;
    DELETE FROM finding_rollup_sla;
    DELETE FROM finding_rollup_daily;
    INSERT INTO finding_rollup_repo (organization_id, repository_id, status, severity, n, kev, secrets, risk50, risk75, risk_sum, risk_n)
    SELECT f.organization_id, f.repository_id, f.status, f.severity, count(*), count(*) FILTER (WHERE f.kev),
           count(*) FILTER (WHERE f.category = 'secrets'), count(*) FILTER (WHERE f.risk_score >= 50),
           count(*) FILTER (WHERE f.risk_score >= 75), COALESCE(sum(f.risk_score), 0), count(f.risk_score)
    FROM findings f GROUP BY 1, 2, 3, 4;
    INSERT INTO finding_rollup_sla (organization_id, repository_id, due_month, n)
    SELECT f.organization_id, f.repository_id, date_trunc('month', f.sla_due_at AT TIME ZONE 'UTC')::date, count(*)
    FROM findings f WHERE f.status IN ('open', 'in_progress', 'needs_review') AND f.sla_due_at IS NOT NULL
    GROUP BY 1, 2, 3;
    INSERT INTO finding_rollup_daily (organization_id, day, severity, first_seen_n, active_plus, active_minus, fixed_n, fixed_ttr, fixed_in_sla)
    SELECT f.organization_id, d.day, f.severity, sum(d.first_seen_n), sum(d.active_plus), sum(d.active_minus),
           sum(d.fixed_n), sum(d.fixed_ttr), sum(d.fixed_in_sla)
    FROM findings f CROSS JOIN LATERAL governedcode_rollup_daily_rows(1, f.status, f.first_seen_at, f.resolved_at, f.sla_due_at) d
    GROUP BY 1, 2, 3;
    SELECT COALESCE(sum(n), 0) INTO total FROM finding_rollup_repo;
    RETURN total;
END;
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION governedcode_rebuild_finding_rollups() FROM PUBLIC;

SELECT governedcode_rebuild_finding_rollups();
SELECT governedcode_apply_app_grants();

-- +goose Down
DROP TRIGGER IF EXISTS findings_rollup_upd ON findings;
DROP TRIGGER IF EXISTS findings_rollup_del ON findings;
DROP TRIGGER IF EXISTS findings_rollup_ins ON findings;
DROP FUNCTION IF EXISTS governedcode_rebuild_finding_rollups();
DROP FUNCTION IF EXISTS governedcode_compact_finding_rollups(int);
DROP FUNCTION IF EXISTS governedcode_finding_rollup_log_upd();
DROP FUNCTION IF EXISTS governedcode_finding_rollup_log_del();
DROP FUNCTION IF EXISTS governedcode_finding_rollup_log_ins();
DROP VIEW IF EXISTS finding_rollup_daily_v;
DROP VIEW IF EXISTS finding_rollup_sla_v;
DROP VIEW IF EXISTS finding_rollup_repo_v;
DROP FUNCTION IF EXISTS governedcode_rollup_daily_rows(int, text, timestamptz, timestamptz, timestamptz);
DROP TABLE IF EXISTS finding_rollup_daily;
DROP TABLE IF EXISTS finding_rollup_sla;
DROP TABLE IF EXISTS finding_rollup_repo;
DROP TABLE IF EXISTS finding_rollup_log;
