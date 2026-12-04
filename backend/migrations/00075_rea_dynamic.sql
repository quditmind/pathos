-- +goose Up
-- Governed Code 3.1 M11 reverse engineering, sandbox tier
-- (docs/aspm/GOVERNED_CODE_REVERSE_ENGINEERING_SANDBOX.md, ADR-014). A dynamic
-- analysis executes a build artifact inside a throwaway KVM virtual
-- machine (worker-rea-vm and its sandbox runner; never on the Governed Code host
-- or in a plain container) and records what it did: system calls (strace),
-- library calls (Frida) and emulated system calls of other architectures
-- (Qiling). Observed behaviour (network attempts, writes outside the work
-- directory, persistence, privilege changes, anti-debugging, sandbox
-- tampering) becomes finding proposals linked to the static analysis (M10)
-- of the same artifact. The input policy of M10 applies unchanged: own
-- builds, or an audited per-artifact authorisation.
--
-- A dynamic analysis is a scan execution with trigger rea_dynamic, in its
-- own lane: leased only by workers that advertise pathos-revm, and neither
-- waiting for nor blocking repository scans, target scans or static
-- analyses (both running-execution indexes get a lane column).

ALTER TABLE scan_jobs DROP CONSTRAINT scan_jobs_trigger_check;
ALTER TABLE scan_jobs ADD CONSTRAINT scan_jobs_trigger_check
    CHECK (trigger IN ('manual', 'schedule', 'push', 'pull_request', 'merge', 'onboarding', 'emergency', 'import', 'codegraph', 'rea',
                       'rea_dynamic'));

DROP INDEX IF EXISTS scan_jobs_running_uq;
DROP INDEX IF EXISTS scan_jobs_running_target_uq;
CREATE UNIQUE INDEX scan_jobs_running_uq ON scan_jobs (repository_id, COALESCE(pull_request, 0),
    (CASE WHEN trigger IN ('rea', 'rea_dynamic') THEN trigger ELSE '' END))
    WHERE status = 'running' AND target_id IS NULL AND trigger <> 'import';
CREATE UNIQUE INDEX scan_jobs_running_target_uq ON scan_jobs (target_id,
    (CASE WHEN trigger IN ('rea', 'rea_dynamic') THEN trigger ELSE '' END))
    WHERE status = 'running' AND target_id IS NOT NULL;

-- Organization settings of the sandbox tier (Configurations > Reverse
-- engineering tools). Egress is off unless an administrator allows jobs to
-- opt in; each opt-in is still per job, with a reason, by a user with
-- rea.authorize, and needs the operator's proxy relay (GOVERNED_CODE_REVM_EGRESS_PROXY).
ALTER TABLE rea_settings
    ADD COLUMN dynamic_tools text[] NOT NULL DEFAULT ARRAY['strace', 'frida', 'qiling']::text[]
        CHECK (dynamic_tools <@ ARRAY['strace', 'frida', 'qiling']::text[]),
    ADD COLUMN dynamic_memory_mb integer NOT NULL DEFAULT 2048 CHECK (dynamic_memory_mb BETWEEN 256 AND 8192),
    ADD COLUMN dynamic_vcpus integer NOT NULL DEFAULT 1 CHECK (dynamic_vcpus BETWEEN 1 AND 4),
    ADD COLUMN dynamic_sample_seconds integer NOT NULL DEFAULT 60 CHECK (dynamic_sample_seconds BETWEEN 10 AND 1800),
    ADD COLUMN dynamic_egress_allowed boolean NOT NULL DEFAULT false;

CREATE TABLE rea_dynamic_runs (
    id                 uuid PRIMARY KEY,
    organization_id    uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    target_id          uuid NOT NULL,
    repository_id      uuid NOT NULL,
    application_id     uuid,
    scan_job_id        uuid,
    -- The newest ready static analysis of the same artifact when the run
    -- started: behaviours link to its imports and strings.
    static_analysis_id uuid,
    artifact_name      text NOT NULL DEFAULT '' CHECK (length(artifact_name) <= 255),
    artifact_sha256    text NOT NULL CHECK (artifact_sha256 ~ '^[0-9a-f]{64}$'),
    trust_basis        text NOT NULL CHECK (trust_basis IN ('signature', 'provenance', 'authorization')),
    authorization_id   uuid,
    trust_detail       jsonb NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(trust_detail) = 'object' AND pg_column_size(trust_detail) <= 16384),
    status             text NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'running', 'ready', 'partial', 'failed')),
    tools              text[] NOT NULL CHECK (tools <@ ARRAY['strace', 'frida', 'qiling']::text[]),
    memory_mb          integer NOT NULL CHECK (memory_mb BETWEEN 256 AND 8192),
    vcpus              integer NOT NULL CHECK (vcpus BETWEEN 1 AND 4),
    sample_seconds     integer NOT NULL CHECK (sample_seconds BETWEEN 10 AND 1800),
    -- Per-job egress opt-in (default off): who, why.
    egress             boolean NOT NULL DEFAULT false,
    egress_reason      text NOT NULL DEFAULT '' CHECK (length(egress_reason) <= 1000),
    egress_by          uuid,
    -- What the launcher reported about the VM (accelerator, QEMU, guest
    -- image version and checksums, exit, duration, network) and what the
    -- guest reported about the sample and each tool's run.
    vm                 jsonb NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(vm) = 'object' AND pg_column_size(vm) <= 16384),
    sample             jsonb NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(sample) = 'object' AND pg_column_size(sample) <= 4096),
    runs               jsonb NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(runs) = 'array' AND pg_column_size(runs) <= 16384),
    stats              jsonb NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(stats) = 'object' AND pg_column_size(stats) <= 16384),
    -- The end of the sample's output (secrets redacted).
    output             text NOT NULL DEFAULT '' CHECK (length(output) <= 10000),
    error_code         text NOT NULL DEFAULT '' CHECK (error_code = '' OR error_code ~ '^GC-[A-Z]+-[0-9]{4}$'),
    error              text NOT NULL DEFAULT '' CHECK (length(error) <= 2000),
    requested_by       uuid,
    created_at         timestamptz NOT NULL DEFAULT now(),
    started_at         timestamptz,
    finished_at        timestamptz,
    UNIQUE (organization_id, id),
    CHECK (trust_basis <> 'authorization' OR authorization_id IS NOT NULL),
    CHECK (NOT egress OR (length(egress_reason) >= 10 AND egress_by IS NOT NULL)),
    FOREIGN KEY (organization_id, target_id) REFERENCES scan_targets(organization_id, id) ON DELETE CASCADE,
    FOREIGN KEY (organization_id, repository_id) REFERENCES repositories(organization_id, id) ON DELETE CASCADE,
    FOREIGN KEY (organization_id, application_id) REFERENCES applications(organization_id, id) ON DELETE SET NULL (application_id),
    FOREIGN KEY (organization_id, scan_job_id) REFERENCES scan_jobs(organization_id, id) ON DELETE SET NULL (scan_job_id),
    FOREIGN KEY (organization_id, static_analysis_id) REFERENCES rea_analyses(organization_id, id) ON DELETE SET NULL (static_analysis_id),
    FOREIGN KEY (organization_id, authorization_id) REFERENCES rea_authorizations(organization_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (organization_id, requested_by) REFERENCES users(organization_id, id) ON DELETE SET NULL (requested_by),
    FOREIGN KEY (organization_id, egress_by) REFERENCES users(organization_id, id) ON DELETE SET NULL (egress_by)
);
CREATE INDEX rea_dynamic_runs_target_idx ON rea_dynamic_runs (organization_id, target_id, created_at DESC);
CREATE UNIQUE INDEX rea_dynamic_runs_job_uq ON rea_dynamic_runs (scan_job_id) WHERE scan_job_id IS NOT NULL;

-- The trace timeline: one row per observed call (bounded per run by the
-- guest and the API). Untrusted data: strings are redacted and bounded.
CREATE TABLE rea_dynamic_events (
    organization_id uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    run_id          uuid NOT NULL,
    seq             integer NOT NULL CHECK (seq > 0),
    t_ms            bigint NOT NULL CHECK (t_ms >= 0),
    tool            text NOT NULL CHECK (tool IN ('strace', 'frida', 'qiling')),
    pid             integer NOT NULL DEFAULT 0,
    name            text NOT NULL CHECK (name ~ '^[a-z0-9_]{1,40}$'),
    path            text NOT NULL DEFAULT '' CHECK (length(path) <= 1024),
    path2           text NOT NULL DEFAULT '' CHECK (length(path2) <= 1024),
    flags           text NOT NULL DEFAULT '' CHECK (length(flags) <= 200),
    family          text NOT NULL DEFAULT '' CHECK (length(family) <= 32),
    addr            text NOT NULL DEFAULT '' CHECK (length(addr) <= 100),
    ret             text NOT NULL DEFAULT '' CHECK (length(ret) <= 32),
    errno           text NOT NULL DEFAULT '' CHECK (length(errno) <= 32),
    args            text NOT NULL DEFAULT '' CHECK (length(args) <= 400),
    category        text NOT NULL DEFAULT '' CHECK (category IN ('', 'network', 'file_write', 'persistence', 'privilege', 'anti_debug',
                                                                  'sandbox_tamper', 'process')),
    PRIMARY KEY (run_id, seq),
    FOREIGN KEY (organization_id, run_id) REFERENCES rea_dynamic_runs(organization_id, id) ON DELETE CASCADE
);
CREATE INDEX rea_dynamic_events_category_idx ON rea_dynamic_events (run_id, category) WHERE category <> '';

-- Behaviours: proposals for a person to create as findings (status
-- needs_review) or dismiss; a behaviour never becomes a finding by
-- itself. Evidence: observed (runtime, the trace events) and, where the
-- static analysis of the artifact has the matching import or string,
-- verified (binary offset).
CREATE TABLE rea_dynamic_behaviours (
    id                 uuid PRIMARY KEY,
    organization_id    uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    run_id             uuid NOT NULL,
    category           text NOT NULL CHECK (category IN ('network', 'file_write', 'persistence', 'privilege', 'anti_debug',
                                                         'sandbox_tamper', 'process')),
    rule_id            text NOT NULL CHECK (length(rule_id) BETWEEN 1 AND 200),
    title              text NOT NULL CHECK (length(title) BETWEEN 1 AND 300),
    description        text NOT NULL DEFAULT '' CHECK (length(description) <= 8000),
    severity           text NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info')),
    cwe                text[] NOT NULL DEFAULT '{}',
    event_seqs         integer[] NOT NULL DEFAULT '{}' CHECK (cardinality(event_seqs) <= 50),
    evidence           jsonb NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(evidence) = 'array' AND pg_column_size(evidence) <= 16384),
    static_analysis_id uuid,
    status             text NOT NULL DEFAULT 'proposed' CHECK (status IN ('proposed', 'dismissed', 'created')),
    finding_id         uuid,
    decided_by         uuid,
    decided_at         timestamptz,
    decision_reason    text NOT NULL DEFAULT '' CHECK (length(decision_reason) <= 1000),
    created_at         timestamptz NOT NULL DEFAULT now(),
    UNIQUE (organization_id, id),
    UNIQUE (run_id, rule_id),
    CHECK (status = 'proposed' OR decided_at IS NOT NULL),
    FOREIGN KEY (organization_id, run_id) REFERENCES rea_dynamic_runs(organization_id, id) ON DELETE CASCADE,
    FOREIGN KEY (organization_id, static_analysis_id) REFERENCES rea_analyses(organization_id, id) ON DELETE SET NULL (static_analysis_id),
    FOREIGN KEY (organization_id, decided_by) REFERENCES users(organization_id, id) ON DELETE SET NULL (decided_by)
);
CREATE INDEX rea_dynamic_behaviours_run_idx ON rea_dynamic_behaviours (run_id, status);

SELECT governedcode_apply_app_grants();

-- +goose Down
DROP TABLE IF EXISTS rea_dynamic_behaviours;
DROP TABLE IF EXISTS rea_dynamic_events;
DROP TABLE IF EXISTS rea_dynamic_runs;
ALTER TABLE rea_settings DROP COLUMN IF EXISTS dynamic_tools, DROP COLUMN IF EXISTS dynamic_memory_mb, DROP COLUMN IF EXISTS dynamic_vcpus,
    DROP COLUMN IF EXISTS dynamic_sample_seconds, DROP COLUMN IF EXISTS dynamic_egress_allowed;
DELETE FROM scan_jobs WHERE trigger = 'rea_dynamic';
DROP INDEX IF EXISTS scan_jobs_running_target_uq;
DROP INDEX IF EXISTS scan_jobs_running_uq;
CREATE UNIQUE INDEX scan_jobs_running_uq ON scan_jobs (repository_id, COALESCE(pull_request, 0), (trigger = 'rea'))
    WHERE status = 'running' AND target_id IS NULL AND trigger <> 'import';
CREATE UNIQUE INDEX scan_jobs_running_target_uq ON scan_jobs (target_id, (trigger = 'rea'))
    WHERE status = 'running' AND target_id IS NOT NULL;
ALTER TABLE scan_jobs DROP CONSTRAINT scan_jobs_trigger_check;
ALTER TABLE scan_jobs ADD CONSTRAINT scan_jobs_trigger_check
    CHECK (trigger IN ('manual', 'schedule', 'push', 'pull_request', 'merge', 'onboarding', 'emergency', 'import', 'codegraph', 'rea'));
