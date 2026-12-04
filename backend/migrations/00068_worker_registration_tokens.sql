-- +goose Up
-- 3.0.3: worker registration tokens per organization.
--
-- Before 3.0.3 the installation bootstrap token (GOVERNED_CODE_WORKER_BOOTSTRAP_TOKEN)
-- registered a worker for any active organization named in the
-- registration. A registration token belongs to exactly one organization:
-- a worker registered with it serves that organization only (the per-worker
-- credential it receives is bound to the organization, and every worker API
-- request runs in that organization's scope). The installation bootstrap
-- token keeps working, for the default organization only (GOVERNED_CODE_ORG_SLUG),
-- so single-organization installs need no change.
--
-- Only the SHA-256 of a token is stored; the token is shown once.
CREATE TABLE worker_registration_tokens (
    id              uuid PRIMARY KEY,
    organization_id uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name            text NOT NULL CHECK (length(name) BETWEEN 1 AND 100),
    token_sha256    text NOT NULL UNIQUE CHECK (token_sha256 ~ '^[0-9a-f]{64}$'),
    created_by      uuid,
    created_at      timestamptz NOT NULL DEFAULT now(),
    expires_at      timestamptz,
    last_used_at    timestamptz,
    revoked_at      timestamptz,
    UNIQUE (organization_id, id),
    UNIQUE (organization_id, name),
    CHECK (expires_at IS NULL OR expires_at > created_at),
    FOREIGN KEY (organization_id, created_by) REFERENCES users(organization_id, id) ON DELETE SET NULL (created_by)
);

-- The registration token a worker last registered with (NULL: the
-- installation bootstrap token, or registered before 3.0.3).
ALTER TABLE workers ADD COLUMN registration_token_id uuid;
ALTER TABLE workers ADD CONSTRAINT workers_registration_token_fk FOREIGN KEY (organization_id, registration_token_id)
    REFERENCES worker_registration_tokens(organization_id, id) ON DELETE SET NULL (registration_token_id);
CREATE INDEX workers_registration_token_idx ON workers (registration_token_id) WHERE registration_token_id IS NOT NULL;

SELECT governedcode_apply_app_grants();

-- +goose Down
DROP INDEX IF EXISTS workers_registration_token_idx;
ALTER TABLE workers DROP CONSTRAINT IF EXISTS workers_registration_token_fk;
ALTER TABLE workers DROP COLUMN IF EXISTS registration_token_id;
DROP TABLE IF EXISTS worker_registration_tokens;
