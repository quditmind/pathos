-- +goose Up
-- Governed Code 4.0: ciphertexts are bound to a new associated-data label
-- ("governedcode:..." instead of PATHOS 3.x "pathos:..."). aad_version
-- records which label a row was sealed with: 1 = PATHOS 3.x, 2 = Governed
-- Code. Existing rows get 1; new rows default to 2. Reads try the label of
-- the row first and fall back to the other one, so a row written by a 3.x
-- process during the upgrade is still readable. The re-encryption job in the
-- jobs service (internal/upgrade) moves version-1 rows to version 2 and
-- records each run in installation_audit_logs (upgrade.reencrypt).
--
-- NOTE when regenerating the rename branch (rename-tools/REGENERATE.md): this
-- migration must take the next free number after the migrations of main.
ALTER TABLE secrets ADD COLUMN IF NOT EXISTS aad_version smallint NOT NULL DEFAULT 1 CHECK (aad_version IN (1, 2));
ALTER TABLE secrets ALTER COLUMN aad_version SET DEFAULT 2;
CREATE INDEX IF NOT EXISTS secrets_aad_legacy_idx ON secrets (id) WHERE aad_version = 1;
ALTER TABLE ai_evidence_payloads ADD COLUMN IF NOT EXISTS aad_version smallint NOT NULL DEFAULT 1 CHECK (aad_version IN (1, 2));
ALTER TABLE ai_evidence_payloads ALTER COLUMN aad_version SET DEFAULT 2;
CREATE INDEX IF NOT EXISTS ai_evidence_payloads_aad_legacy_idx ON ai_evidence_payloads (record_id) WHERE aad_version = 1;


-- The rollup fold (jobs service, governedcode_app) needs TEMPORARY on the
-- database. Renaming the role in the upgrade step keeps its grants, but
-- installations that applied 00072 before it granted TEMPORARY never got it;
-- grant it here (idempotent) so every upgraded installation has it.
-- +goose StatementBegin
DO $grant$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'governedcode_app') THEN
        EXECUTE format('GRANT TEMPORARY ON DATABASE %I TO governedcode_app', current_database());
    END IF;
END
$grant$;
-- +goose StatementEnd

-- +goose Down
DROP INDEX IF EXISTS ai_evidence_payloads_aad_legacy_idx;
DROP INDEX IF EXISTS secrets_aad_legacy_idx;
ALTER TABLE ai_evidence_payloads DROP COLUMN IF EXISTS aad_version;
ALTER TABLE secrets DROP COLUMN IF EXISTS aad_version;
