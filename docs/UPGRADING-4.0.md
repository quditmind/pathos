# Upgrading from PATHOS 3.x to Governed Code 4.0

PATHOS is now **Governed Code**. Version 4.0.0 is the rename. It has no other
functional change. An existing PATHOS 3.x installation is upgraded **in place**:
the same database, the same volumes, the same Keycloak realm and users. You do
not copy volumes and you do not re-import anything.

The upgrade is automatic after you move `.env` to the new names, which
`deploy/scripts/upgrade.sh` does for you. This page explains what happens,
what keeps its old name, and how to roll back.

Upgrade from **3.1.0** (the last 3.x release). 3.0.x (3.0.2 or later) can
upgrade directly too: the same migrate run first applies the 3.1 migrations
(worker registration tokens, finding rollups, sandbox tier), then the 4.0 step.
3.0.3 was tagged but never published (its changes shipped in 3.1.0); an
installation built from the `v3.0.3` tag upgrades like 3.0.2.
On an older 3.x release, upgrade to 3.0.2 or later first and check that it
runs.

## 1. Back up first

Take the backup **with PATHOS 3.x, before you check out 4.0**. It is the backup
a rollback needs.

```bash
cd /path/to/pathos               # your 3.x checkout, stack running
deploy/scripts/backup.sh         # writes backups/pathos-<time>/
```

Copy these off the host, together:

- the backup directory (`pathos.dump`, `keycloak.dump`, `sources.tgz`, `manifest.json`);
- `.env` (it holds `PATHOS_MASTER_KEY`: without it, the encrypted data in the
  backup cannot be read).

Before you go on, check that the directory holds these files and that
`manifest.json` lists them with their checksums.

## 2. Upgrade

```bash
git fetch --tags
git checkout v4.0.0
deploy/scripts/upgrade.sh          # builds the images
# or, with the signed release images:
#   set GOVERNED_CODE_VERSION=4.0.0 in .env after step a. below, then
deploy/scripts/upgrade.sh --pull
```

`upgrade.sh` does the following:

a. **Moves `.env` to the new names.** It keeps a copy of the old file
   (`.env.pre-4.0-<time>`, mode 600). Each `PATHOS_<NAME>` becomes
   `GOVERNED_CODE_<NAME>` with the same value. Passwords, keys and bucket
   names do not change. It then adds the names this installation keeps:

   | Setting | Value | Why |
   |---|---|---|
   | `COMPOSE_PROJECT_NAME` | your 3.x project (`pathos`) | the 3.x containers are replaced, not run alongside |
   | `GOVERNED_CODE_VOLUME_PREFIX` | the same | the existing volumes `pathos_pg_data`, `pathos_sources`, ... are used |
   | `GOVERNED_CODE_KEYCLOAK_REALM` | `pathos` | the existing realm, see [Keycloak](#keycloak) |
   | `GOVERNED_CODE_OIDC_CLIENT_ID` | `pathos-web` | the existing client |
   | `GOVERNED_CODE_KEYCLOAK_PROVISIONER_CLIENT_ID` | `pathos-provisioner` | the existing service account |
   | `GOVERNED_CODE_OIDC_ORGANIZATION_PREFIX` | `/pathos/` | existing organization groups (multi-tenancy) |

   This step does nothing if `.env` has no `PATHOS_*` setting left, so you can run
   it again.
b. **Takes a backup** (`backups/governedcode-<time>/`). Before the first 4.0
   start, its database dump is still `pathos.dump`, and a 3.x `restore.sh` can
   read it.
c. **Builds or pulls the 4.0 images** and recreates the services.
d. **The one-shot `migrate` service runs the database step**, before `api`,
   `jobs` and `scheduler` start. It connects as the PostgreSQL superuser
   (`POSTGRES_SUPERUSER_PASSWORD`, already in `.env`) and renames:
   - roles `pathos_owner` and `pathos_app` to `governedcode_owner` and `governedcode_app`;
   - database `pathos` to `governedcode`;
   - the audit functions, triggers and row-level-security policies whose names
     start with `pathos_`. Function bodies are rewritten to the new names: the
     audit settings `pathos.actor`, `pathos.source` and `pathos.reason` become
     `governedcode.*`.

   Renaming keeps every object's identity, so grants, ownership, default
   privileges and the row-level-security policies stay as they were. The
   passwords stay the same. Then the 4.0 migrations are applied (`00076` adds
   the re-encryption bookkeeping).

   The step is idempotent and resumable. Each action is its own transaction,
   and a restart continues where a failed run stopped. To see what it would
   do without changing anything:

   ```bash
   docker compose run --rm migrate --dry-run
   ```

   On failure, migrate exits with
   [`GC-PLAT-1404`](troubleshooting/plat.md#gc-plat-1404) (or `GC-PLAT-1405`
   when no superuser connection is configured). Nothing else starts until it
   succeeds.
e. **Waits for the health checks** and prints the version change.

After the upgrade, sign in as before. Existing sessions end because the
session cookie changed name, so everyone signs in once more.

### Without the bundled Compose file

If you run on Kubernetes or another orchestrator, or with an external
PostgreSQL:

1. Rename the `PATHOS_*` variables yourself. The [compatibility
   aliases](#what-still-accepts-the-old-names) cover any you miss, until 5.0.
2. Keep your realm and clients with the four settings in the table above.
3. Give the migrate job `GOVERNED_CODE_UPGRADE_DATABASE_URL`: a connection as a
   superuser, or as a role with `CREATEROLE` that owns the database. Also give
   it `GOVERNED_CODE_DB_APP_PASSWORD`. Or rename by hand, see [Manual database
   rename](#manual-database-rename).

## What happens after the upgrade

**Encrypted data is re-encrypted in the background.** 3.x sealed secrets
(SCM tokens, webhook keys, AI provider keys) and AI evidence with the
associated data `pathos:...`. 4.0 reads both forms right away, so nothing is
unavailable during the upgrade. A background job (in `jobs`, first run 30
seconds after start, then hourly until nothing is left) re-encrypts each row
to the `governedcode:...` form. It is:

- **resumable**: it works in batches and records progress per row, so it
  continues after a restart;
- **single**: one instance at a time, through a database advisory lock;
- **audited**: each run writes an `upgrade.reencrypt` entry with counts to the
  installation audit log ([`GC-PLAT-1403`](troubleshooting/plat.md#gc-plat-1403)
  if a row cannot be decrypted).

```bash
docker compose exec api governedcodectl upgrade status              # rows left
docker compose exec api governedcodectl upgrade reencrypt --dry-run  # what a run would do
docker compose exec api governedcodectl upgrade reencrypt            # run it now
```

Encrypted source snapshots (the source store) are write-once and are
replaced by the next scan. They are read in either form and are not
rewritten.

**API tokens keep working.** Tokens created by 3.x start with `pathos_pat_`.
They are accepted until they expire. When one is used, the log names it once
([`GC-PLAT-1402`](troubleshooting/plat.md#gc-plat-1402)). The API tokens page
marks such tokens "old prefix" and has a **Rotate** action
(`POST /api/v1/me/tokens/{id}/rotate`). Rotate makes a `governedcode_pat_`
token with the same name, permissions and expiry, and revokes the old one.

**Findings and triage are kept.** Built-in rule IDs changed from `pathos...`
to `governedcode...`. Finding fingerprints are computed from the 3.x form of the
name, so every finding keeps its identity and its triage state.

## What keeps its old name

These names are stored in your data or used by external systems. Renaming
them would break something, so they stay:

| Name | Where |
|---|---|
| Scanner keys `pathos-reach`, `pathos-depcheck`, `pathos-endpoints`, `pathos-rea`, `pathos-graph` | scan profiles, scan history, reachability reports |
| Import format `pathos` and threat-model exchange format `pathos` | API values, stored imports |
| Keycloak realm `pathos`, clients `pathos-web` and `pathos-provisioner`, groups `/pathos/<org>` | upgraded installations only (new installations use `governedcode`) |
| Docker volumes `pathos_*`, Compose project `pathos` | upgraded installations only |

## What still accepts the old names

These are deprecated and will be removed in 5.0:

- **`PATHOS_*` environment variables.** When the matching `GOVERNED_CODE_*`
  is unset, the old one is used. The new name wins when both are set. Every
  service logs one warning that lists the old names it used
  ([`GC-PLAT-1401`](troubleshooting/plat.md#gc-plat-1401)). The CLI
  (`governedcode-cli`) also accepts `PATHOS_URL` and `PATHOS_TOKEN`.
- **`pathos_pat_` API tokens**, until they expire (see above).
- **Outbound webhooks** send every header twice: `X-GovernedCode-Event`,
  `-Delivery`, `-Timestamp` and `-Signature`, and the same values as
  `X-PATHOS-*`. The signature is computed as before. Move your receivers to
  `X-GovernedCode-Signature`.
- **Fix branches** `pathos/fix/...` opened by 3.x can still be updated. New fix
  branches are `governedcode/fix/...`.
- **Custom rule IDs** may not start with `pathos.` or `governedcode.` (both
  are reserved for built-in rules).
- **Worker hosts** outside the Compose file: their `PATHOS_*` settings
  (`PATHOS_API_URL`, `PATHOS_WORKER_BOOTSTRAP_TOKEN`, `PATHOS_KVM_GID`,
  `PATHOS_REVM_*`, `PATHOS_TOOL_NETWORK_ISOLATION`, ...) are read under their
  new names too. Worker registration tokens (`pwreg_...`, set as the
  bootstrap token) do not change.
  Upgrade the worker images together with the server.
- **Error codes**: `PTH-...` codes are now `GC-...`. The troubleshooting
  lookup accepts both forms.

## What changes for integrations

- **CLI**: the binary is `governedcode-cli`. Use `GOVERNED_CODE_URL` and
  `GOVERNED_CODE_TOKEN`; the old variable names still work.
- **IDE plugins** (VS Code, JetBrains): they have new plugin IDs. Install the
  Governed Code plugin, enter the URL and token again (the setting keys
  changed with the plugin ID), and remove the PATHOS plugin.
- **Exported documents** (SBOM, VEX, AI-BOM) name their custom properties
  `governedcode:*`, which were `pathos:*`. Documents exported before the
  upgrade keep the old names.
- **Rule IDs in exports and tickets** use the new spelling:
  `GOVERNEDCODE-K8S-001`, and `governedcode.*` for Opengrep rules.
  Fingerprints do not change, so ticket and suppression matching by
  fingerprint keeps working.
- **Webhook receivers**: see the headers above.

## Keycloak

**The upgrade keeps your realm.** It does not rename it.

Renaming a realm through the admin API is possible, but it is the riskier
option:

- every issued token and session names the realm (the issuer) and stops
  working at once;
- external identity providers (SAML or OIDC brokering to Entra ID, Okta, ...)
  have redirect URIs registered at the partner with the realm in the path.
  Each partner would have to update them, at the same moment;
- anything else that uses the realm (other OIDC clients, `kcadm` scripts,
  monitoring) breaks without notice.

Keeping the realm changes nothing for users, MFA enrolments, identity
providers or partners. 4.0 changes only the realm's login theme (to
`governedcode`) and its display name (`PATHOS` to `Governed Code`, only if you
had not changed it). The `keycloak-setup` service does this.

To move to the `governedcode` realm later, for example during a planned
identity-provider change: export the realm, then rename it and the two
clients in the export. Import it, update the partner redirect URIs, and
remove the four Keycloak settings from `.env`.

## Images

The images are now `ghcr.io/quditmind/governedcode`, `governedcode-proxy`,
`governedcode-worker-core` and `governedcode-worker-<family>`.

For the **4.0.x releases only**, the same images (same digests, signed) are
also tagged under the old names `ghcr.io/quditmind/pathos*:4.0.x`. Anything
that pulls by the old name keeps working through the transition. From 4.1 on,
the old names get no new tags, so switch your `GOVERNED_CODE_IMAGE_PREFIX`,
mirrors and admission policies to the new names. Verify signatures with the
new workflow identity, as in `docs/INSTALLATION.md`. The certificate identity
names the same repository and workflow.

## Rollback

You can roll back to 3.x by restoring the backup from step 1. **Changes made
after the upgrade are lost.**

```bash
# in the 4.0 checkout
deploy/scripts/rollback-to-3.sh backups/pathos-<time> --yes
git checkout v3.1.0       # the 3.x release you ran before
deploy/scripts/restore.sh backups/pathos-<time> --yes
```

`rollback-to-3.sh`:

1. stops the stack and starts only PostgreSQL;
2. renames the roles and the database back to their 3.x names, which the 3.x
   `restore.sh` expects;
3. stops PostgreSQL and puts back the saved `.env.pre-4.0-<time>`. The 4.0
   `.env` is kept as `.env.4.0-<time>`.

The 3.x `restore.sh` then replaces both databases and the source store with
the backup, and starts 3.x on the same volumes.

The 4.0 `restore.sh` refuses a 3.x backup (`pathos.dump`) and points to this
procedure.

If the upgrade stopped in the migrate step and you want 3.x back without
restoring, the same commands work. Skip the `restore.sh` step only if migrate
never finished. In doubt, restore.

## Manual database rename

When the migrate step cannot use a superuser connection, run this as a
superuser while Governed Code is stopped:

```sql
ALTER ROLE pathos_owner RENAME TO governedcode_owner;
ALTER ROLE pathos_app   RENAME TO governedcode_app;
-- MD5 passwords are cleared by a rename (SCRAM passwords are kept):
-- ALTER ROLE governedcode_owner PASSWORD '...'; ALTER ROLE governedcode_app PASSWORD '...';
SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = 'pathos' AND pid <> pg_backend_pid();
ALTER DATABASE pathos RENAME TO governedcode;
```

Then start migrate with `GOVERNED_CODE_UPGRADE_DATABASE_URL` pointing at the
`governedcode` database as a superuser. It renames the remaining functions,
triggers and policies. Or run `docker compose run --rm migrate --dry-run` and
apply the printed SQL yourself.
