# Operations runbook

Day-2 operations for a Governed Code installation deployed with Docker Compose. Every command runs from the repository root.

## Production deployment

1. Run `./deploy/scripts/install.sh`. It generates `.env` (mode 600) with fresh secrets.
2. Edit `.env`:
   - `GOVERNED_CODE_PUBLIC_URL` and `GOVERNED_CODE_DOMAIN`, plus `CADDY_TLS=<email>` for a Let's Encrypt certificate.
   - `COMPOSE_PROFILES=` (empty: no Mailpit).
   - The real SMTP relay: `GOVERNED_CODE_SMTP_*`, with STARTTLS and auth.
   - `GOVERNED_CODE_COMPOSE_PROD=1`.
   - `KEYCLOAK_ADMIN_ALLOW=<admin network CIDRs>`. This is required in production mode.
   - Optionally `GOVERNED_CODE_REQUIRE_MFA=true`.
3. Start the stack:

   ```bash
   docker compose -f docker-compose.yml -f docker-compose.prod.yml up -d --wait
   ```

   The production override adds:
   - memory and CPU limits per service;
   - bounded JSON logs (5 × 20 MB per container);
   - PostgreSQL tuning for 8–16 GB hosts (`shared_buffers=1GB`, slow-query log ≥ 1 s);
   - a hot-standby scheduler replica.

   It also enforces production mode.
4. Back up `GOVERNED_CODE_MASTER_KEY` outside the host (vault or password manager). Without it, stored credentials cannot be decrypted.
5. Run `make smoke` to verify the deployment end to end.

The deploy scripts (`backup.sh`, `upgrade.sh`, `restore.sh`) pick up the production override automatically when `GOVERNED_CODE_COMPOSE_PROD=1`.

## Installing a release (signed images)

Each tagged release publishes these images to the GitHub Container Registry, built and tested by the release workflow:
- `ghcr.io/quditmind/governedcode`
- `ghcr.io/quditmind/governedcode-proxy`
- `ghcr.io/quditmind/governedcode-worker-core`
- `ghcr.io/quditmind/governedcode-worker-sast` (opt-in [family worker image](#family-worker-images), built on the signed `governedcode-worker-core` of the same release)
- `ghcr.io/quditmind/governedcode-worker-dast` (opt-in family worker image for web application and API targets, without sqlmap and Nikto)
- `ghcr.io/quditmind/governedcode-worker-mobile`, `governedcode-worker-binary`, `governedcode-worker-ai` and `governedcode-worker-fuzz` (opt-in family worker images, built the same way)
- `ghcr.io/quditmind/governedcode-worker-graph` (opt-in CodeGraph discovery family image, built the same way) and `ghcr.io/quditmind/governedcode-worker-rea` (opt-in [reverse-engineering worker](#reverse-engineering-worker), a standalone image; signed and pushed like the others) and `ghcr.io/quditmind/governedcode-worker-rea-vm` (opt-in [dynamic-analysis worker](#dynamic-analysis-worker-sandbox-tier), a standalone image with the KVM guest image; needs `/dev/kvm` on the host)

Use them instead of building locally:

```bash
git clone --branch v3.1.0 https://github.com/quditmind/pathos.git governedcode && cd governedcode
./deploy/scripts/install.sh                 # new installs only
# in .env:  GOVERNED_CODE_IMAGE_PREFIX=ghcr.io/quditmind/   GOVERNED_CODE_VERSION=3.1.0
deploy/scripts/upgrade.sh --pull
```

Upgrading to a later release works the same way: check out the new tag, set `GOVERNED_CODE_VERSION`, and run `upgrade.sh --pull`.

**Verify before you deploy.** Every image is signed with cosign (keyless) by the release workflow at its tag:

```bash
cosign verify ghcr.io/quditmind/governedcode:3.1.0 \
  --certificate-identity "https://github.com/quditmind/pathos/.github/workflows/release.yml@refs/tags/v3.1.0" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

The images also carry an SBOM and SLSA provenance attestations. Inspect them with `docker buildx imagetools inspect <image> --format '{{json .SBOM}}'` (or `.Provenance`). The images are built for `linux/amd64`.

## Build metadata

Every Governed Code binary (the API image's `governedcode` and `governedcodectl`, the worker in `governedcode-worker-core` and the family images built on it, and the `governedcode` CLI) carries three values set at build time in `governedcode/internal/platform/buildinfo`:

| Value | Build argument | Release workflow | Local build (`make build`, `make up`) | Default |
|---|---|---|---|---|
| `Version` | `VERSION` | the tag without `v` | `GOVERNED_CODE_VERSION` from `.env` | `dev` |
| `Commit` | `COMMIT` | `github.sha` | `git rev-parse HEAD` (`GOVERNED_CODE_COMMIT`) | `unknown` |
| `BuildDate` | `BUILD_DATE` | the commit date, UTC (reproducible) | the commit date, UTC (`GOVERNED_CODE_BUILD_DATE`) | `unknown` |

`backend/Dockerfile` and `workers/core/Dockerfile` pass them as `-ldflags "-X governedcode/internal/platform/buildinfo.Version=… -X ….Commit=… -X ….BuildDate=…"`; `docker-compose.yml` forwards `GOVERNED_CODE_VERSION`, `GOVERNED_CODE_COMMIT` and `GOVERNED_CODE_BUILD_DATE` as build arguments, and the Makefile exports the last two from git. A plain `docker compose build` without them builds `unknown`. (Up to 2.2 the API version was set with `-X governedcode/internal/server.Version`, and the CLI and worker with `-X main.version`; custom build scripts must switch to the `buildinfo` variables.)

Where to read them:

- `GET /healthz` → `{"status":"ok","version":"…"}` (unchanged).
- `GET /api/v1/meta` → product, vendor and version without authentication; with a session or token also `commit`, `build_date`, `api_version`, feature flags and the versions of the registered workers and their families (docs/api-reference/diagnostics.md).
- `governedcode --version` / `governedcode version` (CLI) and `docker compose exec api governedcodectl version` → `Quditmind Governed Code v3.1.0 (build 0123456789ab, 2026-11-20T10:00:00Z)`.
- The API and worker log every line with `version`; the startup line also has `commit`.
- Exports carry the stamp `Quditmind Governed Code v{version} · build {commit} · generated {UTC timestamp}`: CycloneDX SBOM and VEX (`metadata.tools` and the `governedcode:generated-by` property), SPDX (`creationInfo.creators` and `creationInfo.comment`), OpenVEX (`tooling`), AI analyst Markdown reports (last line), notification e-mails (footer), the JSON of saved reports (`generated_by`), and CSV exports as the `X-GovernedCode-Generated-By` response header (the file itself still starts with its header row, so spreadsheets and scripts read it unchanged).

## Air-gapped operation

See [AIRGAP.md](AIRGAP.md): images and vulnerability data as offline bundles (`scripts/offline-bundle.sh`), `GOVERNED_CODE_OFFLINE=true`, and what changes without internet access.

## Backup

```bash
deploy/scripts/backup.sh --keep 14            # e.g. nightly from cron
```

A backup is an online snapshot (no downtime) written to `backups/governedcode-<UTC>/`:

| File | Contents |
|---|---|
| `governedcode.dump`, `keycloak.dump` | `pg_dump` custom format, each a consistent snapshot |
| `caddy_data.tgz` | TLS certificates and the local CA |
| `objectstore.tgz` | Scan artifacts (and source snapshots when S3 is configured), when the `objectstore` profile runs |
| `sources.tgz` | Uploaded archives and source snapshots from the `sources` volume (encrypted with the master key) |
| `manifest.json` | Governed Code version, schema version, SHA-256 of every file |

`--with-env` also copies `.env`, which holds every secret including the master key. Store such backups encrypted. Without `--with-env`, restoring needs the original `.env`, or at least the same `GOVERNED_CODE_MASTER_KEY` and database role passwords.

Cron example (02:30 daily, keep two weeks):

```cron
30 2 * * * cd /opt/governedcode && deploy/scripts/backup.sh --keep 14 >> backups/backup.log 2>&1
```

Copy `backups/` off the host (object storage, backup system). Measured in platform phase P8: a backup of a 2.7 MB installation took 2 s, and the restore took 40 s, including Keycloak start-up.

### Data, volumes and the master key

- Data lives in named volumes: `pg_data`, `redis_data`, `caddy_data`, `sources` (uploaded archives, source snapshots, Human Eye evidence), `scanner_cache`, plus `s3_data` with the `objectstore` profile. `docker compose down` keeps them; **`docker compose down -v` deletes all data**.
- **Back up `GOVERNED_CODE_MASTER_KEY` separately** (vault or password manager). Without it, stored credentials, source snapshots and evidence cannot be decrypted. It is not in the `backup.sh` output unless you pass `--with-env`.

## Restore

```bash
deploy/scripts/restore.sh backups/governedcode-20261115T133141Z --yes
```

The restore script:
1. Verifies every checksum.
2. Refuses a backup newer than the installed release.
3. Stops the application services.
4. Recreates and restores both databases.
5. Restores certificates and object storage.
6. Runs migrations (so a backup from an older release is upgraded).
7. Starts everything and waits for health checks.

Sessions are not restored, so users sign in again.

## Upgrade

**From PATHOS 3.x to Governed Code 4.0:** follow [UPGRADING-4.0.md](UPGRADING-4.0.md). Take a backup with 3.x first; the upgrade is in place, and the guide includes the rollback.

```bash
git fetch && git checkout <new release tag>
deploy/scripts/upgrade.sh            # builds images; --pull for registry images
```

The upgrade script:
1. Validates the configuration.
2. Takes a backup.
3. Builds or pulls the images.
4. Recreates the services. The one-shot `migrate` service applies database migrations before `api`, `jobs` and `scheduler` start.
5. Waits for every health check, then prints the version and schema change.

If the upgrade does not become healthy, it prints the rollback command: check out the previous release, then run `restore.sh <backup> --yes`.

**Upgrading to 3.0.3 (worker isolation).**
- **Scanner caches:** the shared `scanner_cache` volume is replaced by one volume per worker family (`scanner_cache_core`, `scanner_cache_sast`, …). The first scans of each family download the vulnerability databases again (about 3 GB per family that runs Trivy and Grype; plan disk accordingly). Air-gapped installs: run `scripts/offline-bundle.sh import` again after the upgrade (it fills every `scanner_cache_*` volume), and import the CVE Binary Tool database into `scanner_cache_binary`. The old volume is no longer used; remove it yourself once the workers run (`docker volume rm governedcode_scanner_cache`).
- **Seccomp profile:** the workers run with `deploy/security/seccomp-worker.json` (in the repository; it must be present next to `docker-compose.yml`). Without it, tools that declare `network: none` fail with `GC-WORK-1008`.
- **ClamAV:** clamd moves to port 3311 on its loopback interface and the new `clamav-gate` service answers on `clamav:3310`; `GOVERNED_CODE_CLAMAV_ADDRESS` stays `clamav:3310`. `clamav-gate` uses the `governedcode-worker-core` image.
- **Multi-tenancy:** workers of organizations other than the default one need an organization registration token ([MULTI_TENANCY.md](MULTI_TENANCY.md#5-workers)); create it before restarting them.

## Multi-tenancy

One installation can host several isolated organizations ([MULTI_TENANCY.md](MULTI_TENANCY.md)). It is **off** by default; an install with multi-tenancy off behaves exactly as before.

**Upgrade.** Migrations 00040–00042 run with every upgrade. On a single-organization install they add row-level security policies (not enforced), installation tables, and composite same-organization foreign keys; the existing organization (`GOVERNED_CODE_ORG_SLUG`) stays the only one. Validating the new foreign keys reads every referencing table once, so the migration takes longer on large databases. Nothing else changes.

**Enable:**

1. Set `GOVERNED_CODE_INSTALLATION_ADMIN_EMAIL` in `.env` (the person who will manage organizations; at the first sign-in with a verified email they also join the default organization, without roles) and run `deploy/scripts/upgrade.sh` (or `docker compose up -d`).
2. Turn multi-tenancy on and restart the services that read the mode at startup:
   ```bash
   docker compose run --rm --entrypoint governedcodectl migrate multi-tenancy enable
   docker compose restart api jobs scheduler
   ```
   `governedcodectl multi-tenancy status` prints the mode and any table that would not be isolated (there must be none; the API refuses to start in multi-tenant mode otherwise).
3. Existing realms: `keycloak-setup` adds the `groups` claim mapper to the `governedcode-web` client on its next run (`docker compose up -d keycloak-setup`); new realms have it.
4. Sign in as the installation administrator: **Installation → Organizations** creates organizations (optionally inviting each one's first super administrator by email). People join an organization by invitation, or through a Keycloak group `/governedcode/<slug>`.
5. Start one set of workers per organization. For the default organization, the installation token works as before. For every other organization, create a registration token and give it to that organization's workers as their `GOVERNED_CODE_WORKER_BOOTSTRAP_TOKEN`, with `GOVERNED_CODE_WORKER_ORGANIZATION=<slug>`:
   ```bash
   docker compose run --rm --entrypoint governedcodectl migrate worker-tokens create <slug> workers
   ```
   (or, as an administrator of that organization, `POST /api/v1/worker-registration-tokens`). Run them as a second Compose project with its own `.env` (`docker compose -p governedcode-<slug> up -d worker-core …`), so they also get their own scanner cache volumes. The installation token cannot register workers of another organization (3.0.3). Workers are never shared between organizations.

`governedcodectl installation-admin grant|revoke <email>` and `governedcodectl installation-admin list` manage installation administrators; `governedcodectl organizations` lists organizations with their status; `governedcodectl worker-tokens create <slug> <name> [expires-in-days]`, `list <slug>` and `revoke <slug> <id> [--revoke-workers]` manage worker registration tokens.

**Disable:** `governedcodectl multi-tenancy disable` works only while one organization exists (delete the others first). With more than one organization and multi-tenancy off, the API, jobs and scheduler refuse to start.

**Rolling back** below migration 00041 drops the multi-tenancy setting; re-applying the migrations leaves multi-tenancy off, and the services then refuse to start while several organizations exist until `governedcodectl multi-tenancy enable` is run again.

**Performance.** With row-level security enforced, PostgreSQL cannot use an index for conditions on functions that are not leakproof (such as `lower(name)`) before the policy; lookups by name can scan the organization's rows. Not measured at production volumes; watch the slow query log after enabling it.

## Keycloak

Keycloak imports `deploy/keycloak/governedcode-realm.json` only when the realm does not exist yet. Settings added to the realm later reach existing installations through the one-shot `keycloak-setup` service. It runs on every `docker compose up` (and `deploy/scripts/upgrade.sh`), changes only what is missing, and logs each change (`docker compose logs keycloak-setup`). To apply them without a full upgrade: `docker compose up -d keycloak-setup`.

### Keycloak client scopes

The `governedcode-web` and `governedcode-provisioner` clients have **Full scope allowed** turned off, so their tokens carry only the roles mapped to them, not every role of the user:

- `governedcode-web` (sign-in) gets no role mappings. Governed Code keeps roles and permissions in its own database and reads only identity claims from the ID token: `sub`, `email`, `email_verified`, `name`, `preferred_username` and, for multi-tenancy, `groups`. None of them depends on role scope.
- `governedcode-provisioner` (invitations, deactivation, MFA requirements) has the `realm-management` roles `manage-users`, `view-users` and `query-users` mapped explicitly, the same roles its service account holds.

**Existing realms (upgrade from 3.0.2 or earlier):** `keycloak-setup` first adds the three scope mappings to `governedcode-provisioner`, then turns off full scope on both clients. If it cannot add the mappings, it leaves full scope on for the provisioner and logs a warning, so invitations keep working. Check afterwards:

```bash
docker compose logs keycloak-setup     # "... full scope turned off" or "... full scope already off"
```

If you use other roles in your own Keycloak clients, nothing changes for them. If you added protocol mappers to `governedcode-web` that put roles into its tokens, map those roles under *Clients → governedcode-web → Client scopes → governedcode-web-dedicated → Scope*.

To check by hand in the admin console (`https://<host>/auth/admin`, realm `governedcode`): *Clients → governedcode-web / governedcode-provisioner → Client scopes → …-dedicated → Scope*, where **Full scope allowed** is off and, for the provisioner, the three `realm-management` roles are assigned.

### Keycloak cache and start-up options

- **Cache.** A Compose install runs one Keycloak node with local caches (`KEYCLOAK_CACHE=local`, the default). The distributed cache (`ispn`) looks for cluster peers at every start and waits about 10 seconds before it runs alone (longer after an unclean stop, which leaves the old node in the discovery table). To run several Keycloak nodes behind a load balancer, set `KEYCLOAK_CACHE=ispn`. All nodes must share the `keycloak` database, which also serves as the discovery table (JDBC_PING), and must reach each other on ports 7800 and 57800. See the Keycloak guide *Configuring distributed caches*.
- **Deprecated features.** `identity-brokering-api` (v1, reading stored identity provider tokens) and `twitter-broker` (v1) are disabled by default (`KEYCLOAK_FEATURES_DISABLED`). Governed Code uses neither. Brokered SSO through SAML and OpenID Connect providers is not affected. If you rely on either feature, set `KEYCLOAK_FEATURES_DISABLED` to the features you want off (it must not be empty).
- **Session cookie route.** The deprecated `shouldAttachRoute` option of the sticky session encoder is off (`KC_SPI_STICKY_SESSION_ENCODER__INFINISPAN__SHOULD_ATTACH_ROUTE=false`). It only matters with `ispn`; Keycloak recommends leaving it off.

## Scaling

| Component | How | Notes |
|---|---|---|
| Scan throughput | `docker compose up -d --scale worker-core=N` (and `--scale worker-sast=N` for family workers) | 1–4 GB RAM per concurrent scan (`GOVERNED_CODE_WORKER_MEMORY`). Jobs are leased with `SKIP LOCKED`, so any number of workers is safe; scans that use family tools go to family workers |
| Scheduler | `--scale scheduler=2` (production default) | Postgres advisory-lock leader election; standbys take over within 15 s |
| Background jobs | `--scale jobs=N` | Notification, e-mail, webhook, AI review and import queues all use `SKIP LOCKED` claims |
| API | Vertical first: one replica served 80 req/s at p95 < 500 ms with 100k findings (platform phase P8 load test) | Sessions are in Valkey, and rate limits are shared through Valkey. With 1 million findings the database is the limit, not the API: see [PERFORMANCE.md](PERFORMANCE.md) for measurements and sizing |

## Aggregate pages

The dashboard, executive report, posture pages, findings summary and lifecycle overview count findings across the organization. With millions of findings, counting the findings table on every request took 20–50 s ([PERFORMANCE.md](PERFORMANCE.md#aggregate-pages-at-10-million-findings)). Two mechanisms keep these pages fast and keep them from crowding out the rest of the API.

### Finding rollups

Migration 00072 adds pre-counted findings ("rollups"), kept exact by triggers on `findings`:

| Table | Holds |
|---|---|
| `finding_rollup_repo` | Findings per repository, status and severity: count, KEV, secrets, risk ≥ 50 and ≥ 75, risk sum |
| `finding_rollup_sla` | Open findings per repository and UTC month of their SLA due date |
| `finding_rollup_daily` | Per organization, UTC day and severity: first seen, open-count changes (the trends), fixed, time to fix, fixed within SLA |
| `finding_rollup_log` | Changes not folded into the tables above yet |

- **Always current.** Every insert, update of a counted column (status, severity, category, KEV, risk score, first seen, resolved, SLA due date, repository) and delete of a finding appends its old and new state to `finding_rollup_log` in the same transaction. The pages add the log to the tables, so a change is counted as soon as it commits, whether or not it was folded yet. Updates of other columns (last seen, snippets, the risk re-scoring marker) do not touch the rollups.
- **Folding.** The `jobs` service folds the log into the tables every 10 seconds (`governedcode_compact_finding_rollups`). If `jobs` is stopped, the numbers stay right but the log grows and the pages slow down until it runs again.
- **Same numbers as before.** Per-repository rollups are joined to `repositories` with the caller's scope and filters, exactly like the live queries, so scoped users and the business-unit/region/country filters see the same values. The per-day rollup covers every repository of an organization; it is used only for callers with organization-wide `findings.read` and no geo filter, with archived repositories' findings subtracted live, and only when the database session runs in UTC (the default of the Governed Code PostgreSQL image). Integration tests compare every page with the live queries for organization-wide, business-unit and repository-scoped callers, before and after folding and after a rebuild.
- **Tenant isolation.** The rollup tables have `organization_id` and get the standard tenant policy ([MULTI_TENANCY.md](MULTI_TENANCY.md)); the `*_v` views read them with the caller's rights (`security_invoker`).
- **Upgrade.** Migration 00072 fills the rollups from the findings table in its transaction (writes to `findings` wait): 29 s with 10 million findings on the test machine, a few seconds below a million. Migration 00073 builds five indexes concurrently (no write lock; about 2 minutes and 2.3 GB at 10 million findings). Migration 00074 makes autovacuum process `findings` after 2 % of its rows changed instead of 20 %: the aggregate pages use index-only scans, which slow down when many rows changed since the last vacuum.

Commands (as the schema owner, like `migrate`):

```bash
docker compose run --rm --entrypoint governedcodectl migrate rollups verify    # compare with the findings table (reads it once per rollup)
docker compose run --rm --entrypoint governedcodectl migrate rollups rebuild   # recompute from the findings table
docker compose run --rm --entrypoint governedcodectl migrate rollups compact   # fold the log now
```

`verify` read the 10 million test findings in 22 s to 7 minutes (cache state); `rebuild` took 29 s. `rebuild` takes a SHARE lock on `findings` (scans and triage wait until it commits; pages keep showing the previous rollups) and replaces every rollup. Run `verify` after restoring a backup taken with a tool that skips triggers, after manual SQL changes to findings with triggers disabled, or if a page shows numbers that differ from the findings list; `rebuild` if it reports differences. `GOVERNED_CODE_FINDING_ROLLUPS=off` (api) makes the pages read the findings table again, for comparison or as a fallback.

### Admission control

At most `GOVERNED_CODE_AGGREGATE_CONCURRENCY` aggregate requests (default 4) are computed at a time per API container: the dashboard, executive report, posture (aggregate, applications, benchmark, coverage, unmanaged), lifecycle overview, SBOM inventory, saved-report runs and report previews. Lists, details, search, scans and the worker API never wait for these slots.

| Situation | Response |
|---|---|
| No slot free within `GOVERNED_CODE_AGGREGATE_QUEUE_WAIT` (default 10 s) | `503`, `GC-PLAT-1016`, `Retry-After` |
| A database statement of the page runs longer than `GOVERNED_CODE_AGGREGATE_TIMEOUT` (default 30 s; the limit is per statement, a page runs several) | PostgreSQL cancels it (`statement_timeout`); `503`, `GC-PLAT-1017` |

The timeout is set per connection checkout for these requests only and reset for the next user of the connection. `GOVERNED_CODE_AGGREGATE_CONCURRENCY=0` removes the limit and `GOVERNED_CODE_AGGREGATE_TIMEOUT=0` the timeout. Each dashboard request runs up to four queries at once, so the database sees up to four times `GOVERNED_CODE_AGGREGATE_CONCURRENCY` connections from these pages; keep that well below the pool size. Several API replicas each have their own slots.

Watch the API log for `error_code=GC-PLAT-1016` and `GC-PLAT-1017`: occasional ones under a burst are the limiter working; steady ones mean the database is undersized for the load or the rollups are off (see [PERFORMANCE.md](PERFORMANCE.md) for sizing).

## Monitoring

- **Health:**
  - `docker compose ps` shows every service's health check.
  - **Scan schedules** in the UI shows scheduler leadership, heartbeat, worker health and queue depth.
  - **Scanners & workers** lists each worker's last contact.
- **Notifications:** the built-in rules email platform administrators about offline workers and missed schedules. Route them to an on-call list in Administration → Notifications.
- **OpenTelemetry:** set `OTEL_EXPORTER_OTLP_ENDPOINT` (OTLP/HTTP) to export:
  - **Traces:** server spans named by route (e.g. `GET /api/v1/findings/{id}`), with W3C trace context propagation. `trace_id` appears in access logs.
  - **Metrics:** HTTP server duration and size by route and status, Go runtime metrics, and platform gauges from the scheduler leader: `governedcode.scan.jobs{status}`, `governedcode.workers.online`, `governedcode.notifications.pending`, `governedcode.notification_events.backlog`, `governedcode.findings.open{severity}` and `governedcode.scheduler.leader`.

  The standard `OTEL_*` variables (headers, sampler) apply. For evaluation, `COMPOSE_PROFILES=observability` starts Grafana LGTM on http://127.0.0.1:3001 with `OTEL_EXPORTER_OTLP_ENDPOINT=http://otel-lgtm:4318`.
- **Logs:** JSON on stdout, with secrets redacted and a request ID (`X-Request-Id`) on every API response. Every log line of a failed request carries `request_id` and `error_code` (`GC-<AREA>-<NNNN>`, the same code the API returns in `error.error_code`); background failures (scan failures, feed downloads, deliveries, worker uploads, runtime sync) log their `error_code` too. Look a code up in `docs/troubleshooting/` or with `GET /api/v1/diagnostics/codes`.

Suggested alerts:
- `governedcode.scheduler.leader` summed to 0 for 2 minutes.
- `governedcode.workers.online` at 0 for 5 minutes.
- `governedcode.scan.jobs{status="queued"}` growing for 30 minutes.
- `governedcode.notifications.pending` above 100.
- API 5xx rate above 1 %.

## Two-factor authentication

- **Everyone:** set `GOVERNED_CODE_REQUIRE_MFA=true` and recreate the API (`docker compose up -d api`). Within a minute, and then hourly, every active or invited user without an authenticator is required to enrol one at the next sign-in. That includes your own administrator account, so have your phone's authenticator app ready.
- **Individual users:** open **Users**, choose the user and click **Require MFA**. The drawer shows whether two-factor is enabled, pending or not set up.
- **Recovery codes:** users who set them up sign in with a code when they lose their authenticator (see the [user guide](user-guide/sign-in-and-sso.md#recovery-codes)). The `keycloak-setup` service enables them on every `docker compose up`; if it fails, `docker compose logs keycloak-setup` shows why.
- **Lost authenticator without recovery codes:** an administrator removes the user's OTP credential in the Keycloak admin console (Users → Credentials). Requiring MFA again then starts a fresh enrolment.

## Repository imports

- Imports run in the `jobs` container: `GOVERNED_CODE_IMPORT_CONCURRENCY` workers per container (default 2), each item bounded by `GOVERNED_CODE_IMPORT_TIMEOUT` (default 30m). Scale out by running more `jobs` replicas; items are claimed with `FOR UPDATE SKIP LOCKED` and leases, so a crashed worker's items are picked up again within a few minutes.
- Transient provider errors are retried with exponential backoff (3 attempts). Failed items stay visible in **Import history** and can be retried; `import.failed` and `repository.sync_failed` notifications go to the requester and the asset owners and platform administrators.
- Uploads are limited by `GOVERNED_CODE_UPLOAD_MAX_BYTES` and the archive limits `GOVERNED_CODE_IMPORT_MAX_FILES`, `GOVERNED_CODE_IMPORT_MAX_EXTRACTED_BYTES` and `GOVERNED_CODE_IMPORT_MAX_FILE_BYTES`. Unfinished uploads are deleted after 24 hours; sync history is kept for 180 days.
- Disk: the `sources` volume holds one encrypted snapshot per uploaded version (roughly the compressed size of the code). The `import_work` volume needs free space for the largest archive being processed at once, per worker.
- OAuth tokens are refreshed before they expire (every 10 minutes for tokens expiring within 30 minutes). A connection whose refresh is rejected is marked *expired* and must be reconnected.

## Malware scanning (ClamAV)

1. Add `clamav` to `COMPOSE_PROFILES` and set `GOVERNED_CODE_CLAMAV_ADDRESS=clamav:3310`. The `clamav` service needs about 2 GB of RAM and downloads signatures through the `edge` network (`freshclam`). The profile also starts `clamav-gate` (3.0.3): clamd listens on its container's loopback interface (port 3311) only, and `clamav:3310` is the gate, which forwards stream scans, `PING` and `VERSION` and refuses every other clamd command (such as `SHUTDOWN`, `RELOAD` or `SCAN <path>`; logged as `GC-WORK-1009`). Other clamd clients must use `zINSTREAM`. If `clamav` is recreated, recreate `clamav-gate` too (it shares the clamav container's network namespace): `docker compose up -d --force-recreate clamav clamav-gate`.
2. Optionally set `GOVERNED_CODE_CLAMAV_REQUIRED=true`: uploads then wait (source imports) or are refused (build artifacts) while ClamAV is unavailable, instead of proceeding unscanned.
3. `GOVERNED_CODE_CLAMAV_STREAM_MAX` (default `4000M`) and `GOVERNED_CODE_CLAMAV_MAX_FILE` (default `1000M`) set clamd's stream and file limits; keep the stream limit above `GOVERNED_CODE_UPLOAD_MAX_BYTES`.

Source archives are scanned by the `jobs` service; build artifacts are scanned by the `api` service when they are uploaded. `docker-compose.yml` passes `GOVERNED_CODE_CLAMAV_ADDRESS` and `GOVERNED_CODE_CLAMAV_REQUIRED` to both services, so one setting covers both.

The same setting enables the **`clamav` scanner** (malware in repository content) in `worker-core`: add **ClamAV (repository content)** to a scan profile. The worker streams each file of the checkout to clamd over the internal `malware` network, which only the workers and `clamav` join, so workers stay off the `data` network. Since 3.0.3 `clamav` is not on the `data` network either. Without `GOVERNED_CODE_CLAMAV_ADDRESS` the scanner is skipped (*ClamAV is not configured for this worker*); when it is set but clamd does not answer, the scanner fails and the worker does not report its version. Files larger than `GOVERNED_CODE_CLAMAV_STREAM_MAX`/`GOVERNED_CODE_CLAMAV_MAX_FILE` are reported as *File could not be scanned for malware* findings. A worker on another host needs its own network path to clamd and the variable in its environment.

## Family worker images

Family images add groups of tools, defined by [tool manifests](SCANNER_CATALOG.md#adding-a-tool-tool-manifests), to the worker. Each family image is built on `worker-core` of the same version (it runs every core tool too), has its own Compose profile and the same isolation as `worker-core`: read-only root file system, no capabilities, unprivileged user, tmpfs workspace, the egress proxy as the only route out, and the `scan`, `worker-api` and `malware` networks.

| Family | Profile | Service | Tools |
|---|---|---|---|
| SAST | `sast` | `worker-sast` | Bandit, njsscan, ShellCheck, gosec, Flawfinder, cppcheck, PHPStan, Psalm, Ruff, ESLint + eslint-plugin-security, Semgrep CE, Bearer CLI (optional, Elastic-2.0), TruffleHog, detect-secrets, Kingfisher, Talisman, Pylint, golangci-lint |
| IaC and CI/CD | `iac` | `worker-iac` | KICS, KubeLinter, Kubescape, TFLint, Conftest (Governed Code policies), Hadolint, cfn-lint, cfn_nag, Polaris, kube-score, Trivy (config), OpenSSF Scorecard (`--local`) |
| SCA, malicious packages and SBOM | `sca` | `worker-sca` | govulncheck, pip-audit, cargo-audit, bundler-audit, Retire.js, npm/yarn/pnpm audit, Composer audit, OWASP Dependency-Check, GuardDog, pathos-depcheck, cdxgen, pathos-reach |
| DAST | `dast` | `worker-dast` | OWASP ZAP (baseline, full and API scans), Wapiti, Dalfox, ffuf, testssl.sh, SSLyze, Schemathesis, Arjun; sqlmap and Nikto only in an opt-in build ([DAST tools](user-guide/dast.md)) |
| Mobile | `mobile` | `worker-mobile` | mobsfscan, APKLeaks, Quark-Engine, mobile app checks (mobile app targets) |
| Binary | `binary` | `worker-binary` | CVE Binary Tool, capa, YARA-X (build artifacts; YARA-X also mobile apps and repositories) |
| AI | `ai` | `worker-ai` | ModelScan (repositories, model artifacts), garak and promptfoo (LLM endpoint targets) |
| Fuzzing | `fuzz` | `worker-fuzz` | Go native fuzzing, Atheris (repositories; builds and runs repository code) |
| CodeGraph discovery | `graph` | `worker-graph` | pathos-graph (CodeGraph builds only; never in scan profiles). Feature flag `codegraph`; see [CodeGraph](user-guide/codegraph.md) |
| Reverse engineering | `rea` | `worker-rea`, `worker-rea-sandbox` | pathos-rea with radare2, binwalk and ILSpy (Ghidra and Jadx with build arguments): static analysis of build artifacts, only in the sandbox runner. Feature flag `reverse_engineering`; see [Reverse engineering](user-guide/reverse-engineering.md) |

To enable one:

1. Add the profile to `COMPOSE_PROFILES` in `.env` (for example `COMPOSE_PROFILES=sast`, or `clamav,sast`).
2. Build or pull the image: `docker compose --profile sast build worker-sast` builds `worker-core` first and then the family image on top of it; with released images (`GOVERNED_CODE_IMAGE_PREFIX`), `deploy/scripts/upgrade.sh --pull` pulls it.
3. Start it: `docker compose up -d worker-sast`. The worker registers with `GOVERNED_CODE_WORKER_FAMILY=sast` and advertises its tools; they appear as runnable in **Configurations → Scanners & workers** and **Scan coverage**.
4. Add the tools to a scan profile (for example Bandit and ShellCheck).

Routing: a scan that uses a family tool is leased only by a worker that advertises it (every family tool of the scan), so keep at least one family worker running while profiles use its tools. When no online worker has all the tools a scan needs, any worker runs the scan and records the missing tools as *skipped* (*scanner not available in this worker image*). `worker-core` keeps running the scans that use core tools only; both kinds can be scaled (`--scale worker-sast=N`).

The family tools of `worker-sast` and `worker-iac` declare `network: none`: they run without network (their own network namespace, 3.0.3) and need no allowlist entry (Kubescape's frameworks, KICS' queries and Trivy's misconfiguration checks are part of the image). In `worker-sca`, cargo-audit, bundler-audit, Retire.js, pathos-depcheck, cdxgen and pathos-reach are offline too (advisory snapshots in the image). The others declare `network: registry` and need their registry, which the default allowlist does not contain: govulncheck (`proxy.golang.org`, `sum.golang.org`, `vuln.go.dev` and `storage.googleapis.com`, where the Go module proxy redirects downloads), pip-audit (`pypi.org`), npm, yarn and pnpm audit (`registry.npmjs.org`; yarn 1 also `registry.yarnpkg.com`), Composer audit (`packagist.org`, `repo.packagist.org`), Dependency-Check (`nvd.nist.gov`, or `services.nvd.nist.gov` with an API key) and GuardDog (`pypi.org`, `files.pythonhosted.org`, `registry.npmjs.org`). To allow them, rename `deploy/egress/conf.d/sca-registries.conf.disabled` to `sca-registries.conf` (or copy the lines you need) and restart `egress`; without it those tools fail with a connection error. Optional settings for these tools (an NVD API key, a Go module proxy or vulnerability database mirror, a private npm registry) go in a file mounted read-only at `/etc/governedcode/sca.env` in `worker-sca` (`NVD_API_KEY=…`, `NVD_DATAFEED_URL=…`, `GOPROXY=…`, `GOVULNDB=…`, `NPM_CONFIG_REGISTRY=…`; other lines are ignored), because the worker passes tools a scrubbed environment. Dependency-Check keeps the NVD data in the worker's cache volume; the first run downloads it (about 250 MB). **An NVD API key is a prerequisite in practice** (2.2.2). The NVD update runs separately from the scan, at most every `NVD_MAX_AGE_HOURS` (default 6), with connection and read timeouts and a hard limit `DEPENDENCY_CHECK_UPDATE_TIMEOUT` (seconds, default 1200), under a lock in the cache shared by the workers (`DEPENDENCY_CHECK_LOCK_TIMEOUT`, default 900 s of waiting); the scan itself is offline with `DEPENDENCY_CHECK_SCAN_TIMEOUT` (default 1800 s). These keys go in the same `sca.env`. When the update fails or times out, the scan uses the cached data and the tool reports a partial result naming the cause; without any NVD data it fails and names the key. The tools of `worker-dast` declare `network: target`: they run only for web application and API targets with an authorization statement (intrusive ones also need the target's intrusive testing flag), are added to a target under **Additional tools** rather than to a scan profile, and reach only the target's host through a local scope proxy and then the egress proxy, so the target's host must be on the egress allowlist. Its image is about 1 GB larger than `worker-core` (Java runtime and ZAP). `GOVERNED_CODE_DAST_WITH_SQLMAP=true` and `GOVERNED_CODE_DAST_WITH_NIKTO=true` in `.env` build sqlmap and Nikto into it (licence terms in [DAST tools](user-guide/dast.md#opt-in-tools-sqlmap-and-nikto)). The family tools of `worker-mobile`, `worker-binary` and `worker-fuzz`, and ModelScan, also declare `network: none`. garak and promptfoo (`worker-ai`) send requests to an LLM endpoint target through the egress proxy: add the endpoint's host to `deploy/egress/allowlist.txt`. Released family images are signed like the others (`cosign verify ghcr.io/quditmind/governedcode-worker-sast:<version> …`). `scripts/security-scan.sh` scans every family image that is built locally (CI requires them).

Mobile app and artifact tools are selected on the scan target (**Scan targets → Additional tools**); repository tools (YARA-X, ModelScan, the fuzzers, the AI-BOM) in a scan profile.

### Scanner caches

Every worker family has its own scanner cache volume, `scanner_cache_<family>` (3.0.3): the vulnerability databases of Trivy, Grype and OSV-Scanner, tool caches, and the `{cache}` directory of manifest tools. The tools a worker runs write there, so a shared cache would let a scan in one family poison or read what another family relies on. Replicas of one family (`--scale`) share their family's volume. Workers of another organization run as their own Compose project and so get their own volumes; on Kubernetes or with a hand-written Compose file, give each organization and family its own volume or PersistentVolumeClaim. A worker records its organization and family in the volume (`.governedcode-cache-owner`) and refuses to start with a volume that records another (`GC-WORK-1010`). Disk: about 3 GB per family that runs Trivy and Grype (most do: the core tools run on every worker), plus the CVE Binary Tool database (about 600 MB, `worker-binary`) and the Dependency-Check NVD data (about 250 MB, `worker-sca`). `scripts/offline-bundle.sh import` and `status` cover every `scanner_cache_*` volume of the project (`COMPOSE_PROJECT_NAME`, default `governedcode`).

### Network isolation of manifest tools

Tools whose manifest declares `network: none` (the default) run in a network namespace of their own with only a loopback interface (3.0.3; [SECURITY.md](SECURITY.md#scanning)). The workers need `security_opt: seccomp=./deploy/security/seccomp-worker.json` (set in `docker-compose.yml`) and a host that allows unprivileged user namespaces. The worker logs `tool network isolation: enforced` at start; otherwise it logs `GC-WORK-1008` and those tools fail. Kubernetes: give the worker pods a `Localhost` seccomp profile with the same content. `GOVERNED_CODE_TOOL_NETWORK_ISOLATION=off` runs those tools without the namespace (they can then reach the worker's networks: the egress proxy, the API's worker listener and clamd); use it only where user namespaces cannot be allowed. To regenerate the profile from Docker's default profile: `python3 deploy/security/gen-seccomp-worker.py > deploy/security/seccomp-worker.json`.

### Mounted rule sets

| Variable | Mounted at | Used by |
|---|---|---|
| `GOVERNED_CODE_QUARK_RULES_DIR` (default `workers/mobile/quark-rules-extra`, empty) | `/opt/governedcode/mobile/quark-rules-extra` in `worker-mobile` | Quark-Engine, in addition to the Governed Code rules (for example the community quark-rules set, which has no licence and is therefore not bundled) |
| `GOVERNED_CODE_YARA_RULES_DIR` (default `workers/binary/yara-extra`, empty) | `/opt/governedcode/binary/yara-extra` in `worker-binary` | YARA-X, in addition to the bundled ReversingLabs and Governed Code rules; compiled at scan time |

### CVE Binary Tool database

CVE Binary Tool (`worker-binary`) matches component versions against a vulnerability database in the worker's cache volume (`scanner_cache_binary`, `/cache/plugins/cve-bin-tool`). The image contains no database and scans never download one: until it is installed, the tool's result is *failed* with a hint. The database is built from the NVD JSON 2.0 feeds (through `cveb.in`, the mirror the CVE Binary Tool project maintains) and curl's advisories (`curl.se`); it is about 600 MB.

Connected installation (the container uses Docker's default network, not the worker networks; run it again to refresh, for example weekly):

```bash
docker run --rm -v governedcode_scanner_cache_binary:/cache --entrypoint /opt/governedcode/binary/bin/governedcode-binary \
  ${GOVERNED_CODE_IMAGE_PREFIX}governedcode-worker-binary:${GOVERNED_CODE_VERSION} cve-db-update /cache/plugins/cve-bin-tool
```

Air-gapped installation: run the same command on a connected machine with a scratch volume, export the database (`cve-db-export /cache/plugins/cve-bin-tool /cache/cve.db`), copy the file into the air-gapped installation's cache volume and import it there (`cve-db-import /cache/plugins/cve-bin-tool /cache/cve.db`, `--network none`). The volume name depends on the Compose project (`docker volume ls | grep scanner_cache_binary`).

The update needs about 5 GB of memory while it builds the database: with a `--memory 2g` or `4g` limit it was killed (exit status 247) after downloading the NVD data. Run it without a memory limit or with `--memory 5g`, at a time when scans leave that much free.

### Reverse engineering worker

`worker-rea` (Compose profile `rea`) leases only reverse-engineering executions (trigger `rea`, their own lane) and nothing else leases them. It is a standalone image (Debian trixie, not based on worker-core): the `governedcode-worker` agent built from this repository, `pathos-rea`, radare2 6.2.6, binwalk 3.1.0 and ilspycmd 11.2 (a native build, no .NET runtime). It is on the `worker-api` network only. Every analysis runs in `worker-rea-sandbox` (network none, UID 10002, read-only, no capabilities) through the `rea_sandbox` tmpfs volume; limits `GOVERNED_CODE_REA_MEMORY` (default 4g; at least the memory set in Configurations → Reverse engineering tools), `GOVERNED_CODE_REA_CPUS` (2), `GOVERNED_CODE_REA_PIDS` (256), `GOVERNED_CODE_REA_SANDBOX_TMPFS` (4g), and `GOVERNED_CODE_REA_WORKER_MEMORY` (1g) for the agent. Run one `worker-rea` replica per runner.

Build arguments: `GOVERNED_CODE_REA_WITH_GHIDRA=true` adds Ghidra 12.2 headless with a pinned Eclipse Temurin 25 JDK (decompiled pseudo-C and extra call edges; the GhidraServer wrapper is removed and Guava is replaced by 33.7.2 so the image passes the Trivy gate); `GOVERNED_CODE_REA_WITH_JADX=true` adds Jadx 1.5.7 (it fails the Trivy gate: its single jar bundles Guava 31.1 with a fixable CVE, so it is off by default); `GOVERNED_CODE_REA_WITH_ILSPY=false` removes ILSpy.

Measured (M10): default image 253 MB, Trivy 0 fixable HIGH/CRITICAL (unfixed Debian findings only); with Ghidra 1.43 GB, 0 fixable; with Ghidra and Jadx 1.62 GB, fails the gate. A Go service binary of about 10 MB (7,300 functions) is analysed with radare2 and binwalk in about 50 s; with Ghidra in about 180 s (4 GB, 2 CPUs). `workers/rea/test/rea-e2e.sh <image>` tests the image: a C ELF and a Go binary built in the test, a firmware blob made from test data, and an isolation probe (`pathos-rea selftest`) through the real runner.

### Dynamic-analysis worker (sandbox tier)

`worker-rea-vm` (Compose profile `rea-vm`, flag `reverse_engineering_sandbox`) leases only dynamic analyses (trigger `rea_dynamic`, a lane of its own), and nothing else leases them. Each analysis runs the artifact inside a throwaway **KVM** virtual machine that `worker-rea-vm-sandbox` boots with `pathos-revm`. The design, threat model and operator guide are in [GOVERNED_CODE_REVERSE_ENGINEERING_SANDBOX.md](aspm/GOVERNED_CODE_REVERSE_ENGINEERING_SANDBOX.md).

The image is standalone: Debian trixie with `qemu-system-x86` 10.0, `governedcode-worker`, `pathos-revm`, and the guest image in `/opt/governedcode/revm/guest`. The guest image is a Linux 6.12 LTS kernel plus an ext4 root file system with strace, Frida and Qiling, and its checksums are in `manifest.json`.

**Host requirement:** `/dev/kvm`. Set `GOVERNED_CODE_KVM_GID` to its group id (`stat -c %g /dev/kvm`). Without it the runner reports `kvm no`, and every dynamic analysis is refused (`GC-REA-1013`). There is never a fallback.

The runner container has:

- `network_mode: none`, `ipc: none`, UID 10002;
- a read-only root, `cap_drop: ALL`, `no-new-privileges`;
- only the `/dev/kvm` device;
- the `rea_vm_sandbox` tmpfs volume (`GOVERNED_CODE_REVM_SANDBOX_TMPFS`, 4g).

| Variable | Default | Notes |
|---|---|---|
| `GOVERNED_CODE_REVM_MEMORY` | 4g | At least 1 GiB more than the VM memory setting |
| `GOVERNED_CODE_REVM_CPUS` | 2 | |
| `GOVERNED_CODE_REVM_PIDS` | 256 | |
| `GOVERNED_CODE_REA_WORKER_MEMORY` | 1g | For the agent |

Run one `worker-rea-vm` replica per runner. Egress is optional and off by default. It needs `GOVERNED_CODE_REVM_EGRESS_PROXY` on the agent, a network route from the runner to the proxy (Compose override), and the organization setting. See the operator guide.

| Build argument | Effect |
|---|---|
| `GOVERNED_CODE_REVM_WITH_FRIDA=false` | Removes Frida |
| `GOVERNED_CODE_REVM_WITH_QILING=false` | Removes Qiling and most of the Python size |

Measured (M11, development build, 2026-12-04):

| Item | Size or time |
|---|---|
| Image | 1.64 GB |
| Guest root file system | 489 MiB |
| Guest kernel | 9.0 MiB |
| VM time, native probe (strace + Frida) | about 2.4 s |
| VM time, aarch64 probe (Qiling, 2048 MB) | about 1.1 s |

Trivy (HIGH and CRITICAL): 0 fixable findings, 102 unfixed Debian findings. Trivy does not look inside the guest root file system (`rootfs.img`), which keeps the pinned Debian bookworm packages of its base image. `workers/rea-vm/test/revm-e2e.sh <image>` tests the image on a KVM host:

- the no-KVM and tampered-image refusals;
- both in-repo probes in the real VM through the real runner;
- escape checks.

On a host without `/dev/kvm` it prints SKIP.

### Fuzzing worker

`worker-graph` runs only CodeGraph discovery executions (trigger `codegraph`) and the core tools. `pathos-graph` declares `network: none`, reads the checkout only (it never builds or runs repository code), runs Opengrep and Syft as separate processes, and records each engine's version in the snapshot. Measured on the Governed Code repository: about 9 s and 1 GiB peak memory in a 4 GB worker. Discovery limits: 50,000 files, 1 MiB per file, 300,000 nodes and 300,000 edges; `node_modules`, `vendor`, `third_party`, `dist`, `build`, `target` and `.venv` are skipped. Rediscovery after scans and snapshot retention are organization settings (`PUT /api/v1/codegraph/settings`); the jobs service archives snapshots beyond `keep_snapshots` every 6 hours.

`worker-fuzz` builds and runs code from the repositories it scans (Go fuzz targets, Atheris harnesses). The worker never runs that code itself. The `fuzz` profile also starts `worker-fuzz-sandbox`, the sandbox runner: the same image with `network_mode: none`, UID 10002, no worker token, and its own memory, CPU and process limits (`GOVERNED_CODE_FUZZ_MEMORY`, default 4g; `GOVERNED_CODE_FUZZ_CPUS`, default 2; `GOVERNED_CODE_FUZZ_PIDS`, default 256). The worker hands it each run through the `fuzz_sandbox` volume, a tmpfs of `GOVERNED_CODE_FUZZ_SANDBOX_TMPFS` (default 4g). Repository code therefore has no network at all and cannot reach the egress proxy, the API or the worker's credentials ([SECURITY.md](SECURITY.md#scanning)). The fuzzers also run with `GOPROXY=off`, on a copy of the checkout, under per-target CPU-time, file-size and memory limits and a time budget (`FUZZ_SECONDS`, `FUZZ_TOTAL_SECONDS`, `FUZZ_MAX_TARGETS` in `workers/fuzz/tools.d`).

- If `worker-fuzz-sandbox` is not running, fuzzing runs fail after 60 s with "the sandbox runner did not pick the run up". If the worker has no `GOVERNED_CODE_SANDBOX_DIR`, the fuzzers are skipped with a reason. Other tools of the worker are not affected.
- Run one `worker-fuzz` replica per runner. The worker locks the volume, and a second replica on the same volume skips the fuzzers. Do not set `init: true` on the runner: it must be PID 1 of its container.
- No host or Docker daemon change is needed: no privileged mode, capability, custom seccomp or AppArmor profile, and no Docker socket.
- **Rootless Docker** works (tested with Docker 29.1 rootless, RootlessKit 3.3, cgroup v2, Ubuntu with `kernel.apparmor_restrict_unprivileged_userns=1`): `workers/fuzz/test/sandbox-e2e.sh` (fuzzing isolation probe and the AI-fix test runner) and `workers/rea/test/rea-e2e.sh` pass against a rootless daemon, with the memory, CPU and process limits applied. Two things to know:
  - Start the rootless daemon with `DOCKERD_ROOTLESS_ROOTLESSKIT_DETACH_NETNS=false` (for the systemd user service: `systemctl --user edit docker`, `Environment=DOCKERD_ROOTLESS_ROOTLESSKIT_DETACH_NETNS=false`). In the default detach-netns mode the daemon could not create its firewall chains (iptables and nftables: permission denied) and did not start.
  - A rootless daemon cannot load AppArmor profiles, so the containers run without `docker-default`. Seccomp, the dropped capabilities, `network_mode: none`, the read-only root and the UID separation still apply (container UIDs are subordinate UIDs on the host). The limits need the cgroup v2 `cpu`, `memory` and `pids` controllers delegated to the user (`cat /sys/fs/cgroup/user.slice/user-$(id -u).slice/user@$(id -u).service/cgroup.controllers`).
  - To run the isolation tests against a rootless daemon, set `DOCKER_HOST` to it and `BUILD_DOCKER_HOST` to a daemon that can write to the checkout (the scripts build the test binary there), and load or pull the worker image into the rootless daemon first.
- `workers/fuzz/test/sandbox-e2e.sh [image]` checks the isolation of a built image: a malicious fuzz harness must fail to reach the network, the worker's environment and anything outside its job directory.

## Endpoint verification, end-of-life data and signatures

- **Declared endpoint verification** runs on `worker-core` through the egress proxy. Add the declared hosts to `deploy/egress/allowlist.txt` (and, for private addresses, an override in `deploy/egress/conf.d`) and restart `egress`; hosts the proxy refuses are reported as *Blocked by egress proxy*. Only ports 80 and 443 pass the default proxy configuration.
- **End-of-life data**: enable the `endoflife` feed in **Risk & intelligence** (daily download of about 3 MB from `endoflife.date` by the `jobs` service through `GOVERNED_CODE_HTTPS_PROXY` when set), or import the file offline. The `jobs` service also recomputes end-of-life statuses daily.
- **Signature verification** uses the `cosign` binary in `worker-core`. Keyless verification needs `tuf-repo-cdn.sigstore.dev`, `rekor.sigstore.dev` and `fulcio.sigstore.dev`, which the default egress allowlist contains; remove them to allow key-based verification only. Signatures in private registries use the target's registry credentials.
- **Introducing commits** need full history: set **Clone full history** on the repository (larger clones, slower scans). Shallow clones record the introducing commit as unknown.

## Secret validation egress

[Live secret validation](user-guide/secret-validation.md) is off until an administrator enables providers in **Administration → Secret validation**. The worker contacts a provider only through the egress proxy, so each enabled provider also needs its host in `deploy/egress/allowlist.txt` (then `docker compose restart egress`):

```text
# Live secret validation (add only the providers you enable)
sts.amazonaws.com
gitlab.com
slack.com
api.stripe.com
api.openai.com
api.anthropic.com
api.sendgrid.com
api.twilio.com
registry.npmjs.org
generativelanguage.googleapis.com
.blob.core.windows.net
```

GitHub needs no line: `api.github.com` is covered by the default `.github.com` entry (do not add it again; Squid warns about overlapping entries). A provider that is enabled but not allowed fails closed: its findings show *Check failed* with the proxy's refusal, and the secret is not sent. The proxy's access log shows host names only (the requests are HTTPS `CONNECT` tunnels); credentials are never in a URL. There is no configuration to change the provider hosts.

## Kubernetes runtime inventory

The runtime connectors ([user guide](user-guide/runtime.md)) are optional; nothing is contacted until an administrator adds a cluster or a registry under **Assets → Runtime**.

- **Who connects.** Only the `jobs` service synchronises clusters and registries (every minute it picks the connections that are due or whose **Sync now** was requested). The API server stores the request and never calls a cluster or a registry. `jobs` is on the `edge` network: the cluster API server and the registries must be reachable from it. Requests go through `GOVERNED_CODE_HTTPS_PROXY` when it is set; add private API servers to `NO_PROXY` in that case.
- **Address checks.** The resolved address is checked at connect time: loopback, link-local, cloud metadata, CGNAT and multicast addresses are always refused; RFC 1918 and ULA addresses need **The API server is on a private network address** (per connection). Only `https` is accepted (registries also `http` with `GOVERNED_CODE_SCM_ALLOW_HTTP=true`, for development). Redirects are followed only to the same host, except blob downloads of registries, which may redirect to an `https` storage host.
- **The ClusterRole.** Apply `deploy/kubernetes/governedcode-reader-clusterrole.yaml` in each cluster. It creates the `governedcode-reader` namespace, the `governedcode-reader` service account (token not mounted in any pod), a `kubernetes.io/service-account-token` Secret for it and a ClusterRole with `get`, `list` and `watch` on `namespaces`, `pods`, `services`, `deployments`, `replicasets`, `statefulsets`, `daemonsets`, `jobs`, `cronjobs`, `ingresses` and `networkpolicies`, and nothing else (no Secrets, ConfigMaps, `pods/log`, `pods/exec` or write verbs). A unit test checks that the role grants exactly what the inventory lists. To restrict Governed Code to some namespaces, replace the ClusterRoleBinding with a RoleBinding to the same ClusterRole in each namespace and list the namespaces in the cluster's settings (namespace objects are then not listed).
- **Rotation.** Delete and re-create the `governedcode-reader-token` Secret, then paste the new token into the cluster's settings (**Edit**, Token). Deleting the cluster in Governed Code deletes its encrypted credential and its inventory.
- **Load.** One synchronisation issues one paginated `GET` list per resource kind (500 objects per page, at most 20,000 per kind), per namespace when namespaces are configured, with a 10-minute timeout. Registries: one request per tag list page, manifest and configuration blob, spaced 200 ms apart, at most `max_tags` tags per repository.
- **Air-gapped installations** can connect clusters and registries on the internal network; `GOVERNED_CODE_OFFLINE` does not disable them.
- **Retention.** Workloads, namespaces and network objects that a complete synchronisation no longer sees are deleted; a partial synchronisation (a resource the role does not grant) removes nothing. A synchronisation whose credential can list none of the resource kinds (403 or 404 on every list, for example a token without a binding or a RoleBinding in other namespaces than the configured ones) fails with that message instead of storing an empty partial inventory, like the connector health check. Synchronisation runs are kept with their connection.
- **Integration tests** use a fake Kubernetes API server (`httptest`) and, when `GOVERNED_CODE_TEST_REGISTRY_URL` is set, a `registry:2` container; they never contact a real cluster.
- **Live test (opt-in).** `make test-live-k8s` (`scripts/test-live-k8s.sh`) runs the inventory, the health-check probes and the registry client against a real cluster: it creates a throwaway [kind](https://kind.sigs.k8s.io/) cluster and a TLS registry with basic authentication and a private CA on the `kind` Docker network, pushes fixture images (an image index and two single-platform images with OCI source and revision labels), deploys fixture workloads (Deployments, a StatefulSet, a privileged pod, a suspended CronJob, a NodePort Service, an Ingress and a NetworkPolicy), applies `deploy/kubernetes/governedcode-reader-clusterrole.yaml` and runs `backend/internal/runtimectx/live_k8s_test.go` (`-tags live`) with the `governedcode-reader` service-account token, through the production HTTP client and network policy. It also checks a token without any role (403, partial inventory), a wrong token (401) and a wrong CA (refused). The cluster, the registry and the work directory are deleted afterwards (`KEEP=1` keeps them). Needs Docker, `kind` and `kubectl` on `PATH`; both install without root into `~/.local/bin` from their release pages (verify the published SHA-256). It is not part of `make test` or CI.

## Connectors health checks

The Connectors page (feature flag `connectors`, [user guide](user-guide/connectors.md)) shows the health of every connection.

- **Who connects.** The API server runs the checks of the kinds it already calls for their **Test** buttons (SCM, Jira, ServiceNow, AI providers, the mail relay, object storage; webhooks only read their delivery log, except the Microsoft Entra token request of a Teams trigger with authentication). Kubernetes clusters, registries and the egress proxy are checked by the **jobs** service only: the API stores the request (`connectors.check_requested_at`) and the jobs service picks it up within 5 seconds.
- **Schedule.** Every 5 minutes the jobs service checks, for each organization with the flag on, every connector whose last check is older than `GOVERNED_CODE_CONNECTOR_CHECK_INTERVAL` (default 1 hour), four at a time, each with a 60-second timeout.
- **Load.** One check is a handful of read requests (see the user guide). No check sends a message, an e-mail or a ticket.
- **Retention.** `connector_health_checks` keeps 30 days, and at least the last 200 checks of each connector (pruned daily by the jobs service). Removing a connection removes its registry row and its history.
- **Offline.** With `GOVERNED_CODE_OFFLINE=true` connections to internet hosts are shown as disabled (`GC-CONN-1015`) and not checked.

## Configuration reference

`.env.example` documents the settings an installation normally changes. The table lists every variable the Governed Code services read, with the service that reads it. Variables marked *code only* are not passed through by `docker-compose.yml`; add them to the service's `environment` in an override file to change them.

| Variable | Read by | Default | Purpose |
|---|---|---|---|
| `GOVERNED_CODE_PUBLIC_URL`, `GOVERNED_CODE_DOMAIN` | api, jobs, keycloak, proxy | `https://localhost`, `localhost` | Public address |
| `GOVERNED_CODE_HTTPS_PORT`, `GOVERNED_CODE_HTTP_PORT`, `CADDY_TLS` | proxy | `443`, `80`, `internal` | Published ports, certificate (`internal` CA or an ACME e-mail) |
| `KEYCLOAK_ADMIN_ALLOW` | proxy | `private_ranges` | Who may reach the Keycloak admin console; required in production mode |
| `KEYCLOAK_CACHE` | keycloak | `local` | `local` for one Keycloak node; `ispn` for several nodes ([Keycloak](#keycloak-cache-and-start-up-options)) |
| `KEYCLOAK_FEATURES_DISABLED` | keycloak | `identity-brokering-api,twitter-broker` | Keycloak features to turn off; must not be empty |
| `GOVERNED_CODE_ENV`, `GOVERNED_CODE_LOG_LEVEL` | all Governed Code services | `production`, `info` | |
| `GOVERNED_CODE_ORG_NAME`, `GOVERNED_CODE_ORG_SLUG` | all Governed Code services | `Default Organization`, `default` | The organization created by `migrate`; with multi-tenancy, the default organization (cannot be suspended or deleted) |
| `GOVERNED_CODE_INSTALLATION_ADMIN_EMAIL` | api | empty | Becomes an installation administrator at the first sign-in with a verified email (multi-tenancy) |
| `GOVERNED_CODE_OIDC_ORGANIZATION_CLAIM`, `GOVERNED_CODE_OIDC_ORGANIZATION_PREFIX` | api | `groups`, `/governedcode/` | ID-token claim that lists a person's organizations, and the prefix of its entries (`-`: entries are slugs) ([MULTI_TENANCY.md](MULTI_TENANCY.md#4-identity-users-memberships-and-the-switcher)) |
| `GOVERNED_CODE_WORKER_ORGANIZATION` | workers | empty (default organization) | Slug of the organization a worker serves (multi-tenancy) |
| `GOVERNED_CODE_MASTER_KEY`, `GOVERNED_CODE_MASTER_KEYS_PREVIOUS` | all Governed Code services | generated | Envelope encryption; see [rotation](SECURITY.md#secrets-at-rest) |
| `GOVERNED_CODE_DB_OWNER_PASSWORD`, `GOVERNED_CODE_DB_APP_PASSWORD`, `POSTGRES_SUPERUSER_PASSWORD`, `KEYCLOAK_DB_PASSWORD`, `VALKEY_PASSWORD` | postgres, migrate, api, jobs, scheduler, valkey, keycloak | generated | Database and Valkey credentials |
| `GOVERNED_CODE_OIDC_CLIENT_SECRET`, `GOVERNED_CODE_KEYCLOAK_PROVISIONER_CLIENT_SECRET`, `KEYCLOAK_ADMIN_USER`, `KEYCLOAK_ADMIN_PASSWORD` | api, keycloak, keycloak-setup | generated | Keycloak clients and the Keycloak bootstrap administrator |
| `GOVERNED_CODE_BOOTSTRAP_ADMIN_EMAIL`, `GOVERNED_CODE_BOOTSTRAP_ADMIN_PASSWORD` | api, keycloak | generated | The first Governed Code administrator |
| `GOVERNED_CODE_SESSION_IDLE_TTL`, `GOVERNED_CODE_SESSION_ABSOLUTE_TTL` | api (*code only*) | `8h`, `24h` | Session lifetime |
| `GOVERNED_CODE_REQUIRE_MFA` | api | `false` | Enforce TOTP for everyone |
| `GOVERNED_CODE_RATE_LIMIT_SCALE` | api | `1` | Multiplies every rate limit; `0` disables |
| `GOVERNED_CODE_AGGREGATE_CONCURRENCY`, `GOVERNED_CODE_AGGREGATE_QUEUE_WAIT`, `GOVERNED_CODE_AGGREGATE_TIMEOUT` | api | `4`, `10s`, `30s` | [Aggregate pages](#admission-control): computed at a time per container (`0`: unlimited), wait for a slot before `GC-PLAT-1016`, statement timeout (`0`: none) |
| `GOVERNED_CODE_FINDING_ROLLUPS` | api, jobs | `on` | `off`: aggregate pages read the findings table instead of the [finding rollups](#finding-rollups) (the rollups are still maintained) |
| `GOVERNED_CODE_SMTP_HOST`, `_PORT`, `_FROM`, `_STARTTLS`, `_AUTH`, `_USER`, `_PASSWORD` | keycloak, migrate (first run only) | Mailpit | Mail relay; afterwards Governed Code e-mail is managed in the UI |
| `GOVERNED_CODE_SCM_ALLOW_PRIVATE_NETWORKS` | api, jobs | `false` | Allow providers on private addresses |
| `GOVERNED_CODE_MULTI_TENANT_ALLOW_PRIVATE_NETWORKS` | api, jobs | `false` | Multi-tenancy only: let organizations' integrations (webhooks, ticketing, Kubernetes and registries, Vault, self-hosted AI, SMTP) reach private addresses when they choose "allow private network". Off: such destinations are refused, so an organization administrator cannot reach the platform's internal network. Without multi-tenancy the per-integration option applies as before |
| `GOVERNED_CODE_SCM_ALLOW_HTTP` | api, jobs (*code only*) | `false` | Allow `http` provider URLs (development) |
| `GOVERNED_CODE_HTTPS_PROXY` | api, jobs | empty | Outbound proxy for provider APIs, feeds and integrations |
| `GOVERNED_CODE_OFFLINE` | api, jobs, worker-core | `false` | Air-gapped mode ([AIRGAP.md](AIRGAP.md)); also disables declared endpoint verification and keyless signature verification |
| `GOVERNED_CODE_EGRESS_PROXY_URL` | api, jobs | `http://egress:3128` | The scanners' egress proxy, listed and checked on the Connectors page (jobs only connects to it); empty: not shown as configured |
| `GOVERNED_CODE_CONNECTOR_CHECK_INTERVAL` | jobs | `1h` (5m–168h) | How often the jobs service checks every connector of organizations with the `connectors` flag; a check older than twice the interval shows *unknown* |
| `GOVERNED_CODE_WORKER_BOOTSTRAP_TOKEN` | api, worker-core | generated | Worker registration. On the API: the installation token, which registers workers of the default organization only. On a worker: the installation token or an organization registration token (`pwreg_…`) |
| `GOVERNED_CODE_TOOL_NETWORK_ISOLATION` | workers (*code only*) | `required` | `required`: tools that declare `network: none` run in their own network namespace and fail (`GC-WORK-1008`) when it cannot be created. `off`: they run with the worker's networks (before 3.0.3) |
| `GOVERNED_CODE_CLAMD_GATE_LISTEN`, `GOVERNED_CODE_CLAMD_GATE_BACKEND` | clamav-gate | `:3310`, `127.0.0.1:3311` | The ClamAV gate's listen address and clamd's address |
| `GOVERNED_CODE_WORKER_MEMORY`, `GOVERNED_CODE_WORKER_TMPFS` | worker-core (Compose limits) | `4g`, `3g` | Memory limit and workspace size per worker |
| `GOVERNED_CODE_SCANNER_PLUGINS_DIR` | worker-core (*code only*) | `/etc/governedcode/scanners.d` | Declarative scanner adapters |
| `GOVERNED_CODE_SCAN_LOG_RETENTION_DAYS` | jobs (*code only*) | `400` (minimum 360) | Execution logs and stage events |
| `GOVERNED_CODE_S3_ENDPOINT`, `_REGION`, `_BUCKET`, `_ACCESS_KEY`, `_SECRET_KEY` | all Governed Code services | empty bucket = PostgreSQL | Object storage for artifacts and source snapshots |
| `GOVERNED_CODE_S3_PATH_STYLE` | all Governed Code services (*code only*) | `true` | Path-style S3 addressing |
| `GOVERNED_CODE_SOURCE_STORE_DIR`, `GOVERNED_CODE_SOURCE_S3_PREFIX` | api, jobs | `/var/lib/governedcode/sources`, `sources/` | Encrypted source store |
| `GOVERNED_CODE_UPLOAD_MAX_BYTES`, `GOVERNED_CODE_IMPORT_MAX_FILES`, `GOVERNED_CODE_IMPORT_MAX_EXTRACTED_BYTES`, `GOVERNED_CODE_IMPORT_MAX_FILE_BYTES` | api, jobs | 2 GiB, 200,000, 8 GiB, 1 GiB | Upload and archive limits |
| `GOVERNED_CODE_IMPORT_CONCURRENCY`, `GOVERNED_CODE_IMPORT_TIMEOUT` | jobs | `2`, `30m` | Import workers per `jobs` container, per-item timeout |
| `GOVERNED_CODE_CLAMAV_ADDRESS`, `GOVERNED_CODE_CLAMAV_REQUIRED` | api, jobs (`GOVERNED_CODE_CLAMAV_ADDRESS` also worker-core) | empty, `false` | Malware scanning of uploads; in worker-core, the `clamav` scanner for repository content |
| `GOVERNED_CODE_CLAMAV_STREAM_MAX`, `GOVERNED_CODE_CLAMAV_MAX_FILE` | clamav | `4000M`, `1000M` | clamd limits |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | all Governed Code services | empty | OpenTelemetry export |
| `COMPOSE_PROFILES` | Compose | `dev` | Optional services: `dev`, `objectstore`, `clamav`, `ollama`, `observability` |
| `GOVERNED_CODE_COMPOSE_PROD`, `GOVERNED_CODE_IMAGE_PREFIX`, `GOVERNED_CODE_VERSION` | deploy scripts, Compose | | Production override, registry images |
| `MAILPIT_UI_PORT`, `OTEL_LGTM_UI_PORT` | mailpit, otel-lgtm | `8025`, `3001` | Local UI ports |

## Rate limiting

The API rate-limits per client (GCRA, shared across replicas through Valkey):

| Class | Key | Sustained | Burst |
|---|---|---|---|
| Login and callback (`/api/auth/*`) | Client IP | 1/s | 20 |
| Unauthenticated API | Client IP | 5/s | 50 |
| Authenticated reads | User | 25/s | 150 |
| Authenticated writes | User | 5/s | 40 |
| SCM webhooks | Connection | 50/s | 200 |
| MCP | Token | 10/s | 60 |

Requests with a personal API token count against their owner's read and write limits. `GOVERNED_CODE_RATE_LIMIT_SCALE` multiplies every limit (`0` disables limiting). A throttled request gets `429` with a `Retry-After` header. If Valkey is unreachable, the limiter fails open and logs a warning once a minute.

## Object storage

By default, raw scanner reports and SBOMs are stored compressed in PostgreSQL. For larger installations, move them to S3-compatible storage:

1. Choose a backend:
   - **Bundled SeaweedFS:** add `objectstore` to `COMPOSE_PROFILES`, then set `GOVERNED_CODE_S3_ENDPOINT=http://objectstore:8333` and `GOVERNED_CODE_S3_BUCKET=governedcode-artifacts`. `install.sh` generates the keys.
   - **External S3:** set `GOVERNED_CODE_S3_ENDPOINT`, `GOVERNED_CODE_S3_BUCKET`, `GOVERNED_CODE_S3_REGION`, `GOVERNED_CODE_S3_ACCESS_KEY` and `GOVERNED_CODE_S3_SECRET_KEY`. For AWS, leave the endpoint empty.
2. Run `docker compose up -d --wait`. The API creates the bucket if it is missing.
3. Move existing artifacts:

   ```bash
   docker compose run --rm --entrypoint /usr/local/bin/governedcodectl migrate migrate-artifacts
   ```

   The move is resumable. Each row switches to its object only after the object is written.

   Uploads, source snapshots and Human Eye evidence written before object storage was enabled are not moved: they stay in the `sources` volume, and the API and jobs read them from there when the bucket does not have them (new objects go to the bucket only). Keep the `sources` volume mounted and in your backups as long as it holds data.

Retention deletes the database row first, then the object. A failure leaves an unreferenced object, never a dangling reference.

## AI review options

| Option | Cost model | Code leaves your network? | Setup |
|---|---|---|---|
| Cloud API (Anthropic, OpenAI, xAI) | Pay per use (API key) | Yes, redacted evidence only | AI settings → Add provider |
| **Claude Pro/Max with Claude Code** (interactive) | Your subscription | Only to your own Claude Code session | API tokens → `claude mcp add …` |
| **Self-hosted model** (Ollama, vLLM, LM Studio, llama.cpp) | Your hardware | No | Provider type "Self-hosted" |

**Claude Pro/Max.** A subscription cannot be used as an API key, so automated reviews need one of the other two options. Interactive review works with the plan you already have:
1. Create a personal API token (user menu → API tokens).
2. Run the `claude mcp add` command shown there. With the default local certificate, start Claude Code with `NODE_EXTRA_CA_CERTS=governedcode-local-ca.crt claude` after exporting the CA:

   ```bash
   docker compose cp proxy:/data/caddy/pki/authorities/local/root.crt governedcode-local-ca.crt
   ```

3. Ask Claude Code to review pending findings.

Interactive reviews need a second person to approve them. On a single-person installation, enable **Allow self-approval of interactive reviews** in the AI configuration. Each self-approval is marked in the audit log.

**Self-hosted models.** Choose one of these setups:
- **Native Ollama with GPU (recommended):** install Ollama on the host and make it listen on all interfaces (`OLLAMA_HOST=0.0.0.0`, e.g. a systemd override). Then add a Self-hosted provider with base URL `http://host.docker.internal:11434/v1`.
- **Bundled profile:** add `ollama` to `COMPOSE_PROFILES`, pull a model with `docker compose exec ollama ollama pull qwen2.5-coder:7b`, and use base URL `http://ollama:11434/v1`. It runs on CPU unless you add `-f docker-compose.gpu.yml`, which needs the NVIDIA Container Toolkit.

Then create an AI configuration with that provider and the model name. Model guidance (4-bit quantized):

| Hardware | Suggested model | Notes |
|---|---|---|
| CPU only | `qwen2.5-coder:3b` / `7b` | Measured during development: about 30 s per finding with the 3B model on a 20-core CPU |
| 12 GB GPU | `qwen2.5-coder:14b` | Good balance |
| 24 GB GPU | `qwen2.5-coder:32b` | Strong |
| 48 GB+ | 70B-class models | Closest to cloud models |

The same guardrails apply as for cloud models: strict validation of the output schema, the human approval policy, and Critical findings never closed without a person. Smaller models are less consistent, so keep approval at **Always** until you trust their verdicts.

## Security self-tests

```bash
make security        # scripts/security-scan.sh
```

The script runs:
- gosec and govulncheck on the Go code.
- `npm audit` on the frontend.
- Trivy on the three Governed Code images and on the family worker images that are built locally (`GOVERNED_CODE_REQUIRE_FAMILY_IMAGES=1` makes a missing one fail; CI sets it).
- An OWASP ZAP baseline against the running stack.

It exits non-zero on any gosec issue, on a reachable Go vulnerability, on a high or critical npm advisory, on a fixable high or critical image vulnerability, or on a ZAP FAIL. Reports go to `reports/security/<UTC>/`. Accepted ZAP warnings are listed with reasons in `deploy/security/zap-baseline.conf`.

### Authenticated DAST

```bash
make dast            # scripts/dast.sh --destructive-ok (disposable stacks only)
```

This runs OWASP ZAP's active API scan, signed in as the bootstrap administrator, against every endpoint in the OpenAPI definition except the login flow. **It sends attack payloads and changes data**, so never run it against an installation with real data; CI runs it on its throwaway stack. Turn rate limiting off for the scan (`GOVERNED_CODE_RATE_LIMIT_SCALE=0`). Any High alert that isn't listed in `deploy/security/zap-api.conf` fails the run.

## Load tests

```bash
scripts/load/run.sh --seed --rate 20 --duration 60s --cleanup
```

The script:
1. Seeds 300 repositories and 100,000 findings.
2. Signs in as the bootstrap administrator.
3. Runs a k6 mix of dashboard, findings browsing and filtering, search, SBOM and repository calls at a constant arrival rate.
4. Removes the synthetic data.

Thresholds: error rate below 1 %, list p95 below 800 ms, detail p95 below 300 ms, dashboard p95 below 1.5 s. Above 25 req/s from one user, raise `GOVERNED_CODE_RATE_LIMIT_SCALE` on the API for the test.

For tests at scale (10,000 repositories, 1 million findings and more) use a separate, disposable stack (`COMPOSE_PROJECT_NAME`, other host ports): `scripts/load/loadgen.sh seed` fills it, `scripts/load/loadgen.sh ingest` drives the worker API, and `scripts/load/scale.sh sweep|mixed|users` runs k6 against it. [PERFORMANCE.md](PERFORMANCE.md) has the commands, the results and the sizing derived from them.

## Key and credential rotation

- **Master key:** see [SECURITY.md](SECURITY.md#secrets-at-rest) (`governedcodectl rotate-master-key`).
- **Worker bootstrap token:** change `GOVERNED_CODE_WORKER_BOOTSTRAP_TOKEN`, then recreate `api` and the workers. Revoke old workers in **Scanners & workers**.
- **Organization worker registration tokens:** create a new token, give it to the workers, restart them, then revoke the old token (`governedcodectl worker-tokens revoke <slug> <id>`, or `POST /api/v1/worker-registration-tokens/{id}/revoke`; add `--revoke-workers` / `?revoke_workers=true` if the token may have leaked).
- **SCM, AI, SMTP, webhook, scan-target and ticket-system credentials:** replace them in the UI. They are write-only and re-encrypted on save.
- **Personal API tokens** expire after at most 90 days; users create a new token and revoke the old one under **API tokens**. Deactivating a user stops all their tokens.
