---
title: Troubleshooting: Platform
section: troubleshooting
order: 101
version: "1.0"
updated: 2026-11-20
summary: Database, queue, object storage, uploads, request handling and the generic API errors (32 codes, GC-PLAT-*)
---

# Troubleshooting: Platform

Quditmind Governed Code · status: Production-ready

> Generated from the Governed Code error catalogue (`backend/internal/platform/diag`) by `make docs-errors`. Do not edit by hand; change the catalogue and regenerate.

Database, queue, object storage, uploads, request handling and the generic API errors.

| Code | Title | Severity |
|---|---|---|
| [GC-PLAT-0001](#GC-PLAT-0001) | Unexpected internal error | error |
| [GC-PLAT-0002](#GC-PLAT-0002) | Invalid request | warning |
| [GC-PLAT-0003](#GC-PLAT-0003) | Validation failed | warning |
| [GC-PLAT-0004](#GC-PLAT-0004) | Resource not found | info |
| [GC-PLAT-0005](#GC-PLAT-0005) | Conflict with the current state | warning |
| [GC-PLAT-0006](#GC-PLAT-0006) | Unsupported content type | warning |
| [GC-PLAT-0007](#GC-PLAT-0007) | Request or file too large | warning |
| [GC-PLAT-0008](#GC-PLAT-0008) | Too many requests | warning |
| [GC-PLAT-0009](#GC-PLAT-0009) | Service temporarily unavailable | error |
| [GC-PLAT-0010](#GC-PLAT-0010) | Item no longer available | info |
| [GC-PLAT-1001](#GC-PLAT-1001) | Database unreachable | critical |
| [GC-PLAT-1002](#GC-PLAT-1002) | Database migrations pending | critical |
| [GC-PLAT-1003](#GC-PLAT-1003) | Queue and session store unreachable | critical |
| [GC-PLAT-1004](#GC-PLAT-1004) | Object storage error | error |
| [GC-PLAT-1005](#GC-PLAT-1005) | Uploads are not configured | warning |
| [GC-PLAT-1006](#GC-PLAT-1006) | Secret storage unavailable | error |
| [GC-PLAT-1007](#GC-PLAT-1007) | Feature not enabled | info |
| [GC-PLAT-1008](#GC-PLAT-1008) | Multi-tenancy is not enabled | info |
| [GC-PLAT-1009](#GC-PLAT-1009) | The default organization cannot be changed this way | warning |
| [GC-PLAT-1010](#GC-PLAT-1010) | Organization must be suspended first | warning |
| [GC-PLAT-1011](#GC-PLAT-1011) | Too many uploads in progress | warning |
| [GC-PLAT-1012](#GC-PLAT-1012) | Upload checksum mismatch | error |
| [GC-PLAT-1013](#GC-PLAT-1013) | Stored credential could not be decrypted | critical |
| [GC-PLAT-1014](#GC-PLAT-1014) | Stored object cannot be rewrapped with the current master key | error |
| [GC-PLAT-1015](#GC-PLAT-1015) | Source store rewrap stopped | warning |
| [GC-PLAT-1016](#GC-PLAT-1016) | Aggregate page busy | warning |
| [GC-PLAT-1017](#GC-PLAT-1017) | Aggregate query took too long | warning |
| [GC-PLAT-1401](#GC-PLAT-1401) | Deprecated PATHOS_* settings in use | warning |
| [GC-PLAT-1402](#GC-PLAT-1402) | API token with the PATHOS 3.x prefix | info |
| [GC-PLAT-1403](#GC-PLAT-1403) | Re-encryption of PATHOS 3.x data did not finish | warning |
| [GC-PLAT-1404](#GC-PLAT-1404) | 4.0 database upgrade step failed | critical |
| [GC-PLAT-1405](#GC-PLAT-1405) | 4.0 database upgrade needs the PostgreSQL superuser | error |

<a id="GC-PLAT-0001"></a>

## GC-PLAT-0001: Unexpected internal error

| | |
|---|---|
| Severity | error |
| Category | internal |
| HTTP status | 500 |
| AI help | offered |
| Short codes | `internal` |
| Raised in | internal/platform/httpx/httpx.go (WriteError, panic recovery) |

**What it means.** The server hit an error it does not classify. The details are logged on the server with the request ID; they are never sent to the client.

**Confirmed cause.** An unclassified server-side error. Shown as confirmed only when the failing check proves it; otherwise use the probable causes.

**Probable causes**

1. A database or storage call failed transiently
2. A defect in Governed Code for this request

**Impact.** The request did not complete. Nothing was changed unless the response said otherwise.

**How to fix**

1. Retry the action once.
2. If it fails again, look up the request ID in the API log (`docker compose logs api | grep <request_id>`).
3. Report the problem with the request ID and error code (Help → Report a problem).

**Verify**

1. Repeat the action; it completes without an error.


<a id="GC-PLAT-0002"></a>

## GC-PLAT-0002: Invalid request

| | |
|---|---|
| Severity | warning |
| Category | validation |
| HTTP status | 400 |
| AI help | not offered |
| Short codes | `invalid_request`, `method_not_allowed` |
| Raised in | internal/platform/httpx/httpx.go (BadRequest, DecodeJSON) |

**What it means.** The request body, query or path failed validation (malformed JSON, unknown field, missing or out-of-range value).

**Confirmed cause.** The request did not pass validation; the message names the field or rule. Confirmed automatically when this code is raised.

**Probable causes**

1. A required field is missing or has the wrong type
2. A client or script built for another Governed Code version

**Impact.** Nothing was changed.

**How to fix**

1. Correct the value named in the message.
2. For scripts, compare the request with the API reference of this version.

**Verify**

1. Send the corrected request; it succeeds.


<a id="GC-PLAT-0003"></a>

## GC-PLAT-0003: Validation failed

| | |
|---|---|
| Severity | warning |
| Category | validation |
| HTTP status | 422 |
| AI help | not offered |
| Short codes | `validation_failed`, `invalid_items` |
| Raised in | internal/review/decide.go, internal/repos/metadata.go, internal/repos/imports.go |

**What it means.** The request was well-formed but one or more values break a business rule. Per-field messages are in error.fields.

**Confirmed cause.** One or more fields break a validation rule (listed in error.fields). Confirmed automatically when this code is raised.

**Probable causes**

1. A value outside the allowed range or list
2. A referenced item was deleted or changed meanwhile

**Impact.** Nothing was changed.

**How to fix**

1. Fix each field listed in the form or in error.fields.
2. Reload the page if a referenced item may have changed.

**Verify**

1. Save again; the form is accepted.


<a id="GC-PLAT-0004"></a>

## GC-PLAT-0004: Resource not found

| | |
|---|---|
| Severity | info |
| Category | not-found |
| HTTP status | 404 |
| AI help | not offered |
| Short codes | `not_found`, `no_target_file` |
| Raised in | internal/platform/httpx/httpx.go (ErrNotFound) and every service's fail() |

**What it means.** The item does not exist, was deleted, or is outside what the caller may see (Governed Code answers 404 instead of 403 so it does not reveal other teams' or organizations' items).

**Confirmed cause.** No item with this identifier is visible to you. Confirmed automatically when this code is raised.

**Probable causes**

1. The item was deleted or archived
2. The link belongs to another organization or business unit
3. A mistyped identifier

**Impact.** Nothing was read or changed.

**How to fix**

1. Open the list page and search for the item.
2. Switch organization if the link came from another one.
3. Ask an administrator for access if you should see it.

**Verify**

1. The item opens from its list page.


<a id="GC-PLAT-0005"></a>

## GC-PLAT-0005: Conflict with the current state

| | |
|---|---|
| Severity | warning |
| Category | conflict |
| HTTP status | 409 |
| AI help | not offered |
| Short codes | `conflict` |
| Raised in | internal/platform/httpx/httpx.go (Conflict), database unique constraints |

**What it means.** The change conflicts with existing data: a duplicate name, an operation already running, or a state that does not allow it.

**Confirmed cause.** The item already exists or is in a state that does not allow this change (see the message). Confirmed automatically when this code is raised.

**Probable causes**

1. An item with the same name already exists
2. The same operation is already running
3. Someone else changed the item

**Impact.** Nothing was changed.

**How to fix**

1. Reload the page to see the current state.
2. Choose another name, or wait for the running operation to finish.

**Verify**

1. Retry after reloading; the change is accepted.


<a id="GC-PLAT-0006"></a>

## GC-PLAT-0006: Unsupported content type

| | |
|---|---|
| Severity | warning |
| Category | validation |
| HTTP status | 415 |
| AI help | not offered |
| Short codes | `unsupported_media_type` |
| Raised in | internal/platform/httpx/httpx.go (DecodeJSON), internal/scans/imports.go, internal/repos/importer.go |

**What it means.** The request's Content-Type is not one the endpoint accepts (JSON endpoints need application/json; uploads name their own types).

**Confirmed cause.** The Content-Type header does not match what the endpoint accepts. Confirmed automatically when this code is raised.

**Probable causes**

1. A script sends form data or text instead of JSON
2. A file upload with the wrong media type

**Impact.** Nothing was changed.

**How to fix**

1. Send the Content-Type named in the message (for JSON: application/json).

**Verify**

1. Repeat the request with the right header; it is accepted.


<a id="GC-PLAT-0007"></a>

## GC-PLAT-0007: Request or file too large

| | |
|---|---|
| Severity | warning |
| Category | capacity |
| HTTP status | 413 |
| AI help | not offered |
| Short codes | `too_large` |
| Raised in | internal/repos/uploads.go, internal/repos/webhooks.go, internal/scans/imports.go, internal/scans/worker_api.go, internal/review/evidence.go |

**What it means.** The body, upload, webhook payload or decompressed output exceeds the configured limit.

**Confirmed cause.** The payload exceeds the limit named in the message. Confirmed automatically when this code is raised.

**Probable causes**

1. A very large report, SBOM or archive
2. The size limit of this installation is lower than needed

**Impact.** The upload or request was rejected; nothing was stored.

**How to fix**

1. Split the upload or compress it where the endpoint accepts gzip.
2. An administrator can raise the limit (GOVERNED_CODE_UPLOAD_MAX_BYTES and related settings in docs/OPERATIONS.md).

**Verify**

1. Upload again; the request succeeds.


<a id="GC-PLAT-0008"></a>

## GC-PLAT-0008: Too many requests

| | |
|---|---|
| Severity | warning |
| Category | capacity |
| HTTP status | 429 |
| AI help | not offered |
| Short codes | `rate_limited` |
| Raised in | internal/platform/ratelimit/middleware.go |

**What it means.** The API rate limiter refused the request (per user, token or address, configured by GOVERNED_CODE_RATE_LIMIT_*).

**Confirmed cause.** Your requests exceeded the API rate limit. Confirmed automatically when this code is raised.

**Probable causes**

1. A script polls too often
2. Many people share one address behind a proxy

**Impact.** The request was not processed. Retrying after the Retry-After delay succeeds.

**How to fix**

1. Wait for the Retry-After delay, then retry.
2. Reduce polling in scripts (the CLI already backs off).
3. An administrator can tune GOVERNED_CODE_RATE_LIMIT_SCALE.

**Verify**

1. The next request after the delay succeeds.


<a id="GC-PLAT-0009"></a>

## GC-PLAT-0009: Service temporarily unavailable

| | |
|---|---|
| Severity | error |
| Category | availability |
| HTTP status | 503 |
| AI help | offered |
| Short codes | `unavailable` |
| Raised in | internal/review/evidence.go, internal/scans/fixprs.go, internal/scans/aifixes.go |

**What it means.** A dependency needed for this request is not available right now (an upstream service, the evidence store, or a background component).

**Confirmed cause.** A dependency of this request is unavailable. Shown as confirmed only when the failing check proves it; otherwise use the probable causes.

**Probable causes**

1. A container is restarting
2. The dependency named in the message is not configured

**Impact.** The request did not complete.

**How to fix**

1. Retry in a minute.
2. Check Help → System status.
3. An administrator checks `docker compose ps` and the API log for the request ID.

**Verify**

1. Retry; the request succeeds and System status is healthy.


<a id="GC-PLAT-0010"></a>

## GC-PLAT-0010: Item no longer available

| | |
|---|---|
| Severity | info |
| Category | not-found |
| HTTP status | 410 |
| AI help | not offered |
| Short codes | `gone` |
| Raised in | internal/review/evidence.go |

**What it means.** The item existed but its content was removed (for example review evidence deleted by retention).

**Confirmed cause.** The content was removed and cannot be served. Confirmed automatically when this code is raised.

**Probable causes**

1. Retention removed it
2. Someone deleted it

**Impact.** The content cannot be downloaded; metadata and audit records remain.

**How to fix**

1. Upload the evidence again if it is still needed.

**Verify**

1. The new item downloads.


<a id="GC-PLAT-1001"></a>

## GC-PLAT-1001: Database unreachable

| | |
|---|---|
| Severity | critical |
| Category | availability |
| HTTP status | 503 |
| AI help | offered |
| Raised in | internal/server/server.go (readiness), cmd/governedcode/main.go (healthcheck) |

**What it means.** PostgreSQL did not answer the readiness ping (GET /readyz) or a health check.

**Confirmed cause.** The API cannot reach PostgreSQL. Shown as confirmed only when the failing check proves it; otherwise use the probable causes.

**Probable causes**

1. The postgres container is stopped or restarting
2. Wrong GOVERNED_CODE_DATABASE_URL credentials or host
3. The database ran out of disk or connections

**Impact.** No page or API call that reads data works; scans and jobs stop.

**How to fix**

1. Check `docker compose ps postgres` and `docker compose logs postgres`.
2. Check free disk space on the database volume.
3. Check GOVERNED_CODE_DATABASE_URL in .env and restart api, jobs and scheduler.

**Verify**

1. `curl -s https://<host>/readyz` shows postgres "ok".


<a id="GC-PLAT-1002"></a>

## GC-PLAT-1002: Database migrations pending

| | |
|---|---|
| Severity | critical |
| Category | configuration |
| HTTP status | 503 |
| AI help | offered |
| Raised in | internal/server/server.go (readiness) |

**What it means.** The schema version is lower than the version this API build expects (GET /readyz).

**Confirmed cause.** Migrations newer than the database schema are not applied. Confirmed automatically when this code is raised.

**Probable causes**

1. The upgrade ran without the migrate step
2. The migrate container failed

**Impact.** The API reports not ready; features that use new tables fail.

**How to fix**

1. Run `docker compose run --rm migrate` (or deploy/scripts/upgrade.sh).
2. Read the migrate log if it fails.

**Verify**

1. `governedcodectl migrate-status` shows current = latest and /readyz is ready.


<a id="GC-PLAT-1003"></a>

## GC-PLAT-1003: Queue and session store unreachable

| | |
|---|---|
| Severity | critical |
| Category | availability |
| HTTP status | 503 |
| AI help | offered |
| Raised in | internal/server/server.go (readiness) |

**What it means.** Redis (sessions, rate limits, login flows) did not answer the readiness ping.

**Confirmed cause.** The API cannot reach Redis. Shown as confirmed only when the failing check proves it; otherwise use the probable causes.

**Probable causes**

1. The redis container is stopped or restarting
2. Wrong GOVERNED_CODE_REDIS_URL or password

**Impact.** Sign-in and sessions fail; rate limiting is unavailable.

**How to fix**

1. Check `docker compose ps redis` and its log.
2. Check GOVERNED_CODE_REDIS_URL in .env and restart the API.

**Verify**

1. /readyz shows redis "ok" and sign-in works.


<a id="GC-PLAT-1004"></a>

## GC-PLAT-1004: Object storage error

| | |
|---|---|
| Severity | error |
| Category | availability |
| HTTP status | 502 |
| AI help | offered |
| Short codes | `object_storage_error` |
| Raised in | internal/tenancy/http.go, internal/platform/objstore |

**What it means.** Reading or deleting a stored object (scan artifacts, snapshots, evidence) in the S3-compatible store failed.

**Confirmed cause.** The object store refused or failed the request. Shown as confirmed only when the failing check proves it; otherwise use the probable causes.

**Probable causes**

1. The bucket is unreachable or the endpoint changed
2. The access key was rotated or lacks permission
3. The object was removed outside Governed Code

**Impact.** Artifacts cannot be downloaded or deleted; organization deletion stops before removing data.

**How to fix**

1. Check GOVERNED_CODE_S3_* settings and that the bucket exists.
2. Check the store's own log for denied requests.
3. Retry the operation.

**Verify**

1. Download a scan artifact; it succeeds.


<a id="GC-PLAT-1005"></a>

## GC-PLAT-1005: Uploads are not configured

| | |
|---|---|
| Severity | warning |
| Category | configuration |
| HTTP status | 503 |
| AI help | not offered |
| Short codes | `uploads_unavailable`, `import:uploads_unavailable` |
| Raised in | internal/repos/uploads.go, internal/repos/imports.go |

**What it means.** Local source uploads need the encrypted source store, which is not configured on this server.

**Confirmed cause.** This server has no source store for uploads. Confirmed automatically when this code is raised.

**Probable causes**

1. GOVERNED_CODE_SOURCE_STORE_DIR (or its volume) is not set

**Impact.** Archive and folder uploads are unavailable; SCM imports still work.

**How to fix**

1. An administrator configures the source store (docs/OPERATIONS.md) and restarts the API.

**Verify**

1. Start an upload; it is accepted.


<a id="GC-PLAT-1006"></a>

## GC-PLAT-1006: Secret storage unavailable

| | |
|---|---|
| Severity | error |
| Category | configuration |
| HTTP status | 409 |
| AI help | not offered |
| Short codes | `secrets_unavailable` |
| Raised in | internal/notify/webhooks.go |

**What it means.** Saving a credential needs the master key (GOVERNED_CODE_MASTER_KEY); the secret store is not available.

**Confirmed cause.** The encrypted secret store is not configured on this server. Confirmed automatically when this code is raised.

**Probable causes**

1. GOVERNED_CODE_MASTER_KEY is missing from the environment of this service

**Impact.** Webhook signing secrets and other credentials cannot be stored.

**How to fix**

1. Set GOVERNED_CODE_MASTER_KEY (generate with `governedcodectl gen-key`) and restart.

**Verify**

1. Save the webhook again; it is accepted.


<a id="GC-PLAT-1007"></a>

## GC-PLAT-1007: Feature not enabled

| | |
|---|---|
| Severity | info |
| Category | configuration |
| HTTP status | 404 |
| AI help | not offered |
| Short codes | `feature_disabled` |
| Raised in | internal/featureflags/flags.go |

**What it means.** The module is behind a feature flag that is off for this organization (feature flags are off by default until the module is approved).

**Confirmed cause.** The feature flag named in the message is off for your organization. Confirmed automatically when this code is raised.

**Probable causes**

1. The module has not been enabled by an administrator

**Impact.** The module's pages and API answer as unavailable.

**How to fix**

1. An administrator with settings.manage enables the flag (Administration → Feature flags, or PUT /api/v1/admin/feature-flags).

**Verify**

1. GET /api/v1/meta lists the flag as true and the page opens.


<a id="GC-PLAT-1008"></a>

## GC-PLAT-1008: Multi-tenancy is not enabled

| | |
|---|---|
| Severity | info |
| Category | configuration |
| HTTP status | 404 |
| AI help | not offered |
| Short codes | `multi_tenancy_disabled` |
| Raised in | internal/tenancy/http.go |

**What it means.** Installation administration (organizations) is available only when multi-tenancy is enabled.

**Confirmed cause.** This installation runs as a single organization. Confirmed automatically when this code is raised.

**Probable causes**

1. `governedcodectl multi-tenancy enable` was not run

**Impact.** Organizations cannot be created or managed.

**How to fix**

1. Follow docs/MULTI_TENANCY.md: run `governedcodectl multi-tenancy enable` and restart api, jobs and scheduler.

**Verify**

1. `governedcodectl multi-tenancy status` reports enabled.


<a id="GC-PLAT-1009"></a>

## GC-PLAT-1009: The default organization cannot be changed this way

| | |
|---|---|
| Severity | warning |
| Category | conflict |
| HTTP status | 409 |
| AI help | not offered |
| Short codes | `default_organization` |
| Raised in | internal/tenancy/http.go |

**What it means.** The default organization (GOVERNED_CODE_ORG_SLUG) cannot be suspended or deleted.

**Confirmed cause.** The target is the installation's default organization. Confirmed automatically when this code is raised.

**Probable causes**

1. The default organization was selected by mistake

**Impact.** Nothing was changed.

**How to fix**

1. Select another organization, or change GOVERNED_CODE_ORG_SLUG first.

**Verify**

1. The intended organization shows the new status.


<a id="GC-PLAT-1010"></a>

## GC-PLAT-1010: Organization must be suspended first

| | |
|---|---|
| Severity | warning |
| Category | conflict |
| HTTP status | 409 |
| AI help | not offered |
| Short codes | `not_suspended` |
| Raised in | internal/tenancy/http.go |

**What it means.** An organization is deleted only after it is suspended.

**Confirmed cause.** The organization is active. Confirmed automatically when this code is raised.

**Probable causes**

1. The suspend step was skipped

**Impact.** Nothing was deleted.

**How to fix**

1. Suspend the organization, then delete it with its slug as confirmation.

**Verify**

1. The organization is listed as deleted in the installation audit log.


<a id="GC-PLAT-1011"></a>

## GC-PLAT-1011: Too many uploads in progress

| | |
|---|---|
| Severity | warning |
| Category | capacity |
| HTTP status | 429 |
| AI help | not offered |
| Short codes | `too_many_uploads` |
| Raised in | internal/repos/uploads.go |

**What it means.** A user may have a limited number of unfinished chunked uploads.

**Confirmed cause.** You reached the limit of unfinished uploads. Confirmed automatically when this code is raised.

**Probable causes**

1. Earlier uploads were abandoned before completion

**Impact.** New uploads are refused until older ones finish or expire.

**How to fix**

1. Finish or cancel the open uploads, or wait for them to expire.

**Verify**

1. Start the upload again; it is accepted.


<a id="GC-PLAT-1012"></a>

## GC-PLAT-1012: Upload checksum mismatch

| | |
|---|---|
| Severity | error |
| Category | integrity |
| HTTP status | 422 |
| AI help | not offered |
| Short codes | `checksum_mismatch`, `import:checksum_mismatch` |
| Raised in | internal/repos/uploads.go |

**What it means.** The SHA-256 of the received upload differs from the checksum the client declared.

**Confirmed cause.** The uploaded bytes do not match the declared SHA-256. Confirmed automatically when this code is raised.

**Probable causes**

1. The upload was corrupted or truncated in transit
2. The client computed the checksum of another file

**Impact.** The upload was discarded.

**How to fix**

1. Upload the file again.
2. Check the file's sha256sum before uploading.

**Verify**

1. The upload completes and the import starts.


<a id="GC-PLAT-1013"></a>

## GC-PLAT-1013: Stored credential could not be decrypted

| | |
|---|---|
| Severity | critical |
| Category | integrity |
| HTTP status | 500 |
| AI help | offered |
| Raised in | internal/platform/crypto/envelope.go (ErrDecrypt), internal/secrets |

**What it means.** A secret's envelope encryption check failed (wrong master key, or the ciphertext was moved or altered).

**Confirmed cause.** Decryption of a stored credential failed. Shown as confirmed only when the failing check proves it; otherwise use the probable causes.

**Probable causes**

1. GOVERNED_CODE_MASTER_KEY changed without `governedcodectl rotate-master-key`
2. The database was restored with another installation's key

**Impact.** Every connection that uses the credential fails until it is re-entered or the right key is restored.

**How to fix**

1. Restore the previous GOVERNED_CODE_MASTER_KEY (keep both keys during rotation).
2. Otherwise re-enter the credential on the connection.

**Verify**

1. Test the connection; it succeeds.


<a id="GC-PLAT-1014"></a>

## GC-PLAT-1014: Stored object cannot be rewrapped with the current master key

| | |
|---|---|
| Severity | error |
| Category | integrity |
| HTTP status | none (background work and logs) |
| AI help | not offered |
| Raised in | internal/keyrotation/sources.go, internal/platform/sourcestore/rewrap.go |

**What it means.** `governedcodectl rewrap-sources` could not re-seal the data key of a stored source archive, snapshot or Human Eye evidence file: its master key version is not configured, or its header failed the integrity check.

**Confirmed cause.** Opening the object's data key failed (the log line names the object key and the key version found in its header). Shown as confirmed only when the failing check proves it; otherwise use the probable causes.

**Probable causes**

1. A previous master key was removed from GOVERNED_CODE_MASTER_KEYS_PREVIOUS before every object was rewrapped
2. The object was altered, truncated or copied to another key on disk or in the bucket

**Impact.** The object stays on its old key version (or is unreadable). Imports, scans or evidence downloads that need it fail; the run continues with the other objects.

**How to fix**

1. If the key version is not configured: add that version back to GOVERNED_CODE_MASTER_KEYS_PREVIOUS and run `governedcodectl rewrap-sources` again.
2. If the object is corrupt: re-import the repository or re-upload the evidence; the damaged object is replaced by the new one.

**Verify**

1. `governedcodectl rewrap-sources --dry-run` reports `remaining=map[]` for every store.


<a id="GC-PLAT-1015"></a>

## GC-PLAT-1015: Source store rewrap stopped

| | |
|---|---|
| Severity | warning |
| Category | internal |
| HTTP status | none (background work and logs) |
| AI help | offered |
| Raised in | internal/keyrotation/sources.go |

**What it means.** `governedcodectl rewrap-sources` stopped before it reached the end of a store. Progress up to the last checkpoint is kept in the installation audit log.

**Confirmed cause.** Listing, reading or writing the store failed, or the command was interrupted (see the log line with this code). Shown as confirmed only when the failing check proves it; otherwise use the probable causes.

**Probable causes**

1. The object store or the sources volume was unreachable or full
2. The command was stopped (Ctrl+C, container stopped)
3. The database was unreachable when the checkpoint was written

**Impact.** Objects after the checkpoint still need the previous master key. Nothing is lost: objects are replaced only after their new copy is complete.

**How to fix**

1. Fix the cause and run `governedcodectl rewrap-sources` again: it resumes after the last checkpoint (`--restart` scans from the beginning).

**Verify**

1. The command ends with "every stored object uses the current master key".


<a id="GC-PLAT-1016"></a>

## GC-PLAT-1016: Aggregate page busy

| | |
|---|---|
| Severity | warning |
| Category | capacity |
| HTTP status | 503 |
| AI help | not offered |
| Short codes | `aggregate_busy` |
| Raised in | internal/platform/admission |

**What it means.** The API runs a limited number of aggregate requests (dashboard, executive report, posture, lifecycle overview, SBOM inventory, saved and preview reports) at a time; this request waited for a free slot longer than allowed and was turned away.

**Confirmed cause.** Every slot for aggregate requests was in use for longer than the queue wait. Confirmed automatically when this code is raised.

**Probable causes**

1. Many users opened dashboards or reports at the same time
2. Aggregate queries are slow on a large dataset or an undersized database
3. GOVERNED_CODE_AGGREGATE_CONCURRENCY is set low for the load

**Impact.** Only this page was not computed; lists, details and scans are not affected. The response carries Retry-After.

**How to fix**

1. Reload the page after a few seconds.
2. If it happens often, check the database load and the aggregate timings (docs/OPERATIONS.md, "Aggregate pages"), then raise GOVERNED_CODE_AGGREGATE_CONCURRENCY or the database resources.

**Verify**

1. The page loads; the API log shows no further error_code=GC-PLAT-1016 lines.


<a id="GC-PLAT-1017"></a>

## GC-PLAT-1017: Aggregate query took too long

| | |
|---|---|
| Severity | warning |
| Category | capacity |
| HTTP status | 503 |
| AI help | not offered |
| Short codes | `query_timeout` |
| Raised in | internal/platform/httpx (statement_timeout from internal/platform/admission) |

**What it means.** A database statement of an aggregate page ran longer than GOVERNED_CODE_AGGREGATE_TIMEOUT and PostgreSQL cancelled it (statement_timeout).

**Confirmed cause.** PostgreSQL cancelled a statement of this page after the aggregate timeout. Confirmed automatically when this code is raised.

**Probable causes**

1. The filters select a very large share of the findings
2. The finding rollups are disabled (GOVERNED_CODE_FINDING_ROLLUPS=off) on a large dataset
3. The database is overloaded or short of memory

**Impact.** Only this page was not computed; nothing was changed.

**How to fix**

1. Narrow the filters (shorter period, one business unit) and retry.
2. Check that the finding rollups are on and the jobs service is running (docs/OPERATIONS.md, "Aggregate pages").
3. Raise GOVERNED_CODE_AGGREGATE_TIMEOUT or the database resources if the page is needed as is.

**Verify**

1. The page loads within the timeout.


<a id="GC-PLAT-1401"></a>

## GC-PLAT-1401: Deprecated PATHOS_* settings in use

| | |
|---|---|
| Severity | warning |
| Category | configuration |
| HTTP status | none (background work and logs) |
| AI help | not offered |
| Raised in | internal/platform/envcompat |

**What it means.** The process was configured with PATHOS_* environment variables. Governed Code reads them as aliases of the GOVERNED_CODE_* names; when both are set, the new name wins.

**Confirmed cause.** At least one PATHOS_* variable was found in the environment. Confirmed automatically when this code is raised.

**Probable causes**

1. An installation upgraded from PATHOS 3.x without deploy/scripts/upgrade.sh (which renames the variables in .env)
2. Kubernetes or systemd configuration written for PATHOS 3.x
3. A CI pipeline that sets PATHOS_URL or PATHOS_TOKEN for the CLI

**Impact.** None yet: the values are used. The aliases will be removed in a later major release.

**How to fix**

1. Rename every PATHOS_<NAME> variable to GOVERNED_CODE_<NAME> (deploy/scripts/upgrade.sh does it for .env, keeping a backup).
2. Remove the old variable once the new one is set.

**Verify**

1. Restart the service; the log no longer shows GC-PLAT-1401.


<a id="GC-PLAT-1402"></a>

## GC-PLAT-1402: API token with the PATHOS 3.x prefix

| | |
|---|---|
| Severity | info |
| Category | authentication |
| HTTP status | none (background work and logs) |
| AI help | not offered |
| Raised in | internal/auth (token lookup) |

**What it means.** A REST API token created before 4.0 (prefix pathos_pat_) was used. It is still accepted and validated exactly like a new token.

**Confirmed cause.** A request authenticated with a pathos_pat_ token. Confirmed automatically when this code is raised.

**Probable causes**

1. A CI pipeline, IDE plugin or script still uses a token created in PATHOS 3.x

**Impact.** None yet. Tokens with the old prefix will stop working in a later major release.

**How to fix**

1. Rotate the token (Settings > API tokens > Rotate, or POST /api/v1/me/tokens/{id}/rotate): the new token has the governedcode_pat_ prefix and the same name, scopes and expiry.
2. Update the clients that use it.

**Verify**

1. The token list no longer marks the token as "old prefix".


<a id="GC-PLAT-1403"></a>

## GC-PLAT-1403: Re-encryption of PATHOS 3.x data did not finish

| | |
|---|---|
| Severity | warning |
| Category | integrity |
| HTTP status | none (background work and logs) |
| AI help | offered |
| Raised in | internal/upgrade (re-encryption job), cmd/governedcodectl |

**What it means.** Credentials and AI evidence encrypted by PATHOS 3.x are bound to the old associated-data label. They stay readable (Governed Code tries the new label, then the old one) and a background job in the jobs service re-encrypts them under the new label. A row could not be re-encrypted.

**Confirmed cause.** The re-encryption job reported rows it could not decrypt with either label. Shown as confirmed only when the failing check proves it; otherwise use the probable causes.

**Probable causes**

1. The row was encrypted with a master key version that is no longer configured (GOVERNED_CODE_MASTER_KEYS_PREVIOUS)
2. The row was altered or copied from another installation

**Impact.** The affected credentials cannot be used until they are re-entered; everything else is re-encrypted. The job retries every hour.

**How to fix**

1. Run `governedcodectl upgrade reencrypt --dry-run` to list the rows that fail.
2. Add the missing previous master key to GOVERNED_CODE_MASTER_KEYS_PREVIOUS, or re-enter the credential on its connection.

**Verify**

1. `governedcodectl upgrade status` shows 0 rows left under the old label.


<a id="GC-PLAT-1404"></a>

## GC-PLAT-1404: 4.0 database upgrade step failed

| | |
|---|---|
| Severity | critical |
| Category | internal |
| HTTP status | none (background work and logs) |
| AI help | offered |
| Raised in | internal/upgrade (database step), cmd/governedcodectl |

**What it means.** On the first start of 4.0 the migrate service renames the PATHOS 3.x database objects (roles pathos_owner and pathos_app, database pathos, functions, triggers and policies) to their Governed Code names before applying migrations. A step failed; the steps done so far are kept and the next start resumes.

**Confirmed cause.** A statement of the upgrade step returned an error. Shown as confirmed only when the failing check proves it; otherwise use the probable causes.

**Probable causes**

1. Another session kept the old database open (a 3.x service that was not stopped)
2. The superuser password (POSTGRES_SUPERUSER_PASSWORD) is wrong
3. Both the old and the new role or database exist (a partial manual rename)

**Impact.** The migrate service exits with an error, so api, jobs and scheduler do not start. No data is lost.

**How to fix**

1. Read `docker compose logs migrate` for the failed step.
2. Run `docker compose run --rm migrate --dry-run` to see what is left to do.
3. Fix the cause and start again (`docker compose up -d`); or roll back as described in docs/UPGRADING-4.0.md.

**Verify**

1. `docker compose run --rm migrate --dry-run` reports nothing to do, and migrate completes.


<a id="GC-PLAT-1405"></a>

## GC-PLAT-1405: 4.0 database upgrade needs the PostgreSQL superuser

| | |
|---|---|
| Severity | error |
| Category | configuration |
| HTTP status | none (background work and logs) |
| AI help | not offered |
| Raised in | internal/upgrade (database step) |

**What it means.** The database still has the PATHOS 3.x names, and renaming roles and the database needs a superuser connection (GOVERNED_CODE_UPGRADE_DATABASE_URL), which is not configured.

**Confirmed cause.** The legacy role or database exists and no superuser connection is configured. Shown as confirmed only when the failing check proves it; otherwise use the probable causes.

**Probable causes**

1. A deployment other than the bundled Compose file (the Compose migrate service sets it from POSTGRES_SUPERUSER_PASSWORD)
2. An external PostgreSQL service where the application has no superuser

**Impact.** Migrations do not run and the services do not start.

**How to fix**

1. Set GOVERNED_CODE_UPGRADE_DATABASE_URL for the migrate run (a role with CREATEROLE that owns the database, or a superuser).
2. Or rename the roles and the database yourself (docs/UPGRADING-4.0.md, "Manual database rename") and start again.

**Verify**

1. migrate completes and logs "4.0 database upgrade: done".

