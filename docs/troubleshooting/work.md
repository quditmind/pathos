---
title: Troubleshooting: Workers
section: troubleshooting
order: 111
version: "1.0"
updated: 2026-11-20
summary: Scan workers: registration, leases, sandbox and result uploads (10 codes, GC-WORK-*)
---

# Troubleshooting: Workers

Quditmind Governed Code · status: Production-ready

> Generated from the Governed Code error catalogue (`backend/internal/platform/diag`) by `make docs-errors`. Do not edit by hand; change the catalogue and regenerate.

Scan workers: registration, leases, sandbox and result uploads.

| Code | Title | Severity |
|---|---|---|
| [GC-WORK-1001](#GC-WORK-1001) | Worker revoked | warning |
| [GC-WORK-1002](#GC-WORK-1002) | Worker lost the job lease | warning |
| [GC-WORK-1003](#GC-WORK-1003) | Worker registration refused | error |
| [GC-WORK-1004](#GC-WORK-1004) | Worker sandbox unavailable | warning |
| [GC-WORK-1005](#GC-WORK-1005) | Worker could not upload a result | error |
| [GC-WORK-1006](#GC-WORK-1006) | Worker offline | warning |
| [GC-WORK-1007](#GC-WORK-1007) | Worker registration token is for another organization | error |
| [GC-WORK-1008](#GC-WORK-1008) | Network isolation for a network: none tool is unavailable | error |
| [GC-WORK-1009](#GC-WORK-1009) | ClamAV gate refused a command | warning |
| [GC-WORK-1010](#GC-WORK-1010) | Scanner cache volume belongs to another organization or worker family | error |

<a id="GC-WORK-1001"></a>

## GC-WORK-1001: Worker revoked

| | |
|---|---|
| Severity | warning |
| Category | authorization |
| HTTP status | 403 |
| AI help | not offered |
| Short codes | `worker_revoked` |
| Raised in | internal/scans/worker_api.go |

**What it means.** An administrator revoked the worker; its token no longer works.

**Confirmed cause.** The worker's registration was revoked. Confirmed automatically when this code is raised.

**Probable causes**

1. The worker was revoked on purpose
2. A replaced host still runs the old worker

**Impact.** The worker takes no more scans.

**How to fix**

1. Stop the old worker.
2. To bring it back, delete its state and register it again with the bootstrap token.

**Verify**

1. The worker shows online in Configurations → Scanners & workers.


<a id="GC-WORK-1002"></a>

## GC-WORK-1002: Worker lost the job lease

| | |
|---|---|
| Severity | warning |
| Category | conflict |
| HTTP status | 409 |
| AI help | offered |
| Short codes | `lease_lost` |
| Raised in | internal/scans/worker_api.go, internal/scans/fixprs.go, internal/scans/aifixes.go |

**What it means.** The worker reported on a job that is no longer leased to it (the lease expired and the job was requeued or reassigned).

**Confirmed cause.** The job is not leased by this worker. Confirmed automatically when this code is raised.

**Probable causes**

1. The worker paused longer than the lease (heartbeats missed)
2. An administrator revoked the worker

**Impact.** The worker's result for this job is discarded; the job runs again elsewhere.

**How to fix**

1. Check the worker's CPU and memory; long pauses mean an overloaded host.

**Verify**

1. The job completes on the next attempt.


<a id="GC-WORK-1003"></a>

## GC-WORK-1003: Worker registration refused

| | |
|---|---|
| Severity | error |
| Category | authentication |
| HTTP status | 401 |
| AI help | offered |
| Raised in | internal/scans/worker_api.go (register) |

**What it means.** Registration needs a valid registration token (an organization registration token, or the installation bootstrap token GOVERNED_CODE_WORKER_BOOTSTRAP_TOKEN for the default organization) and an active organization.

**Confirmed cause.** The bootstrap token or the organization in the registration is not valid. Confirmed automatically when this code is raised.

**Probable causes**

1. The worker uses another bootstrap token than the API
2. The organization registration token was revoked or has expired
3. GOVERNED_CODE_WORKER_ORGANIZATION names an unknown or suspended organization

**Impact.** The worker cannot take scans.

**How to fix**

1. Set the same GOVERNED_CODE_WORKER_BOOTSTRAP_TOKEN on the API and the worker, or give the worker a current registration token of its organization.
2. Check the worker's organization slug.

**Verify**

1. The worker log shows "registered" and it appears online.


<a id="GC-WORK-1004"></a>

## GC-WORK-1004: Worker sandbox unavailable

| | |
|---|---|
| Severity | warning |
| Category | configuration |
| HTTP status | none (background work and logs) |
| AI help | offered |
| Raised in | internal/worker/agent.go |

**What it means.** The worker could not open the shared sandbox directory (GOVERNED_CODE_SANDBOX_DIR) of its sandbox runner container (`governedcode-worker sandbox-runner`), so tools that run repository code (fuzzing harnesses) are skipped.

**Confirmed cause.** The worker's sandbox could not be opened. Shown as confirmed only when the failing check proves it; otherwise use the probable causes.

**Probable causes**

1. The sandbox runner service (for example worker-fuzz-sandbox) is not running
2. The shared sandbox volume is not mounted in both containers
3. Another worker already uses the same sandbox directory

**Impact.** Scans run, but sandboxed tools are skipped (scans may be partial).

**How to fix**

1. Start the sandbox runner service with the worker (docs/OPERATIONS.md, "Fuzzing worker").
2. Check the worker log line "sandbox unavailable" for the reason.

**Verify**

1. The worker log no longer reports the sandbox as unavailable.


<a id="GC-WORK-1005"></a>

## GC-WORK-1005: Worker could not upload a result

| | |
|---|---|
| Severity | error |
| Category | connectivity |
| HTTP status | none (background work and logs) |
| AI help | offered |
| Raised in | internal/worker/agent.go, internal/worker/fixpr.go, internal/worker/aifix.go |

**What it means.** Uploading a tool result or completing the job to the internal worker API failed.

**Confirmed cause.** The upload to the worker API failed (see the worker log). Shown as confirmed only when the failing check proves it; otherwise use the probable causes.

**Probable causes**

1. The API is restarting
2. The result exceeds the upload limit
3. A network problem between worker and API

**Impact.** Results of the tool are lost for this attempt; the job is retried or ends partial.

**How to fix**

1. Check connectivity from the worker to GOVERNED_CODE_API_URL.
2. Check the API log at the same time.

**Verify**

1. A new scan uploads all results.


<a id="GC-WORK-1006"></a>

## GC-WORK-1006: Worker offline

| | |
|---|---|
| Severity | warning |
| Category | availability |
| HTTP status | none (background work and logs) |
| AI help | offered |
| Raised in | internal/scans/worker_api.go (online window), internal/notify |

**What it means.** A registered worker has not sent a heartbeat within the online window; an administrator notification is sent once.

**Confirmed cause.** The worker stopped polling the API. Shown as confirmed only when the failing check proves it; otherwise use the probable causes.

**Probable causes**

1. The worker container stopped
2. The worker host lost network access

**Impact.** Scans that need this worker's tools wait in the queue.

**How to fix**

1. Start the worker (`docker compose up -d worker-core` or its family).
2. Check its log for the last error.

**Verify**

1. The worker shows online again.


<a id="GC-WORK-1007"></a>

## GC-WORK-1007: Worker registration token is for another organization

| | |
|---|---|
| Severity | error |
| Category | authorization |
| HTTP status | 403 |
| AI help | offered |
| Short codes | `worker_token_other_organization` |
| Raised in | internal/scans/worker_api.go (register), internal/scans/worker_tokens.go |

**What it means.** A worker named an organization (GOVERNED_CODE_WORKER_ORGANIZATION) that its registration token does not belong to. An organization registration token registers workers of its own organization only; the installation bootstrap token (GOVERNED_CODE_WORKER_BOOTSTRAP_TOKEN) registers workers of the default organization only (3.0.3).

**Confirmed cause.** The registration token belongs to another organization than the one the worker named. Confirmed automatically when this code is raised.

**Probable causes**

1. A worker of a second organization still uses the installation bootstrap token (it worked for every organization before 3.0.3)
2. The worker was given another organization's registration token

**Impact.** The worker cannot register and takes no scans.

**How to fix**

1. Create a registration token for the organization (`governedcodectl worker-tokens create <org-slug> <name>` or POST /api/v1/worker-registration-tokens as an administrator of that organization) and set it as the worker's GOVERNED_CODE_WORKER_BOOTSTRAP_TOKEN.
2. Check the worker's GOVERNED_CODE_WORKER_ORGANIZATION.

**Verify**

1. The worker log shows "registered" and it appears online in its organization.


<a id="GC-WORK-1008"></a>

## GC-WORK-1008: Network isolation for a network: none tool is unavailable

| | |
|---|---|
| Severity | error |
| Category | configuration |
| HTTP status | none (background work and logs) |
| AI help | offered |
| Raised in | internal/worker/netns.go |

**What it means.** Tools whose manifest declares network: none run in a network namespace of their own (no interface other than loopback). The worker could not create one, so it refuses to run these tools rather than run them with the worker's network access.

**Confirmed cause.** Creating a user and network namespace for the tool failed (see the worker log line "tool network isolation unavailable"). Shown as confirmed only when the failing check proves it; otherwise use the probable causes.

**Probable causes**

1. The worker container runs with Docker's default seccomp profile instead of deploy/security/seccomp-worker.json (it blocks namespace creation)
2. The host forbids unprivileged user namespaces (kernel.unprivileged_userns_clone=0, user.max_user_namespaces=0, or an AppArmor/SELinux policy)
3. Kubernetes: the pod has no seccomp profile that allows user namespaces

**Impact.** Tools that declare network: none fail in every scan on this worker (the scan ends partial).

**How to fix**

1. Use the docker-compose.yml of this release (it sets security_opt seccomp=deploy/security/seccomp-worker.json on every worker).
2. Allow unprivileged user namespaces on the host.
3. Only if neither is possible and you accept tools reaching the worker's networks: set GOVERNED_CODE_TOOL_NETWORK_ISOLATION=off (docs/SECURITY.md).

**Verify**

1. The worker log shows "tool network isolation: enforced" at start.


<a id="GC-WORK-1009"></a>

## GC-WORK-1009: ClamAV gate refused a command

| | |
|---|---|
| Severity | warning |
| Category | security |
| HTTP status | none (background work and logs) |
| AI help | not offered |
| Raised in | internal/ingest/clamgate.go |

**What it means.** The ClamAV gate in front of clamd forwards only stream scans (INSTREAM), PING and VERSION. A client sent another command (for example SHUTDOWN, RELOAD or a file-system scan), which was refused.

**Confirmed cause.** A connection to the ClamAV gate sent a command that is not allowed. Shown as confirmed only when the failing check proves it; otherwise use the probable causes.

**Probable causes**

1. A process on one of clamav's networks tried to control clamd
2. A third-party client that uses other clamd commands was pointed at the gate

**Impact.** None for Governed Code scans; the command did not reach clamd.

**How to fix**

1. Check which container connected (the gate logs the client address).
2. Investigate an unexpected client as a security event.

**Verify**

1. No further refusals are logged.


<a id="GC-WORK-1010"></a>

## GC-WORK-1010: Scanner cache volume belongs to another organization or worker family

| | |
|---|---|
| Severity | error |
| Category | configuration |
| HTTP status | none (background work and logs) |
| AI help | offered |
| Raised in | internal/worker/cacheowner.go |

**What it means.** Every organization and worker family has its own scanner cache (vulnerability databases, tool caches), because the tools a worker runs write to it. A worker records its organization and family in the cache (.governedcode-cache-owner) the first time it uses it, and refuses to start with a cache that records another one.

**Confirmed cause.** The cache directory (GOVERNED_CODE_CACHE_DIR, /cache) records another organization or worker family than this worker's. Confirmed automatically when this code is raised.

**Probable causes**

1. An edited Compose file mounts one cache volume into workers of several families
2. Workers of two organizations use the same volume or PersistentVolumeClaim
3. GOVERNED_CODE_WORKER_ORGANIZATION or GOVERNED_CODE_WORKER_FAMILY of the worker was changed

**Impact.** The worker does not start, so it cannot read or poison another organization's or family's cache.

**How to fix**

1. Give the worker its own cache volume (docker-compose.yml of 3.0.3 has one per family: scanner_cache_<family>; run another organization's workers as their own Compose project).
2. If the organization or family of the worker was changed on purpose, give it a new, empty cache volume.

**Verify**

1. The worker starts and registers.

