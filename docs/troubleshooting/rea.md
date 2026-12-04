---
title: Troubleshooting: Reverse engineering
section: troubleshooting
order: 109
version: "1.0"
updated: 2026-11-20
summary: Binary and artifact reverse engineering (17 codes, GC-REA-*)
---

# Troubleshooting: Reverse engineering

Quditmind Governed Code · status: Production-ready

> Generated from the Governed Code error catalogue (`backend/internal/platform/diag`) by `make docs-errors`. Do not edit by hand; change the catalogue and regenerate.

Binary and artifact reverse engineering.

| Code | Title | Severity |
|---|---|---|
| [GC-REA-1001](#GC-REA-1001) | Artifact refused: not from your own builds | warning |
| [GC-REA-1002](#GC-REA-1002) | No reverse-engineering worker online | warning |
| [GC-REA-1003](#GC-REA-1003) | The analysis failed in the sandbox | error |
| [GC-REA-1004](#GC-REA-1004) | The analysis timed out | warning |
| [GC-REA-1005](#GC-REA-1005) | Invalid analysis document | error |
| [GC-REA-1006](#GC-REA-1006) | Not an analysable artifact | warning |
| [GC-REA-1007](#GC-REA-1007) | Authorisations are disabled by the input policy | warning |
| [GC-REA-1008](#GC-REA-1008) | No source snapshot for the artifact's commit | info |
| [GC-REA-1009](#GC-REA-1009) | The analysis could not be stored | error |
| [GC-REA-1010](#GC-REA-1010) | Decompiled code is withheld from this AI model | warning |
| [GC-REA-1011](#GC-REA-1011) | The analysis is not ready | info |
| [GC-REA-1012](#GC-REA-1012) | The artifact does not match its verification or authorisation | error |
| [GC-REA-1013](#GC-REA-1013) | KVM is not available for the dynamic-analysis sandbox | error |
| [GC-REA-1014](#GC-REA-1014) | The sandbox guest image failed its integrity check | error |
| [GC-REA-1015](#GC-REA-1015) | The analysis VM failed or produced no result | error |
| [GC-REA-1016](#GC-REA-1016) | Network egress for the dynamic analysis was refused | warning |
| [GC-REA-1017](#GC-REA-1017) | No dynamic-analysis (sandbox) worker online | warning |

<a id="GC-REA-1001"></a>

## GC-REA-1001: Artifact refused: not from your own builds

| | |
|---|---|
| Severity | warning |
| Category | permission |
| HTTP status | 403 |
| AI help | not offered |
| Short codes | `rea_untrusted_artifact` |
| Raised in | internal/rea/service.go |

**What it means.** By default Governed Code analyses only artifacts it can tie to the organization's own builds: a verified signature or a verified SLSA provenance attestation (cosign). This artifact has neither and no active "analyse untrusted artifact" authorisation.

**Confirmed cause.** The newest signature verification of the artifact is not verified, its provenance attestation is not verified, and no active authorisation exists for this artifact's SHA-256. Confirmed automatically when this code is raised.

**Probable causes**

1. The artifact was uploaded without a signature or provenance attestation
2. The target has no signature policy (key or keyless identity), so nothing was verified
3. The artifact was never scanned since its signature was attached, so no verification is recorded
4. The artifact comes from a third party

**Impact.** The artifact was not analysed; nothing was queued.

**How to fix**

1. Sign the artifact in your build (cosign sign-blob --bundle) or attest its provenance (cosign attest-blob --type slsaprovenance1 --bundle) and upload the bundle with it.
2. Set the target's signature policy (Scan targets → the artifact → Signature verification) and scan the target once so the verification is recorded.
3. For a third-party artifact, ask a user with rea.authorize to authorise this artifact with a reason (Binary analysis → Authorise untrusted artifact), if the input policy allows it.

**Verify**

1. Binary analysis shows the artifact as Trusted or Authorised, and Analyse queues an analysis.


<a id="GC-REA-1002"></a>

## GC-REA-1002: No reverse-engineering worker online

| | |
|---|---|
| Severity | warning |
| Category | dependency |
| HTTP status | 409 |
| AI help | not offered |
| Short codes | `rea_no_worker` |
| Raised in | internal/rea/service.go |

**What it means.** Analyses run only on worker-rea workers (their own queue lane, analyser in the sandbox runner). No such worker of the organization reported in recently.

**Confirmed cause.** No registered worker that advertises pathos-rea was seen within the online window. Confirmed automatically when this code is raised.

**Probable causes**

1. The rea Compose profile is not enabled (COMPOSE_PROFILES=rea)
2. worker-rea or worker-rea-sandbox is stopped or restarting
3. The worker cannot reach the API's worker listener

**Impact.** Nothing was queued: an artifact is never analysed by another worker.

**How to fix**

1. Start the reverse-engineering workers: COMPOSE_PROFILES=rea docker compose up -d worker-rea worker-rea-sandbox.
2. Check docker compose logs worker-rea for registration errors (GC-WORK codes).
3. Open Configurations → Reverse engineering tools: the installed tools appear once the worker is online.

**Verify**

1. GET /api/v1/rea/tools answers worker_online: true and Analyse queues an analysis.


<a id="GC-REA-1003"></a>

## GC-REA-1003: The analysis failed in the sandbox

| | |
|---|---|
| Severity | error |
| Category | dependency |
| HTTP status | none (background work and logs) |
| AI help | offered |
| Raised in | internal/worker/rea.go |

**What it means.** pathos-rea runs only in the sandbox runner (no network, its own UID, no worker token). It was not available, exited with an error or was killed.

**Confirmed cause.** The worker reported the pathos-rea step as failed (the analysis error names the reason: no sandbox runner, exit code or signal). Shown as confirmed only when the failing check proves it; otherwise use the probable causes.

**Probable causes**

1. worker-rea runs without its sandbox runner (GOVERNED_CODE_SANDBOX_DIR not shared with worker-rea-sandbox)
2. The runner hit its memory limit (killed by SIGKILL) on a large artifact
3. A parser crashed on a malformed artifact

**Impact.** No facts were stored for this analysis; earlier analyses are unchanged.

**How to fix**

1. Check that worker-rea-sandbox is running and shares the rea_sandbox volume with worker-rea.
2. For memory kills raise GOVERNED_CODE_REA_MEMORY (container limit) and the memory limit in Configurations → Reverse engineering tools, or disable the decompiler for this run.
3. Re-run the analysis; if it fails again, open the execution log from History.

**Verify**

1. A new analysis reaches status ready or partial.


<a id="GC-REA-1004"></a>

## GC-REA-1004: The analysis timed out

| | |
|---|---|
| Severity | warning |
| Category | timeout |
| HTTP status | none (background work and logs) |
| AI help | not offered |
| Raised in | internal/worker/rea.go |

**What it means.** The analysis did not finish within the time limit of the reverse-engineering settings; the sandbox runner stopped every process.

**Confirmed cause.** The pathos-rea step ended with status timed_out. Confirmed automatically when this code is raised.

**Probable causes**

1. A large binary with the decompiler enabled
2. The time limit is lower than the artifact needs
3. The runner's CPU limit is low

**Impact.** No facts were stored for this analysis.

**How to fix**

1. Raise the time limit in Configurations → Reverse engineering tools (at most 230 minutes; an execution is limited to 4 hours).
2. Disable the decompiler for very large artifacts (triage still lists functions, imports and strings).
3. Raise GOVERNED_CODE_REA_CPUS for the sandbox runner.

**Verify**

1. The next analysis finishes as ready or partial.


<a id="GC-REA-1005"></a>

## GC-REA-1005: Invalid analysis document

| | |
|---|---|
| Severity | error |
| Category | validation |
| HTTP status | none (background work and logs) |
| AI help | not offered |
| Raised in | internal/rea/service.go |

**What it means.** The worker uploaded a document that is not a valid governedcode.rea/v1 document (schema, limits, duplicate or dangling references).

**Confirmed cause.** Validation of the uploaded document failed (the analysis error names the first problem). Confirmed automatically when this code is raised.

**Probable causes**

1. The worker-rea image and the API are different Governed Code versions
2. The document was truncated or corrupted

**Impact.** Nothing was stored for this analysis.

**How to fix**

1. Run the worker-rea image of the same Governed Code version as the API.
2. Re-run the analysis.

**Verify**

1. A new analysis reaches ready.


<a id="GC-REA-1006"></a>

## GC-REA-1006: Not an analysable artifact

| | |
|---|---|
| Severity | warning |
| Category | validation |
| HTTP status | 422 |
| AI help | not offered |
| Short codes | `rea_not_artifact` |
| Raised in | internal/rea/service.go |

**What it means.** Reverse engineering analyses uploaded build artifacts and mobile app packages (scan targets of kind artifact or mobile-app).

**Confirmed cause.** The target is not an artifact or mobile app target, or it is disabled, or its repository is archived. Confirmed automatically when this code is raised.

**Probable causes**

1. An image, URL, API or SBOM target was chosen
2. The target or its repository was disabled or archived

**Impact.** Nothing was queued.

**How to fix**

1. Upload the build artifact as an artifact target (Scan targets → Upload artifact) with its signature or provenance.
2. Enable the target and its repository.

**Verify**

1. The artifact appears in Binary analysis.


<a id="GC-REA-1007"></a>

## GC-REA-1007: Authorisations are disabled by the input policy

| | |
|---|---|
| Severity | warning |
| Category | permission |
| HTTP status | 409 |
| AI help | not offered |
| Short codes | `rea_authorization_disabled` |
| Raised in | internal/rea/service.go |

**What it means.** The organization's input policy is "own builds only": untrusted artifacts cannot be authorised for analysis.

**Confirmed cause.** rea_settings.input_policy is own_builds_only. Confirmed automatically when this code is raised.

**Probable causes**

1. An administrator chose the strict policy

**Impact.** No authorisation was recorded.

**How to fix**

1. Analyse a signed or attested artifact from your own build instead.
2. If third-party analysis is intended, an administrator with scanners.manage can switch the input policy in Configurations → Reverse engineering tools.

**Verify**

1. The Authorise action is available and records the authorisation.


<a id="GC-REA-1008"></a>

## GC-REA-1008: No source snapshot for the artifact's commit

| | |
|---|---|
| Severity | info |
| Category | dependency |
| HTTP status | 409 |
| AI help | not offered |
| Short codes | `rea_no_source_snapshot` |
| Raised in | internal/rea/service.go |

**What it means.** The source ↔ binary diff compares the binary with the CodeGraph snapshot of the commit the artifact was built from (from its provenance or build information). No ready source snapshot of that commit exists, or the chosen snapshot is not of the artifact's repository.

**Confirmed cause.** No ready CodeGraph source snapshot of the artifact's repository has the commit, or the requested snapshot belongs to another repository. Confirmed automatically when this code is raised.

**Probable causes**

1. CodeGraph was not built for that commit
2. The artifact has no provenance and no embedded build information, so the commit is unknown
3. The codegraph flag is off

**Impact.** The binary facts are available; the diff is not.

**How to fix**

1. Build CodeGraph for the artifact's repository at the commit (CodeGraph → Build), then recompute the diff.
2. Or choose a source snapshot for the diff (Source ↔ binary → Compare with snapshot); the diff is then labelled as chosen by a person.

**Verify**

1. Source ↔ binary shows matched, binary-only and source-only items.


<a id="GC-REA-1009"></a>

## GC-REA-1009: The analysis could not be stored

| | |
|---|---|
| Severity | error |
| Category | internal |
| HTTP status | none (background work and logs) |
| AI help | offered |
| Raised in | internal/rea/service.go |

**What it means.** Storing the binary graph, the code views or the diff failed in the database.

**Confirmed cause.** The store transaction failed (the server log has the database error with this code). Shown as confirmed only when the failing check proves it; otherwise use the probable causes.

**Probable causes**

1. The database is unavailable or out of space
2. A very large graph exceeded a statement limit

**Impact.** The analysis is marked failed; earlier analyses are unchanged.

**How to fix**

1. Check the API log lines with error_code GC-REA-1009.
2. Check database health and free space, then re-run the analysis.

**Verify**

1. A new analysis reaches ready.


<a id="GC-REA-1010"></a>

## GC-REA-1010: Decompiled code is withheld from this AI model

| | |
|---|---|
| Severity | warning |
| Category | permission |
| HTTP status | 422 |
| AI help | not offered |
| Short codes | `rea_code_withheld` |
| Raised in | internal/rea/service.go |

**What it means.** Decompiled code is source-equivalent. The reverse-engineering setting decides which AI model may see it: none (default), local (self-hosted providers only) or cloud, and cloud also needs the AI configuration to allow sending code (send code context).

**Confirmed cause.** The requested model or setting is not allowed by the decompiled-code policy (the message names the rule). Confirmed automatically when this code is raised.

**Probable causes**

1. The policy is none (the default)
2. The default AI configuration uses a cloud provider while the policy is local
3. Cloud was chosen while the AI configuration does not allow sending code

**Impact.** No decompiled code was sent to an AI model.

**How to fix**

1. Keep decompiled code away from AI (recommended for third-party code), or
2. Configure a self-hosted model and set the policy to local, or
3. Allow sending code in AI settings first, then choose cloud (an explicit, audited decision).

**Verify**

1. Configurations → Reverse engineering tools saves the chosen policy.


<a id="GC-REA-1011"></a>

## GC-REA-1011: The analysis is not ready

| | |
|---|---|
| Severity | info |
| Category | conflict |
| HTTP status | 409 |
| AI help | not offered |
| Short codes | `rea_not_ready` |
| Raised in | internal/rea/service.go |

**What it means.** The facts, graph and diff of an analysis can be read once it is ready or partial.

**Confirmed cause.** The analysis status is queued, running or failed. Confirmed automatically when this code is raised.

**Probable causes**

1. The analysis is still queued or running
2. The analysis failed (see its error)

**Impact.** Nothing to show yet.

**How to fix**

1. Wait for the analysis to finish (History shows its status).
2. For a failed analysis, fix the cause shown and run it again.

**Verify**

1. The analysis shows ready or partial.


<a id="GC-REA-1012"></a>

## GC-REA-1012: The artifact does not match its verification or authorisation

| | |
|---|---|
| Severity | error |
| Category | integrity |
| HTTP status | 409 |
| AI help | not offered |
| Short codes | `rea_artifact_mismatch` |
| Raised in | internal/rea/service.go |

**What it means.** A verification or authorisation applies to one artifact SHA-256. The provenance statement does not name this artifact, or the authorisation was given for another file.

**Confirmed cause.** The SHA-256 of the artifact differs from the attested subject or the authorised digest. Confirmed automatically when this code is raised.

**Probable causes**

1. The provenance attestation belongs to another build
2. The authorisation was recorded for an earlier upload

**Impact.** The artifact is treated as untrusted.

**How to fix**

1. Upload the provenance attestation produced for this exact artifact.
2. Authorise the current artifact again with a reason.

**Verify**

1. The artifact shows as Trusted or Authorised.


<a id="GC-REA-1013"></a>

## GC-REA-1013: KVM is not available for the dynamic-analysis sandbox

| | |
|---|---|
| Severity | error |
| Category | dependency |
| HTTP status | 409 |
| AI help | not offered |
| Short codes | `rea_no_kvm` |
| Raised in | internal/worker/readynamic.go |

**What it means.** Dynamic analyses (sandbox tier) execute an artifact only inside a throwaway KVM virtual machine. The sandbox runner has no usable /dev/kvm, so nothing was executed. Governed Code never falls back to running the artifact on the host, in a plain container or under software emulation.

**Confirmed cause.** The sandbox runner's KVM check (pathos-revm kvm-check: open /dev/kvm and KVM_GET_API_VERSION) failed, or the worker reported kvm no / no-runner. Confirmed automatically when this code is raised.

**Probable causes**

1. The host has no hardware virtualisation (VT-x/AMD-V disabled in the firmware, or a cloud VM without nested virtualisation)
2. worker-rea-vm-sandbox was started without the /dev/kvm device
3. The runner's user is not in the host's kvm group (GOVERNED_CODE_KVM_GID does not match the group of /dev/kvm)
4. worker-rea-vm runs without its sandbox runner

**Impact.** No dynamic analysis can run; static analyses are not affected.

**How to fix**

1. Check the host: ls -l /dev/kvm (it must exist) and getent group kvm; set GOVERNED_CODE_KVM_GID to that group id.
2. Start the runner with the device: COMPOSE_PROFILES=rea-vm docker compose up -d worker-rea-vm worker-rea-vm-sandbox (docker-compose.yml passes /dev/kvm).
3. On a cloud VM enable nested virtualisation or use a bare-metal or KVM-capable instance type.
4. Restart worker-rea-vm after fixing the runner: it re-checks KVM when it registers.

**Verify**

1. Configurations → Reverse engineering tools → Sandbox health shows KVM: available, and GET /api/v1/rea/sandbox/health answers kvm_available: true.


<a id="GC-REA-1014"></a>

## GC-REA-1014: The sandbox guest image failed its integrity check

| | |
|---|---|
| Severity | error |
| Category | integrity |
| HTTP status | none (background work and logs) |
| AI help | not offered |
| Raised in | internal/worker/readynamic.go |

**What it means.** Before every VM boot pathos-revm compares the guest kernel and root file system with the SHA-256 recorded in the image's manifest. They did not match (or the manifest is missing), so the VM was not started.

**Confirmed cause.** pathos-revm exited with code 4: the manifest is missing or a checksum differs. Confirmed automatically when this code is raised.

**Probable causes**

1. The worker-rea-vm image was modified or only partly pulled
2. A volume or bind mount replaced /opt/governedcode/revm/guest

**Impact.** No dynamic analysis runs on this worker until the image is replaced.

**How to fix**

1. Pull the signed worker-rea-vm image of your release again and recreate worker-rea-vm and worker-rea-vm-sandbox.
2. Do not mount anything over /opt/governedcode/revm.

**Verify**

1. A new dynamic analysis reaches ready or partial.


<a id="GC-REA-1015"></a>

## GC-REA-1015: The analysis VM failed or produced no result

| | |
|---|---|
| Severity | error |
| Category | dependency |
| HTTP status | none (background work and logs) |
| AI help | offered |
| Raised in | internal/worker/readynamic.go |

**What it means.** The throwaway VM did not boot, crashed, was killed at its deadline, or ended without writing its result disk. Nothing of the VM is kept.

**Confirmed cause.** pathos-revm reported no guest result (exit code 5) or exited with an error; the run's error names the VM exit (timeout, error) and the last console line. Shown as confirmed only when the failing check proves it; otherwise use the probable causes.

**Probable causes**

1. The sample exhausted the VM's memory or kept it busy until the deadline
2. The memory set for dynamic analyses is above the runner container's limit (GOVERNED_CODE_REVM_MEMORY)
3. QEMU could not start (see the execution log)

**Impact.** No trace was stored for this run; earlier runs are unchanged.

**How to fix**

1. Open the run's execution log from History: the console tail shows how far the guest got.
2. Raise the VM memory in Configurations → Reverse engineering tools (and GOVERNED_CODE_REVM_MEMORY at least 1 GiB above it).
3. Lower the per-tool time limit for samples that never exit, or disable a tool that does not apply.

**Verify**

1. A new dynamic analysis reaches ready or partial.


<a id="GC-REA-1016"></a>

## GC-REA-1016: Network egress for the dynamic analysis was refused

| | |
|---|---|
| Severity | warning |
| Category | permission |
| HTTP status | 409 |
| AI help | not offered |
| Short codes | `rea_egress_refused` |
| Raised in | internal/rea/dynamic.go |

**What it means.** The analysis VM has no network device by default. A single run may reach the egress proxy only when an administrator allowed egress for dynamic analyses, the person starting it has rea.authorize, and gives a reason (audited).

**Confirmed cause.** Egress was requested but not allowed in the settings, the reason was missing or too short, or the caller lacks rea.authorize. Confirmed automatically when this code is raised.

**Probable causes**

1. Egress is off in Configurations → Reverse engineering tools (the default)
2. No reason (10 to 1000 characters) was given
3. The caller has rea.execute but not rea.authorize

**Impact.** Nothing was queued. A run without egress can still be started.

**How to fix**

1. Start the run without egress (recommended), or ask an administrator to allow egress and a user with rea.authorize to start it with a reason.
2. The operator must also set GOVERNED_CODE_REVM_EGRESS_PROXY and connect worker-rea-vm-sandbox to the egress network; otherwise the VM still gets no network device.

**Verify**

1. The run starts; with egress its details show Network: egress proxy.


<a id="GC-REA-1017"></a>

## GC-REA-1017: No dynamic-analysis (sandbox) worker online

| | |
|---|---|
| Severity | warning |
| Category | dependency |
| HTTP status | 409 |
| AI help | not offered |
| Short codes | `rea_no_sandbox_worker` |
| Raised in | internal/rea/dynamic.go |

**What it means.** Dynamic analyses run only on worker-rea-vm workers (their own queue lane, a KVM sandbox runner). No such worker of the organization reported in recently.

**Confirmed cause.** No registered worker that advertises pathos-revm was seen within the online window. Confirmed automatically when this code is raised.

**Probable causes**

1. The rea-vm Compose profile is not enabled (COMPOSE_PROFILES=rea-vm)
2. worker-rea-vm or worker-rea-vm-sandbox is stopped or restarting
3. The worker cannot reach the API's worker listener

**Impact.** Nothing was queued: an artifact is never executed by another worker.

**How to fix**

1. Start the sandbox workers: COMPOSE_PROFILES=rea-vm docker compose up -d worker-rea-vm worker-rea-vm-sandbox.
2. Check docker compose logs worker-rea-vm for registration errors (GC-WORK codes).

**Verify**

1. GET /api/v1/rea/sandbox/health answers worker_online: true.

