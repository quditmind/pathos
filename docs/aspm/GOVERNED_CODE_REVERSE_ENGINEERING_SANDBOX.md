Quditmind Governed Code · applies to v3.1.0 · status: Prototype (feature flag `reverse_engineering_sandbox`, off by default)

# Governed Code reverse engineering (sandbox tier: dynamic analysis)

## Purpose

The sandbox tier (milestone M11, phase 5 of the lifecycle) runs a build artifact and records what it does. The [static tier](GOVERNED_CODE_REVERSE_ENGINEERING.md) (M10) reads a binary and never runs it. The sandbox tier runs it **only inside a throwaway KVM virtual machine**: a fresh VM for each job, booted from a read-only, checksummed guest image and destroyed afterwards. It never runs on the Governed Code host, in a plain container, or under software emulation of the whole machine.

Inside the VM the artifact runs under three tools:

- strace traces system calls.
- Frida hooks C library calls.
- Qiling emulates statically linked programs built for other architectures.

The API classifies what the trace shows into behaviours: network attempts, file writes outside the working directory, persistence, privilege changes, anti-debugging, attempts to tamper with the sandbox, and started processes. A behaviour is a finding **proposal** that a person creates as a finding or dismisses. Its evidence is labelled:

- **observed**: the trace events.
- **verified**: binary offsets from the M10 static analysis of the same file, where that analysis explains the behaviour.

The decision is recorded in [ADR-014](GOVERNED_CODE_ARCHITECTURE_DECISION_RECORDS.md#adr-014-dynamic-analysis-in-a-throwaway-kvm-vm). The user view is in the [user guide](../user-guide/reverse-engineering.md#runtime-behaviour-dynamic-analysis), and the endpoints are in the [API reference](../api-reference/reverse-engineering.md#sandbox-tier-dynamic-analysis).

## Scope

In scope, behind the flags `reverse_engineering` and `reverse_engineering_sandbox`:

- The `worker-rea-vm` family image and its KVM sandbox runner.
- `pathos-revm`, the launcher, and `governedcode-guest`, the guest init.
- The guest kernel and root file system.
- The dynamic-analysis queue lane.
- The M10 input policy, unchanged.
- The `rea.execute` permission.
- A per-run egress opt-in through the egress proxy, off by default.
- The trace timeline and the behaviour rules.
- Links to the static analysis.
- The Runtime behaviour tab, and the sandbox health and settings on Configurations → Reverse engineering tools.

Out of scope:

- Tracee. strace covers system-call tracing; see Known limitations.
- Windows and macOS executables, and Android APKs.
- Interactive debugging.
- Memory dumps.
- Running several samples together.
- Firecracker. QEMU microvm is used; see ADR-014.

## Architecture

```
 POST /rea/dynamic-runs ── flags ── input policy (M10 evaluate) ── refused: GC-REA-1001, audited, nothing queued
        │ ── rea.execute ── sandbox worker online (GC-REA-1017) ── worker reports "kvm yes" (GC-REA-1013)
        │ ── egress? settings allow + rea.authorize + reason (GC-REA-1016)
        ▼
 scan_jobs (trigger rea_dynamic) ── lease lane: only workers advertising pathos-revm; they lease nothing else
        ▼
 worker-rea-vm (worker-api network only) ── artifact (SHA-256 verified) + config ──▶ rea_vm_sandbox volume (tmpfs)
        ▼
 worker-rea-vm-sandbox (network none, UID 10002, read-only, no capabilities, cgroup limits, /dev/kvm only)
   pathos-revm run: 1. KVM check (open /dev/kvm, KVM_GET_API_VERSION) → else exit 3 / GC-REA-1013
                    2. guest image: kernel and root fs SHA-256 = manifest → else exit 4 / GC-REA-1014
                    3. artifact SHA-256 = job → input disk (header, config, artifact), empty 64 MiB result disk
                    4. qemu-system-x86_64 -accel kvm -M microvm -nodefaults -sandbox on,… (its own seccomp filter)
                         vda root fs (read-only) · vdb input (read-only) · vdc result (the only writable disk)
                         no network device (with egress: user-mode net restricted to one guestfwd to the proxy)
                         ┌──────────── guest (Linux 6.12 LTS, no modules) ───────────────────────────────┐
                         │ governedcode-guest (PID 1): verify input SHA-256, overlay root (tmpfs upper),       │
                         │ sample's own /dev (char devices only), /work, /tmp; for each tool:            │
                         │   run the sample as uid 1000 (chroot, no privileges) under strace | Frida |   │
                         │   Qiling, time limit, kill every uid-1000 process, reset /work                │
                         │ write the framed result to vdc, power off                                     │
                         └──────────────────────────────────────────────────────────────────────────────┘
                    5. read vdc (framing, length, SHA-256), add the VM facts → governedcode.rea.dynamic/v1
        ◀── result upload
        ▼
 API: ParseDynamicDoc (schema, artifact, accel must be kvm, limits, redaction) ─▶ Classify (behaviour rules)
      ─▶ static facts of the M10 analysis of the same SHA-256 (imports, strings) ─▶ rea_dynamic_events / _behaviours
        ▼
 Runtime behaviour tab: progress · tracing passes · behaviours (Create finding → needs_review · Dismiss) · trace timeline
```

## Components

| Component | Where | Role |
|---|---|---|
| Launcher | `workers/rea-vm/revm/cmd/pathos-revm` | `version`, `kvm-check`, `run`, `relay`. Checks KVM and the image, writes the input disk, builds the QEMU command (`qemuArgs`), enforces the deadline, reads the result disk, writes `governedcode.rea.dynamic/v1`. The exit code is the error class: 3 KVM, 4 image, 5 VM. |
| Guest init | `workers/rea-vm/revm/cmd/governedcode-guest` | PID 1 in the VM. Reads and verifies the input disk, sets up the overlay and the sample's environment, runs the tools as the unprivileged user `sample`, parses the traces, writes the result disk, and powers off. |
| Disk protocol | `workers/rea-vm/revm/proto` | Input disk: `PTHREVM\x01`, config and artifact lengths, the artifact's SHA-256, JSON config, artifact. Result disk: `PTHRES\0\x01`, length, SHA-256, JSON. Bounds: config 64 KiB, artifact 1 GiB, result 32 MiB. |
| strace parser | `workers/rea-vm/revm/strace` | Quote- and bracket-aware parsing of `strace -f -ttt` output (unfinished and resumed calls, paths, flags, socket addresses, errno). Bounded event count. |
| Guest image | `workers/rea-vm/Dockerfile`, `workers/rea-vm/guest/` | Kernel built from pinned source (defconfig + `kvm_guest.config` + `kernel.config`). The root file system is `python:3.11-slim-bookworm` (by digest) with strace 6.1, Qiling 1.4.6 (`requirements.txt` with hashes) and frida-inject 17.30.2 (SHA-256 checked). It is packed as ext4 with a fixed UUID, hash seed and timestamps, and its checksums go into `manifest.json`. |
| Frida hooks | `workers/rea-vm/guest/frida-hooks.js` | File, exec, mount, chroot, network, DNS, setuid-family, prctl and dlopen calls. `ptrace(PTRACE_TRACEME)` is answered with -1 and recorded, so a sample's self-trace cannot stop it. |
| Qiling driver | `workers/rea-vm/guest/qiling-run.py` | Emulates a static ELF of aarch64, arm, mips, riscv64 or x86, and records system calls. A network connect fails with `ENETUNREACH`, as it does in the VM. |
| Worker tool | `backend/internal/worker/readynamic.go` | `revmTool`. `Version` reports the KVM state that the runner checked. `Run` copies the artifact and config into the sandbox job and runs `pathos-revm run` through `RunUntrusted`; without a runner it refuses. `revmOutcome` maps exit codes to GC codes. |
| Queue lane | `backend/internal/scans/rea.go`, `worker_api.go` | `EnqueueREA{Dynamic: true}` creates trigger `rea_dynamic` with tool `pathos-revm`. `reaLaneCondition` lets only `pathos-revm` workers lease these jobs, and those workers lease nothing else. Running-execution indexes have one lane each for `rea` and `rea_dynamic` (migration 00075). |
| API | `backend/internal/rea/dynamic.go`, `dyndoc.go`, `dynrules.go` | Routes, input policy, health, settings, `ParseDynamicDoc`, `Classify`, static links, decisions, and a reconcile of runs that ended without a result. |
| UI | `frontend/src/features/rea/DynamicTab.tsx`, `dynamic.ts` | The Runtime behaviour tab, and the Sandbox tier card in the configuration. |

## Data flow

1. A user with `scans.run`, `rea.run` and `rea.execute` opens an artifact's analysis and selects **Run dynamic analysis**.
2. The API applies the M10 input policy to the artifact: own builds (verified signature or provenance), or an active authorisation for that SHA-256. An untrusted artifact is refused, the refusal is audited (`rea.dynamic.refused`), and nothing is queued.
3. The newest online `pathos-revm` worker must report `kvm yes`. Its version line is computed when it registers, by running `pathos-revm kvm-check` in its runner. Without such a worker the API refuses (`GC-REA-1017` or `GC-REA-1013`) and queues nothing.
4. Egress, when asked for, needs three things: the organization setting `egress_allowed`, `rea.authorize`, and a reason of 10 to 1000 characters. The decision is audited with the reason.
5. The API enqueues the execution (trigger `rea_dynamic`). The job's configuration has the enabled tools that are installed, the memory, the vCPUs, the time per tool, the event limit and the egress opt-in. The API records the run and links it to the newest ready static analysis of the same SHA-256.
6. `worker-rea-vm` leases the job, downloads the artifact, checks its SHA-256, and runs `pathos-revm` in the runner. The VM gets network only when both the job opted in and the operator set `GOVERNED_CODE_REVM_EGRESS_PROXY`.
7. The result document is uploaded. The API validates it. A run that did not use KVM is refused (`GC-REA-1005`). The API then stores the timeline (at most 20 000 events) and the behaviours, and sets the run's status:
   - `ready`;
   - `partial`, when a tool failed or timed out, the guest's run budget ran out, or the trace was cut;
   - `failed`, with the GC code from the worker.
8. A person creates a behaviour as a finding (status `needs_review`, category `binary`, rule `rea.dynamic.*`) or dismisses it with a reason. Both decisions are audited.

### Time limits

The guest enforces every time limit itself and always writes a result before the launcher gives up on the VM. A slow or hung tool therefore costs the run that tool's events, not the whole result.

| Limit | Value | Enforced by |
|---|---|---|
| Startup allowance per tool | strace 5 s, Frida 15 s, Qiling 60 s | `governedcode-guest`. Qiling prints `GOVERNED_CODE_READY` once its Python imports are done and the program is loaded; the sample's time limit starts from that line. A Qiling run that does not get there in time is `timed_out` with the note "did not start the sample within its 60 s startup allowance". |
| The sample's time per tool | `sample_seconds` (organization setting, 10–1800 s) | `governedcode-guest` kills every process of the sample's user at the limit: status `timed_out`, with the processes that were still running in the note. |
| Teardown per tool | 10 s | `governedcode-guest` waits at most this long for a killed tool. A tool that does not exit (stuck in the kernel) is left behind, its note says so, and the run goes on. |
| Guest budget | 15 s setup, plus startup allowance + `sample_seconds` + 10 s for each enabled tool | `governedcode-guest` watchdog, counted from the guest's start. At the end of the budget it writes what it has: the tool that was running becomes `timed_out`, tools not reached become `skipped`, and the document has `partial: true`. The run's status is then `partial`. |
| VM deadline | guest budget + 60 s (boot and writing the result) | `pathos-revm` kills QEMU. Reaching it means the guest stopped working. The launcher then prints the last console lines to the job log before `GC-REA-1015`. |
| Sandbox run | VM deadline + 2 minutes (image check, runner) | The worker (`GC-REA-1004`). |

**Memory.** The tools and the sample run in a memory cgroup (`/run/cgroup/sample`). Its limit is the VM's RAM minus a reserve of 1/8, at least 160 MB, for the kernel, PID 1 and the page cache. When they exhaust it, the cgroup's OOM killer ends the whole group, and the tool run's note says "out of memory". Without the cgroup, the guest was seen to stall completely in reclaim. In that state no process, PID 1 included, made progress, and the VM reached the launcher's deadline without a result. That was reproduced with Qiling in a 400 MB VM. PID 1 also locks its own memory (`mlockall`). The guest kernel logs at level 4, so errors such as out-of-memory kills appear on the console.

Example: the e2e's aarch64 probe asks for strace, Frida and Qiling with 20 s each. The guest budget is 15 + 35 + 45 + 90 = 185 s and the VM deadline 245 s. On the development host Qiling starts in under 1 s. With the VM throttled to a tenth of a CPU it starts in about 23 s and still finishes within its limits.

## Threat model of the sandbox

**Assets.**

- The Governed Code host and its other containers.
- The worker token and the API.
- Other jobs' artifacts and results.
- The organization's network.
- The integrity of the stored results.

**Adversary.** The artifact. It may be malicious even when it comes from the organization's own builds: compromised dependencies and build systems are exactly what dynamic analysis looks for. Assume it has arbitrary code execution inside the guest, and assume it may get root inside the guest through a guest kernel bug.

**Trust boundaries**, from the inside out:

1. The sample: uid 1000 in a chroot, with no privileges.
2. The guest kernel.
3. The VM boundary: KVM plus QEMU's device model.
4. QEMU's own seccomp filter (`-sandbox on,…`).
5. The runner container: no network, UID 10002, read-only, no capabilities, cgroup limits, `/dev/kvm` only.
6. The worker container: `worker-api` network only, and it never sees guest data except the validated result file.
7. The API, which validates the document again and redacts secrets.

| Threat | Mitigation | Test |
|---|---|---|
| The sample runs on the host or without KVM | `pathos-revm` checks `/dev/kvm` before anything else and exits 3 (`GC-REA-1013`). QEMU gets `-accel kvm` only, never `tcg`. The API queues only when the worker reports `kvm yes`, and refuses any result whose `vm.accel` is not `kvm`. `revmTool.Run` refuses without a sandbox runner. | `revm-e2e.sh` (no device: kvm-check and run exit 3 and write nothing); `TestQEMUArgsIsolation`; `TestParseDynamicDocRefusesNonKVM`; `TestREVMRunRefusesWithoutSandbox`; integration (`kvm no` → 409 `GC-REA-1013`, a `tcg` document → `GC-REA-1005`) |
| The sample reads or changes other jobs or the host through shared files | The VM has no shared folders (no 9p or virtiofs device in the arguments or in the kernel config). The only writable device is the job's own 64 MiB result disk. The root and input disks are attached read-only. | `TestQEMUArgsIsolation`; e2e: probe writes to `/sandbox/…` and `/dev/vdc` fail in the guest, and no probe file exists in the volume, the runner or the host |
| A guest escape through a virtual device | microvm machine with `-nodefaults`, only virtio-mmio block devices and a serial console, no USB, PCI, graphics, balloon or vsock. QEMU's seccomp filter denies `obsolete`, `elevateprivileges`, `resourcecontrol` and, without egress, `spawn`. QEMU runs as UID 10002 in a container with no capabilities and no network. | Arguments test; runner shape in `revm-e2e.sh` and Compose. A real escape needs a KVM or QEMU vulnerability; see Residual risks. |
| Network abuse (exfiltration, scanning, C2) | By default the VM has no network device. With egress, QEMU's user-mode network is `restrict=on`: no route out except one `guestfwd` to a relay that connects only to the operator's egress proxy, which enforces the allowlist and logs. The runner container itself has `network_mode: none`, so even then only the relay reaches out, and only when the operator attached the runner to the proxy's network. | e2e: connections to 192.0.2.1:443 and 10.0.2.2:22 fail with ENETUNREACH; `TestNormaliseDropsEgressWithoutProxy`; e2e job with `egress: true` and no proxy → `network none` |
| Resource exhaustion | VM memory, vCPUs and per-tool time are set in the organization settings and bounded (256–8192 MB, 1–4, 10–1800 s). Inside the VM the sample and the tools share a memory cgroup below the VM's RAM, so they cannot stall the guest. The guest enforces each tool's limits and its own budget, and writes a partial result at the end of it (see [Time limits](#time-limits)). The launcher's deadline kills QEMU. The runner's cgroup (`GOVERNED_CODE_REVM_MEMORY`, CPUs, pids) is the hard cap. The volume is a size-limited tmpfs. Events (20 000) and the result (32 MiB) are bounded. | Unit tests (`normalise`, settings validation); e2e process count after the runs |
| Forged or oversized results | The result disk is framed with a magic, a length and a SHA-256. The API validates the schema and the artifact SHA-256, drops unknown tools and call names (`^[a-z0-9_]{1,40}$`), bounds every string, strips control characters and redacts secrets. The behaviour rules run in the API, never in the guest. | `proto` tests (tamper); `strace` tests (forged file names); `TestParseDynamicDocSanitises` |
| The sample hides from the tracer or stops it | strace uses `--seccomp-bpf -f`. Frida answers `ptrace(PTRACE_TRACEME)` with -1 and records it. A tool that hits its time limit kills every process of uid 1000. A process that cannot be killed does not hold up the result: the guest stops waiting for it after 10 s, and its watchdog writes the result at the end of the budget. Each tool gets a fresh `/work`. | e2e: the anti-debugging probe is recorded and the run finishes; unit tests of the supervisor (`budget_test.go`: time limit, startup allowance, a tool that does not exit) |
| Secrets in traces (paths, arguments, output) | The AI redactor runs on paths, arguments, addresses and output, in the API. | `TestParseDynamicDocSanitises` |
| A tampered guest image | `manifest.json` holds the SHA-256 of the kernel and the root file system, checked before every boot (exit 4, `GC-REA-1014`). The image is signed by the release workflow like every family image. | `revm-e2e.sh` (tampered image → exit 4, nothing written) |
| Executing third-party code without authority | M10's input policy, unchanged, plus `rea.execute`. Egress needs `rea.authorize` and an audited reason. | Integration test `TestReverseEngineeringSandbox` |
| Cross-tenant access | Every new table has `organization_id` and the RLS tenant policy. Routes are in the isolation suite. | `zz_tenant_isolation_test.go` |

**Residual risks.**

- A vulnerability in KVM or in QEMU's virtio-mmio block or serial emulation could let a guest escape into the runner container. Even then the attacker is UID 10002 in a container with no capabilities, no network, a read-only root and only the job volume. That is still a real compromise of the runner and of other jobs' sandbox data, so operators must keep the host kernel and the image up to date.
- The guest kernel has the sample's attack surface. Guest root does not change the boundary, but behaviour that needs root is then possible inside the VM.
- Evasion: a sample can detect the VM, the tracer or the lack of network, and behave differently. A clean trace is no proof of benign behaviour.
- With egress, the sample talks to the internet through the proxy's allowlist. The audit log records who allowed it and why.

## Operator guide

**Requirements.**

- A Linux host with hardware virtualisation and `/dev/kvm`: bare metal, or a cloud VM with nested virtualisation.
- Check with `ls -l /dev/kvm`. The group of the device is `GOVERNED_CODE_KVM_GID` (`stat -c %g /dev/kvm`).
- About 4 GiB of RAM per runner by default.

**Enable.**

1. In `.env`, set:
   - `GOVERNED_CODE_KVM_GID` to the group id of `/dev/kvm`;
   - `GOVERNED_CODE_REVM_MEMORY`: at least 1 GiB more than the VM memory setting. The default is 4g, for a 2048 MB VM.
   - `GOVERNED_CODE_REVM_CPUS` (default 2);
   - optionally `GOVERNED_CODE_REVM_PIDS` (256) and `GOVERNED_CODE_REVM_SANDBOX_TMPFS` (4g).
2. Start the workers: `COMPOSE_PROFILES=rea-vm docker compose up -d worker-rea-vm worker-rea-vm-sandbox`.
3. Turn on the flags `reverse_engineering` and `reverse_engineering_sandbox`.
4. Give the people who may run artifacts `rea.execute`. Only Security Manager (and Super Administrator) holds it by default.
5. Check Configurations → Reverse engineering tools → Sandbox tier. It should show **KVM: available** and the guest image version. If KVM is missing, see [GC-REA-1013](../troubleshooting/rea.md#GC-REA-1013).

Run one `worker-rea-vm` replica per runner.

**Settings** (Configurations → Reverse engineering tools → Sandbox tier, `scanners.manage`):

| Setting | Values | Default |
|---|---|---|
| Tools | strace, Frida, Qiling | All three |
| VM memory | 256–8192 MB | 2048 MB; Qiling needs about 2 GB |
| vCPUs | 1–4 | 1 |
| Time per tool | 10–1800 s | 60 s |
| Allow runs to opt in to egress | on / off | off |

**Egress (optional, off by default).** All of the following are needed:

1. Set `GOVERNED_CODE_REVM_EGRESS_PROXY=egress:3128` for `worker-rea-vm`.
2. Give `worker-rea-vm-sandbox` a route to the proxy. Use an override file that replaces `network_mode: none` with `networks: [scan]`. QEMU's relay then connects only to that address; the VM itself still has no other route.
3. Allow egress in the settings.

Each run still needs `rea.authorize` and a reason. Without the proxy variable, a run that asked for egress runs without network, and its details say `Network: none`.

**Verify.** On the host, run `workers/rea-vm/test/revm-e2e.sh governedcode-worker-rea-vm:<version>`. It boots the real VM for the in-repo probes, checks the refusals, and checks for escapes (about 2 minutes with a built image). The native probe must pass every check. The aarch64 probe must produce a result. On a slow host, Qiling may be stopped at its limit; that shows as a warning in the output. Set `REVM_E2E_STRICT=1` to require Qiling to finish as well.

**Upgrade.** The guest image is part of the worker image. Pull and recreate both containers together. The version is in the run details and in the sandbox health card.

## Guest image

| Item | Version | Pin | Licence |
|---|---|---|---|
| Linux kernel | 6.12.120 LTS | source SHA-256 `00cef364…ac24`; config in the image (`/opt/governedcode/revm/guest/kernel.config`) | GPL-2.0 |
| Base root file system | `python:3.11-slim-bookworm` | digest `sha256:ef56ae98…d1` | various (Debian) |
| strace | 6.1 (Debian bookworm) | through the base digest | LGPL-2.1-or-later |
| Frida (frida-inject, glibc build) | 17.30.2 | SHA-256 `d0a97538…f29d` | wxWindows Library Licence 3.1 |
| Qiling | 1.4.6 | `guest/requirements.txt` with hashes (unicorn 2.0.1.post1, capstone 5.0.6, keystone-engine 0.9.2, …) | GPL-2.0-only (Qiling, unicorn, keystone); BSD (capstone) |
| QEMU (in the runner, not the guest) | 10.0.13 (Debian trixie) | through the base digest | GPL-2.0 |

The GPL-2.0 components ship inside the guest root file system only. They run as separate programs and are not linked with Governed Code code. Their licence files are in the root file system's package directories, and the kernel's `COPYING` is in `/opt/governedcode/revm/guest/licenses`.

Measured on the development build (2026-12-04, x86_64):

| Item | Size |
|---|---|
| Root file system | 489 MiB (`rootfs.img`, ext4, read-only) |
| Kernel | 9.0 MiB |
| Image `governedcode-worker-rea-vm` | 1.64 GB |

Most of the size is the Python runtime and Qiling's emulation engines. The image without Qiling (`WITH_QILING=false`) is smaller and loses the other-architecture tool.

Measured boot and run times on the development host (KVM, 1 vCPU, 2048 MB):

| Probe | VM time |
|---|---|
| Native probe, strace + Frida | about 2.4 s |
| aarch64 probe, Qiling | about 1.1 s |

## Error handling

| Code | Meaning |
|---|---|
| `GC-REA-1013` | No KVM |
| `GC-REA-1014` | Guest image integrity |
| `GC-REA-1015` | VM failure or no result |
| `GC-REA-1016` | Egress refused |
| `GC-REA-1017` | No sandbox worker |

See [troubleshooting](../troubleshooting/rea.md). Timeouts reuse `GC-REA-1004`, an untrusted artifact `GC-REA-1001`, and an invalid or non-KVM document `GC-REA-1005`. The worker puts the code in the execution's error, and the run takes it from there. A run whose execution ended without a result is settled by the reconcile step.

## Implementation status

The sandbox tier is implemented behind `reverse_engineering_sandbox`, which is off by default:

- migration 00075;
- the backend;
- the worker image (built, signed and pushed by the release workflow as `governedcode-worker-rea-vm`);
- Compose profile `rea-vm`;
- the UI;
- tests;
- these docs.

Tested on a KVM host:

- `make test-go`, `make test-integration` and `make test-web`;
- the real e2e `workers/rea-vm/test/revm-e2e.sh`.

## Known limitations

- **Tracee is not included.** System calls are traced with strace (ptrace with a seccomp filter). Tracee needs eBPF with BTF and CAP_BPF/CAP_SYS_ADMIN in the guest and a much larger image; strace gives the same call-level facts for the behaviours mapped here.
- **QEMU microvm, not Firecracker.** Firecracker was not available on the build host, and QEMU is a Debian package with security support. microvm with `-nodefaults` has a comparable device surface; ADR-014 records the trade-off.
- **Linux ELF only.** Native x86_64 (strace, plus Frida for dynamically linked programs). Statically linked aarch64, arm, mips, riscv64 and x86 run under Qiling. Dynamically linked foreign binaries are skipped: there is no foreign sysroot in the image.
- **The guest root file system is not yet bit-for-bit reproducible.** Two independent rebuilds on the development host (2026-12-04) gave the **same kernel** (SHA-256 `b2e983e8…6366`, the configuration before the memory cgroup was enabled) but **different root file system** checksums, with the same size. With `CONFIG_MEMCG=y` the 3.1.0 kernel is `d6ba1776…982f`. Since 4.0 the kernel's build user and host are `governedcode` (they were `pathos`), so the 4.0 kernel is `3f0f7518…b566`. Two independent builds of each (2026-12-04) gave these values. The inputs are pinned: base digest, package hashes, Frida SHA-256, fixed `SOURCE_DATE_EPOCH`, ext4 UUID, hash seed and fake time. The remaining difference is probably file contents written during the build (for example Python bytecode or package-manager records), and it has not been tracked down. Integrity at run time does not depend on this: every boot checks the image's own recorded checksums.
- Without network, programs that need a server fail early and show less behaviour. Egress is the only remedy, and it is opt-in.
- Each tool runs the sample separately, so the behaviour can differ between the passes.
- The behaviour rules are path- and call-based. They do not decode protocol content.

## Future improvements

- Make the guest root file system reproducible: find the differing files with diffoscope, then compare two independent builds in CI and publish the manifest checksums with the release.
- Tracee (or another eBPF tracer) as an optional tool when the guest kernel ships BTF.
- Foreign sysroots for dynamically linked binaries under Qiling. Android and Windows samples are out of scope for now.
- An AI analyst over the timeline, bound to the same AI data controls as decompiled code.
