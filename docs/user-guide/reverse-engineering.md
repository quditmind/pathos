---
title: Reverse engineering
section: user-guide
group: reverse-engineering
order: 50
version: "3.1"
updated: 2026-12-04
summary: Analyse the binaries you build and ship, statically and isolated, and compare them with their source code — functions, call graph, strings and imports, and what is only in the binary.
---
# Reverse engineering

Reverse engineering checks that what you build and ship does what your source code says. Governed Code takes a build artifact (an executable, a library, firmware, an Android or .NET package), pulls facts out of it — its sections, functions, imports, strings and the calls between functions — and compares them with the [CodeGraph](codegraph.md) of the commit it was built from. Code that is in the shipped binary but not in your source (for example debugging handlers that a blank import registers) shows up as **only in binary**, with the evidence.

The **static tier** reads the artifact and never runs it. The **sandbox tier** (3.1, a separate flag) runs the artifact and records its runtime behaviour, only inside a throwaway virtual machine and never on the Governed Code host. See [Runtime behaviour (dynamic analysis)](#runtime-behaviour-dynamic-analysis).

Reverse engineering is behind the feature flag `reverse_engineering` (off by default; an administrator turns it on under **Administration › Feature flags**). Viewing analyses needs `findings.read`; starting one needs `scans.run` and `rea.run`; authorising an untrusted artifact needs `rea.authorize`.

## Which artifacts are analysed

By default Governed Code analyses only artifacts it can tie to **your own builds**:

- a build artifact uploaded with a signature that verifies against the target's signature policy (key or keyless), or
- a build artifact uploaded with build provenance (a signed SLSA provenance attestation) that verifies; the provenance also says which commit the artifact was built from.

Upload the artifact as a scan target (**Inventory › Scan targets › Add target › Build artifact**) together with its signature or Sigstore bundle and the provenance, and set its signature policy. The verification runs with the target's scan; its result is what reverse engineering trusts. An artifact without verified signature or provenance is **untrusted** and is refused (`GC-REA-1001`).

### Authorising an untrusted artifact

Someone with `rea.authorize` can authorise one untrusted artifact for analysis: select **Authorise untrusted artifact** on its row and give a reason. The authorisation applies to that exact file (its SHA-256) only, is recorded in the audit log with the reason, and can be revoked. If the organization's input policy is **Own builds only**, authorising is switched off (`GC-REA-1007`).

An authorised artifact is still analysed under the same isolation as any other, and never run.

## Binary analysis workspace

**5 · Reverse engineering › Binary analysis** lists the build artifacts you can see, with:

- **Trust**: *Trusted · verified signature*, *Trusted · verified provenance*, *Authorised untrusted artifact* (with the reason, who and when), or *Untrusted · refused by default*.
- **Last analysis** and its status (queued, running, ready, partial, failed).
- **Analyse** starts an analysis. It runs on the reverse-engineering worker in its own queue, separate from scans, so a long analysis does not hold up scanning. The page refreshes while it runs.

## The analysis tabs

An analysis opens on its workspace, with the artifact's format, architecture and language, the commit it was built from (and how that is known), and the analyses that ran (binary triage, decompiler, firmware extraction, Android decompiler, .NET decompiler).

- **Functions** — every function found, server-paginated and searchable, with a badge: *Matched* (the same function exists in the source), *Only in binary*, *Library* (standard library or a dependency) and *Sensitive*. Select a function to see its code — labelled **Decompiled (pseudo-C)** when a decompiler produced it, or **Disassembly** when only disassembly is available — its callers and callees, the strings it references and the evidence (offset in the binary and the kind of analysis that found it).
- **Call graph** — the shared graph component (zoom, search, filters, inspector, path tracing, export) with three views: *Call graph*, *Imports* and *Layout* (sections and the functions they contain). Every edge is *verified* and carries its offset.
- **Strings & imports** — the strings with their kind (URL, route, path, format, text) and offset, and the imported libraries, packages and functions. Secrets found in strings are redacted inside the isolated analysis: their values never reach Governed Code and are shown as *Redacted secret*.
- **Runtime behaviour** — dynamic analyses of the artifact (sandbox tier, below). When the sandbox tier is off, the tab says so.
- **Source ↔ binary** — the comparison with the source (below).
- **History** — the earlier analyses of the same artifact.

### Source ↔ binary

Governed Code compares the binary's functions, packages, routes and strings with the CodeGraph snapshot of the **same commit**. The commit comes from the verified provenance, else from build information embedded in the binary (for example Go's `vcs.revision`); the page says which. Three sides:

- **Only in binary** — present in the shipped binary but not in the source graph, for example `/debug/pprof/*` handlers registered by a blank import of `net/http/pprof`, or a function linked from a dependency.
- **Only in source** — in the source graph but not in the binary (dead code removed by the compiler, build-tagged files, tests).
- **Matched** — in both, with the binary offset and the source file and line.

Each item lists its evidence: *verified* binary offsets and *verified* source lines. When there is no snapshot for the commit, the page says so (`GC-REA-1008`): build the CodeGraph at that commit, or choose another snapshot to compare with; a comparison you chose is labelled *chosen by a person*.

### Finding proposals

Sensitive items that are only in the binary (debug handlers, command execution, unsafe or dynamic loading and similar) become **proposals**, labelled *Proposal · needs human review*. They are never created as confirmed findings. For each one you can:

- **Create finding** — after a confirmation, creates a finding with status *Needs review* that keeps the evidence (needs `findings.triage`).
- **Add to threat model** — adds a manual threat, with the binary evidence in its description, to the application's threat model (needs `threats.manage`). If the application has no threat model yet, create one in [Threat models](threat-models.md) first.
- **Dismiss** — with a reason.

Weak cryptography (DES, RC4, MD5, SHA-1) is shown only when your source imports it, as a sensitive item matched to the import line: the Go standard library links these packages into every network program, so they are not reported on their own.

## Runtime behaviour (dynamic analysis)

The sandbox tier runs the artifact and records what it does. It is behind a second feature flag, `reverse_engineering_sandbox`, which is off by default, and it needs a sandbox worker on a host with hardware virtualisation (KVM).

**Running it.** Open an artifact's analysis, go to **Runtime behaviour** and select **Run dynamic analysis**.

- You need `scans.run`, `rea.run` and **`rea.execute`**.
- The same input rule as the static tier applies: only artifacts from your own builds, or explicitly authorised ones, are executed.
- The artifact runs inside a **throwaway virtual machine**, started fresh for this run and destroyed afterwards. It is never run on the Governed Code host, and never without KVM. If KVM is not available, the run is refused (`GC-REA-1013`) and nothing is executed.

The VM has **no network**. An administrator can allow runs to opt in to network egress through the Governed Code egress proxy. Each such run then needs `rea.authorize` and a reason, and both are recorded in the audit log.

**What runs.** Each tracing pass runs the program as an unprivileged user, with a time limit (60 s per pass by default):

- *System-call trace*: every system call of the program and its child processes.
- *Library-call hooks*: C library calls of dynamically linked programs.
- *Emulated run*: statically linked programs built for other architectures (ARM, AArch64, MIPS, RISC-V, x86).

A pass that does not apply to the file is shown as *skipped*. While the run is queued or running, the tab shows its progress and refreshes on its own.

**Observed behaviour.** Governed Code groups what the trace shows into behaviours:

| Behaviour | Severity | What it covers |
|---|---|---|
| Persistence | high | Writes to scheduled tasks, service units, shell start-up files, SSH keys, the loader's preload list or account files |
| Sandbox tampering | high | Mounts, namespace or root changes, kernel modules, raw disks or VM devices |
| Privilege change | medium; high when the target is root | `setuid` and related calls, or `sudo` and similar |
| Network | medium (connections); low (name resolution, listening on a non-loopback address) | Connection attempts |
| Anti-debugging | medium | Self-tracing, making itself non-dumpable |
| File writes outside the working directory | medium | |
| Temporary files | info | |
| Started programs | info | |

Each behaviour is a **proposal** (*Proposal · needs human review*), never a finding by itself. Its evidence is labelled:

- **Observed**: the trace events, with their number in the timeline.
- **Verified**: when the [static analysis](#the-analysis-tabs) of the same file explains the behaviour, the binary offset of the import or string that does it. These behaviours are marked *Linked to the static analysis*.

You can **Create finding** (status *Needs review*; needs `findings.triage`) or **Dismiss** with a reason.

The **trace timeline** lists the calls by time, filtered to the flagged ones by default. You can show all calls, one category, or one kind of tracing. The end of the program's output is under *Program output*.

**Reading the results.** Connection attempts normally fail because there is no network. They show what the program tries to do. A clean trace does not prove a program is harmless: programs can detect a VM or a tracer and behave differently.

## Configuration

**Configurations › Reverse engineering tools** (view: `scanners.read`, change: `scanners.manage`):

- **Tools** — which tools run: radare2 (binary triage, LGPL-3.0), binwalk (firmware extraction, MIT), and, when the worker image was built with them, Ghidra headless (decompiler, Apache-2.0), Jadx (Android, Apache-2.0) and ILSpy `ilspycmd` (.NET, MIT). The page shows each tool's licence and the version installed on the online worker.
- **Limits** — memory per analysis (512–16384 MB, default 4096) and time limit (5–230 minutes, default 30; one execution is limited to 4 hours). The sandbox container's own memory limit is the hard cap.
- **Input policy** — *Own builds; others only with an authorisation* (default) or *Own builds only*.
- **AI models that may see decompiled code** — *No AI model* (default), *Local models only*, or *Local and cloud models*. Cloud is available only when the default AI configuration allows sending code (**Configurations › AI settings**); otherwise decompiled code is withheld from AI (`GC-REA-1010`).
- **Sandbox tier** (when `reverse_engineering_sandbox` is on):
  - **Health**: whether a sandbox worker is online, whether KVM is available, and the guest image version.
  - **Tools**: strace (LGPL-2.1), Frida (wxWindows Library Licence) and Qiling (GPL-2.0), with the installed versions.
  - **Limits**: VM memory (256–8192 MB, default 2048; Qiling needs about 2 GB), vCPUs (1–4) and time per tool (10–1800 s, default 60).
  - **Allow runs to opt in to network egress**: off by default.

## Isolation

The analysis tools run in a separate sandbox runner container with no network interface, a read-only root filesystem, no capabilities, its own user and its own memory, CPU and process limits. The worker that hands it the job reaches only the Governed Code worker API, never the internet or the scan egress proxy. In the static tier the artifact is parsed, never executed. The isolation is described in the security documentation (SECURITY.md, "Scanning") of the installation.

In the sandbox tier the artifact runs only inside a throwaway KVM virtual machine:

- The VM is started from a read-only, checksummed image and has no shared folders.
- It has no network unless egress was allowed for the run.
- The sandbox container that starts the VM has no network, no capabilities and its own limits.
- Results come back through one small virtual disk and are checked again by Governed Code.

## Troubleshooting

| Code | What happened | What to do |
|---|---|---|
| `GC-REA-1001` | The artifact is untrusted: no verified signature or provenance ties it to your own builds | Upload it with its signature or provenance and a signature policy, scan the target so the verification runs, then analyse; or authorise this artifact with a reason |
| `GC-REA-1002` | No reverse-engineering worker is online | Start the `worker-rea` and `worker-rea-sandbox` services (Compose profile `rea`); the analysis waits in its queue until then |
| `GC-REA-1003` | The analysis could not run in the sandbox (no sandbox runner, or it failed inside the sandbox) | Check that `worker-rea-sandbox` runs and shares the sandbox volume with `worker-rea`; read the analysis log |
| `GC-REA-1004` | The analysis reached its time limit | Raise the time limit in Reverse engineering tools, or disable the decompiler for large binaries |
| `GC-REA-1005` | The analysis result was not a valid analysis document | Retry; if it persists, report it with the request id and the worker version |
| `GC-REA-1006` | The target is not an uploaded build artifact | Analyse build artifact or mobile app targets only |
| `GC-REA-1007` | The input policy allows only artifacts from your own builds, so authorisations are off | Upload the artifact with a signature or provenance, or change the input policy |
| `GC-REA-1008` | There is no CodeGraph snapshot of the commit the artifact was built from | Build the CodeGraph for that commit, or choose another snapshot to compare with |
| `GC-REA-1009` | The analysis results could not be stored | Try again; if it persists, report it with the request id |
| `GC-REA-1010` | Decompiled code was withheld from an AI model by the configuration | Allow local or cloud models in Reverse engineering tools (cloud also needs AI settings to allow sending code) |
| `GC-REA-1011` | The analysis has not finished, so its results are not available yet | Wait until it is ready; the page refreshes on its own |
| `GC-REA-1012` | The artifact changed since it was verified (its SHA-256 differs) | Upload the artifact again with its signature or provenance and verify it again |
| `GC-REA-1013` | KVM is not available to the sandbox worker; nothing was executed | Ask the operator to give the sandbox runner `/dev/kvm` (host with hardware virtualisation) |
| `GC-REA-1014` | The sandbox's guest image failed its integrity check | Ask the operator to pull the worker image of your release again |
| `GC-REA-1015` | The analysis VM failed or produced no result | Raise the VM memory, lower the time per tool, or read the execution log |
| `GC-REA-1016` | Network egress was refused (not allowed, no reason, or no `rea.authorize`) | Run without egress, or ask an administrator |
| `GC-REA-1017` | No sandbox worker is online | Ask the operator to start `worker-rea-vm` and `worker-rea-vm-sandbox` (Compose profile `rea-vm`) |

More detail for each code: [Troubleshooting: reverse engineering](../troubleshooting/rea.md).
