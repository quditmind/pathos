import { describe, expect, it } from "vitest";
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { jsonResponse, mockApi, renderApp } from "@/test/harness";
import type { Analysis } from "./api";
import { RuntimeTab, SandboxCard, sandboxSettingsProblem } from "./DynamicTab";
import { eventText, hideDynamicToolNames, type Behaviour, type DynamicRun, type SandboxHealth } from "./dynamic";

// Example data for tests only (labelled): no real artifact, run or worker.
const T1 = "0190c000-0000-7000-8000-000000000001";
const RUN = "0190c000-0000-7000-8000-0000000000d1";
const meta = (sandbox: boolean) => () => ({ product: "Governed Code", version: "3.1.0-test", feature_flags: { reverse_engineering: true, reverse_engineering_sandbox: sandbox } });

const analysis: Analysis = {
  id: "a1",
  target_id: T1,
  artifact_name: "probe (fixture)",
  artifact_sha256: "ab".repeat(32),
  status: "ready",
  created_at: "2026-12-01T10:00:00Z",
};

const run = (over: Partial<DynamicRun> = {}): DynamicRun => ({
  id: RUN,
  target_id: T1,
  repository_id: "r1",
  artifact_name: "probe (fixture)",
  artifact_sha256: "ab".repeat(32),
  trust_basis: "provenance",
  status: "ready",
  tools: ["strace", "frida"],
  memory_mb: 2048,
  vcpus: 1,
  sample_seconds: 60,
  egress: false,
  vm: { accel: "kvm", exit: "poweroff", network: "none", image_version: "3.1.0-1", duration_ms: 2400 },
  sample: { format: "elf", arch: "x86_64", linkage: "dynamic" },
  runs: [
    { tool: "strace", status: "ok", events: 31 },
    { tool: "frida", status: "ok", events: 12 },
  ],
  stats: { events: 43, flagged_events: 9, behaviours: 1 },
  output: "fixture done",
  created_at: "2026-12-01T10:00:00Z",
  ...over,
});

const behaviour = (over: Partial<Behaviour> = {}): Behaviour => ({
  id: "b1",
  run_id: RUN,
  category: "persistence",
  rule_id: "rea.dynamic.persistence",
  title: "Persistence attempt at run time (start-up, scheduler, shell or account files)",
  description: "Observed (1):\n- /etc/cron.d/example (strace: EACCES)",
  severity: "high",
  cwe: ["CWE-912"],
  event_seqs: [5],
  evidence: [
    { evidence: "observed", kind: "runtime", ref: "trace:5", detail: "strace: openat /etc/cron.d/example → EACCES" },
    { evidence: "verified", kind: "binary", ref: "0x2100", detail: "static analysis: string /etc/cron.d/example" },
  ],
  static_analysis_id: "a1",
  status: "proposed",
  label: "proposal",
  ...over,
});

const health = (over: Partial<SandboxHealth> = {}): SandboxHealth => ({
  worker_online: true,
  worker_name: "rea-vm-1",
  kvm: "yes",
  kvm_available: true,
  guest_image_version: "3.1.0-1",
  guest_kernel: "6.12.120",
  analyser_version: "3.1.0",
  tools: [
    { key: "strace", name: "strace", license: "LGPL-2.1-or-later", purpose: "System calls", installed: true, version: "6.1" },
    { key: "frida", name: "Frida (frida-inject)", license: "wxWindows-exception-3.1", purpose: "Library calls", installed: true, version: "17.30.2" },
    { key: "qiling", name: "Qiling", license: "GPL-2.0-only", purpose: "Emulation", installed: true, version: "1.4.6" },
  ],
  ready: true,
  ...over,
});

const settings = { tools: ["strace", "frida", "qiling"], memory_mb: 2048, vcpus: 1, sample_seconds: 60, egress_allowed: false };

const routes = (over: Record<string, () => unknown> = {}) => ({
  "GET /api/v1/meta": meta(true),
  "GET /api/v1/rea/sandbox/health": () => health(),
  "GET /api/v1/rea/sandbox/settings": () => settings,
  "GET /api/v1/rea/dynamic-runs": () => ({ runs: [run()] }),
  [`GET /api/v1/rea/dynamic-runs/${RUN}`]: () => run(),
  [`GET /api/v1/rea/dynamic-runs/${RUN}/behaviours`]: () => ({ behaviours: [behaviour()] }),
  [`GET /api/v1/rea/dynamic-runs/${RUN}/events`]: () => ({
    events: [{ seq: 5, t_ms: 12, tool: "strace", pid: 300, name: "openat", path: "/etc/cron.d/example", flags: "O_WRONLY|O_CREAT", errno: "EACCES", category: "persistence" }],
    total: 1,
  }),
  ...over,
});

const perms = ["findings.read", "findings.triage", "scans.run", "rea.run", "rea.execute"];

describe("dynamic analysis (sandbox tier)", () => {
  it("formats events and hides tracing tool names", () => {
    expect(eventText({ seq: 1, t_ms: 0, tool: "strace", pid: 1, name: "connect", addr: "192.0.2.1:443", errno: "ENETUNREACH" })).toBe("connect 192.0.2.1:443 failed (ENETUNREACH)");
    expect(hideDynamicToolNames("strace: openat; frida hooks; qiling")).toBe("System-call trace: openat; Library-call hooks hooks; Emulated run");
    expect(sandboxSettingsProblem({ ...settings, tools: [] })).toMatch(/at least one/);
    expect(sandboxSettingsProblem({ ...settings, sample_seconds: 5 })).toMatch(/between 10 and 1800/);
    expect(sandboxSettingsProblem(settings)).toBeUndefined();
  });

  it("shows the run, its behaviours with evidence labels and the trace timeline, without tool names", async () => {
    mockApi(routes());
    renderApp(<RuntimeTab analysis={analysis} />, { permissions: perms });
    const card = await screen.findByTestId("behaviour-card");
    expect(within(card).getByText("Proposal · needs human review")).toBeInTheDocument();
    expect(within(card).getByText("Linked to the static analysis")).toBeInTheDocument();
    expect(within(card).getByText("Observed")).toBeInTheDocument();
    expect(within(card).getByText("Verified")).toBeInTheDocument();
    expect(await screen.findByTestId("trace-event")).toHaveTextContent("openat /etc/cron.d/example failed (EACCES)");
    expect(screen.getByLabelText("Tracing passes")).toHaveTextContent("System-call trace: ok · 31 calls");
    // Rule 3 (tool names are concatenated across elements in textContent, so check words).
    expect(document.body.textContent).not.toMatch(/\b(strace|frida|qiling)\b/i);
    expect(screen.queryByText(/\b(strace|frida|qiling)\b/i)).toBeNull();
  });

  it("creates a finding only after confirmation", async () => {
    const api = mockApi({ ...routes(), [`POST /api/v1/rea/dynamic-behaviours/b1/create-finding`]: () => ({ finding_id: "f1", status: "needs_review" }) });
    renderApp(<RuntimeTab analysis={analysis} />, { permissions: perms });
    const card = await screen.findByTestId("behaviour-card");
    await userEvent.click(within(card).getByRole("button", { name: "Create finding" }));
    expect(api.calls.some((c) => c.method === "POST")).toBe(false);
    await userEvent.click(within(screen.getByRole("dialog")).getByRole("button", { name: "Create finding" }));
    await waitFor(() => expect(api.calls.some((c) => c.method === "POST" && c.path.endsWith("/b1/create-finding"))).toBe(true));
  });

  it("starts a run without egress by default and shows progress", async () => {
    let started = false;
    const api = mockApi({
      ...routes(),
      "GET /api/v1/rea/dynamic-runs": () => ({ runs: started ? [run({ status: "running", stage: "scanning", runs: [] })] : [] }),
      [`GET /api/v1/rea/dynamic-runs/${RUN}`]: () => run({ status: "running", stage: "scanning", runs: [] }),
      "POST /api/v1/rea/dynamic-runs": () => {
        started = true;
        return { run: run({ status: "queued" }) };
      },
    });
    renderApp(<RuntimeTab analysis={analysis} />, { permissions: perms });
    expect(await screen.findByText("No dynamic analysis of this artifact yet.")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Run dynamic analysis" }));
    expect(screen.queryByLabelText("Allow network egress through the egress proxy")).toBeNull();
    await userEvent.click(within(screen.getByRole("dialog")).getByRole("button", { name: "Run" }));
    await waitFor(() => expect(api.calls.find((c) => c.method === "POST")?.body).toEqual({ target_id: T1, egress: false }));
    expect(await screen.findByRole("status")).toHaveTextContent(/Booting the throwaway VM/);
  });

  it("asks for a reason before egress, only when allowed and with rea.authorize", async () => {
    const api = mockApi({ ...routes(), "GET /api/v1/rea/sandbox/settings": () => ({ ...settings, egress_allowed: true }), "POST /api/v1/rea/dynamic-runs": () => ({ run: run() }) });
    renderApp(<RuntimeTab analysis={analysis} />, { permissions: [...perms, "rea.authorize"] });
    await userEvent.click(await screen.findByRole("button", { name: "Run dynamic analysis" }));
    await userEvent.click(screen.getByLabelText("Allow network egress through the egress proxy"));
    const run_ = within(screen.getByRole("dialog")).getByRole("button", { name: "Run" });
    expect(run_).toBeDisabled();
    await userEvent.type(screen.getByLabelText("Egress reason"), "needs its licence check endpoint");
    await userEvent.click(run_);
    await waitFor(() => expect(api.calls.find((c) => c.method === "POST")?.body).toEqual({ target_id: T1, egress: true, egress_reason: "needs its licence check endpoint" }));
  });

  it("hides the start button without rea.execute and shows why the sandbox is not ready", async () => {
    mockApi({ ...routes(), "GET /api/v1/rea/sandbox/health": () => health({ kvm: "no", kvm_available: false, ready: false, problem: "no usable KVM device", problem_code: "GC-REA-1013" }) });
    renderApp(<RuntimeTab analysis={analysis} />, { permissions: ["findings.read", "scans.run", "rea.run"] });
    expect(await screen.findByText(/Sandbox not ready \(GC-REA-1013\)/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Run dynamic analysis" })).toBeNull();
  });

  it("shows the failure code of a failed run", async () => {
    mockApi({ ...routes(), [`GET /api/v1/rea/dynamic-runs/${RUN}`]: () => run({ status: "failed", error_code: "GC-REA-1013", error: "KVM is not available", runs: [] }) });
    renderApp(<RuntimeTab analysis={analysis} />, { permissions: perms });
    expect(await screen.findByText(/The dynamic analysis failed \(GC-REA-1013\)/)).toBeInTheDocument();
  });

  it("shows sandbox health and saves the settings on the configuration page", async () => {
    const api = mockApi({ ...routes(), "PUT /api/v1/rea/sandbox/settings": () => ({ ...settings, egress_allowed: true }) });
    renderApp(<SandboxCard manage />, { permissions: ["scanners.read", "scanners.manage"] });
    const card = await screen.findByTestId("sandbox-card");
    expect(await within(card).findByText("available")).toBeInTheDocument();
    expect(within(card).getByText("3.1.0-1 (kernel 6.12.120)")).toBeInTheDocument();
    expect(within(card).getAllByTestId("sandbox-tool-row")).toHaveLength(3);
    await userEvent.click(within(card).getByLabelText("Allow network egress per run"));
    await userEvent.click(within(card).getByRole("button", { name: "Save sandbox settings" }));
    await waitFor(() => expect(api.calls.find((c) => c.method === "PUT")?.body).toMatchObject({ egress_allowed: true, memory_mb: 2048 }));
  });

  it("shows the flag notice when the sandbox tier is off", async () => {
    mockApi({ "GET /api/v1/meta": meta(false), "GET /api/v1/rea/sandbox/health": () => jsonResponse({}, 404) });
    renderApp(<SandboxCard manage={false} />);
    expect(await screen.findByText(/Turn on the reverse_engineering_sandbox feature flag/)).toBeInTheDocument();
  });
});
