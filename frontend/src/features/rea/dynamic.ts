import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "@/api/client";
import { REA, type Ref } from "./api";

/**
 * Typed client for the reverse-engineering sandbox tier (Governed Code 3.1 M11,
 * docs/api-reference/reverse-engineering.md, "Sandbox tier"; every route
 * behind the `reverse_engineering` and `reverse_engineering_sandbox` flags):
 * dynamic analysis of an artifact in a throwaway KVM virtual machine.
 */

const enc = encodeURIComponent;

export const sandboxFlag = "reverse_engineering_sandbox";

export const dynamicToolKeys = ["strace", "frida", "qiling"] as const;
export type DynamicTool = (typeof dynamicToolKeys)[number];

/** Rule 3 (ADR-011): outside the configuration page the UI names the kind of tracing, not the tool. */
export const dynamicKind: Record<string, string> = {
  strace: "System-call trace",
  frida: "Library-call hooks",
  qiling: "Emulated run",
  "pathos-revm": "Dynamic analysis",
};

export const dynamicKindOf = (tool: string | undefined) => dynamicKind[(tool ?? "").toLowerCase()] ?? "Dynamic analysis";

const toolWord = new RegExp(`\\b(${Object.keys(dynamicKind).map((k) => k.replace(/[.-]/g, "\\$&")).join("|")})\\b`, "gi");

/** Replaces tracing tool names in server text with the kind of tracing. */
export function hideDynamicToolNames(text: string | undefined): string {
  return (text ?? "").replace(toolWord, (m) => dynamicKindOf(m));
}

export type DynamicStatus = "queued" | "running" | "ready" | "partial" | "failed";

export interface DynamicToolRun {
  tool: string;
  status: "ok" | "failed" | "skipped" | "timed_out" | string;
  exit_code?: number;
  duration_ms?: number;
  events?: number;
  note?: string;
}

export interface DynamicRun {
  id: string;
  target_id: string;
  repository_id: string;
  scan_job_id?: string | null;
  static_analysis_id?: string | null;
  artifact_name: string;
  artifact_sha256: string;
  trust_basis: string;
  status: DynamicStatus;
  tools: string[];
  memory_mb: number;
  vcpus: number;
  sample_seconds: number;
  egress: boolean;
  egress_reason?: string;
  vm: { accel?: string; qemu?: string; exit?: string; network?: string; image_version?: string; duration_ms?: number; kernel_sha256?: string; rootfs_sha256?: string };
  sample: { format?: string; arch?: string; linkage?: string };
  runs: DynamicToolRun[];
  stats: { events?: number; flagged_events?: number; behaviours?: number; truncated?: boolean };
  output?: string;
  error_code?: string;
  error?: string;
  stage?: string;
  created_at: string;
  started_at?: string | null;
  finished_at?: string | null;
}

export type BehaviourCategory = "network" | "file_write" | "persistence" | "privilege" | "anti_debug" | "sandbox_tamper" | "process";

export const categoryLabel: Record<string, string> = {
  network: "Network",
  file_write: "File writes",
  persistence: "Persistence",
  privilege: "Privilege change",
  anti_debug: "Anti-debugging",
  sandbox_tamper: "Sandbox tampering",
  process: "Processes",
};

export interface DynamicEvent {
  seq: number;
  t_ms: number;
  tool: string;
  pid: number;
  name: string;
  path?: string;
  path2?: string;
  flags?: string;
  family?: string;
  addr?: string;
  ret?: string;
  errno?: string;
  args?: string;
  category?: string;
}

export interface Behaviour {
  id: string;
  run_id: string;
  category: BehaviourCategory;
  rule_id: string;
  title: string;
  description: string;
  severity: "critical" | "high" | "medium" | "low" | "info";
  cwe: string[];
  event_seqs: number[];
  evidence: Ref[];
  static_analysis_id?: string | null;
  status: "proposed" | "dismissed" | "created";
  finding_id?: string | null;
  decision_reason?: string;
  label?: string;
}

export interface SandboxSettings {
  tools: string[];
  memory_mb: number;
  vcpus: number;
  sample_seconds: number;
  egress_allowed: boolean;
  updated_at?: string | null;
}

export interface SandboxTool {
  key: string;
  name: string;
  license: string;
  purpose: string;
  installed: boolean;
  version?: string;
  enabled?: boolean;
}

export interface SandboxHealth {
  worker_online: boolean;
  worker_name?: string;
  last_seen_at?: string | null;
  kvm: string;
  kvm_available: boolean;
  analyser_version?: string;
  guest_image_version?: string;
  guest_kernel?: string;
  tools: SandboxTool[];
  ready: boolean;
  problem?: string;
  problem_code?: string;
}

export const dynKeys = {
  health: ["rea", "sandbox", "health"] as const,
  settings: ["rea", "sandbox", "settings"] as const,
  runs: (target: string) => ["rea", "dynamic", "runs", target] as const,
  run: (id: string) => ["rea", "dynamic", "run", id] as const,
  events: (id: string, p: object) => ["rea", "dynamic", "run", id, "events", p] as const,
  behaviours: (id: string) => ["rea", "dynamic", "run", id, "behaviours"] as const,
};

export const dynamicActive = (r?: Pick<DynamicRun, "status">) => !!r && (r.status === "queued" || r.status === "running");

export function useSandboxHealth(enabled = true) {
  return useQuery({
    queryKey: dynKeys.health,
    queryFn: () => api<Partial<SandboxHealth>>(`${REA}/sandbox/health`).then((h): SandboxHealth => ({ ...h, tools: h.tools ?? [], kvm: h.kvm ?? "", kvm_available: !!h.kvm_available, worker_online: !!h.worker_online, ready: !!h.ready })),
    enabled,
  });
}

export function useSandboxSettings(enabled = true) {
  return useQuery({ queryKey: dynKeys.settings, queryFn: () => api<SandboxSettings>(`${REA}/sandbox/settings`), enabled });
}

export function useSaveSandboxSettings() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (s: Omit<SandboxSettings, "updated_at">) => api<SandboxSettings>(`${REA}/sandbox/settings`, { method: "PUT", body: s }),
    onSuccess: (s) => {
      qc.setQueryData(dynKeys.settings, s);
      void qc.invalidateQueries({ queryKey: dynKeys.health });
    },
  });
}

export function useDynamicRuns(targetId: string, enabled = true) {
  return useQuery({
    queryKey: dynKeys.runs(targetId),
    queryFn: () => api<{ runs?: DynamicRun[] }>(`${REA}/dynamic-runs?target_id=${enc(targetId)}`).then((r) => r.runs ?? []),
    enabled: enabled && !!targetId,
    refetchInterval: (q) => (q.state.data?.some(dynamicActive) ? 3000 : false),
  });
}

export function useDynamicRun(id: string | undefined) {
  return useQuery({
    queryKey: dynKeys.run(id ?? ""),
    queryFn: () => api<DynamicRun>(`${REA}/dynamic-runs/${enc(id!)}`),
    enabled: !!id,
    refetchInterval: (q) => (dynamicActive(q.state.data) ? 3000 : false),
  });
}

export function useStartDynamic(targetId: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (b: { egress: boolean; egress_reason?: string }) =>
      api<{ run: DynamicRun }>(`${REA}/dynamic-runs`, { method: "POST", body: { target_id: targetId, ...b } }).then((r) => r.run),
    onSuccess: () => void qc.invalidateQueries({ queryKey: dynKeys.runs(targetId) }),
  });
}

export function useDynamicEvents(id: string, p: { category?: string; tool?: string; limit: number; offset: number }, enabled = true) {
  return useQuery({
    queryKey: dynKeys.events(id, p),
    queryFn: () => {
      const u = new URLSearchParams();
      for (const [k, v] of Object.entries(p)) if (v !== undefined && v !== "") u.set(k, String(v));
      return api<{ events?: DynamicEvent[]; total?: number }>(`${REA}/dynamic-runs/${enc(id)}/events?${u}`).then((r) => ({ events: r.events ?? [], total: r.total ?? 0 }));
    },
    enabled,
    placeholderData: (prev) => prev,
  });
}

export function useBehaviours(id: string, enabled = true) {
  return useQuery({
    queryKey: dynKeys.behaviours(id),
    queryFn: () => api<{ behaviours?: Behaviour[] }>(`${REA}/dynamic-runs/${enc(id)}/behaviours`).then((r) => r.behaviours ?? []),
    enabled,
  });
}

export function useBehaviourDecision(runId: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (b: { id: string; action: "create-finding" | "dismiss"; reason?: string }) =>
      api<unknown>(`${REA}/dynamic-behaviours/${enc(b.id)}/${b.action}`, { method: "POST", body: b.action === "dismiss" ? { reason: b.reason } : {} }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: dynKeys.behaviours(runId) }),
  });
}

/** One line of the timeline for people. */
export function eventText(e: DynamicEvent): string {
  const what = e.addr || e.path || e.args || e.flags || "";
  const to = e.path2 ? ` → ${e.path2}` : "";
  const res = e.errno ? `failed (${e.errno})` : e.ret ? `returned ${e.ret}` : "";
  return [e.name, what + to, res].filter(Boolean).join(" ");
}
