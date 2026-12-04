import { useEffect, useState } from "react";
import { Link } from "@tanstack/react-router";
import { Activity } from "lucide-react";
import { SeverityBadge } from "@/components/data/Severity";
import { Button } from "@/components/ui/button";
import { ConfirmDialog } from "@/components/ui/confirm";
import { Dialog } from "@/components/ui/dialog";
import { ErrorPanel } from "@/components/ui/error-panel";
import { Alert, Badge, Card, Input, Select, Table, Td, Th } from "@/components/ui/primitives";
import { EmptyStateCard, LoadingSkeleton } from "@/components/ui/states";
import { toast } from "@/components/ui/toast";
import { useSession } from "@/features/auth/session";
import { useFeatureFlags } from "@/features/shell/meta";
import { formatDateTime } from "@/lib/utils";
import type { Analysis, Ref } from "./api";
import {
  categoryLabel,
  dynamicActive,
  dynamicKindOf,
  dynamicToolKeys,
  eventText,
  hideDynamicToolNames,
  sandboxFlag,
  useBehaviourDecision,
  useBehaviours,
  useDynamicEvents,
  useDynamicRun,
  useDynamicRuns,
  useSandboxHealth,
  useSandboxSettings,
  useSaveSandboxSettings,
  useStartDynamic,
  type Behaviour,
  type DynamicRun,
  type SandboxSettings,
} from "./dynamic";

const statusTone: Record<string, "success" | "warning" | "danger" | "neutral" | "primary"> = {
  queued: "neutral",
  running: "primary",
  ready: "success",
  partial: "warning",
  failed: "danger",
};

const stageText: Record<string, string> = {
  queued: "Waiting for the sandbox worker",
  running: "Booting the throwaway VM and running the artifact",
};

function DynRefList({ refs }: { refs: Ref[] }) {
  if (!refs.length) return <p className="text-[12px] text-muted-foreground">No evidence recorded.</p>;
  return (
    <ul className="space-y-1" aria-label="Evidence">
      {refs.map((r, i) => (
        <li key={`${r.ref}:${i}`} className="flex flex-wrap items-center gap-1.5 text-[12px]">
          <Badge tone={r.evidence === "verified" ? "success" : r.evidence === "observed" ? "primary" : "neutral"}>
            {r.evidence === "verified" ? "Verified" : r.evidence === "observed" ? "Observed" : "AI-inferred"}
          </Badge>
          <span className="text-muted-foreground">{r.kind === "binary" ? "Binary (static analysis)" : r.kind === "runtime" ? "Run time" : r.kind}</span>
          <code className="break-all">
            {r.kind === "binary" ? `offset ${r.ref}` : r.ref}
            {r.detail ? ` (${hideDynamicToolNames(r.detail)})` : ""}
          </code>
        </li>
      ))}
    </ul>
  );
}

function BehaviourCard({ b, runId }: { b: Behaviour; runId: string }) {
  const { can } = useSession();
  const decide = useBehaviourDecision(runId);
  const [confirming, setConfirming] = useState(false);
  const [dismissing, setDismissing] = useState(false);
  const [reason, setReason] = useState("");
  const triage = can("findings.triage");
  return (
    <Card className="space-y-2 p-3" data-testid="behaviour-card">
      <div className="flex flex-wrap items-center gap-2">
        <Badge tone="primary">Proposal · needs human review</Badge>
        <SeverityBadge value={b.severity} />
        <Badge>{categoryLabel[b.category] ?? b.category}</Badge>
        {b.cwe.map((c) => (
          <Badge key={c}>{c}</Badge>
        ))}
        {b.static_analysis_id && <Badge tone="success">Linked to the static analysis</Badge>}
        {b.status !== "proposed" && <Badge>{b.status === "created" ? "Finding created" : "Dismissed"}</Badge>}
      </div>
      <h4 className="text-[14px] font-semibold">{b.title}</h4>
      <p className="text-[13px] whitespace-pre-line">{hideDynamicToolNames(b.description)}</p>
      <DynRefList refs={b.evidence} />
      {b.status === "created" && b.finding_id && (
        <Link to="/findings" search={{ finding: b.finding_id } as never} className="text-[13px] text-primary underline">
          Open the finding
        </Link>
      )}
      {b.status === "proposed" && triage && (
        <div className="flex flex-wrap gap-2">
          <Button size="sm" onClick={() => setConfirming(true)}>
            Create finding
          </Button>
          <Button size="sm" variant="ghost" onClick={() => setDismissing(true)}>
            Dismiss
          </Button>
        </div>
      )}
      <ConfirmDialog
        open={confirming}
        onOpenChange={setConfirming}
        title="Create a finding from this behaviour?"
        confirmLabel="Create finding"
        destructive={false}
        pending={decide.isPending}
        error={decide.isError ? (decide.error as Error).message : null}
        onConfirm={() =>
          decide.mutate(
            { id: b.id, action: "create-finding" },
            {
              onSuccess: () => {
                setConfirming(false);
                toast.success("Finding created with status Needs review.");
              },
            },
          )
        }
      >
        <p>
          The finding is created with status <strong>Needs review</strong>, never as confirmed. It keeps the observed trace events and, where the static
          analysis explains the behaviour, the verified binary offsets.
        </p>
      </ConfirmDialog>
      <Dialog
        open={dismissing}
        onOpenChange={setDismissing}
        title="Dismiss this behaviour"
        footer={
          <>
            <Button variant="secondary" onClick={() => setDismissing(false)}>
              Cancel
            </Button>
            <Button
              disabled={!reason.trim() || decide.isPending}
              onClick={() =>
                decide.mutate(
                  { id: b.id, action: "dismiss", reason: reason.trim() },
                  {
                    onSuccess: () => {
                      setDismissing(false);
                      toast.success("Behaviour dismissed.");
                    },
                  },
                )
              }
            >
              Dismiss
            </Button>
          </>
        }
      >
        {decide.isError && <ErrorPanel error={decide.error} title="Could not dismiss the behaviour" />}
        <label className="block space-y-1 text-[13px]">
          <span>Reason (required)</span>
          <textarea aria-label="Dismiss reason" className="min-h-16 w-full rounded-md border border-border bg-surface px-2 py-1" value={reason} onChange={(e) => setReason(e.target.value)} />
        </label>
      </Dialog>
    </Card>
  );
}

const PAGE = 100;

function Timeline({ run }: { run: DynamicRun }) {
  const [category, setCategory] = useState("flagged");
  const [tool, setTool] = useState("");
  const [offset, setOffset] = useState(0);
  const q = useDynamicEvents(run.id, { category, tool, limit: PAGE, offset });
  return (
    <section className="space-y-2" aria-label="Trace timeline">
      <div className="flex flex-wrap items-center gap-2">
        <h3 className="text-[14px] font-semibold">Trace timeline</h3>
        <Select
          aria-label="Category"
          value={category}
          onChange={(e) => {
            setCategory(e.target.value);
            setOffset(0);
          }}
        >
          <option value="flagged">Flagged calls</option>
          <option value="">All calls</option>
          {Object.entries(categoryLabel).map(([k, v]) => (
            <option key={k} value={k}>
              {v}
            </option>
          ))}
        </Select>
        <Select
          aria-label="Tracing"
          value={tool}
          onChange={(e) => {
            setTool(e.target.value);
            setOffset(0);
          }}
        >
          <option value="">All tracing</option>
          {dynamicToolKeys.map((t) => (
            <option key={t} value={t}>
              {dynamicKindOf(t)}
            </option>
          ))}
        </Select>
        {q.data && <span className="text-[12px] text-muted-foreground">{q.data.total} calls</span>}
      </div>
      {q.isError ? (
        <ErrorPanel error={q.error} title="Could not load the trace" onVerify={() => q.refetch()} />
      ) : q.isPending ? (
        <LoadingSkeleton rows={4} label="Loading the trace" />
      ) : !q.data.events.length ? (
        <p className="text-[13px] text-muted-foreground">No calls match.</p>
      ) : (
        <>
          <Table>
            <thead>
              <tr>
                <Th>#</Th>
                <Th>Time</Th>
                <Th>Tracing</Th>
                <Th>Process</Th>
                <Th>Call</Th>
                <Th>Category</Th>
              </tr>
            </thead>
            <tbody>
              {q.data.events.map((e) => (
                <tr key={e.seq} data-testid="trace-event">
                  <Td>{e.seq}</Td>
                  <Td>+{(e.t_ms / 1000).toFixed(3)} s</Td>
                  <Td>{dynamicKindOf(e.tool)}</Td>
                  <Td>{e.pid || ""}</Td>
                  <Td>
                    <code className="break-all">{eventText(e)}</code>
                  </Td>
                  <Td>{e.category ? <Badge tone="warning">{categoryLabel[e.category] ?? e.category}</Badge> : ""}</Td>
                </tr>
              ))}
            </tbody>
          </Table>
          <div className="flex gap-2">
            <Button size="sm" variant="secondary" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - PAGE))}>
              Previous
            </Button>
            <Button size="sm" variant="secondary" disabled={offset + PAGE >= q.data.total} onClick={() => setOffset(offset + PAGE)}>
              Next
            </Button>
          </div>
        </>
      )}
    </section>
  );
}

function RunDetail({ runId }: { runId: string }) {
  const q = useDynamicRun(runId);
  const run = q.data;
  const done = !!run && (run.status === "ready" || run.status === "partial");
  const bq = useBehaviours(runId, done);
  if (q.isError) return <ErrorPanel error={q.error} title="Could not load the dynamic analysis" onVerify={() => q.refetch()} />;
  if (q.isPending || !run) return <LoadingSkeleton rows={4} label="Loading the dynamic analysis" />;
  return (
    <div className="space-y-3" data-testid="dynamic-run">
      <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-[12px] text-muted-foreground">
        <Badge tone={statusTone[run.status]}>{run.status}</Badge>
        <span>
          VM: {run.vm.accel === "kvm" ? "KVM" : "—"} · {run.memory_mb} MB · {run.vcpus} vCPU · {run.sample_seconds} s per tracing
        </span>
        <span>Network: {run.egress ? `egress proxy (reason: ${run.egress_reason})` : "none"}</span>
        {run.vm.image_version && <span>Guest image {run.vm.image_version}</span>}
        {(run.sample.arch || run.sample.format) && <span>{[run.sample.format, run.sample.arch, run.sample.linkage].filter(Boolean).join(" · ")}</span>}
        {run.vm.duration_ms != null && run.vm.duration_ms > 0 && <span>VM time {(run.vm.duration_ms / 1000).toFixed(1)} s</span>}
      </div>
      {dynamicActive(run) && (
        <div role="status" className="rounded-md bg-surface-muted px-3 py-2 text-[13px]">
          {stageText[run.status]}
          {run.stage ? ` (${run.stage.replaceAll("_", " ")})` : ""}. The artifact runs only inside a throwaway KVM virtual machine with no network. This view
          refreshes on its own.
        </div>
      )}
      {run.status === "failed" && (
        <Alert>
          The dynamic analysis failed{run.error_code ? ` (${run.error_code})` : ""}: {hideDynamicToolNames(run.error) || "no reason recorded"}.
        </Alert>
      )}
      {run.status === "partial" && <Alert tone="warning">Partial result: a tracing pass failed or timed out, or the trace was cut at its size limit.</Alert>}
      {run.runs.length > 0 && (
        <ul className="flex flex-wrap gap-2 text-[12px]" aria-label="Tracing passes">
          {run.runs.map((r) => (
            <li key={r.tool} title={hideDynamicToolNames(r.note)}>
              <Badge tone={r.status === "ok" ? "success" : r.status === "skipped" ? "neutral" : "danger"}>
                {dynamicKindOf(r.tool)}: {r.status.replaceAll("_", " ")}
                {r.events ? ` · ${r.events} calls` : ""}
              </Badge>
            </li>
          ))}
        </ul>
      )}
      {done && (
        <>
          <section className="space-y-2" aria-label="Observed behaviour">
            <h3 className="text-[14px] font-semibold">Observed behaviour</h3>
            {bq.isError ? (
              <ErrorPanel error={bq.error} title="Could not load the behaviours" onVerify={() => bq.refetch()} />
            ) : bq.isPending ? (
              <LoadingSkeleton rows={3} label="Loading the behaviours" />
            ) : !bq.data.length ? (
              <p className="text-[13px] text-muted-foreground">No network attempts, writes outside the working directory, persistence, privilege changes or anti-debugging were observed.</p>
            ) : (
              bq.data.map((b) => <BehaviourCard key={b.id} b={b} runId={run.id} />)
            )}
          </section>
          <Timeline run={run} />
          {run.output && (
            <details className="text-[12px]">
              <summary className="cursor-pointer">Program output (end)</summary>
              <pre className="mt-1 max-h-64 overflow-auto rounded bg-surface-muted p-2 whitespace-pre-wrap">{run.output}</pre>
            </details>
          )}
        </>
      )}
    </div>
  );
}

function StartDynamic({ analysis, egressAllowed }: { analysis: Analysis; egressAllowed: boolean }) {
  const { can } = useSession();
  const start = useStartDynamic(analysis.target_id);
  const [open, setOpen] = useState(false);
  const [egress, setEgress] = useState(false);
  const [reason, setReason] = useState("");
  if (!(can("scans.run") && can("rea.run") && can("rea.execute"))) return null;
  const mayEgress = egressAllowed && can("rea.authorize");
  const reasonOK = !egress || (reason.trim().length >= 10 && reason.trim().length <= 1000);
  return (
    <>
      <Button size="sm" onClick={() => setOpen(true)}>
        Run dynamic analysis
      </Button>
      <Dialog
        open={open}
        onOpenChange={setOpen}
        title="Run a dynamic analysis"
        footer={
          <>
            <Button variant="secondary" onClick={() => setOpen(false)}>
              Cancel
            </Button>
            <Button
              disabled={!reasonOK || start.isPending}
              onClick={() =>
                start.mutate(
                  { egress, egress_reason: egress ? reason.trim() : undefined },
                  {
                    onSuccess: () => {
                      setOpen(false);
                      toast.success("Dynamic analysis queued.");
                    },
                  },
                )
              }
            >
              {start.isPending ? "Starting…" : "Run"}
            </Button>
          </>
        }
      >
        <div className="space-y-2 text-[13px]">
          <p>
            The artifact <strong>{analysis.artifact_name}</strong> is executed inside a throwaway KVM virtual machine, started fresh for this run and destroyed
            afterwards. It is never executed on the Governed Code host or without KVM. The VM has no network unless you allow egress below.
          </p>
          {mayEgress ? (
            <>
              <label className="flex gap-2">
                <input type="checkbox" checked={egress} onChange={(e) => setEgress(e.target.checked)} aria-label="Allow network egress through the egress proxy" />
                <span>Allow network egress through the egress proxy for this run (audited)</span>
              </label>
              {egress && (
                <label className="block space-y-1">
                  <span>Reason (10 to 1000 characters)</span>
                  <textarea aria-label="Egress reason" className="min-h-16 w-full rounded-md border border-border bg-surface px-2 py-1" value={reason} onChange={(e) => setReason(e.target.value)} />
                </label>
              )}
            </>
          ) : (
            <p className="text-[12px] text-muted-foreground">Network egress is off{egressAllowed ? " (allowing it for a run needs the rea.authorize permission)" : " for this organization"}.</p>
          )}
          {start.isError && <ErrorPanel error={start.error} title="Could not start the dynamic analysis" />}
        </div>
      </Dialog>
    </>
  );
}

/** Runtime behaviour tab of the reverse-engineering workspace: dynamic analyses of the artifact (sandbox tier). */
export function RuntimeTab({ analysis }: { analysis: Analysis }) {
  const { flags } = useFeatureFlags();
  const enabled = flags[sandboxFlag] === true;
  const runs = useDynamicRuns(analysis.target_id, enabled);
  const health = useSandboxHealth(enabled);
  const settings = useSandboxSettings(enabled);
  const [selected, setSelected] = useState<string | undefined>();
  const list = runs.data ?? [];
  const current = selected ?? list[0]?.id;
  if (!enabled)
    return (
      <EmptyStateCard icon={<Activity />} title="Dynamic analysis is off">
        Runtime behaviour (system calls, library calls, files, network and processes observed while the program runs) comes from the sandbox tier, which
        executes the artifact only in a throwaway KVM virtual machine. An administrator turns it on with the reverse_engineering_sandbox feature flag.
      </EmptyStateCard>
    );
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-3">
        <StartDynamic analysis={analysis} egressAllowed={settings.data?.egress_allowed === true} />
        {health.data && !health.data.ready && (
          <span className="text-[12px] text-danger">
            Sandbox not ready{health.data.problem_code ? ` (${health.data.problem_code})` : ""}: {health.data.problem}
          </span>
        )}
      </div>
      {runs.isError ? (
        <ErrorPanel error={runs.error} title="Could not load the dynamic analyses" onVerify={() => runs.refetch()} />
      ) : runs.isPending ? (
        <LoadingSkeleton rows={3} label="Loading the dynamic analyses" />
      ) : !list.length ? (
        <p className="text-[13px] text-muted-foreground">No dynamic analysis of this artifact yet.</p>
      ) : (
        <>
          {list.length > 1 && (
            <label className="flex items-center gap-2 text-[13px]">
              <span>Run</span>
              <Select aria-label="Dynamic analysis run" value={current} onChange={(e) => setSelected(e.target.value)}>
                {list.map((r) => (
                  <option key={r.id} value={r.id}>
                    {formatDateTime(r.created_at)} · {r.status}
                  </option>
                ))}
              </Select>
            </label>
          )}
          {current && <RunDetail runId={current} />}
        </>
      )}
    </div>
  );
}

const SEC_MIN = 10;
const SEC_MAX = 1800;

export function sandboxSettingsProblem(s: SandboxSettings): string | undefined {
  if (!s.tools.length) return "Enable at least one tracing tool.";
  if (!Number.isInteger(s.memory_mb) || s.memory_mb < 256 || s.memory_mb > 8192) return "VM memory must be between 256 and 8192 MB.";
  if (!Number.isInteger(s.vcpus) || s.vcpus < 1 || s.vcpus > 4) return "vCPUs must be between 1 and 4.";
  if (!Number.isInteger(s.sample_seconds) || s.sample_seconds < SEC_MIN || s.sample_seconds > SEC_MAX) return `The time per tool must be between ${SEC_MIN} and ${SEC_MAX} seconds.`;
  return undefined;
}

/** Configurations → Reverse engineering tools: sandbox health and settings (tool names are shown here, rule 3). */
export function SandboxCard({ manage }: { manage: boolean }) {
  const { flags } = useFeatureFlags();
  const enabled = flags[sandboxFlag] === true;
  const health = useSandboxHealth(enabled);
  const settings = useSandboxSettings(enabled);
  const save = useSaveSandboxSettings();
  const [form, setForm] = useState<SandboxSettings | undefined>();
  useEffect(() => {
    if (settings.data) setForm(settings.data);
  }, [settings.data]);
  if (!enabled)
    return (
      <Card className="space-y-1 p-4">
        <h2 className="text-[14px] font-semibold">Sandbox tier (dynamic analysis)</h2>
        <p className="text-[12px] text-muted-foreground">Off. Turn on the reverse_engineering_sandbox feature flag to execute artifacts in a throwaway KVM virtual machine.</p>
      </Card>
    );
  const h = health.data;
  const problem = form ? sandboxSettingsProblem(form) : undefined;
  return (
    <Card className="space-y-3 p-4" data-testid="sandbox-card">
      <h2 className="text-[14px] font-semibold">Sandbox tier (dynamic analysis)</h2>
      {health.isError ? (
        <ErrorPanel error={health.error} title="Could not load the sandbox health" onVerify={() => health.refetch()} />
      ) : !h ? (
        <LoadingSkeleton rows={2} label="Loading the sandbox health" />
      ) : (
        <>
          <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-[13px]" aria-label="Sandbox health">
            <dt className="text-muted-foreground">Sandbox worker</dt>
            <dd>{h.worker_online ? `online (${h.worker_name}${h.last_seen_at ? `, seen ${formatDateTime(h.last_seen_at)}` : ""})` : "offline"}</dd>
            <dt className="text-muted-foreground">KVM</dt>
            <dd>
              <Badge tone={h.kvm_available ? "success" : "danger"}>{h.kvm_available ? "available" : h.worker_online ? `not available (${h.kvm || "unknown"})` : "unknown"}</Badge>
            </dd>
            <dt className="text-muted-foreground">Guest image</dt>
            <dd>{h.guest_image_version ? `${h.guest_image_version} (kernel ${h.guest_kernel ?? "?"})` : "unknown"}</dd>
            <dt className="text-muted-foreground">Launcher</dt>
            <dd>{h.analyser_version ?? "unknown"}</dd>
          </dl>
          {!h.ready && (
            <Alert tone="warning">
              {h.problem_code ? `${h.problem_code}: ` : ""}
              {h.problem} Dynamic analyses are refused until this is fixed; nothing is executed another way.
            </Alert>
          )}
        </>
      )}
      {settings.isError ? (
        <ErrorPanel error={settings.error} title="Could not load the sandbox settings" onVerify={() => settings.refetch()} />
      ) : !form ? (
        <LoadingSkeleton rows={3} label="Loading the sandbox settings" />
      ) : (
        <>
          <Table>
            <thead>
              <tr>
                <Th>Enabled</Th>
                <Th>Tool</Th>
                <Th>Purpose</Th>
                <Th>Licence</Th>
                <Th>Installed</Th>
              </tr>
            </thead>
            <tbody>
              {(h?.tools ?? []).map((t) => (
                <tr key={t.key} data-testid="sandbox-tool-row">
                  <Td>
                    <input
                      type="checkbox"
                      aria-label={`Enable ${t.name}`}
                      disabled={!manage}
                      checked={form.tools.includes(t.key)}
                      onChange={(e) => setForm({ ...form, tools: e.target.checked ? [...form.tools.filter((k) => k !== t.key), t.key] : form.tools.filter((k) => k !== t.key) })}
                    />
                  </Td>
                  <Td>{t.name}</Td>
                  <Td>{t.purpose}</Td>
                  <Td>{t.license}</Td>
                  <Td>{t.installed ? (t.version ?? "yes") : <span className="text-muted-foreground">unknown</span>}</Td>
                </tr>
              ))}
            </tbody>
          </Table>
          <div className="grid gap-3 sm:grid-cols-3">
            <label className="space-y-1 text-[13px]">
              <span className="block font-medium">VM memory (MB)</span>
              <Input type="number" aria-label="VM memory (MB)" min={256} max={8192} disabled={!manage} value={form.memory_mb} onChange={(e) => setForm({ ...form, memory_mb: Number(e.target.value) })} />
            </label>
            <label className="space-y-1 text-[13px]">
              <span className="block font-medium">vCPUs</span>
              <Input type="number" aria-label="vCPUs" min={1} max={4} disabled={!manage} value={form.vcpus} onChange={(e) => setForm({ ...form, vcpus: Number(e.target.value) })} />
            </label>
            <label className="space-y-1 text-[13px]">
              <span className="block font-medium">Time per tool (seconds)</span>
              <Input
                type="number"
                aria-label="Time per tool (seconds)"
                min={SEC_MIN}
                max={SEC_MAX}
                disabled={!manage}
                value={form.sample_seconds}
                onChange={(e) => setForm({ ...form, sample_seconds: Number(e.target.value) })}
              />
            </label>
          </div>
          <label className="flex gap-2 text-[13px]">
            <input type="checkbox" aria-label="Allow network egress per run" disabled={!manage} checked={form.egress_allowed} onChange={(e) => setForm({ ...form, egress_allowed: e.target.checked })} />
            <span>
              <span className="font-medium">Allow runs to opt in to network egress</span>
              <span className="block text-[12px] text-muted-foreground">
                Off by default. Each run still needs rea.authorize and a reason (audited), and the operator must configure the egress proxy relay; otherwise
                the VM has no network device.
              </span>
            </span>
          </label>
          {save.isError && <ErrorPanel error={save.error} title="Could not save the sandbox settings" />}
          {manage && (
            <div className="flex items-center gap-3">
              <Button
                variant="secondary"
                disabled={!!problem || save.isPending}
                onClick={() =>
                  save.mutate(
                    { tools: form.tools, memory_mb: form.memory_mb, vcpus: form.vcpus, sample_seconds: form.sample_seconds, egress_allowed: form.egress_allowed },
                    { onSuccess: () => toast.success("Sandbox settings saved.") },
                  )
                }
              >
                {save.isPending ? "Saving…" : "Save sandbox settings"}
              </Button>
              {problem && <span className="text-[12px] text-danger">{problem}</span>}
            </div>
          )}
        </>
      )}
    </Card>
  );
}
