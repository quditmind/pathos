/**
 * Rule 3 (build prompt §1, decision C5): scanner tool names appear only on
 * Configurations › Scan profiles, Configurations › Scanners & workers,
 * Configurations › Reverse engineering tools (M10, ADR-009) and Import
 * results. Everywhere else the UI names the kind of check and
 * "confirmed by N engines".
 *
 * This test renders the main pages with EXAMPLE FIXTURE DATA (labelled, not
 * real results) whose engine fields, errors, versions and log lines are full
 * of catalogued tool names, and asserts that no catalogued tool name
 * (CATALOG_TOOLS, generated from backend/internal/scanners) reaches the
 * page text, titles or accessible labels. A positive control renders the
 * Scan profiles page, where the names must appear.
 *
 * Governed Code 3.0 M2/M3 pages are covered too: the Connectors hub (with the real
 * connector kinds catalogue, frontend/src/test/fixtures/connectorKinds.json,
 * kept current by a Go test in backend/internal/connectors), the application
 * profile hub tabs, the lifecycle overview and the onboarding flow; and the
 * Governed Code 3.0 M4 CodeGraph (the hub tab, the graph, its list view and the node
 * inspector), whose discovery engines report versions, errors and evidence;
 * and the Governed Code 3.0 M5 threat models (the list, the hub tab, the model's
 * threats, threat detail, diagram and versions), whose evidence copies
 * CodeGraph evidence and attack-path findings; and the Governed Code 3.0 M8
 * remediation workspace (the list, the item with its guidance and fix
 * verifications, gates and decisions, exceptions, and the hub tab), whose
 * verifications re-run the findings' own engines; and the Governed Code 3.0 M7 AI
 * security intelligence (the AI evidence log, the AI evidence panel with
 * its prompt, response and replay comparison, and the cross-phase
 * correlation), whose prompts carry the finding's engine and whose model
 * answers may repeat it; and the Governed Code 3.0 M9 continuous monitoring page (the feed, the drift timeline and drift
 * detail), the hub's Monitoring card and the remediation item's threat
 * link, whose event texts and drift evidence quote engine output; and the
 * lifecycle evidence sections of the compliance report and the technical
 * AI report.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import type { Finding, ScanFinding, ScanJob } from "@/api/types";
import { mockApi, renderApp } from "@/test/harness";
import { CATALOG_TOOLS, TOOL_NAME_TERMS, findingCheckLabel, redactToolNames } from "@/lib/checkKinds";
import { FindingsPage } from "@/features/findings/FindingsPage";
import { RelatedFindings } from "@/features/vuln/RelatedFindings";
import { ScansPage } from "@/features/scans/ScansPage";
import { OverviewTab } from "@/features/scans/details/OverviewTab";
import { StagesTab } from "@/features/scans/details/StagesTab";
import { ConfigurationTab } from "@/features/scans/details/ConfigurationTab";
import { FindingsTab } from "@/features/scans/details/FindingsTab";
import { LogsTab } from "@/features/scans/details/LogsTab";
import { QueuePage } from "@/features/review/QueuePage";
import { Workspace } from "@/features/review/workspace/WorkspacePage";
import { ReportsPage as ReviewReportsPage } from "@/features/review/ReportsPage";
import { ProfilesPage } from "@/features/scans/ProfilesPage";
import type { Catalog, ReviewDetail } from "@/features/review/types";
import { ConnectorsPage } from "@/features/connectors/ConnectorsPage";
import { ApplicationProfile } from "@/features/inventory/ApplicationProfilePage";
import { LifecyclePage } from "@/features/inventory/LifecyclePage";
import { OnboardingFlowPage } from "@/features/inventory/OnboardingFlowPage";
import type { ApplicationProfile as AppProfile, AppLifecycle, Phase } from "@/features/inventory/api";
import connectorKinds from "@/test/fixtures/connectorKinds.json";
import { CodeGraphPanel } from "@/features/codegraph/CodeGraphPanel";
import { CodeGraphIndexPage } from "@/features/codegraph/CodeGraphPage";
import { mockReactFlowDom } from "@/components/graph/testing";
import { ThreatModelsPage } from "@/features/threatmodels/ThreatModelsPage";
import { ThreatModelView } from "@/features/threatmodels/ThreatModelPage";
import { RemediationPage } from "@/features/remediation/RemediationPage";
import { RemediationItemPage } from "@/features/remediation/ItemDetailPage";
import { GatesPage } from "@/features/remediation/GatesPage";
import { ExceptionsPage } from "@/features/remediation/ExceptionsPage";
import { AIEvidencePage } from "@/features/ai/AIEvidencePage";
import { AIEvidencePanel } from "@/features/ai/AIEvidencePanel";
import { CorrelationSection } from "@/features/ai/CorrelationSection";
import type { Correlation, EvidenceRecord } from "@/features/ai/evidence";
import { MonitoringPage } from "@/features/monitoring/MonitoringPage";
import { MonitoringWidget } from "@/features/monitoring/MonitoringWidget";
import { CompliancePage } from "@/features/compliance/CompliancePage";
import { AIReportsPage } from "@/features/ai/AIReportsPage";

afterEach(() => vi.unstubAllGlobals());

// --- example fixture data (test only) -------------------------------------------

const third = CATALOG_TOOLS.filter((t) => !t.first_party);
/** Engine keys of the fixtures: every catalogued third-party tool. */
const ENGINE_KEYS = third.map((t) => t.key);
/** Free text that names tools, as raw errors and log lines do. */
const NOISY = `${third.slice(0, 12).map((t) => t.name).join(", ")} failed: exit status 2 (checkov, trivy, grype)`;

const finding = (over: Partial<Finding> = {}): Finding =>
  ({
    id: "f1", repository_id: "r1", repository_name: "example/payments", repository_key: "QD-REPO-000042", category: "iac",
    scanner_keys: ["checkov", "kics", "trivy-config", "import-iac-checkov"], rule_id: "CKV_AWS_20", title: "S3 bucket allows public read",
    description: "Example finding (test fixture).", severity: "high", cwe: [], cve: "", cvss: null, package_name: "", package_version: "", fixed_version: "",
    file_path: "infra/main.tf", start_line: 12, status: "open", first_seen_at: "2026-11-01T10:00:00Z", last_seen_at: "2026-11-02T10:00:00Z",
    resolved_at: null, assignee_id: null, assignee_name: null, sla_due_at: null, recurrence_count: 0, accepted_until: null, ai_status: "none",
    lifecycle_status: "open", occurrences: ENGINE_KEYS.slice(0, 6).map((k, i) => ({ scan_job_id: "j1", scanner_key: k, commit_sha: "abcdef1234567890", file_path: "infra/main.tf", start_line: 12, seen_at: `2026-11-0${i + 1}T10:00:00Z` })),
    ...over,
  }) as unknown as Finding;

const job = (over: Partial<ScanJob> = {}): ScanJob =>
  ({
    id: "j1", repository_id: "r1", repository_name: "example/payments", repository_key: "QD-REPO-000042", profile_name: "Default", profile_version: 3,
    trigger: "manual", priority: 70, status: "partial", ref: "main", commit_sha: "abcdef1234567890", attempts: 1, worker_name: "w1", requested_by: "ada@example.com",
    error: NOISY, findings_new: 2, findings_fixed: 1, gate_failed: false, queued_at: "2026-11-01T10:00:00Z", started_at: "2026-11-01T10:00:05Z",
    finished_at: "2026-11-01T10:02:05Z", scan_key: "QD-SCAN-000007", name: "Nightly", asset_type: "repository", profile_id: "p1", progress: 100, stage: "finished",
    retry_of: null, retry_count: 0, schedule_id: null, schedule_run_id: null, snapshot_id: null, duration_ms: 120000, findings_total: 5,
    severity: { critical: 1, high: 2, medium: 1, low: 1, info: 0 },
    results: ENGINE_KEYS.map((k, i) => ({ scanner_key: k, scanner_version: `${k} 1.${i}.0`, status: i % 7 === 0 ? "failed" : "succeeded", duration_ms: 1000 + i, findings_count: i, error: i % 7 === 0 ? `${k}: ${NOISY}` : "", has_artifact: true })),
    config_snapshot: {
      profile_id: "p1", profile_name: "Default", profile_version_id: "v3", profile_version: 3, change_note: "", severity_threshold: "info", exclusions: [],
      timeout_seconds: 1800, sbom: true, fail_on_critical: false, retention_days: 90, captured_at: "2026-11-01T10:00:00Z",
      scanners: ENGINE_KEYS.map((k) => ({ key: k, config: { engine: k } })),
    },
    ...over,
  }) as unknown as ScanJob;

const stages = {
  stages: [
    { key: "source", label: "Source checkout", scanner: "", scanner_version: "", status: "succeeded", started_at: null, finished_at: null, duration_ms: 10, findings: null, error: "" },
    ...ENGINE_KEYS.map((k, i) => ({ key: `scanner:${k}`, label: k, scanner: k, scanner_version: `${k} 2.0`, status: i % 5 === 0 ? "running" : "succeeded", started_at: null, finished_at: null, duration_ms: 10, findings: 1, error: i % 9 === 0 ? `${k} crashed (${NOISY})` : "" })),
  ],
  events: ENGINE_KEYS.slice(0, 20).map((k) => ({ stage: "scanner", scanner: k, status: "started", message: `${k} started; ${NOISY}`, at: "2026-11-01T10:00:00Z" })),
};

const reviewCatalog: Catalog = {
  statuses: [], dispositions: [], remediation_statuses: [], priorities: ["p1", "p2", "p3", "p4"], answers: ["yes", "no", "unknown", "not_applicable"],
  questions: [], assessment_fields: [], reproduction_fields: [], risk_fields: [], remediation_fields: [], evidence_types: [], evidence_classifications: [], ai_kinds: [],
};

const reviewDetail = (): ReviewDetail =>
  ({
    id: "rv1", review_key: "QD-HR-000001", finding_id: "f1", title: "SQL injection in OrderController.search", category: "sast", rule_id: "python.sqli",
    severity: "critical", assessed_severity: null, scanner: "semgrep-ce", repository_id: "r1", repository_name: "example/payments", repository_key: "QD-REPO-000042",
    application_id: null, application_name: null, branch: "main", commit_sha: "0123456789abcdef", file_path: "app/db.py", start_line: 4, detected_at: "2026-11-01T10:00:00Z",
    reviewer_id: null, reviewer_name: null, independent_reviewer_id: null, independent_reviewer_name: null, priority: "p1", status: "in_progress", disposition: null,
    remediation_status: null, due_at: null, overdue: false, source: "automatic", round: 1, finding_status: "needs_review", created_at: "2026-11-01T10:00:00Z",
    completed_at: null, updated_at: "2026-11-01T10:00:00Z",
    finding: {
      id: "f1", title: "SQL injection in OrderController.search", description: "Example (test fixture)", category: "sast", rule_id: "python.sqli",
      scanner_keys: ["opengrep", "semgrep-ce", "bandit", "codeql"], severity: "critical", cvss: null, cwe: ["CWE-89"], cve: "", owasp: [], package_name: "", package_version: "",
      fixed_version: "", file_path: "app/db.py", start_line: 4, end_line: 4, snippet: "", snippet_start_line: null, status: "needs_review", ai_status: "none",
      first_seen_at: "2026-11-01T10:00:00Z", last_seen_at: "2026-11-01T10:00:00Z", sla_due_at: null, assignee_name: null,
    },
    default_branch: "main", source_type: "scm", scan_job_id: "j1", scan_key: "QD-SCAN-000007", source_reason: "Needs review", created_by_name: null,
    original: { severity: "critical", cvss: null, cvss_vector: "", output: { ruleId: "python.sqli" }, rule: null, captured_at: "2026-11-01T10:01:00Z", capture_error: "" },
    assessment: { round: 1, answers: {}, fields: {}, reproduction: {}, risk: {}, remediation: {}, dataflow_notes: {}, updated_by: null, updated_at: null },
    assessed_cvss: null, assessed_cvss_vector: "", severity_justification: "", remediation_owner_id: null, remediation_owner_name: null, remediation_due_at: null,
    remediation_priority: null, remediation_link: "", risk_acceptance_id: null, started_at: null, submitted_at: null, ai_review: null,
    triage: { status: "needs_review", source: "ai", reason: "", changed_at: "2026-11-01T10:00:00Z" }, decisions: [], evidence_count: 0,
    requires_independent_review: false, required_fields: [], evidence_required_for: false, evidence_required_dispositions: [],
    can: { assess: false, start: false, assign: false, approve: false, comment: false, reopen: false, remediate: false, upload_files: false, ai: false, ai_unavailable_reason: "", accept_risk: false, source_viewer: false },
  }) as unknown as ReviewDetail;

const counts = (keys: string[]) => keys.map((k, i) => ({ key: k, count: i + 1 }));

const routes = {
  "GET /api/v1/findings": () => ({ items: [finding(), finding({ id: "f2", category: "sast", scanner_keys: ["bandit", "import-sast-gosec"] }), finding({ id: "f3", category: "sca", scanner_keys: ["trivy-fs", "grype", "osv-scanner", "sarif-trivy"] })], next_cursor: null }),
  "GET /api/v1/findings/summary": () => ({ total: 3, by_severity: { high: 3 } }),
  "GET /api/v1/findings/f1": () => finding(),
  "GET /api/v1/findings/f1/related": () => ({ cve: "", other_repositories: 0, items: [{ id: "f9", relation: "same_location", title: "Bucket encryption", severity: "medium", status: "open", scanner_keys: ["kics", "checkov", "trivy-config"], file_path: "infra/main.tf", start_line: 12, scan_target_name: null, risk_score: null }] }),
  "GET /api/v1/scanners": () => ({ items: CATALOG_TOOLS.map((t) => ({ ...t, adapter_available: true, category: "sast", license_spdx: "MIT", notes: "", mandatory: false, target_only: false, default_enabled: true })) }),
  "GET /api/v1/repositories": () => ({ items: [], next_cursor: null }),
  "GET /api/v1/scans": () => ({ items: [job({ status: "running", stage: "scanning:checkov", progress: 40, finished_at: null }), job({ id: "j2", scan_key: "QD-SCAN-000008", stage: "scanning:trivy-fs" })], next_cursor: null }),
  "GET /api/v1/scan-profiles": () => ({ items: [{ id: "p1", name: "Default", description: "", is_default: true, repository_count: 1, current: { id: "v3", version: 3, scanners: [], severity_threshold: "info", timeout_seconds: 1800, retention_days: 90 } }] }),
  "GET /api/v1/workers": () => ({ items: [] }),
  "GET /api/v1/schedules": () => ({ items: [] }),
  "GET /api/v1/scans/j1/stages": () => stages,
  "GET /api/v1/scans/j1/findings": () => ({ items: [{ ...finding(), scanner: "checkov", evidence: "infra/main.tf:12", occurrence_commit_sha: "abc", is_new: true } as ScanFinding] }),
  "GET /api/v1/scans/j1/logs": () => ({
    items: ENGINE_KEYS.slice(0, 15).map((k, i) => ({ id: i + 1, at: "2026-11-01T10:00:00Z", level: "info", source: k, message: `running ${k}: ${NOISY}` })),
    sources: [...ENGINE_KEYS.slice(0, 15), "worker"], next_after_id: null,
  }),
  "GET /api/v1/human-reviews": () => ({ items: [{ ...reviewDetail(), scanner: "semgrep-ce" }], total: 1, page: 1, page_size: 25 }),
  "GET /api/v1/human-reviews/rv1": () => reviewDetail(),
  "GET /api/v1/human-review/catalog": () => reviewCatalog,
  "GET /api/v1/human-reviews/rv1/ai": () => ({ items: [] }),
  "GET /api/v1/human-review/reviewers": () => ({ items: [] }),
  "GET /api/v1/applications": () => ({ items: [] }),
  "GET /api/v1/human-review/reports": () => ({
    from: "2026-10-01", to: "2026-11-01", total_reviewed: 5, confirmed: 1, false_positives: 1, false_positive_pct: 20, avg_review_hours: 2, overdue: 0,
    by_severity: [], by_disposition: [], by_repository: [], independent_review_results: [], by_analyst: [], severity_raised: 0, severity_lowered: 0,
    severity_adjustments: [], confirmed_awaiting_remediation: 0, awaiting_remediation: [],
    by_scanner: counts(["opengrep", "semgrep-ce", "gitleaks", "trivy-fs", "import-sast-snyk-code", "none"]),
  }),
};

// --- the check ---------------------------------------------------------------

const escapeRe = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

/** Catalogued tool names found in the rendered page's text, titles and accessible labels. */
function toolNamesIn(root: HTMLElement): string[] {
  // Text node by text node: adjacent elements have no separator in textContent.
  const texts: string[] = [];
  const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
  for (let n = walker.nextNode(); n; n = walker.nextNode()) texts.push(n.textContent ?? "");
  root.querySelectorAll("[title], [aria-label], [placeholder]").forEach((el) => {
    for (const a of ["title", "aria-label", "placeholder"]) {
      const v = el.getAttribute(a);
      if (v) texts.push(v);
    }
  });
  root.querySelectorAll("option").forEach((o) => texts.push(o.textContent ?? ""));
  const all = texts.join("\n");
  return TOOL_NAME_TERMS.filter((t) => new RegExp(`(?<![\\w-])${escapeRe(t)}(?![\\w-])`).test(all));
}

const expectNoToolNames = (root: HTMLElement = document.body) => expect(toolNamesIn(root)).toEqual([]);

describe("rule 3: tool names only on the configuration pages", () => {
  it("covers the whole catalogue", () => {
    expect(CATALOG_TOOLS.length).toBeGreaterThanOrEqual(98);
    for (const name of ["Opengrep", "gitleaks", "Trivy", "Checkov", "Grype", "trivy-fs", "Semgrep CE"]) expect(TOOL_NAME_TERMS).toContain(name);
    expect(redactToolNames("trivy-fs and Checkov failed")).toBe("engine and engine failed");
    expect(findingCheckLabel(finding())).toBe("Infrastructure as code · confirmed by 3 engines");
  });

  it("Findings list and finding details", async () => {
    mockApi(routes);
    renderApp(<FindingsPage />, { permissions: ["findings.read"], path: "/findings?finding=f1" });
    expect(await screen.findAllByText("S3 bucket allows public read")).not.toHaveLength(0);
    await screen.findByText("Bucket encryption");
    await waitFor(() => expect(screen.getAllByText(/confirmed by 3 engines/).length).toBeGreaterThan(0));
    expectNoToolNames();
  });

  it("related findings", async () => {
    mockApi(routes);
    renderApp(<RelatedFindings findingId="f1" />);
    expect(await screen.findByText(/Infrastructure as code · confirmed by 3 engines/)).toBeInTheDocument();
    expectNoToolNames();
  });

  it("scans list (progress by kind of check)", async () => {
    mockApi(routes);
    renderApp(<ScansPage />, { permissions: ["scans.read", "scans.run"] });
    expect(await screen.findByText("Scanning (Infrastructure as code)")).toBeInTheDocument();
    expectNoToolNames();
  });

  it("scan details: overview, stages, configuration, findings and logs", async () => {
    mockApi(routes);
    renderApp(
      <>
        <OverviewTab job={job()} />
        <StagesTab job={job()} />
        <ConfigurationTab job={job()} />
        <FindingsTab job={job()} />
        <LogsTab job={job()} />
      </>,
      { permissions: ["scans.read", "findings.read"] },
    );
    await screen.findAllByTestId("kind-progress");
    expect(screen.getAllByText(/Infrastructure as code:/).length).toBeGreaterThan(0);
    await screen.findAllByTestId("log-line");
    expect((await screen.findAllByText("infra/main.tf:12")).length).toBeGreaterThan(0);
    expectNoToolNames();
  });

  it("Human Eye queue, workspace and reports", async () => {
    mockApi(routes);
    renderApp(
      <>
        <QueuePage />
        <Workspace id="rv1" />
        <ReviewReportsPage />
      </>,
      { permissions: ["reviews.read", "reviews.report"], path: "/human-review/queue" },
    );
    expect(await screen.findByRole("heading", { name: "SQL injection in OrderController.search" })).toBeInTheDocument();
    await screen.findByText("Findings by kind of check");
    await waitFor(() => expect(screen.getAllByText(/SAST: deep engines/).length).toBeGreaterThan(0));
    expectNoToolNames();
  });

  it("positive control: Scan profiles names the tools", async () => {
    mockApi({
      ...routes,
      "GET /api/v1/scan-profiles": () => ({ items: [{ id: "p1", name: "Default", description: "", is_default: true, template: null, repository_count: 1, current: { id: "v3", version: 3, scanners: [{ key: "checkov" }, { key: "gitleaks" }], severity_threshold: "info", timeout_seconds: 1800, retention_days: 90 } }] }),
      "GET /api/v1/scan-profiles/p1/kinds": () => ({ profile_id: "p1", workers_online: 0, kinds: [] }),
    });
    renderApp(<ProfilesPage />, { permissions: ["scans.read"] });
    await screen.findByText("Gitleaks");
    expect(toolNamesIn(document.body)).toEqual(expect.arrayContaining(["Checkov", "Gitleaks"]));
  });
});

// --- Governed Code 3.0 M2/M3 pages (example fixture data, test only) --------------------

const flagsOn = () => ({ product: "Governed Code", vendor: "Quditmind", version: "dev", feature_flags: { connectors: true, onboarding: true, lifecycle_overview: true } });

type KindRow = { kind: string; category: string; label: string };
const kindRows = (connectorKinds as { items: KindRow[] }).items;
// The feed names of backend/internal/connectors/sources.go (feedNames).
const feedNames = ["EPSS (FIRST)", "CISA KEV", "OSV.dev records", "End-of-life dates"];
const connectorRows = [
  ...kindRows.map((k, i) => ({
    id: `c${i}`, kind: k.kind, category: k.category, name: k.label, status: i % 3 === 0 ? "failing" : "healthy",
    last_check_at: "2026-11-01T10:00:00Z", last_error_code: i % 3 === 0 ? "GC-CONN-1004" : "", last_sync_at: null, source: { table: "x", id: `s${i}` },
  })),
  ...feedNames.map((n, i) => ({ id: `feed${i}`, kind: "vulnerability_feed", category: "security", name: n, status: "healthy", last_check_at: "2026-11-01T10:00:00Z", last_error_code: "", last_sync_at: null, source: { table: "intel_feeds", id: n } })),
];
const jiraIndex = connectorRows.findIndex((c) => c.kind === "jira");

const appProfile: AppProfile = {
  id: "a1", application_key: "QD-APP-000142", name: "Payments Platform", description: "Example application (test fixture).", external_ref: "",
  business_unit: null, owner: null, security_owner: null, technical_owner: null, criticality: "high", lifecycle: "active", environment: "production",
  application_type: "api", languages: ["Go"], frameworks: ["chi"], runtimes: [], data_classification: "", internet_exposure: "", compliance_scopes: [],
  authentication_model: "", hosting_region: "", data_residency_region: null, onboarding_status: "complete", detected: {},
  progress: { filled: 9, required: 9, missing: [], missing_tag_categories: [], label: "Complete" },
  tags: [], repository_count: 1, can_manage: true, archived_at: null, created_at: "2026-11-01T10:00:00Z", updated_at: "2026-11-01T10:00:00Z",
} as unknown as AppProfile;

const phase = (number: number, key: string, title: string, has: boolean): Phase =>
  ({ number, key, title, available: true, has_data: has, restricted: false, metrics: {}, summary: has ? `${title} data` : `No ${title.toLowerCase()} data yet` }) as Phase;
const phases = ["Connect", "Inventory", "Discover", "Threat model", "Reverse engineering", "Assess", "Validate & intelligence", "Remediate & gate", "Report & monitor"]
  .map((t, i) => phase(i + 1, t.toLowerCase().replace(/[^a-z]+/g, "_"), t, i < 3 || i === 5));
const lifecycle: AppLifecycle = { id: "a1", application_key: "QD-APP-000142", name: "Payments Platform", onboarding_status: "complete", criticality: "high", last_scan_at: "2026-11-01T10:00:00Z", phases, phases_with_data: 4 } as AppLifecycle;

const m3Routes = {
  ...routes,
  "GET /api/v1/meta": flagsOn,
  "GET /api/v1/connectors/kinds": () => connectorKinds,
  "GET /api/v1/connectors": () => ({ items: connectorRows }),
  [`GET /api/v1/connectors/c${jiraIndex}`]: () => ({ ...connectorRows[jiraIndex], auth_method: "bearer", metadata: { auth_method: "bearer", host: "jira.example.com" }, config: {}, credential: { set: true } }),
  [`GET /api/v1/connectors/c${jiraIndex}/checks`]: () => ({ items: [] }),
  "GET /api/v1/applications/a1": () => appProfile,
  "GET /api/v1/applications/a1/lifecycle": () => lifecycle,
  "GET /api/v1/applications/a1/onboarding": () => ({ application: appProfile, sources: [] }),
  "GET /api/v1/applications/a1/activity": () => ({
    audit_visible: true,
    items: ENGINE_KEYS.slice(0, 8).map((k, i) => ({ at: "2026-11-01T10:00:00Z", kind: i % 2 ? "audit" : "tags", action: "scan_profile.update", actor: "ada@example.com", target: `${k} profile`, summary: `scan_profile.update: enabled ${k}; ${NOISY}` })),
  }),
  "GET /api/v1/repositories": () => ({ items: [{ id: "r1", name: "payments-api", full_name: "example/payments-api", repository_key: "QD-REPO-000042", default_branch: "main", provider: "github", last_scan_at: null }], next_cursor: null }),
  "GET /api/v1/sbom/components": () => ({ items: [{ name: "lodash", version: "4.17.21", purl: "pkg:npm/lodash@4.17.21", type: "library", licenses: ["MIT"], license_policy: "", repositories: ["example/payments-api"], open_vulnerabilities: 1 }], next_cursor: null }),
  "GET /api/v1/posture/applications": () => ({ items: [] }),
  "GET /api/v1/lifecycle/overview": () => ({ items: [lifecycle], phase_totals: [1, 1, 1, 0, 0, 1, 0, 0, 0], truncated: false }),
  "GET /api/v1/asset-settings": () => ({ required_fields: [], always_required: [], scan_on_import: true, repository_key_prefix: "QD-REPO", suggested_colors: [], upload: { max_bytes: 1, chunk_size: 1, formats: ["zip"] }, classifications: {} }),
  "GET /api/v1/application-settings": () => ({ required_fields: [], fields: [], labels: {} }),
  "GET /api/v1/tag-categories": () => ({ items: [] }),
  "GET /api/v1/business-units": () => ({ items: [] }),
  "GET /api/v1/regions": () => ({ items: [] }),
  "GET /api/v1/users": () => ({ items: [] }),
  "GET /api/v1/scm-connections": () => ({ items: [] }),
  "GET /api/v1/scm-providers": () => ({ items: [] }),
  "GET /api/v1/onboarding": () => ({ items: [] }),
};

describe("rule 3 on the Governed Code 3.0 M2/M3 pages", () => {
  it("Connectors hub with the whole kinds catalogue and a connector's details", async () => {
    mockApi(m3Routes);
    renderApp(<ConnectorsPage />, { path: `/connectors?connector=c${jiraIndex}`, permissions: ["settings.manage", "scm.manage", "integrations.manage", "runtime.manage", "ai.manage"] });
    await screen.findByRole("navigation", { name: "Connector categories" });
    await screen.findAllByText("CISA KEV");
    await waitFor(() => expect(screen.getAllByText("Token in the Authorization header").length).toBeGreaterThan(0));
    expectNoToolNames();
  });

  it.each(["overview", "repositories", "classification", "findings", "sbom", "activity"])("application profile: %s tab", async (tab) => {
    mockApi(m3Routes);
    renderApp(<ApplicationProfile id="a1" />, { path: `/?tab=${tab}`, permissions: ["repos.read", "repos.manage", "findings.read", "sbom.read", "audit.read"] });
    expect(await screen.findByRole("heading", { name: "Payments Platform" })).toBeInTheDocument();
    if (tab === "findings") await waitFor(() => expect(screen.getAllByText(/confirmed by 3 engines/).length).toBeGreaterThan(0));
    if (tab === "sbom") await screen.findByText("lodash");
    if (tab === "activity") await waitFor(() => expect(screen.getAllByText(/scan_profile\.update: enabled engine/).length).toBeGreaterThan(0));
    expectNoToolNames();
  });

  it("lifecycle overview", async () => {
    mockApi(m3Routes);
    renderApp(<LifecyclePage />, { permissions: ["repos.read"] });
    expect(await screen.findByRole("link", { name: "Payments Platform" })).toBeInTheDocument();
    expectNoToolNames();
  });

  it("onboarding flow", async () => {
    mockApi(m3Routes);
    renderApp(<OnboardingFlowPage />, { permissions: ["repos.read", "repos.manage"] });
    await screen.findByRole("list", { name: "Onboarding steps" });
    expectNoToolNames();
  });

  it("onboarding flow: resumed draft", async () => {
    mockApi({ ...m3Routes, "GET /api/v1/applications/a1": () => ({ ...appProfile, onboarding_status: "draft" }) });
    renderApp(<OnboardingFlowPage />, { path: "/onboarding?app=a1", permissions: ["repos.read", "repos.manage"] });
    await screen.findByRole("list", { name: "Onboarding steps" });
    await screen.findAllByText(/Payments Platform/);
    expectNoToolNames();
  });
});

describe("scan profile kinds", () => {
  it("shows N of 10 tools per kind and the kinds without a runnable tool", async () => {
    const { ProfileKindsPanel } = await import("@/features/scans/ProfilesPage");
    mockApi({
      "GET /api/v1/scan-profiles/p1/kinds": () => ({
        profile_id: "p1", workers_online: 1,
        kinds: [
          { id: "iac", name: "Infrastructure as code", phase: 6, after_v2: false, outside_kinds: false, tools_target: 10, listed: 7, runnable: 7, available: 12, repository_scope: true, lacks_runnable: false,
            selected: [{ key: "checkov", name: "Checkov", listed: true, runnable: true }] },
          { id: "secrets", name: "Secrets", phase: 6, after_v2: false, outside_kinds: false, tools_target: 10, listed: 2, runnable: 0, available: 5, repository_scope: true, lacks_runnable: true,
            selected: [{ key: "trufflehog", name: "TruffleHog", listed: true, runnable: false }] },
          { id: "web-api", name: "Web app & API testing", phase: 6, after_v2: false, outside_kinds: false, tools_target: 10, listed: 0, runnable: 0, available: 0, repository_scope: false, lacks_runnable: false, selected: [] },
        ],
      }),
    });
    renderApp(<ProfileKindsPanel id="p1" />);
    expect(await screen.findByText("7 of 10 tools")).toBeInTheDocument();
    expect(screen.getByText(/No online worker runs a selected tool for: Secrets/)).toBeInTheDocument();
    expect(screen.getByText("no runnable tool")).toBeInTheDocument();
    expect(screen.getByText("not in repository scans")).toBeInTheDocument();
  });
});

// --- Governed Code 3.0 M4: CodeGraph (example fixture data, test only) -------------------

const CG = "/api/v1/codegraph/applications/a1";
const cgSnap = (id: string, status: string, created_at: string) => ({
  id, application_id: "a1", repository_id: "r1", repository_name: "example/payments-api", ref: "main", commit_sha: `${id}0000000000000000`,
  trigger: "scan", status, node_count: 4, edge_count: 3, created_at, finished_at: created_at, storage: "rows",
  engines: Object.fromEntries(ENGINE_KEYS.slice(0, 6).map((k) => [k, "1.0.0"])),
  stats: { engines_failed: ENGINE_KEYS.slice(0, 3) },
  error_code: status === "failed" ? "GC-DISC-1002" : "",
  error: status === "failed" ? `discovery failed: ${NOISY}` : "",
});
const cgGraph = {
  snapshot_id: "s1", view: "architecture", focus: "", depth: 1, limit: 500, base_snapshot_id: null, truncated: false,
  nodes: [
    { id: "n-route", key: "route:POST /pay", type: "route", label: "POST /example/pay", layer: "api", attrs: { file: "api/pay.go", line: 12, technology: "chi", detected_by: "opengrep", framework: "net/http" }, finding_counts: { high: 1 } },
    { id: "n-fn", key: "fn:go:pay.Charge", type: "function", label: "Charge()", layer: "code", parent: "n-route", group: "agg:dir:api", attrs: { file: "api/pay.go", line: 30, language: "Go", engine: "semgrep-ce" } },
    { id: "n-db", key: "datastore:postgres", type: "datastore", label: "example-db", layer: "data", attrs: { technology: "PostgreSQL", source: `rule match (${NOISY})` } },
    { id: "n-lib", key: "component:pkg:golang/example.com/lib", type: "component", label: "example.com/lib", layer: "dependency", attrs: { purl: "pkg:golang/example.com/lib@1.2.0", source: "syft" } },
  ],
  edges: [
    { id: "e1", source: "n-route", target: "n-fn", type: "calls", evidence: "verified", count: 1, evidence_refs: [{ kind: "scan", ref: "opengrep:governedcode.graph.route.chi", detail: "route rule matched by Opengrep" }] },
    { id: "e2", source: "n-fn", target: "n-db", type: "writes", evidence: "verified", count: 1, evidence_refs: [{ kind: "file_line", ref: "api/pay.go:41", detail: `db.Exec (found by ${third[0]!.name})` }] },
    { id: "e:agg", source: "n-fn", target: "n-lib", type: "depends_on", evidence: "verified", count: 3, evidence_refs: [{ kind: "sbom", ref: "pkg:golang/example.com/lib@1.2.0", detail: "listed by syft and trivy-fs" }] },
  ],
  aggregated: [{ id: "agg:dir:api", label: "api", count: 40, child_types: { function: 40 }, finding_counts: { high: 1 } }],
};
const cgRoutes = {
  ...m3Routes,
  "GET /api/v1/meta": () => ({ ...flagsOn(), feature_flags: { ...flagsOn().feature_flags, codegraph: true } }),
  "GET /api/v1/applications": () => ({ items: [{ id: "a1", name: "Payments Platform" }] }),
  "GET /api/v1/codegraph/views": () => ({ views: [], node_types: [], edge_types: [], layers: [], evidence_types: [], evidence_ref_kinds: [] }),
  "GET /api/v1/codegraph/settings": () => ({ auto_rebuild: true, min_interval_minutes: 60, keep_snapshots: 10 }),
  [`GET ${CG}/snapshots`]: () => ({ snapshots: [cgSnap("s2", "failed", "2026-11-20T10:00:00Z"), cgSnap("s1", "ready", "2026-11-19T10:00:00Z")] }),
  [`GET ${CG}/snapshots/s1/graph`]: () => cgGraph,
  [`GET ${CG}/snapshots/s1/nodes/n-route`]: () => ({
    node: cgGraph.nodes[0],
    ancestors: [], children: { count: 1, types: { function: 1 } },
    edges_out: [{ ...cgGraph.edges[0], other: { id: "n-fn", type: "function", label: "Charge()" } }], edges_in: [], edges_out_total: 1, edges_in_total: 0,
    finding_counts: { high: 1 }, rollup_finding_counts: { high: 1 },
    findings: [{ id: "f1", title: "Example SQL injection (test fixture)", severity: "high", status: "open", rule_id: "trivy-config-example", file_path: "api/pay.go", start_line: 12 }],
    source_links: [{ file: "api/pay.go", line: 12, url: "https://example.invalid/example/payments-api/blob/s1/api/pay.go#L12" }],
  }),
  [`POST ${CG}/build`]: () => ({ snapshots: [], errors: [{ repository_id: "r1", code: "GC-DISC-1002", message: `pathos-graph could not start: ${NOISY}` }] }),
};

describe("rule 3 on the Governed Code 3.0 M4 CodeGraph", () => {
  it("application profile: CodeGraph tab, with a failed build", async () => {
    mockReactFlowDom();
    mockApi(cgRoutes);
    renderApp(<ApplicationProfile id="a1" />, { path: "/?tab=codegraph", permissions: ["repos.read", "findings.read", "findings.export", "scans.run"] });
    expect(await screen.findByRole("heading", { name: "Payments Platform" })).toBeInTheDocument();
    expect(await screen.findByText(/The last CodeGraph build failed \(GC-DISC-1002\)/)).toBeInTheDocument();
    expect(await screen.findByRole("button", { name: /^POST \/example\/pay, Route/ })).toBeInTheDocument();
    // Build errors come back with tool names in their messages.
    await userEvent.click(screen.getByRole("button", { name: "Rebuild" }));
    expect(await screen.findByText(/Some repositories were not queued/)).toBeInTheDocument();
    expectNoToolNames();
  });

  it("CodeGraph graph, inspector and list view", async () => {
    mockReactFlowDom();
    mockApi(cgRoutes);
    renderApp(<CodeGraphPanel applicationId="a1" applicationName="Payments Platform" />, { permissions: ["findings.read", "findings.export", "scans.run"] });
    fireEvent.click(await screen.findByRole("button", { name: /^POST \/example\/pay, Route/ }));
    const insp = screen.getByLabelText("Node inspector");
    expect(await within(insp).findByRole("link", { name: "Example SQL injection (test fixture)" })).toBeInTheDocument();
    await within(insp).findAllByText(/governedcode\.graph\.route\.chi/);
    expectNoToolNames();
    await userEvent.click(screen.getByRole("button", { name: "List view" }));
    expect(await screen.findByText(/Relationships \(/)).toBeInTheDocument();
    expectNoToolNames();
  });

  it("CodeGraph and API & endpoints pages", async () => {
    mockApi(cgRoutes);
    const { unmount } = renderApp(<CodeGraphIndexPage />, { permissions: ["findings.read", "settings.manage"] });
    await screen.findByRole("heading", { name: "CodeGraph settings" });
    expectNoToolNames();
    unmount();
    renderApp(<CodeGraphIndexPage view="api" />, { permissions: ["findings.read"] });
    await screen.findByRole("option", { name: "Payments Platform" });
    expectNoToolNames();
  });
});

// --- Governed Code 3.0 M5: threat models (example fixture data, test only) --------------

const TM = "0190b000-0000-7000-8000-0000000000a1";
const tmModel = {
  id: TM, lineage_id: TM, version: 2, status: "draft", application_id: "a1", application_name: "Payments Platform",
  repository_id: "r1", repository_name: "example/payments-api", title: "Payments threat model (test fixture)", summary: "", method: "stride",
  codegraph_snapshot_ids: ["s1"], generated_at: "2026-11-20T10:00:00Z", created_at: "2026-11-20T10:00:00Z", updated_at: "2026-11-20T10:00:00Z",
  created_by: { id: "u1", name: "Author" },
  generation: { engines: ENGINE_KEYS.slice(0, 4), notes: [`example/payments-api: the snapshot is partial (${NOISY})`] },
  counts: { total: 2, open: 2, mitigated: 0, accepted: 0, not_applicable: 0, by_severity: { high: 1, critical: 1 }, unverified: 0, without_mitigation: 0 },
  can_edit: true, can_approve: false,
};
const tmThreat = (id: string, over: Record<string, unknown> = {}) => ({
  id, threat_model_id: TM, title: `Unauthenticated route reaches a data store (${id})`, description: "Example threat (test fixture).",
  category: "spoofing", method: "rule", rule_id: "TM-S-001", rule_version: "1", evidence_type: "verified", severity: "high", confidence: 0.7,
  status: "open", mitigation: "Require authentication.", change_state: "new",
  elements: [{ id: "e1", kind: "process", name: "POST /example/pay", codegraph_key: "route:POST /pay" }],
  evidence: {
    snapshot_id: "s1", repository_id: "r1", application_id: "a1",
    rule: { id: "TM-S-001", version: "1", logic: "A route without an authentication function on its path." },
    nodes: [{ id: "n-route", key: "route:POST /pay", type: "route", label: "POST /example/pay", file: "api/pay.go", line: 12 }],
    edges: [{ id: "e1", source: "route:POST /pay", target: "fn:go:pay.Charge", type: "calls", evidence: "verified",
      refs: [{ kind: "scan", ref: "opengrep:governedcode.graph.route.chi", detail: `route rule matched (${NOISY})` }] }],
    absent: ["no authentication function"],
    exposure: { level: "internet", reasons: [`ingress found by ${third[0]!.name}`] },
  },
  ...over,
});
const tmThreats = [
  tmThreat("t1"),
  tmThreat("t2", {
    method: "attack_path", rule_id: "TM-AP-001", severity: "critical", category: "elevation_of_privilege",
    title: `Attack path to a finding confirmed by ${third[1]!.name}`,
    findings: [{ id: "f1", title: "Example SQL injection (test fixture)", severity: "high", status: "open", cwe: "CWE-89" }],
    evidence: {
      attack_path: {
        entry: "internet", risk: 80,
        steps: [{ type: "entry", label: "Internet" }, { type: "finding", label: `SQL injection (${ENGINE_KEYS[0]})`, sub: NOISY, link: "/findings?finding=f1" }],
        reasons: [`exploit confirmed by ${ENGINE_KEYS[1]}`],
      },
      runtime: [`deployed (reported by ${ENGINE_KEYS[2]})`],
    },
  }),
];
const tmRoutes = {
  ...cgRoutes,
  "GET /api/v1/meta": () => ({ ...flagsOn(), feature_flags: { ...flagsOn().feature_flags, codegraph: true, threat_models: true } }),
  "GET /api/v1/threat-models": () => ({ items: [tmModel] }),
  [`GET /api/v1/threat-models/${TM}`]: () => ({ model: tmModel, elements: [{ id: "e1", kind: "process", name: "POST /example/pay" }], versions: [tmModel] }),
  [`GET /api/v1/threat-models/${TM}/threats`]: () => ({ items: tmThreats }),
  "GET /api/v1/threats/t2": () => ({ threat: tmThreats[1], events: [{ id: "ev1", action: "status", from: "open", to: "open", reason: `seen by ${ENGINE_KEYS[3]}`, at: "2026-11-20T10:00:00Z" }] }),
  [`GET /api/v1/threat-models/${TM}/diagram`]: () => cgGraph,
  [`GET /api/v1/threat-models/${TM}/versions`]: () => ({
    items: [tmModel],
    approvals: [{ id: "ap1", threat_model_id: TM, version: 1, decision: "changes_requested", actor: { id: "u2", name: "Reviewer" }, note: `check the ${third[2]!.name} results`, decided_at: "2026-11-19T10:00:00Z" }],
  }),
};

describe("rule 3 on the Governed Code 3.0 M5 threat models", () => {
  it("threat models list and the application profile's Threat model tab", async () => {
    mockApi(tmRoutes);
    const { unmount } = renderApp(<ThreatModelsPage />, { permissions: ["threats.read", "threats.manage"] });
    expect(await screen.findByRole("link", { name: "Payments threat model (test fixture)" })).toBeInTheDocument();
    expectNoToolNames();
    unmount();
    renderApp(<ApplicationProfile id="a1" />, { path: "/?tab=threat-model", permissions: ["repos.read", "findings.read", "threats.read"] });
    expect(await screen.findByRole("list", { name: "Top open threats" })).toBeInTheDocument();
    expectNoToolNames();
  });

  it("threat model: threats, notes and the threat detail with CodeGraph and attack-path evidence", async () => {
    mockReactFlowDom();
    mockApi(tmRoutes);
    renderApp(<ThreatModelView modelId={TM} tab="threats" threat="t2" onNavigate={() => undefined} />, { permissions: ["threats.read", "threats.manage"] });
    const detail = await screen.findByTestId("threat-detail");
    expect(await within(detail).findByText(/^SQL injection \(engine\)$/)).toBeInTheDocument();
    expect(await screen.findAllByTestId("threat-row")).toHaveLength(2);
    expect(screen.getByText(/the snapshot is partial/)).toBeInTheDocument();
    expectNoToolNames();
  });

  it("threat model: diagram and versions", async () => {
    mockReactFlowDom();
    mockApi(tmRoutes);
    const { unmount } = renderApp(<ThreatModelView modelId={TM} tab="diagram" onNavigate={() => undefined} />, { permissions: ["threats.read"] });
    expect(await screen.findByRole("button", { name: /^POST \/example\/pay, Route/ })).toBeInTheDocument();
    expectNoToolNames();
    unmount();
    renderApp(<ThreatModelView modelId={TM} tab="versions" onNavigate={() => undefined} />, { permissions: ["threats.read"] });
    expect(await screen.findByText(/changes requested by Reviewer/)).toBeInTheDocument();
    expectNoToolNames();
  });

  it("the threat detail shows the evidence of a CodeGraph rule", async () => {
    mockReactFlowDom();
    mockApi({ ...tmRoutes, "GET /api/v1/threats/t1": () => ({ threat: tmThreats[0], events: [] }) });
    renderApp(<ThreatModelView modelId={TM} tab="threats" threat="t1" onNavigate={() => undefined} />, { permissions: ["threats.read"] });
    const detail = await screen.findByTestId("threat-detail");
    expect(await within(detail).findByText(/engine:governedcode\.graph\.route\.chi/)).toBeInTheDocument();
    expect(within(detail).getByText("no authentication function")).toBeInTheDocument();
    expectNoToolNames();
  });
});

// --- Governed Code 3.0 M8 remediation workspace and gates (example fixture data, test only) ---

const remItem = {
  id: "i1", title: "SQL injection in the orders API (test fixture)", kind: "code_fix", status: "in_progress", priority: "high",
  repository_id: "r1", repository_name: "example/payments-api", application_id: "a1", application_name: "Payments Platform",
  owner_id: "u2", owner_email: "bob@example.com", due_at: "2026-12-01T00:00:00Z", due_source: "sla", overdue: false, root_cause: "",
  finding_count: 2, open_finding_count: 1, top_severity: "high", affected_files: ["api/orders.go"], fix_pull_request: null,
  last_verification: { id: "ver1", status: "failed", result: null, created_at: "2026-11-19T00:00:00Z" },
  created_at: "2026-11-18T00:00:00Z", updated_at: "2026-11-18T00:00:00Z", closed_at: null,
};
const remVerification = (id: string, over: Record<string, unknown> = {}) => ({
  id, item_id: "i1", status: "failed", result: null, trigger: "manual", scanner_key: ENGINE_KEYS[0], scanner_version: `${ENGINE_KEYS[0]} 1.2.3`,
  files: ["api/orders.go"], before: { scan_job_id: "j1", commit: "abcdef1234567890", result_count: 2 }, after: { scan_job_id: null, commit: "", result_count: 0 },
  findings: [], regressions: [], failure_reason: `the worker reported no results for ${ENGINE_KEYS[0]} (${NOISY})`, requested_by_email: "bob@example.com",
  created_at: "2026-11-19T00:00:00Z", finished_at: "2026-11-19T00:05:00Z", ...over,
});
const remDetail = {
  ...remItem,
  findings: [{ id: "f1", title: "SQL injection (test fixture)", severity: "high", status: "open", category: "sast", rule_id: "go.sqli", file_path: "api/orders.go", start_line: 42, scanner_keys: ENGINE_KEYS.slice(0, 4) }],
  guidance: [{ source: "ai_review", evidence: "ai_inferred", title: "AI review", text: `Bind the order id; ${third[0]!.name} and ${third[1]!.name} both flag the concatenation.` }],
  fix_prs: [],
  verifications: [remVerification("ver1"), remVerification("ver2", { status: "completed", result: "still_present", failure_reason: "", after: { scan_job_id: "j2", commit: "1234567890abcdef", result_count: 1 } })],
  can_verify: false, can_request_verification: true, verify_unavailable_reason: `finding f1 comes only from an imported report (${NOISY})`,
};
const remDecision = {
  id: "d1", stage: "ci", outcome: "block", repository_id: "r1", repository_name: "example/payments-api", application_id: "a1", scan_job_id: "j1",
  commit_sha: "0123456789abcdef", pull_request: null,
  gates: [{ id: "g1", name: "No criticals in CI", mode: "block", matched: true, count: 2, effect: "block", policy: { id: "p1", name: "Critical findings", version: 3 } }],
  policy_ids: ["p1"], reasons: [{ code: "policy_matched", message: `policy "Critical findings" matched 2 finding(s) reported by ${ENGINE_KEYS[1]}; ${NOISY}`, gate_id: "g1", policy_id: "p1", count: 2 }],
  evidence: { scope: "new", by_severity: { critical: 2 }, finding_ids: ["f1"], scan_job_id: "j1" }, exceptions: [], requested_by_email: "ci@example.com",
  created_at: "2026-11-19T00:00:00Z", docs_url: "",
};
const remRoutes = {
  ...m3Routes,
  "GET /api/v1/meta": () => ({ ...flagsOn(), feature_flags: { ...flagsOn().feature_flags, remediation_workspace: true } }),
  "GET /api/v1/remediation/items": () => ({ items: [remItem], next_cursor: null }),
  "GET /api/v1/remediation/items/i1": () => remDetail,
  "GET /api/v1/remediation/views": () => ({ items: [] }),
  "GET /api/v1/gates": () => ({
    items: [{ id: "g1", name: "No criticals in CI", stage: "ci", mode: "block", allow_exceptions: true, application_id: null, repository_id: null, enabled: true, managed: false, policy: { id: "p1", name: "Critical findings", version: 3, enabled: true }, created_at: "", updated_at: "" }],
  }),
  "GET /api/v1/gates/decisions": () => ({ items: [remDecision] }),
  "GET /api/v1/gate-exceptions": () => ({
    items: [{ id: "x1", gate_id: "g1", gate_name: "No criticals in CI", decision_id: "d1", kind: "exception", scope: { repository_id: "r1", commit_sha: "0123456789abcdef" },
      reason: "Compensating control until the fix ships (test fixture)", status: "requested", requested_by_email: "bob@example.com", decided_by_email: "", decision_note: "",
      expires_at: "2026-11-26T00:00:00Z", created_at: "2026-11-19T00:00:00Z", decided_at: null, can_decide: true }],
  }),
};
const remPerms = ["repos.read", "findings.read", "remediation.read", "remediation.manage", "gates.manage", "gates.approve_exception", "scans.run"];

describe("rule 3 on the Governed Code 3.0 M8 remediation workspace and gates", () => {
  it("workspace list and the application profile's Remediation tab", async () => {
    mockApi(remRoutes);
    const { unmount } = renderApp(<RemediationPage />, { permissions: remPerms, path: "/remediation" });
    expect(await screen.findByRole("link", { name: "SQL injection in the orders API (test fixture)" })).toBeInTheDocument();
    expectNoToolNames();
    unmount();
    renderApp(<ApplicationProfile id="a1" />, { path: "/?tab=remediation", permissions: remPerms });
    expect(await screen.findByRole("link", { name: "SQL injection in the orders API (test fixture)" })).toBeInTheDocument();
    expectNoToolNames();
  });

  it("item: guidance, the reason verification is unavailable and failed verifications", async () => {
    mockApi(remRoutes);
    renderApp(<RemediationItemPage id="i1" />, { permissions: remPerms, path: "/remediation/items/i1" });
    expect(await screen.findAllByTestId("verification")).toHaveLength(2);
    expect(screen.getByText(/the worker reported no results for engine/)).toBeInTheDocument();
    expect(screen.getByTestId("verify-reason")).toHaveTextContent("comes only from an imported report");
    expectNoToolNames();
  });

  it("gates, the decision log with its reasons, and exceptions", async () => {
    mockApi(remRoutes);
    const { unmount } = renderApp(<GatesPage />, { permissions: remPerms, path: "/remediation/gates?decision=d1" });
    const d = await screen.findByTestId("decision-detail");
    expect(within(d).getByText(/matched 2 finding\(s\) reported by engine/)).toBeInTheDocument();
    expectNoToolNames();
    unmount();
    renderApp(<ExceptionsPage />, { permissions: remPerms, path: "/remediation/exceptions" });
    expect(await screen.findByText(/Compensating control until the fix ships/)).toBeInTheDocument();
    expectNoToolNames();
  });
});

// --- Governed Code 3.0 M7 AI security intelligence (example fixture data, test only) ---

const aiNoisy = `${ENGINE_KEYS[0]} and ${third[1]!.name} report it; ${NOISY}`;
const aiRecord = (over: Partial<EvidenceRecord> = {}): EvidenceRecord => ({
  id: "ev1", task: "finding_validation", task_label: "Triage and review", operation: "ai_review", subject_kind: "finding", subject_id: "f1",
  finding_id: "f1", related: { findings: ["f1"] }, parent_id: null, config_version_id: "cv1", provider: "self_hosted", provider_location: "local",
  model: "example-local-model", model_reported: "example-local-model", model_digest: "", prompt_template: "finding_validation@1",
  parameters: { temperature: 0 }, deterministic: true, determinism_note: "Self-hosted model called with temperature 0 and a fixed seed.",
  sent_code: false, input_sha256: "a".repeat(64), response_sha256: "b".repeat(64),
  steps: [`${ENGINE_KEYS[2]} flagged line 12 (test fixture)`, aiNoisy], conclusion: `false_positive: ${aiNoisy} (test fixture)`,
  verdict: "false_positive", confidence: 0.8, status: "succeeded", error_code: "", error: "", input_tokens: 1, output_tokens: 1,
  review_decision: "pending", reviewer_id: null, reviewer_name: null, reviewed_at: null, review_note: "", replay_of: null, comparison: null,
  payload_expires_at: null, payload_purged_at: null, payload_available: true, requested_by: null, requested_by_name: null,
  created_at: "2026-11-20T10:00:00Z", label: "ai_inferred", confirmed: false, proposes_suppression: true, replayable: true, can_review: true,
  ...over,
});
const aiFailed = aiRecord({ id: "ev2", status: "failed", error_code: "GC-AI-1004", error: `provider error while reviewing ${aiNoisy}`, conclusion: "", steps: [],
  replayable: false, replay_unavailable: `the record of ${ENGINE_KEYS[3]} has no configuration version`, can_review: false });
const aiCorr: Correlation = {
  finding: { id: "f1", title: `S3 bucket allows public read (${ENGINE_KEYS[0]})`, severity: "high", status: "open", file_path: "infra/main.tf", start_line: 12, package_name: "" },
  deterministic: true,
  codegraph: { snapshot_id: "s1", snapshot_status: "ready", note: `nodes from ${ENGINE_KEYS[1]}`,
    nodes: [{ key: "res:bucket", type: "resource", label: `bucket (${ENGINE_KEYS[4]})`, file_path: "infra/main.tf", start_line: 10, end_line: 20, match: "location", evidence: "verified" }], edges: [] },
  threats: [{ id: "t1", threat_model_id: "m1", model_status: "approved", model_version: 1, title: `Public bucket read reported by ${ENGINE_KEYS[5]}`, category: "information_disclosure",
    severity: "high", status: "open", link: "finding", evidence: "verified" }],
  components: [], runtime: null,
  related_findings: [{ id: "f2", relation: "same_location", title: `Same bucket (${aiNoisy})`, severity: "high", status: "open", evidence: "verified" }],
};
const aiRoutes = {
  ...routes,
  "GET /api/v1/meta": () => ({ product: "Governed Code", vendor: "Quditmind", version: "3.0.0-test", feature_flags: { ai_intelligence: true } }),
  "GET /api/v1/ai/evidence": () => ({ items: [aiRecord(), aiFailed], next_cursor: "" }),
  "GET /api/v1/ai/evidence/ev1": () => ({
    record: aiRecord(), related_records: [aiFailed],
    prompt: { system: "You validate findings (test fixture).", user: `Scanner: ${ENGINE_KEYS[0]}\nRule: CKV_AWS_20\n${NOISY}` },
    response: JSON.stringify({ verdict: "false_positive", reasoning: aiNoisy }),
  }),
  "POST /api/v1/ai/evidence/ev1/replay": () => ({
    record: aiRecord({ id: "ev3", operation: "replay" }), original: aiRecord(),
    comparison: { same_conclusion: false, same_verdict: true, identical_response: false, original_verdict: "false_positive", replay_verdict: "false_positive",
      original_conclusion: aiNoisy, replay_conclusion: `still ${ENGINE_KEYS[6]}`, steps_added: [`${ENGINE_KEYS[7]} agrees`], steps_removed: [aiNoisy],
      original_model: "m1", replay_model: "m1", model_changed: false, deterministic: true, determinism_note: "Same model.", original_confidence: 0.8, replay_confidence: 0.7 },
  }),
  "GET /api/v1/findings/f1/correlation": () => aiCorr,
  "POST /api/v1/findings/f1/correlation/explain": () => ({
    correlation: aiCorr, evidence_record_id: "ev4", label: "ai_inferred", review_decision: "pending", provider_location: "local", model: "m",
    proposes_suppression: false, note: `explained without ${ENGINE_KEYS[8]}`,
    explanation: { priority: "high", exploitability: "likely", confidence: 0.7, explanation: `Reachable; ${aiNoisy}`, reasoning: [aiNoisy] },
  }),
};
const aiPerms = ["findings.read", "ai.evidence_read", "ai.review"];

describe("rule 3 on the Governed Code 3.0 M7 AI security intelligence", () => {
  it("AI evidence log and a record's details", async () => {
    mockApi(aiRoutes);
    renderApp(<AIEvidencePage />, { permissions: aiPerms, path: "/ai/evidence" });
    const rows = await screen.findAllByRole("button", { name: /false_positive: engine and engine report it/ });
    expectNoToolNames();
    await userEvent.click(rows[0]!);
    expect(await screen.findAllByTestId("ai-evidence-record")).not.toHaveLength(0);
    expectNoToolNames();
  });

  it("AI evidence panel: steps, failure, prompt and response, and the replay comparison", async () => {
    mockApi(aiRoutes);
    renderApp(<AIEvidencePanel findingId="f1" />, { permissions: aiPerms });
    const cards = await screen.findAllByTestId("ai-evidence-record");
    expect(cards.length).toBeGreaterThan(0);
    for (const b of screen.getAllByRole("button", { name: /Show prompt and response/ })) await userEvent.click(b);
    expect(await screen.findAllByText(/Scanner: engine/)).not.toHaveLength(0);
    await userEvent.click(screen.getAllByRole("button", { name: /Reproduce/ })[0]!);
    expect(await screen.findByTestId("replay-comparison")).toHaveTextContent("engine agrees");
    expectNoToolNames();
  });

  it("cross-phase correlation and its AI explanation", async () => {
    mockApi(aiRoutes);
    renderApp(<CorrelationSection findingId="f1" />, { permissions: aiPerms });
    expect(await screen.findByText(/bucket \(engine\)/)).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: /Explain with AI/ }));
    expect(await screen.findByTestId("correlation-explanation")).toHaveTextContent("Reachable; engine");
    expectNoToolNames();
  });
});

// --- Governed Code 3.0 M9 continuous monitoring (example fixture data, test only) ---

const monEvent = (id: string, i: number) => ({
  id, type: i % 2 ? "findings.new" : "fix.verified", type_label: i % 2 ? "New findings" : "Fix verification finished", loop: i % 2 ? 7 : 5,
  severity: "high", title: `${third[i]!.name} reported 3 new findings (test fixture)`, summary: `Rescan by ${ENGINE_KEYS[i]} finished; ${NOISY}`,
  evidence_label: i % 2 ? "ai_inferred" : "verified", evidence: { scan_job_id: "j1", commit: "abcdef1234567890", verification_id: "ver1", feed: "kev" },
  application_id: "a1", application_name: "Payments Platform", repository_id: "r1", repository_name: "example/payments-api",
  subject_type: "scan_job", subject_id: "j1", link: "/scans/j1", details: { engines: ENGINE_KEYS.slice(0, 3) }, created_at: "2026-11-20T10:00:00Z",
});
const monDrift = {
  id: "d1", application_id: "a1", application_name: "Payments Platform", repository_id: "r1", repository_name: "example/payments-api",
  from_snapshot_id: "s0", to_snapshot_id: "s1", from_commit: "9be010fbbbbbbbbb", to_commit: "a41c9e2aaaaaaaaa", severity: "high", has_changes: true,
  counts: { added_routes: 1, changed_components: 1 }, created_at: "2026-11-20T10:00:00Z",
};
const monRoutes = {
  ...m3Routes,
  "GET /api/v1/meta": () => ({ ...flagsOn(), feature_flags: { ...flagsOn().feature_flags, continuous_monitoring: true, remediation_workspace: true } }),
  "GET /api/v1/monitoring/types": () => ({ items: [{ type: "findings.new", label: "New findings", loop: 7, description: "" }] }),
  "GET /api/v1/monitoring/summary": () => ({ days: 30, total: 4, by_type: {}, by_severity: { high: 4 }, latest_at: null, drift: { total: 1, with_changes: 1, latest_at: null } }),
  "GET /api/v1/monitoring/events": () => ({ items: [0, 1, 2, 3].map((i) => monEvent(`e${i}`, i)), next_cursor: null }),
  "GET /api/v1/monitoring/drift": () => ({ items: [monDrift], next_cursor: null }),
  "GET /api/v1/monitoring/drift/d1": () => ({
    ...monDrift, truncated: false,
    items: [
      { change: "added", category: "route", key: "route:POST /pay", label: "POST /pay", detail: `found by ${ENGINE_KEYS[2]}`, file: "api/pay.go", evidence_label: "verified",
        evidence: [{ kind: "file_line", ref: `${ENGINE_KEYS[3]}:api/pay.go:30`, detail: `${third[4]!.name} route extractor`, file: "", line: 0 }] },
      { change: "changed", category: "component", key: "pkg:lodash", label: "lodash", detail: `4.17.20 → 4.17.21 (${NOISY})`, file: "", evidence_label: "observed",
        evidence: [{ kind: "sbom", ref: "sbom:lodash", detail: `from ${ENGINE_KEYS[5]}`, file: "", line: 0 }] },
    ],
  }),
};
const monPerms = ["repos.read", "findings.read", "findings.export", "settings.manage", "remediation.read", "remediation.manage"];

describe("rule 3 on the Governed Code 3.0 M9 continuous monitoring", () => {
  it("feed and the application profile's Monitoring card", async () => {
    mockApi(monRoutes);
    const { unmount } = renderApp(<MonitoringPage />, { permissions: monPerms, path: "/monitoring" });
    expect(await screen.findAllByTestId("monitoring-event")).toHaveLength(4);
    expect(screen.getAllByText(/engine reported 3 new findings/).length).toBeGreaterThan(0);
    expectNoToolNames();
    unmount();
    renderApp(<MonitoringWidget applicationId="a1" />, { permissions: monPerms });
    expect(await screen.findAllByTestId("monitoring-event")).toHaveLength(4);
    expectNoToolNames();
  });

  it("drift timeline and drift detail with evidence", async () => {
    mockApi(monRoutes);
    renderApp(<MonitoringPage />, { permissions: monPerms, path: "/monitoring?tab=drift&drift=d1" });
    const d = await screen.findByTestId("drift-detail");
    expect(within(d).getAllByTestId("drift-item")).toHaveLength(2);
    expect(within(d).getByText(/found by engine/)).toBeInTheDocument();
    expectNoToolNames();
  });

  it("remediation item with a linked threat", async () => {
    mockApi({
      ...remRoutes,
      "GET /api/v1/remediation/items/i1": () => ({
        ...remDetail, kind: "threat_mitigation",
        threat: { id: "t1", title: `Route found by ${third[0]!.name} reaches the store`, severity: "high", status: "open", threat_model_id: "tm1", threat_model_title: `Model from ${ENGINE_KEYS[1]}`, threat_model_version: 1 },
      }),
    });
    renderApp(<RemediationItemPage id="i1" />, { permissions: remPerms, path: "/remediation/items/i1" });
    expect(await screen.findByTestId("item-threat")).toHaveTextContent("Route found by engine reaches the store");
    expectNoToolNames();
  });
});

// --- Governed Code 3.0 M9 lifecycle evidence (example fixture data, test only) ---

const lcSections = [
  { key: "codegraph", title: "CodeGraph", available: true, evidence_label: "verified", evidence: `Counted from snapshots built by ${third[0]!.name} and ${ENGINE_KEYS[1]}`, metrics: { snapshots: 3 } },
  { key: "gates", title: "Security gates", available: false, reason: `No gate decisions yet (${NOISY})`, evidence_label: "verified", evidence: "", metrics: {} },
];

describe("rule 3 on the Governed Code 3.0 M9 lifecycle evidence", () => {
  it("compliance report and technical AI report", async () => {
    const fw = { key: "asvs", name: "ASVS", version: "4", scope_key: "", description: "Example (test fixture).", repositories_in_scope: 1, failing: 0, attention: 0, passing: 0, controls: [], lifecycle_evidence: lcSections };
    mockApi({ "GET /api/v1/compliance/frameworks": () => ({ items: [fw], note: "" }), "GET /api/v1/compliance/frameworks/asvs": () => fw });
    const { unmount } = renderApp(<CompliancePage />, { permissions: ["findings.read", "findings.export"], path: "/compliance" });
    expect(await screen.findAllByTestId("lifecycle-evidence-section")).toHaveLength(2);
    expectNoToolNames();
    unmount();
    const rep = { id: "rp1", kind: "technical", scope_type: "organization", title: "Technical report (test fixture)", facts: { lifecycle: lcSections }, narrative: null, narrative_error: "", model: "", created_by: "", created_at: "2026-11-20T10:00:00Z" };
    mockApi({ "GET /api/v1/ai/reports": () => ({ items: [rep] }), "GET /api/v1/ai/reports/rp1": () => rep, "GET /api/v1/applications": () => ({ items: [] }) });
    renderApp(<AIReportsPage />, { permissions: ["findings.read"] });
    fireEvent.click(await screen.findByRole("button", { name: "Technical report (test fixture)" }));
    expect(await screen.findAllByTestId("lifecycle-evidence-section")).toHaveLength(2);
    expectNoToolNames();
  });
});
