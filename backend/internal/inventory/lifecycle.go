package inventory

import (
	"context"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"governedcode/internal/authz"
	"governedcode/internal/featureflags"
	"governedcode/internal/org"
	"governedcode/internal/platform/httpx"
	"governedcode/internal/rollup"
)

// Phase is one of the nine lifecycle phases of an application. HasData is
// true only when Governed Code holds real records for the phase; Available is
// false for phases whose module is not built yet.
type Phase struct {
	Number    int            `json:"number"`
	Key       string         `json:"key"`
	Title     string         `json:"title"`
	Available bool           `json:"available"`
	HasData   bool           `json:"has_data"`
	Summary   string         `json:"summary"`
	Metrics   map[string]int `json:"metrics"`
	// Restricted: the caller lacks the permission to see this phase's data.
	Restricted bool `json:"restricted"`
}

// AppLifecycle is the lifecycle of one application.
type AppLifecycle struct {
	ID               uuid.UUID  `json:"id"`
	Key              string     `json:"application_key"`
	Name             string     `json:"name"`
	OnboardingStatus string     `json:"onboarding_status"`
	Criticality      string     `json:"criticality"`
	LastScanAt       *time.Time `json:"last_scan_at"`
	Phases           []Phase    `json:"phases"`
	PhasesWithData   int        `json:"phases_with_data"`
}

type lifecycleCounts struct {
	ID              uuid.UUID
	Key             string
	Name            string
	Status          string
	Criticality     string
	Repos           int
	Sources         int
	Components      int
	Scans           int
	LastScan        *time.Time
	OpenFindings    int
	Findings        int
	AIReviews       int
	AIEvidence      int
	HumanReviews    int
	FixPRs          int
	RiskAcceptances int
	PRChecks        int
	Versions        int
	Runtime         int
	// BinaryAnalyses: reverse-engineering analyses (Governed Code 3.0 M10) of
	// build artifacts of the application's repositories.
	BinaryAnalyses int
	// Governed Code 3.0 M4-M9 modules.
	Snapshots        int
	ThreatModels     int
	Threats          int
	OpenThreats      int
	RemediationItems int
	OpenRemediation  int
	GateDecisions    int
	FailedGates      int
	MonitoringEvents int
	DriftChanges     int
	// What the caller may see of the application (the permission on at
	// least one of its repositories, or organization-wide).
	CanFindings    bool
	CanSBOM        bool
	CanThreats     bool
	CanRemediation bool
}

// lifecycleQuery counts, per application, the records of each phase in the
// repositories where the caller holds that phase's permission: the
// application must be visible (repos.read), repository counts need
// repos.read, SBOM components sbom.read, scans scans.read, findings and
// what derives from them findings.read, threat models threats.read and
// remediation items and gate decisions remediation.read. A record bound to
// the application only (no repository) counts when every active repository
// of the application is in that scope. The Can* columns tell whether the
// caller holds the permission on any repository of the application.
func lifecycleQuery(p *authz.Principal, where string, args []any) (string, []any) {
	all := append([]any{}, args...)
	scopes := map[authz.Permission]string{}
	for _, perm := range []authz.Permission{authz.PermReposRead, authz.PermSBOMRead, authz.PermScansRead, authz.PermFindingsRead,
		authz.PermThreatsRead, authz.PermRemediationRead} {
		cond, sargs := org.ScopeSQL(authz.FilterFor(p, perm), "r.id", "r.business_unit_id", "r.country_id", len(all)+1)
		scopes[perm] = cond
		all = append(all, sargs...)
	}
	vis, vargs := visibleAppSQL(p, authz.PermReposRead, len(all)+1)
	all = append(all, vargs...)
	sub := func(perm authz.Permission, sel, from, on string) string {
		return "(SELECT " + sel + " FROM " + from + " JOIN repositories r ON r.id = " + on +
			" WHERE r.application_id = a.id AND r.archived_at IS NULL AND " + scopes[perm] + ")"
	}
	// inRepo: the row's repository is an active repository of the
	// application in perm's scope.
	inRepo := func(perm authz.Permission, col string) string {
		return "EXISTS (SELECT 1 FROM repositories r WHERE r.id = " + col + " AND r.application_id = a.id AND r.archived_at IS NULL AND " + scopes[perm] + ")"
	}
	// wholeApp: the application has active repositories, all in perm's scope.
	wholeApp := func(perm authz.Permission) string {
		return "(EXISTS (SELECT 1 FROM repositories r WHERE r.application_id = a.id AND r.archived_at IS NULL)" +
			" AND NOT EXISTS (SELECT 1 FROM repositories r WHERE r.application_id = a.id AND r.archived_at IS NULL AND NOT " + scopes[perm] + "))"
	}
	bound := func(perm authz.Permission, alias string) string {
		return "(" + inRepo(perm, alias+".repository_id") + " OR (" + alias + ".repository_id IS NULL AND " + wholeApp(perm) + "))"
	}
	can := func(perm authz.Permission) string {
		if authz.FilterFor(p, perm).All {
			return "true"
		}
		return "EXISTS (SELECT 1 FROM repositories r WHERE r.application_id = a.id AND r.archived_at IS NULL AND " + scopes[perm] + ")"
	}
	latest := "tm.version = (SELECT max(x.version) FROM threat_models x WHERE x.lineage_id = tm.lineage_id)"
	// Open and total findings per application: from the per-repository
	// rollup in one pass over the applications selected by where (whose
	// first argument is the organization), or live.
	findingCounts := sub(authz.PermFindingsRead, "count(*) FILTER (WHERE f.status IN ('open', 'in_progress', 'needs_review'))", "findings f", "f.repository_id") + `,
		` + sub(authz.PermFindingsRead, "count(*)", "findings f", "f.repository_id")
	with, join := "", ""
	if rollup.Enabled() {
		with = `WITH fc AS (
		  SELECT r.application_id, COALESCE(sum(v.n) FILTER (WHERE v.status IN ` + rollup.OpenStatuses + `), 0)::bigint AS open, sum(v.n)::bigint AS total
		  FROM finding_rollup_repo_v v JOIN repositories r ON r.id = v.repository_id
		  WHERE v.organization_id = $1 AND r.archived_at IS NULL AND ` + scopes[authz.PermFindingsRead] + `
		    AND r.application_id IN (SELECT a.id FROM applications a WHERE ` + where + `)
		  GROUP BY 1) `
		join = " LEFT JOIN fc ON fc.application_id = a.id"
		findingCounts = "COALESCE(fc.open, 0), COALESCE(fc.total, 0)"
	}
	q := with + `SELECT a.id, a.application_key, a.name, a.onboarding_status, a.criticality,
		(SELECT count(*) FROM repositories r WHERE r.application_id = a.id AND r.archived_at IS NULL AND ` + scopes[authz.PermReposRead] + `),
		(SELECT count(*) FROM asset_onboardings o WHERE o.application_id = a.id),
		` + sub(authz.PermSBOMRead, "count(*)", "sbom_components c", "c.repository_id") + `,
		` + sub(authz.PermScansRead, "count(*)", "scan_jobs j", "j.repository_id") + `,
		` + sub(authz.PermScansRead, "max(j.finished_at)", "scan_jobs j", "j.repository_id") + `,
		` + findingCounts + `,
		` + sub(authz.PermFindingsRead, "count(*)", "ai_reviews ar JOIN findings f ON f.id = ar.finding_id", "f.repository_id") + `,
		` + sub(authz.PermFindingsRead, "count(*)", "ai_evidence_records e JOIN findings f ON f.id = e.finding_id", "f.repository_id") + `,
		` + sub(authz.PermFindingsRead, "count(*)", "human_reviews h", "h.repository_id") + `,
		` + sub(authz.PermFindingsRead, "count(*)", "fix_pull_requests x", "x.repository_id") + `,
		` + sub(authz.PermFindingsRead, "count(*)", "risk_acceptances ra JOIN findings f ON f.id = ra.finding_id", "f.repository_id") + `,
		` + sub(authz.PermFindingsRead, "count(*)", "pr_checks pc", "pc.repository_id") + `,
		(SELECT count(*) FROM application_versions v WHERE v.application_id = a.id),
		(SELECT count(*) FROM runtime_app_mappings m WHERE m.application_id = a.id),
		` + sub(authz.PermFindingsRead, "count(*) FILTER (WHERE ra.status IN ('ready', 'partial'))", "rea_analyses ra", "ra.repository_id") + `,
		` + sub(authz.PermFindingsRead, "count(*)", "(SELECT repository_id FROM codegraph_snapshots WHERE kind = 'source' AND status IN ('ready', 'partial', 'archived')) cs", "cs.repository_id") + `,
		(SELECT count(DISTINCT tm.lineage_id) FROM threat_models tm WHERE tm.application_id = a.id AND tm.status <> 'archived' AND ` + bound(authz.PermThreatsRead, "tm") + `),
		(SELECT count(*) FROM threats t JOIN threat_models tm ON tm.id = t.threat_model_id WHERE tm.application_id = a.id
		   AND ` + latest + ` AND ` + bound(authz.PermThreatsRead, "tm") + `),
		(SELECT count(*) FROM threats t JOIN threat_models tm ON tm.id = t.threat_model_id WHERE tm.application_id = a.id AND t.status = 'open'
		   AND ` + latest + ` AND ` + bound(authz.PermThreatsRead, "tm") + `),
		(SELECT count(*) FROM remediation_items i WHERE i.application_id = a.id AND ` + bound(authz.PermRemediationRead, "i") + `),
		(SELECT count(*) FROM remediation_items i WHERE i.application_id = a.id AND i.status NOT IN ('closed', 'wont_fix') AND ` + bound(authz.PermRemediationRead, "i") + `),
		(SELECT count(*) FROM gate_decisions gd WHERE gd.application_id = a.id AND ` + bound(authz.PermRemediationRead, "gd") + `),
		(SELECT count(*) FROM gate_decisions gd WHERE gd.application_id = a.id AND gd.outcome IN ('block', 'approval_required') AND ` + bound(authz.PermRemediationRead, "gd") + `),
		(SELECT count(*) FROM monitoring_events me WHERE me.application_id = a.id AND me.created_at >= now() - interval '30 days' AND ` + bound(authz.PermFindingsRead, "me") + `),
		(SELECT count(*) FROM architecture_drifts ad WHERE ad.application_id = a.id AND ad.has_changes AND ` + bound(authz.PermFindingsRead, "ad") + `),
		` + can(authz.PermFindingsRead) + `, ` + can(authz.PermSBOMRead) + `, ` + can(authz.PermThreatsRead) + `, ` + can(authz.PermRemediationRead) + `
		FROM applications a` + join + ` WHERE ` + where + ` AND ` + vis
	return q, all
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

// buildPhases turns the counts into the nine phases.
func buildPhases(c lifecycleCounts, flags map[string]bool) []Phase {
	findings, sbom := c.CanFindings, c.CanSBOM
	ph := func(n int, key, title string) Phase {
		return Phase{Number: n, Key: key, Title: title, Available: true, Metrics: map[string]int{}}
	}
	out := make([]Phase, 0, 9)

	connect := ph(1, "connect", "Connect")
	connect.Metrics["repositories"], connect.Metrics["onboarding_repositories"] = c.Repos, c.Sources
	connect.HasData = c.Repos > 0 || c.Sources > 0
	connect.Summary = map[bool]string{true: plural(c.Repos, "repository connected", "repositories connected"), false: "No repository connected yet"}[connect.HasData]
	if c.Repos == 0 && c.Sources > 0 {
		connect.Summary = plural(c.Sources, "repository in onboarding", "repositories in onboarding")
	}
	out = append(out, connect)

	inv := ph(2, "inventory", "Inventory")
	inv.HasData = true
	inv.Summary = map[bool]string{true: "Registered in the inventory", false: "Onboarding in progress (draft)"}[c.Status == "complete"]
	out = append(out, inv)

	disc := ph(3, "discover", "Discover")
	disc.Metrics["components"] = c.Components
	var parts []string
	if flags["codegraph"] && findings {
		disc.Metrics["codegraph_snapshots"] = c.Snapshots
		if c.Snapshots > 0 {
			parts = append(parts, plural(c.Snapshots, "CodeGraph snapshot", "CodeGraph snapshots"))
		}
	}
	if c.Components > 0 {
		parts = append(parts, plural(c.Components, "SBOM component", "SBOM components"))
	}
	disc.HasData = len(parts) > 0
	switch {
	case disc.HasData:
		disc.Summary = strings.Join(parts, ", ")
	case flags["codegraph"]:
		disc.Summary = "No CodeGraph snapshot or SBOM yet: build CodeGraph or scan a repository"
	default:
		disc.Summary = "No SBOM yet (CodeGraph is not enabled for this organization)"
	}
	if !sbom {
		disc.Restricted, disc.HasData, disc.Summary, disc.Metrics = true, false, "You cannot view SBOM data", map[string]int{}
	}
	out = append(out, disc)

	tm := ph(4, "threat_model", "Threat model")
	switch {
	case !flags["threat_models"]:
		tm.Summary = "Threat modelling is not enabled for this organization"
	case !c.CanThreats:
		tm.Restricted, tm.Summary = true, "You cannot view threat models"
	default:
		tm.Metrics["threat_models"], tm.Metrics["threats"], tm.Metrics["open_threats"] = c.ThreatModels, c.Threats, c.OpenThreats
		tm.HasData = c.ThreatModels > 0
		tm.Summary = map[bool]string{true: plural(c.ThreatModels, "threat model", "threat models") + ", " + plural(c.OpenThreats, "open threat", "open threats"),
			false: "No threat model yet"}[tm.HasData]
	}
	out = append(out, tm)
	// Reverse engineering (M10): completed analyses of the application's
	// build artifacts; viewing them needs findings.read like the workspace.
	re := ph(5, "reverse_engineering", "Reverse engineering")
	re.Metrics["binary_analyses"] = c.BinaryAnalyses
	re.HasData = c.BinaryAnalyses > 0
	re.Summary = map[bool]string{true: plural(c.BinaryAnalyses, "binary analysis", "binary analyses"), false: "No binary analysis yet"}[re.HasData]
	if !findings {
		re.Restricted, re.HasData, re.Summary, re.Metrics = true, false, "You cannot view binary analyses", map[string]int{}
	}
	out = append(out, re)

	assess := ph(6, "assess", "Assess")
	assess.Metrics["scans"], assess.Metrics["findings"], assess.Metrics["open_findings"] = c.Scans, c.Findings, c.OpenFindings
	assess.HasData = c.Scans > 0 || c.Findings > 0
	assess.Summary = map[bool]string{true: plural(c.Scans, "scan", "scans") + ", " + plural(c.OpenFindings, "open finding", "open findings"),
		false: "Not scanned yet"}[assess.HasData]
	if !findings {
		assess.Metrics = map[string]int{"scans": c.Scans}
		assess.HasData = c.Scans > 0
		assess.Summary = map[bool]string{true: plural(c.Scans, "scan", "scans"), false: "Not scanned yet"}[assess.HasData]
	}
	out = append(out, assess)

	val := ph(7, "validate", "Validate & intelligence")
	val.Metrics["ai_reviews"], val.Metrics["human_reviews"] = c.AIReviews, c.HumanReviews
	// AI evidence records (Governed Code 3.0 M7) of the application's findings:
	// one per AI decision or conclusion, written whatever the flag.
	val.Metrics["ai_evidence_records"] = c.AIEvidence
	val.HasData = c.AIReviews > 0 || c.HumanReviews > 0 || c.AIEvidence > 0
	val.Summary = map[bool]string{true: plural(c.AIReviews, "AI review", "AI reviews") + ", " + plural(c.HumanReviews, "human review", "human reviews"),
		false: "No AI or human reviews yet"}[val.HasData]
	if c.AIEvidence > 0 {
		val.Summary += ", " + plural(c.AIEvidence, "AI evidence record", "AI evidence records")
	}
	if !findings {
		val.Restricted, val.HasData, val.Summary, val.Metrics = true, false, "You cannot view findings", map[string]int{}
	}
	out = append(out, val)

	rem := ph(8, "remediate", "Remediate & gate")
	rem.Metrics["fix_pull_requests"], rem.Metrics["risk_acceptances"], rem.Metrics["pull_request_checks"] = c.FixPRs, c.RiskAcceptances, c.PRChecks
	var rp []string
	if flags["remediation_workspace"] && c.CanRemediation {
		rem.Metrics["remediation_items"], rem.Metrics["open_remediation_items"] = c.RemediationItems, c.OpenRemediation
		rem.Metrics["gate_decisions"], rem.Metrics["failed_gate_decisions"] = c.GateDecisions, c.FailedGates
		if c.RemediationItems > 0 {
			rp = append(rp, plural(c.OpenRemediation, "open remediation item", "open remediation items"))
		}
		if c.GateDecisions > 0 {
			rp = append(rp, plural(c.GateDecisions, "gate decision", "gate decisions")+" ("+strconv.Itoa(c.FailedGates)+" failed)")
		}
	}
	if c.FixPRs > 0 {
		rp = append(rp, plural(c.FixPRs, "fix pull request", "fix pull requests"))
	}
	if c.RiskAcceptances > 0 {
		rp = append(rp, plural(c.RiskAcceptances, "risk acceptance", "risk acceptances"))
	}
	if c.PRChecks > 0 {
		rp = append(rp, plural(c.PRChecks, "pull request check", "pull request checks"))
	}
	rem.HasData = len(rp) > 0
	rem.Summary = map[bool]string{true: strings.Join(rp, ", "), false: "No remediation items, gate decisions, fixes or risk decisions yet"}[rem.HasData]
	if !findings {
		rem.Restricted, rem.HasData, rem.Summary, rem.Metrics = true, false, "You cannot view findings", map[string]int{}
	}
	out = append(out, rem)

	rep := ph(9, "report", "Report & monitor")
	rep.Metrics["versions"], rep.Metrics["runtime_mappings"] = c.Versions, c.Runtime
	var mp []string
	if flags["continuous_monitoring"] && findings {
		rep.Metrics["monitoring_events"], rep.Metrics["drift_changes"] = c.MonitoringEvents, c.DriftChanges
		if c.MonitoringEvents > 0 {
			mp = append(mp, plural(c.MonitoringEvents, "monitoring event", "monitoring events")+" in 30 days")
		}
		if c.DriftChanges > 0 {
			mp = append(mp, plural(c.DriftChanges, "architecture drift", "architecture drifts"))
		}
	}
	if c.Versions > 0 {
		mp = append(mp, plural(c.Versions, "release version", "release versions"))
	}
	if c.Runtime > 0 {
		mp = append(mp, plural(c.Runtime, "runtime mapping", "runtime mappings"))
	}
	rep.HasData = len(mp) > 0
	rep.Summary = map[bool]string{true: strings.Join(mp, ", "), false: "No monitoring events, release versions or runtime mappings yet"}[rep.HasData]
	out = append(out, rep)
	return out
}

func toLifecycle(c lifecycleCounts, p *authz.Principal, flags map[string]bool) AppLifecycle {
	l := AppLifecycle{ID: c.ID, Key: c.Key, Name: c.Name, OnboardingStatus: c.Status, Criticality: c.Criticality, LastScanAt: c.LastScan,
		Phases: buildPhases(c, flags)}
	for _, ph := range l.Phases {
		if ph.HasData {
			l.PhasesWithData++
		}
	}
	return l
}

func (s *Service) lifecycleRows(ctx context.Context, p *authz.Principal, where string, args []any, tail string) ([]AppLifecycle, error) {
	q, all := lifecycleQuery(p, where, args)
	rows, err := s.DB.Query(ctx, q+tail, all...)
	if err != nil {
		return nil, err
	}
	counts, err := pgx.CollectRows(rows, pgx.RowToStructByPos[lifecycleCounts])
	if err != nil {
		return nil, err
	}
	flags, err := featureflags.Load(ctx, s.DB, p.OrganizationID)
	if err != nil {
		return nil, err
	}
	out := make([]AppLifecycle, 0, len(counts))
	for _, c := range counts {
		out = append(out, toLifecycle(c, p, flags))
	}
	return out, nil
}

// applicationLifecycle: GET /api/v1/applications/{id}/lifecycle (the
// profile's lifecycle progress strip).
func (s *Service) applicationLifecycle(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p := s.Principal(ctx)
	id, err := pathID(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	list, err := s.lifecycleRows(ctx, p, "a.organization_id = $1 AND a.id = $2", []any{p.OrganizationID, id}, "")
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if len(list) == 0 {
		s.fail(w, r, errNotFound)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, list[0])
}

// lifecycleOverview: GET /api/v1/lifecycle/overview lists every visible
// application with the phases that hold real data (at most 500, by name).
func (s *Service) lifecycleOverview(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p := s.Principal(ctx)
	if !p.HasAnywhere(authz.PermReposRead) {
		s.fail(w, r, authz.ErrForbidden)
		return
	}
	list, err := s.lifecycleRows(ctx, p, "a.organization_id = $1 AND a.archived_at IS NULL", []any{p.OrganizationID},
		" ORDER BY lower(a.name) LIMIT 500")
	if err != nil {
		s.fail(w, r, err)
		return
	}
	totals := make([]int, 9)
	for _, l := range list {
		for i, ph := range l.Phases {
			if ph.HasData {
				totals[i]++
			}
		}
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"items": list, "phase_totals": totals, "truncated": len(list) == 500})
}

// ActivityItem is one entry of the application's activity.
type ActivityItem struct {
	At       time.Time      `json:"at"`
	Kind     string         `json:"kind"` // audit | tags
	Action   string         `json:"action"`
	Actor    string         `json:"actor"`
	Target   string         `json:"target"`
	Summary  string         `json:"summary"`
	Metadata map[string]any `json:"metadata,omitempty"`
}

// applicationActivity: GET /api/v1/applications/{id}/activity merges the
// audit entries of the application and its repositories (callers with
// audit.read organization-wide) and its tag history.
func (s *Service) applicationActivity(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p := s.Principal(ctx)
	id, err := pathID(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	app, err := s.loadVisibleApp(ctx, s.DB, p, id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	items := []ActivityItem{}
	rows, err := s.DB.Query(ctx, `SELECT h.created_at, h.actor_email, h.target_type, h.target_name, h.category_name, h.old_tags, h.new_tags, h.source
		FROM tag_assignment_history h WHERE h.organization_id = $1 AND ((h.target_type = 'application' AND h.target_id = $2)
		  OR (h.target_type = 'repository' AND h.target_id IN (SELECT id FROM repositories WHERE application_id = $2)))
		ORDER BY h.created_at DESC LIMIT 100`, p.OrganizationID, app.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	for rows.Next() {
		var at time.Time
		var actor, ttype, tname, cat, source string
		var oldT, newT []string
		if err := rows.Scan(&at, &actor, &ttype, &tname, &cat, &oldT, &newT, &source); err != nil {
			rows.Close()
			s.fail(w, r, err)
			return
		}
		items = append(items, ActivityItem{At: at, Kind: "tags", Action: "tags.change", Actor: actor, Target: tname,
			Summary:  fmt.Sprintf("%s tags (%s): %v → %v", cat, source, oldT, newT),
			Metadata: map[string]any{"category": cat, "old": oldT, "new": newT, "source": source, "target_type": ttype}})
	}
	rows.Close()
	auditVisible := p.HasOrgWide(authz.PermAuditRead)
	if auditVisible {
		recs, err := s.DB.Query(ctx, `SELECT l.created_at, l.actor_email, l.action, l.target_type, l.metadata
			FROM audit_logs l WHERE l.organization_id = $1 AND l.outcome = 'success' AND (
			  (l.target_type = 'application' AND l.target_id = $2)
			  OR (l.target_type = 'repository' AND l.target_id IN (SELECT id::text FROM repositories WHERE application_id = $3)))
			ORDER BY l.created_at DESC LIMIT 100`, p.OrganizationID, app.ID.String(), app.ID)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		for recs.Next() {
			var at time.Time
			var actor, action, ttype string
			var meta map[string]any
			if err := recs.Scan(&at, &actor, &action, &ttype, &meta); err != nil {
				recs.Close()
				s.fail(w, r, err)
				return
			}
			name, _ := meta["name"].(string)
			items = append(items, ActivityItem{At: at, Kind: "audit", Action: action, Actor: actor, Target: name, Summary: action,
				Metadata: map[string]any{"target_type": ttype}})
		}
		recs.Close()
	}
	sortActivity(items)
	if len(items) > 150 {
		items = items[:150]
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"items": items, "audit_visible": auditVisible})
}

func sortActivity(items []ActivityItem) {
	sort.SliceStable(items, func(i, j int) bool { return items[i].At.After(items[j].At) })
}
