package rea

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"governedcode/internal/audit"
	"governedcode/internal/authz"
	"governedcode/internal/featureflags"
	"governedcode/internal/platform/db"
	"governedcode/internal/platform/httpx"
	"governedcode/internal/platform/logging"
	"governedcode/internal/platform/tenant"
	"governedcode/internal/scanners"
	"governedcode/internal/scans"
)

// Reverse engineering, sandbox tier (Governed Code 3.1 M11, ADR-014,
// docs/aspm/GOVERNED_CODE_REVERSE_ENGINEERING_SANDBOX.md): dynamic analysis of a
// build artifact in a throwaway KVM virtual machine. The input policy of
// the static tier applies unchanged (own builds, or an audited per-artifact
// authorisation); starting a run also needs rea.execute and a worker whose
// sandbox runner reported a usable KVM device. Network egress is off; one
// run can opt in with a reason (rea.authorize, audited) when an
// administrator allowed it and the operator configured the proxy relay.

// SandboxFlag is the feature flag of the sandbox tier (with Flag).
const SandboxFlag = "reverse_engineering_sandbox"

// RegisterSandbox mounts the sandbox-tier API (every route checks both
// flags).
func (s *Service) RegisterSandbox(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/rea/sandbox/health", s.sandboxHealth)
	mux.HandleFunc("GET /api/v1/rea/sandbox/settings", s.getSandboxSettings)
	mux.HandleFunc("PUT /api/v1/rea/sandbox/settings", s.putSandboxSettings)
	mux.HandleFunc("POST /api/v1/rea/dynamic-runs", s.startDynamic)
	mux.HandleFunc("GET /api/v1/rea/dynamic-runs", s.listDynamic)
	mux.HandleFunc("GET /api/v1/rea/dynamic-runs/{id}", s.getDynamic)
	mux.HandleFunc("GET /api/v1/rea/dynamic-runs/{id}/events", s.dynamicEvents)
	mux.HandleFunc("GET /api/v1/rea/dynamic-runs/{id}/behaviours", s.dynamicBehaviours)
	mux.HandleFunc("POST /api/v1/rea/dynamic-behaviours/{id}/create-finding", s.createDynamicFinding)
	mux.HandleFunc("POST /api/v1/rea/dynamic-behaviours/{id}/dismiss", s.dismissBehaviour)
}

// sandboxCaller checks both flags.
func (s *Service) sandboxCaller(r *http.Request) (*authz.Principal, error) {
	p, err := s.caller(r)
	if err != nil {
		return nil, err
	}
	if err := featureflags.Require(r.Context(), s.DB, p.OrganizationID, SandboxFlag); err != nil {
		return nil, err
	}
	return p, nil
}

// --- settings ------------------------------------------------------------------

// SandboxSettings are the organization's sandbox-tier settings.
type SandboxSettings struct {
	Tools         []string   `json:"tools"`
	MemoryMB      int        `json:"memory_mb"`
	VCPUs         int        `json:"vcpus"`
	SampleSeconds int        `json:"sample_seconds"`
	EgressAllowed bool       `json:"egress_allowed"`
	UpdatedAt     *time.Time `json:"updated_at,omitempty"`
}

// DefaultSandboxSettings apply without a stored row.
func DefaultSandboxSettings() SandboxSettings {
	return SandboxSettings{Tools: dynamicToolKeys(), MemoryMB: 2048, VCPUs: 1, SampleSeconds: 60}
}

func loadSandboxSettings(ctx context.Context, q db.Querier, orgID uuid.UUID) (SandboxSettings, error) {
	st := DefaultSandboxSettings()
	var at time.Time
	err := q.QueryRow(ctx, `SELECT dynamic_tools, dynamic_memory_mb, dynamic_vcpus, dynamic_sample_seconds, dynamic_egress_allowed, updated_at
		FROM rea_settings WHERE organization_id = $1`, orgID).Scan(&st.Tools, &st.MemoryMB, &st.VCPUs, &st.SampleSeconds, &st.EgressAllowed, &at)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return st, nil
	case err != nil:
		return st, err
	}
	st.UpdatedAt = &at
	return st, nil
}

func (st *SandboxSettings) validate() error {
	bad := func(msg string) error { return httpx.E(http.StatusUnprocessableEntity, "invalid_request", msg) }
	var tools []string
	for _, k := range dynamicToolKeys() {
		if slices.Contains(st.Tools, k) {
			tools = append(tools, k)
		}
	}
	for _, t := range st.Tools {
		if !slices.Contains(dynamicToolKeys(), t) {
			return bad("unknown dynamic-analysis tool " + strconv.Quote(t))
		}
	}
	if len(tools) == 0 {
		return bad("enable at least one tool")
	}
	st.Tools = tools
	switch {
	case st.MemoryMB < 256 || st.MemoryMB > 8192:
		return bad("memory_mb must be between 256 and 8192")
	case st.VCPUs < 1 || st.VCPUs > 4:
		return bad("vcpus must be between 1 and 4")
	case st.SampleSeconds < 10 || st.SampleSeconds > 1800:
		return bad("sample_seconds must be between 10 and 1800")
	}
	return nil
}

func (s *Service) getSandboxSettings(w http.ResponseWriter, r *http.Request) {
	p, err := s.sandboxCaller(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if !p.HasAnywhere(authz.PermScannersRead) && !p.HasAnywhere(authz.PermFindingsRead) {
		s.fail(w, r, authz.ErrForbidden)
		return
	}
	st, err := loadSandboxSettings(r.Context(), s.DB, p.OrganizationID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, st)
}

func (s *Service) putSandboxSettings(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p, err := s.sandboxCaller(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if err := s.Authz.Require(ctx, p, authz.PermScannersManage, authz.Scope{Type: authz.ScopeOrganization, ID: p.OrganizationID}); err != nil {
		s.fail(w, r, err)
		return
	}
	var in SandboxSettings
	if err := httpx.DecodeJSON(w, r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	if err := in.validate(); err != nil {
		s.fail(w, r, err)
		return
	}
	prev, err := loadSandboxSettings(ctx, s.DB, p.OrganizationID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	def := DefaultSettings()
	err = db.InTx(ctx, s.DB, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO rea_settings (organization_id, enabled_tools, memory_mb, timeout_minutes, input_policy,
			decompiled_code_ai, dynamic_tools, dynamic_memory_mb, dynamic_vcpus, dynamic_sample_seconds, dynamic_egress_allowed, updated_by, updated_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, now())
			ON CONFLICT (organization_id) DO UPDATE SET dynamic_tools = EXCLUDED.dynamic_tools, dynamic_memory_mb = EXCLUDED.dynamic_memory_mb,
			dynamic_vcpus = EXCLUDED.dynamic_vcpus, dynamic_sample_seconds = EXCLUDED.dynamic_sample_seconds,
			dynamic_egress_allowed = EXCLUDED.dynamic_egress_allowed, updated_by = EXCLUDED.updated_by, updated_at = now()`,
			p.OrganizationID, def.EnabledTools, def.MemoryMB, def.TimeoutMinutes, def.InputPolicy, def.DecompiledCodeAI,
			in.Tools, in.MemoryMB, in.VCPUs, in.SampleSeconds, in.EgressAllowed, p.UserID); err != nil {
			return err
		}
		return audit.Write(ctx, tx, audit.Entry{OrganizationID: p.OrganizationID, ActorID: &p.UserID, ActorEmail: p.Email,
			Action: "rea.sandbox.settings.update", TargetType: "rea_settings", TargetID: p.OrganizationID.String(), RequestID: httpx.RequestID(r),
			Metadata: map[string]any{"tools": in.Tools, "memory_mb": in.MemoryMB, "vcpus": in.VCPUs, "sample_seconds": in.SampleSeconds,
				"egress_allowed": in.EgressAllowed, "previous_egress_allowed": prev.EgressAllowed}})
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	st, err := loadSandboxSettings(ctx, s.DB, p.OrganizationID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, st)
}

// --- health ----------------------------------------------------------------------

// SandboxHealth is GET /rea/sandbox/health: what the newest online
// worker-rea-vm reported (its sandbox runner checks /dev/kvm).
type SandboxHealth struct {
	WorkerOnline  bool              `json:"worker_online"`
	WorkerName    string            `json:"worker_name,omitempty"`
	LastSeenAt    *time.Time        `json:"last_seen_at,omitempty"`
	KVM           string            `json:"kvm"` // yes | no | no-runner | unknown | "" (no worker)
	KVMAvailable  bool              `json:"kvm_available"`
	Analyser      string            `json:"analyser_version,omitempty"`
	GuestImage    string            `json:"guest_image_version,omitempty"`
	Kernel        string            `json:"guest_kernel,omitempty"`
	Tools         []ToolInfo        `json:"tools"`
	Ready         bool              `json:"ready"`
	Problem       string            `json:"problem,omitempty"`
	ProblemCode   string            `json:"problem_code,omitempty"`
	Installed     map[string]string `json:"-"`
	SettingsTools []string          `json:"-"`
}

func sandboxHealth(ctx context.Context, q db.Querier, orgID uuid.UUID) (SandboxHealth, error) {
	h := SandboxHealth{Tools: []ToolInfo{}, Installed: map[string]string{}}
	var line string
	var seen time.Time
	err := q.QueryRow(ctx, `SELECT name, COALESCE(scanners->>$3, ''), last_seen_at FROM workers WHERE organization_id = $1 AND revoked_at IS NULL
		AND last_seen_at > now() - $2::interval AND scanners ? $3 ORDER BY last_seen_at DESC LIMIT 1`,
		orgID, scans.WorkerOnlineWindow.String(), scanners.GovernedCodeREVM).Scan(&h.WorkerName, &line, &seen)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		h.Problem, h.ProblemCode = "no sandbox worker is online (worker-rea-vm with its KVM sandbox runner, Compose profile rea-vm)", CodeNoSandboxWorker
	case err != nil:
		return h, err
	default:
		h.WorkerOnline, h.LastSeenAt = true, &seen
		h.Installed = parseVersionLine(line)
		h.KVM = h.Installed["kvm"]
		h.KVMAvailable = h.KVM == "yes"
		h.Analyser, h.GuestImage, h.Kernel = h.Installed["pathos-revm"], h.Installed["guest"], h.Installed["kernel"]
		if !h.KVMAvailable {
			h.Problem, h.ProblemCode = "the sandbox runner reports no usable KVM device (kvm "+firstNonEmpty(h.KVM, "unknown")+")", CodeNoKVM
		}
	}
	for _, t := range DynamicTools {
		t.Version, t.Installed = h.Installed[t.Key], h.Installed[t.Key] != ""
		h.Tools = append(h.Tools, t)
	}
	h.Ready = h.WorkerOnline && h.KVMAvailable
	return h, nil
}

func (s *Service) sandboxHealth(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p, err := s.sandboxCaller(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if !p.HasAnywhere(authz.PermScannersRead) && !p.HasAnywhere(authz.PermFindingsRead) {
		s.fail(w, r, authz.ErrForbidden)
		return
	}
	h, err := sandboxHealth(ctx, s.DB, p.OrganizationID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	st, err := loadSandboxSettings(ctx, s.DB, p.OrganizationID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	for i := range h.Tools {
		h.Tools[i].Enabled = slices.Contains(st.Tools, h.Tools[i].Key)
	}
	httpx.WriteJSON(w, http.StatusOK, h)
}

// --- runs ---------------------------------------------------------------------------

// DynamicRun is a dynamic analysis.
type DynamicRun struct {
	ID               uuid.UUID       `json:"id"`
	TargetID         uuid.UUID       `json:"target_id"`
	RepositoryID     uuid.UUID       `json:"repository_id"`
	ApplicationID    *uuid.UUID      `json:"application_id"`
	ScanJobID        *uuid.UUID      `json:"scan_job_id"`
	StaticAnalysisID *uuid.UUID      `json:"static_analysis_id"`
	ArtifactName     string          `json:"artifact_name"`
	ArtifactSHA256   string          `json:"artifact_sha256"`
	TrustBasis       string          `json:"trust_basis"`
	Status           string          `json:"status"`
	Tools            []string        `json:"tools"`
	MemoryMB         int             `json:"memory_mb"`
	VCPUs            int             `json:"vcpus"`
	SampleSeconds    int             `json:"sample_seconds"`
	Egress           bool            `json:"egress"`
	EgressReason     string          `json:"egress_reason,omitempty"`
	VM               json.RawMessage `json:"vm"`
	Sample           json.RawMessage `json:"sample"`
	Runs             json.RawMessage `json:"runs"`
	Stats            json.RawMessage `json:"stats"`
	Output           string          `json:"output"`
	ErrorCode        string          `json:"error_code,omitempty"`
	Error            string          `json:"error,omitempty"`
	CreatedAt        time.Time       `json:"created_at"`
	StartedAt        *time.Time      `json:"started_at"`
	FinishedAt       *time.Time      `json:"finished_at"`
	// Stage is the progress shown while the run is queued or running
	// (the execution's stage).
	Stage string `json:"stage,omitempty"`
}

const dynamicSelect = `SELECT r.id, r.target_id, r.repository_id, r.application_id, r.scan_job_id, r.static_analysis_id, r.artifact_name,
	r.artifact_sha256, r.trust_basis, r.status, r.tools, r.memory_mb, r.vcpus, r.sample_seconds, r.egress, r.egress_reason, r.vm, r.sample,
	r.runs, r.stats, r.output, r.error_code, r.error, r.created_at, r.started_at, r.finished_at, COALESCE(j.stage, '')
	FROM rea_dynamic_runs r LEFT JOIN scan_jobs j ON j.id = r.scan_job_id`

func scanDynamic(row pgx.Row) (DynamicRun, error) {
	var d DynamicRun
	err := row.Scan(&d.ID, &d.TargetID, &d.RepositoryID, &d.ApplicationID, &d.ScanJobID, &d.StaticAnalysisID, &d.ArtifactName,
		&d.ArtifactSHA256, &d.TrustBasis, &d.Status, &d.Tools, &d.MemoryMB, &d.VCPUs, &d.SampleSeconds, &d.Egress, &d.EgressReason, &d.VM,
		&d.Sample, &d.Runs, &d.Stats, &d.Output, &d.ErrorCode, &d.Error, &d.CreatedAt, &d.StartedAt, &d.FinishedAt, &d.Stage)
	if d.Status != "queued" && d.Status != "running" {
		d.Stage = ""
	}
	return d, err
}

type dynamicStartRequest struct {
	TargetID     uuid.UUID `json:"target_id"`
	Egress       bool      `json:"egress"`
	EgressReason string    `json:"egress_reason"`
}

// startDynamic queues a dynamic analysis after the input policy accepted
// the artifact and a worker reported a usable KVM device.
func (s *Service) startDynamic(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p, err := s.sandboxCaller(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var in dynamicStartRequest
	if err := httpx.DecodeJSON(w, r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	a, err := s.artifact(ctx, p, authz.PermFindingsRead, in.TargetID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	for _, perm := range []authz.Permission{authz.PermScansRun, authz.PermREARun, authz.PermREAExecute} {
		if err := s.Authz.Require(ctx, p, perm, authz.Scope{Type: authz.ScopeRepository, ID: a.RepoID}); err != nil {
			s.fail(w, r, err)
			return
		}
	}
	if !a.Enabled {
		s.fail(w, r, httpx.E(http.StatusUnprocessableEntity, "rea_not_artifact", "the target is disabled or its repository is archived").WithDiag(CodeNotArtifact))
		return
	}
	st, err := loadSettings(ctx, s.DB, p.OrganizationID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	sst, err := loadSandboxSettings(ctx, s.DB, p.OrganizationID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	refuse := func(reason, code string, status int, legacy, msg string, meta map[string]any) {
		m := map[string]any{"reason": reason, "sha256": a.SHA256, "input_policy": st.InputPolicy}
		for k, v := range meta {
			m[k] = v
		}
		_ = audit.Write(ctx, s.DB, audit.Entry{OrganizationID: p.OrganizationID, ActorID: &p.UserID, ActorEmail: p.Email,
			Action: "rea.dynamic.refused", Outcome: "failure", TargetType: "scan_target", TargetID: a.ID.String(), RequestID: httpx.RequestID(r),
			Metadata: m})
		s.fail(w, r, httpx.E(status, legacy, msg).WithDiag(code))
	}
	// The same input policy as the static tier: executing an artifact
	// needs at least the trust that analysing it needs.
	trust, err := evaluate(ctx, s.DB, p.OrganizationID, a, st.InputPolicy)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if trust.Status == "untrusted" {
		code, status, legacy := CodeUntrusted, http.StatusForbidden, "rea_untrusted_artifact"
		if trust.Provenance != nil && trust.Provenance.Status == "mismatch" || (trust.Authorization != nil && trust.Authorization.ArtifactSHA256 != a.SHA256) {
			code, status, legacy = CodeArtifactMismatch, http.StatusConflict, "rea_artifact_mismatch"
		}
		refuse(trust.Reason, code, status, legacy, "artifact refused: "+trust.Reason+
			". Only artifacts from your own builds (verified signature or provenance), or explicitly authorised ones, are executed", nil)
		return
	}
	// Egress: off unless allowed by an administrator, asked for this run
	// with a reason, by someone who may authorise untrusted analyses.
	in.EgressReason = strings.TrimSpace(in.EgressReason)
	if in.Egress {
		switch {
		case !sst.EgressAllowed:
			refuse("egress not allowed", CodeEgressRefused, http.StatusConflict, "rea_egress_refused",
				"network egress for dynamic analyses is not allowed in this organization (Configurations → Reverse engineering tools)", map[string]any{"egress": true})
			return
		case len(in.EgressReason) < 10 || len(in.EgressReason) > 1000:
			s.fail(w, r, httpx.E(http.StatusUnprocessableEntity, "rea_egress_refused", "give a reason of 10 to 1000 characters for network egress").WithDiag(CodeEgressRefused))
			return
		}
		if err := s.Authz.Require(ctx, p, authz.PermREAAuthorize, authz.Scope{Type: authz.ScopeRepository, ID: a.RepoID}); err != nil {
			refuse("egress needs rea.authorize", CodeEgressRefused, http.StatusForbidden, "rea_egress_refused",
				"network egress for a dynamic analysis needs the rea.authorize permission", map[string]any{"egress": true})
			return
		}
	}
	h, err := sandboxHealth(ctx, s.DB, p.OrganizationID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if !h.WorkerOnline {
		s.fail(w, r, httpx.E(http.StatusConflict, "rea_no_sandbox_worker", h.Problem).WithDiag(CodeNoSandboxWorker))
		return
	}
	if !h.KVMAvailable {
		// Never fall back: without KVM nothing is executed anywhere.
		refuse("no kvm", CodeNoKVM, http.StatusConflict, "rea_no_kvm",
			"KVM is not available in the sandbox runner ("+firstNonEmpty(h.KVM, "unknown")+"); the artifact is never executed without a KVM virtual machine", nil)
		return
	}
	var tools []string
	for _, t := range sst.Tools {
		if h.Installed[t] != "" {
			tools = append(tools, t)
		}
	}
	if len(tools) == 0 {
		tools = []string{"strace"}
	}
	cfg, _ := json.Marshal(map[string]any{"tools": tools, "memory_mb": sst.MemoryMB, "vcpus": sst.VCPUs, "sample_seconds": sst.SampleSeconds,
		"max_events": MaxDynamicEvents, "egress": in.Egress})
	// The static analysis of the same file, for linked evidence.
	var staticID *uuid.UUID
	var sid uuid.UUID
	switch err := s.DB.QueryRow(ctx, `SELECT id FROM rea_analyses WHERE organization_id = $1 AND target_id = $2 AND artifact_sha256 = $3
		AND status IN ('ready', 'partial') ORDER BY created_at DESC LIMIT 1`, p.OrganizationID, a.ID, a.SHA256).Scan(&sid); {
	case err == nil:
		staticID = &sid
	case !errors.Is(err, pgx.ErrNoRows):
		s.fail(w, r, err)
		return
	}
	var authID *uuid.UUID
	if trust.Basis == "authorization" && trust.Authorization != nil {
		authID = &trust.Authorization.ID
	}
	var egressBy *uuid.UUID
	if in.Egress {
		egressBy = &p.UserID
	} else {
		in.EgressReason = ""
	}
	run := DynamicRun{ID: uuid.Must(uuid.NewV7()), TargetID: a.ID, RepositoryID: a.RepoID, ApplicationID: a.AppID, StaticAnalysisID: staticID,
		ArtifactName: a.FileName, ArtifactSHA256: a.SHA256, TrustBasis: trust.Basis, Status: "queued", Tools: tools, MemoryMB: sst.MemoryMB,
		VCPUs: sst.VCPUs, SampleSeconds: sst.SampleSeconds, Egress: in.Egress, EgressReason: in.EgressReason,
		VM: json.RawMessage(`{}`), Sample: json.RawMessage(`{}`), Runs: json.RawMessage(`[]`), Stats: json.RawMessage(`{}`)}
	// The execution's budget: boot, each tool's run, teardown, upload.
	timeout := 900 + sst.SampleSeconds*len(tools) + 15*len(tools)
	err = db.InTx(ctx, s.DB, func(tx pgx.Tx) error {
		vid, err := ensureSystemProfile(ctx, tx, p.OrganizationID)
		if err != nil {
			return err
		}
		q, err := scans.EnqueueREA(ctx, tx, p.OrganizationID, scans.REAEnqueue{TargetID: a.ID, ProfileVersionID: vid, Config: cfg,
			TimeoutSeconds: timeout, RequestedBy: &p.UserID, Dynamic: true})
		if err != nil {
			return err
		}
		if q.Coalesced {
			existing, err := scanDynamic(tx.QueryRow(ctx, dynamicSelect+` WHERE r.scan_job_id = $1`, q.JobID))
			if err == nil {
				run = existing
				return nil
			}
			if !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
		}
		run.ScanJobID = &q.JobID
		if err := tx.QueryRow(ctx, `INSERT INTO rea_dynamic_runs (id, organization_id, target_id, repository_id, application_id, scan_job_id,
			static_analysis_id, artifact_name, artifact_sha256, trust_basis, authorization_id, trust_detail, tools, memory_mb, vcpus, sample_seconds,
			egress, egress_reason, egress_by, requested_by)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20) RETURNING created_at`,
			run.ID, p.OrganizationID, a.ID, a.RepoID, a.AppID, q.JobID, staticID, text(a.FileName, 255), a.SHA256, trust.Basis, authID,
			trustJSON(trust), tools, sst.MemoryMB, sst.VCPUs, sst.SampleSeconds, in.Egress, in.EgressReason, egressBy, p.UserID).
			Scan(&run.CreatedAt); err != nil {
			return err
		}
		meta := map[string]any{"run_id": run.ID, "scan_job_id": q.JobID, "trust_basis": trust.Basis, "sha256": a.SHA256,
			"authorization_id": authID, "tools": tools, "egress": in.Egress, "memory_mb": sst.MemoryMB, "sample_seconds": sst.SampleSeconds}
		if in.Egress {
			meta["egress_reason"] = in.EgressReason
		}
		return audit.Write(ctx, tx, audit.Entry{OrganizationID: p.OrganizationID, ActorID: &p.UserID, ActorEmail: p.Email,
			Action: "rea.dynamic.start", TargetType: "scan_target", TargetID: a.ID.String(), RequestID: httpx.RequestID(r), Metadata: meta})
	})
	if errors.Is(err, scans.ErrNotScannable) || errors.Is(err, scans.ErrScanPrerequisite) {
		err = httpx.E(http.StatusUnprocessableEntity, "rea_not_artifact", err.Error()).WithDiag(CodeNotArtifact)
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusAccepted, map[string]any{"run": run, "trust": trust})
}

func (s *Service) listDynamic(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p, err := s.sandboxCaller(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	tid, err := uuid.Parse(r.URL.Query().Get("target_id"))
	if err != nil {
		s.fail(w, r, httpx.BadRequest("target_id must be a UUID"))
		return
	}
	a, err := s.artifact(ctx, p, authz.PermFindingsRead, tid)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if err := reconcileDynamic(ctx, s.DB, p.OrganizationID); err != nil {
		s.Log.Warn("dynamic-analysis status reconcile failed", "err", err)
	}
	rows, err := s.DB.Query(ctx, dynamicSelect+` WHERE r.organization_id = $1 AND r.target_id = $2 ORDER BY r.created_at DESC LIMIT 50`,
		p.OrganizationID, a.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (DynamicRun, error) { return scanDynamic(row) })
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if out == nil {
		out = []DynamicRun{}
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"runs": out})
}

// dynamicRun loads a run and checks findings.read on its repository.
func (s *Service) dynamicRun(ctx context.Context, p *authz.Principal, id uuid.UUID) (DynamicRun, error) {
	d, err := scanDynamic(s.DB.QueryRow(ctx, dynamicSelect+` WHERE r.organization_id = $1 AND r.id = $2`, p.OrganizationID, id))
	if err != nil {
		return d, err
	}
	return d, s.requireRepo(ctx, p, authz.PermFindingsRead, d.RepositoryID)
}

func (s *Service) getDynamic(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p, err := s.sandboxCaller(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	id, err := pathUUID(r, "id")
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if err := reconcileDynamic(ctx, s.DB, p.OrganizationID); err != nil {
		s.Log.Warn("dynamic-analysis status reconcile failed", "err", err)
	}
	d, err := s.dynamicRun(ctx, p, id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, d)
}

var categoryRe = regexp.MustCompile(`^(|network|file_write|persistence|privilege|anti_debug|sandbox_tamper|process|flagged)$`)

func (s *Service) dynamicEvents(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p, err := s.sandboxCaller(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	id, err := pathUUID(r, "id")
	if err != nil {
		s.fail(w, r, err)
		return
	}
	d, err := s.dynamicRun(ctx, p, id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	q := r.URL.Query()
	cat, tool := q.Get("category"), q.Get("tool")
	if !categoryRe.MatchString(cat) || (tool != "" && !slices.Contains(dynamicToolKeys(), tool)) {
		s.fail(w, r, httpx.BadRequest("category or tool is not valid"))
		return
	}
	limit, err := intParam(q.Get("limit"), 200, 1, 1000)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	offset, err := intParam(q.Get("offset"), 0, 0, MaxDynamicEvents)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	where := ` WHERE run_id = $1 AND ($2 = '' OR ($2 = 'flagged' AND category <> '') OR category = $2) AND ($3 = '' OR tool = $3)`
	var total int
	if err := s.DB.QueryRow(ctx, `SELECT count(*) FROM rea_dynamic_events`+where, d.ID, cat, tool).Scan(&total); err != nil {
		s.fail(w, r, err)
		return
	}
	rows, err := s.DB.Query(ctx, `SELECT seq, t_ms, tool, pid, name, path, path2, flags, family, addr, ret, errno, args, category
		FROM rea_dynamic_events`+where+` ORDER BY seq LIMIT $4 OFFSET $5`, d.ID, cat, tool, limit, offset)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (DynEvent, error) {
		var e DynEvent
		err := row.Scan(&e.Seq, &e.TMS, &e.Tool, &e.PID, &e.Name, &e.Path, &e.Path2, &e.Flags, &e.Family, &e.Addr, &e.Ret, &e.Errno, &e.Args, &e.Category)
		return e, err
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if out == nil {
		out = []DynEvent{}
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"events": out, "total": total})
}

// BehaviourOut is a behaviour (a proposal).
type BehaviourOut struct {
	ID               uuid.UUID       `json:"id"`
	RunID            uuid.UUID       `json:"run_id"`
	Category         string          `json:"category"`
	RuleID           string          `json:"rule_id"`
	Title            string          `json:"title"`
	Description      string          `json:"description"`
	Severity         string          `json:"severity"`
	CWE              []string        `json:"cwe"`
	EventSeqs        []int32         `json:"event_seqs"`
	Evidence         json.RawMessage `json:"evidence"`
	StaticAnalysisID *uuid.UUID      `json:"static_analysis_id"`
	Status           string          `json:"status"`
	FindingID        *uuid.UUID      `json:"finding_id"`
	Reason           string          `json:"decision_reason,omitempty"`
	CreatedAt        time.Time       `json:"created_at"`
	// Label marks behaviours as proposals (never findings by themselves).
	Label string `json:"label"`
}

const behaviourSelect = `SELECT b.id, b.run_id, b.category, b.rule_id, b.title, b.description, b.severity, b.cwe, b.event_seqs, b.evidence,
	b.static_analysis_id, b.status, b.finding_id, b.decision_reason, b.created_at, r.repository_id
	FROM rea_dynamic_behaviours b JOIN rea_dynamic_runs r ON r.id = b.run_id`

func scanBehaviour(row pgx.Row) (BehaviourOut, uuid.UUID, error) {
	var b BehaviourOut
	var repoID uuid.UUID
	err := row.Scan(&b.ID, &b.RunID, &b.Category, &b.RuleID, &b.Title, &b.Description, &b.Severity, &b.CWE, &b.EventSeqs, &b.Evidence,
		&b.StaticAnalysisID, &b.Status, &b.FindingID, &b.Reason, &b.CreatedAt, &repoID)
	b.Label = "proposal"
	return b, repoID, err
}

func (s *Service) dynamicBehaviours(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p, err := s.sandboxCaller(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	id, err := pathUUID(r, "id")
	if err != nil {
		s.fail(w, r, err)
		return
	}
	d, err := s.dynamicRun(ctx, p, id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	rows, err := s.DB.Query(ctx, behaviourSelect+` WHERE b.run_id = $1 ORDER BY CASE b.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1
		WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, b.rule_id`, d.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (BehaviourOut, error) { b, _, err := scanBehaviour(row); return b, err })
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if out == nil {
		out = []BehaviourOut{}
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"behaviours": out})
}

func (s *Service) behaviour(ctx context.Context, p *authz.Principal, id uuid.UUID) (BehaviourOut, uuid.UUID, error) {
	b, repoID, err := scanBehaviour(s.DB.QueryRow(ctx, behaviourSelect+` WHERE b.organization_id = $1 AND b.id = $2`, p.OrganizationID, id))
	if err != nil {
		return b, repoID, err
	}
	if err := s.requireRepo(ctx, p, authz.PermFindingsTriage, repoID); err != nil {
		return b, repoID, err
	}
	if b.Status != "proposed" {
		return b, repoID, httpx.Conflict("the behaviour was already " + b.Status)
	}
	return b, repoID, nil
}

// createDynamicFinding turns a behaviour into a finding by a person's
// decision (status needs_review), with its observed and verified evidence.
func (s *Service) createDynamicFinding(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p, err := s.sandboxCaller(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	id, err := pathUUID(r, "id")
	if err != nil {
		s.fail(w, r, err)
		return
	}
	b, repoID, err := s.behaviour(ctx, p, id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var jobID *uuid.UUID
	var targetID uuid.UUID
	var artifact, sha string
	if err := s.DB.QueryRow(ctx, `SELECT scan_job_id, target_id, artifact_name, artifact_sha256 FROM rea_dynamic_runs WHERE id = $1`, b.RunID).
		Scan(&jobID, &targetID, &artifact, &sha); err != nil {
		s.fail(w, r, err)
		return
	}
	if jobID == nil {
		s.fail(w, r, httpx.Conflict("the run's execution no longer exists"))
		return
	}
	var findingID uuid.UUID
	err = db.InTx(ctx, s.DB, func(tx pgx.Tx) error {
		desc := b.Description + "\n\nEvidence (observed at run time in the analysis VM; verified where the static analysis explains it):\n" + evidenceText(b.Evidence)
		f := scanners.Finding{ScannerKey: scanners.GovernedCodeREVM, Category: "binary", RuleID: b.RuleID, Title: b.Title, Severity: b.Severity,
			Description: text(desc, 8000), FilePath: firstNonEmpty(artifact, sha), Confidence: "medium", CWE: b.CWE}
		var err error
		findingID, err = scans.InsertReviewFinding(ctx, tx, p.OrganizationID, repoID, *jobID, targetID, f, "revm:"+sha+":"+b.RuleID)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE rea_dynamic_behaviours SET status = 'created', finding_id = $2, decided_by = $3, decided_at = now()
			WHERE id = $1 AND status = 'proposed'`, b.ID, findingID, p.UserID); err != nil {
			return err
		}
		return audit.Write(ctx, tx, audit.Entry{OrganizationID: p.OrganizationID, ActorID: &p.UserID, ActorEmail: p.Email,
			Action: "rea.dynamic.behaviour.create_finding", TargetType: "finding", TargetID: findingID.String(), RequestID: httpx.RequestID(r),
			Metadata: map[string]any{"behaviour_id": b.ID, "run_id": b.RunID, "rule_id": b.RuleID, "severity": b.Severity}})
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusCreated, map[string]any{"finding_id": findingID, "status": "needs_review"})
}

func (s *Service) dismissBehaviour(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p, err := s.sandboxCaller(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	id, err := pathUUID(r, "id")
	if err != nil {
		s.fail(w, r, err)
		return
	}
	b, _, err := s.behaviour(ctx, p, id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var in dismissRequest
	if err := httpx.DecodeJSON(w, r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	in.Reason = strings.TrimSpace(in.Reason)
	if in.Reason == "" || len(in.Reason) > 1000 {
		s.fail(w, r, httpx.E(http.StatusUnprocessableEntity, "invalid_request", "give a reason of at most 1000 characters"))
		return
	}
	err = db.InTx(ctx, s.DB, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE rea_dynamic_behaviours SET status = 'dismissed', decided_by = $2, decided_at = now(), decision_reason = $3
			WHERE id = $1 AND status = 'proposed'`, b.ID, p.UserID, in.Reason); err != nil {
			return err
		}
		return audit.Write(ctx, tx, audit.Entry{OrganizationID: p.OrganizationID, ActorID: &p.UserID, ActorEmail: p.Email,
			Action: "rea.dynamic.behaviour.dismiss", TargetType: "rea_dynamic_behaviour", TargetID: b.ID.String(), RequestID: httpx.RequestID(r),
			Metadata: map[string]any{"run_id": b.RunID, "rule_id": b.RuleID, "reason": in.Reason}})
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	b.Status, b.Reason = "dismissed", in.Reason
	httpx.WriteJSON(w, http.StatusOK, b)
}

// --- ingest -----------------------------------------------------------------------------

var pthCodeRe = regexp.MustCompile(`GC-REA-1(00[34]|01[3-7])`)

// onDynamicResult stores the document of a dynamic analysis (called from
// OnREAResult for pathos-revm). Errors are recorded on the run.
func (s *Service) onDynamicResult(ctx context.Context, orgID, jobID uuid.UUID, res scans.REAResult) {
	ctx = tenant.WithOrg(ctx, orgID)
	log := s.Log.With("scan_job_id", jobID)
	var id uuid.UUID
	var sha string
	var staticID *uuid.UUID
	err := s.DB.QueryRow(ctx, `SELECT id, artifact_sha256, static_analysis_id FROM rea_dynamic_runs WHERE scan_job_id = $1 AND organization_id = $2`,
		jobID, orgID).Scan(&id, &sha, &staticID)
	if errors.Is(err, pgx.ErrNoRows) {
		log.Warn("dynamic-analysis result without a run ignored")
		return
	}
	if err != nil {
		log.Error("dynamic-analysis run lookup failed", "err", err, "error_code", CodeStoreFailed)
		return
	}
	if res.Status != "succeeded" {
		code := CodeVMFailed
		if m := pthCodeRe.FindString(res.Error); m != "" {
			code = m
		} else if res.Status == "timed_out" {
			code = CodeTimedOut
		}
		msg := "the dynamic analysis " + strings.ReplaceAll(res.Status, "_", " ")
		if res.Error != "" {
			msg += ": " + res.Error
		}
		s.failDynamic(ctx, id, code, msg)
		log.Warn("dynamic analysis did not succeed", "status", res.Status, "error_code", code)
		return
	}
	d, err := ParseDynamicDoc(res.Raw, sha)
	if err != nil {
		var ve *ValidationError
		if errors.As(err, &ve) {
			s.failDynamic(ctx, id, CodeInvalidDoc, ve.Error())
			log.Warn("dynamic-analysis document refused", "err", err, "error_code", CodeInvalidDoc)
			return
		}
		s.failDynamic(ctx, id, CodeStoreFailed, "the dynamic analysis could not be read")
		return
	}
	if d.Guest == nil {
		s.failDynamic(ctx, id, CodeVMFailed, "the VM produced no result ("+d.VM.Exit+"): "+d.GuestError)
		return
	}
	if err := s.storeDynamic(ctx, orgID, id, staticID, d); err != nil {
		s.failDynamic(ctx, id, CodeStoreFailed, "the dynamic analysis could not be stored")
		log.Error("dynamic-analysis store failed", "err", err, "error_code", CodeStoreFailed)
		return
	}
	log.Info("dynamic analysis stored", "run_id", id, "events", len(d.Guest.Events))
}

func (s *Service) failDynamic(ctx context.Context, id uuid.UUID, code, msg string) {
	if _, err := s.DB.Exec(ctx, `UPDATE rea_dynamic_runs SET status = 'failed', error_code = $2, error = left($3, 2000),
		started_at = COALESCE(started_at, now()), finished_at = now() WHERE id = $1 AND status IN ('queued', 'running')`,
		id, code, logging.RedactString(msg)); err != nil {
		s.Log.Error("dynamic-analysis status update failed", "run_id", id, "err", err)
	}
}

// loadStaticFacts reads the imports and strings of a static analysis that
// match the candidates.
func loadStaticFacts(ctx context.Context, q db.Querier, analysisID uuid.UUID, imports, strs []string) (*StaticFacts, error) {
	var snap *uuid.UUID
	if err := q.QueryRow(ctx, `SELECT snapshot_id FROM rea_analyses WHERE id = $1 AND status IN ('ready', 'partial')`, analysisID).Scan(&snap); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	if snap == nil {
		return nil, nil
	}
	st := &StaticFacts{AnalysisID: analysisID, Imports: map[string]int64{}, Strings: map[string]int64{}}
	rows, err := q.Query(ctx, `SELECT type, label, COALESCE((attrs->>'offset')::bigint, 0) FROM codegraph_nodes
		WHERE snapshot_id = $1 AND ((type = 'import' AND label = ANY($2)) OR (type = 'string_ref' AND label = ANY($3)
		AND NOT COALESCE((attrs->>'redacted')::boolean, false)))`, *snap, imports, strs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var typ, label string
		var off int64
		if err := rows.Scan(&typ, &label, &off); err != nil {
			return nil, err
		}
		if typ == "import" {
			st.Imports[label] = off
		} else {
			st.Strings[label] = off
		}
	}
	return st, rows.Err()
}

// storeDynamic writes the run's summary, timeline and behaviours in one
// transaction.
func (s *Service) storeDynamic(ctx context.Context, orgID, id uuid.UUID, staticID *uuid.UUID, d *DynDoc) error {
	g := d.Guest
	// First pass: categories, to know which strings to look up.
	Classify(g.Events, nil)
	var facts *StaticFacts
	if staticID != nil {
		imports, strs := staticCandidates(g.Events)
		f, err := loadStaticFacts(ctx, s.DB, *staticID, imports, strs)
		if err != nil {
			return err
		}
		facts = f
	}
	behaviours := Classify(g.Events, facts)
	status := "ready"
	for _, r := range g.Runs {
		if r.Status == "failed" || r.Status == "timed_out" {
			status = "partial"
		}
	}
	if g.Truncated || g.Partial || g.Error != "" || d.VM.Exit != "poweroff" {
		status = "partial"
	}
	flagged := 0
	for _, e := range g.Events {
		if e.Category != "" {
			flagged++
		}
	}
	stats := map[string]any{"events": len(g.Events), "flagged_events": flagged, "behaviours": len(behaviours), "truncated": g.Truncated,
		"guest_error": g.Error, "guest_image_version": g.ImageVersion, "guest_kernel": g.Kernel}
	vm, _ := json.Marshal(d.VM)
	sample, _ := json.Marshal(g.Sample)
	runs, _ := json.Marshal(g.Runs)
	statsRaw, _ := json.Marshal(stats)
	return db.InTx(ctx, s.DB, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM rea_dynamic_events WHERE run_id = $1`, id); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM rea_dynamic_behaviours WHERE run_id = $1 AND status = 'proposed'`, id); err != nil {
			return err
		}
		// Batched multi-row inserts (COPY is not allowed under row-level
		// security).
		for start := 0; start < len(g.Events); start += 2000 {
			chunk := g.Events[start:min(start+2000, len(g.Events))]
			seqs, tms, pids := make([]int32, len(chunk)), make([]int64, len(chunk)), make([]int32, len(chunk))
			txt := make([][]string, 11)
			for i, e := range chunk {
				seqs[i], tms[i], pids[i] = int32(e.Seq), e.TMS, int32(e.PID) // #nosec G115 -- seq ≤ MaxDynamicEvents; pid is a guest pid (≤ 2^22)
				for j, v := range []string{e.Tool, e.Name, e.Path, e.Path2, e.Flags, e.Family, e.Addr, e.Ret, e.Errno, e.Args, e.Category} {
					txt[j] = append(txt[j], v)
				}
			}
			if _, err := tx.Exec(ctx, `INSERT INTO rea_dynamic_events (organization_id, run_id, seq, t_ms, tool, pid, name, path, path2, flags,
				family, addr, ret, errno, args, category)
				SELECT $1, $2, u.* FROM unnest($3::int[], $4::bigint[], $5::text[], $6::int[], $7::text[], $8::text[], $9::text[], $10::text[],
				$11::text[], $12::text[], $13::text[], $14::text[], $15::text[], $16::text[]) AS u`,
				orgID, id, seqs, tms, txt[0], pids, txt[1], txt[2], txt[3], txt[4], txt[5], txt[6], txt[7], txt[8], txt[9], txt[10]); err != nil {
				return err
			}
		}
		for _, b := range behaviours {
			ev, _ := json.Marshal(b.Evidence)
			var sid *uuid.UUID
			if b.Static && facts != nil {
				sid = &facts.AnalysisID
			}
			cwe := b.CWE
			if cwe == nil {
				cwe = []string{}
			}
			if _, err := tx.Exec(ctx, `INSERT INTO rea_dynamic_behaviours (id, organization_id, run_id, category, rule_id, title, description,
				severity, cwe, event_seqs, evidence, static_analysis_id) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
				ON CONFLICT (run_id, rule_id) DO NOTHING`,
				uuid.Must(uuid.NewV7()), orgID, id, b.Category, b.RuleID, text(b.Title, 300), b.Description, b.Severity, cwe, b.Seqs, ev, sid); err != nil {
				return err
			}
		}
		_, err := tx.Exec(ctx, `UPDATE rea_dynamic_runs SET status = $2, vm = $3, sample = $4, runs = $5, stats = $6, output = $7,
			error_code = '', error = '', started_at = COALESCE(started_at, now()), finished_at = now() WHERE id = $1`,
			id, status, vm, sample, runs, statsRaw, text(g.Output, 10000))
		return err
	})
}

// reconcileDynamic settles runs whose execution ended without a stored
// result and marks running ones.
func reconcileDynamic(ctx context.Context, q db.Querier, orgID uuid.UUID) error {
	if _, err := q.Exec(ctx, `UPDATE rea_dynamic_runs r SET status = 'running', started_at = COALESCE(r.started_at, j.started_at)
		FROM scan_jobs j WHERE j.id = r.scan_job_id AND r.organization_id = $1 AND r.status = 'queued' AND j.status = 'running'`, orgID); err != nil {
		return err
	}
	_, err := q.Exec(ctx, `UPDATE rea_dynamic_runs r SET status = 'failed',
		error_code = COALESCE(substring(j.error from 'GC-REA-1(?:00[34]|01[3-7])'), $2), finished_at = COALESCE(j.finished_at, now()),
		error = left(CASE WHEN j.error <> '' THEN j.error WHEN j.status = 'cancelled' THEN 'the dynamic analysis was cancelled'
		                  ELSE 'the dynamic analysis ended without a result' END, 2000)
		FROM scan_jobs j WHERE j.id = r.scan_job_id AND r.organization_id = $1 AND r.status IN ('queued', 'running')
		  AND j.status IN ('succeeded', 'partial', 'failed', 'cancelled') AND j.finished_at < now() - interval '30 seconds'`, orgID, CodeVMFailed)
	return err
}
