package scans

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"maps"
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
	"governedcode/internal/insights"
	"governedcode/internal/platform/db"
	"governedcode/internal/platform/httpx"
	"governedcode/internal/platform/logging"
	"governedcode/internal/platform/objstore"
	"governedcode/internal/platform/tenant"
	"governedcode/internal/reach"
	"governedcode/internal/scanners"
	"governedcode/internal/scm"
)

// Worker is a registered scan worker.
type Worker struct {
	ID         uuid.UUID         `json:"id"`
	Name       string            `json:"name"`
	Family     string            `json:"family"`
	Version    string            `json:"version"`
	Scanners   map[string]string `json:"scanners"`
	LastSeenAt *time.Time        `json:"last_seen_at"`
	RevokedAt  *time.Time        `json:"revoked_at"`
	CreatedAt  time.Time         `json:"created_at"`
	Online     bool              `json:"online"`
	ActiveJobs int               `json:"active_jobs"`

	orgID uuid.UUID
}

type workerCtxKey struct{}

func workerFrom(ctx context.Context) *Worker {
	w, _ := ctx.Value(workerCtxKey{}).(*Worker)
	return w
}

func hashToken(t string) string {
	h := sha256.Sum256([]byte(t))
	return hex.EncodeToString(h[:])
}

// InternalHandler serves /internal/worker/v1/* on the worker-only listener.
// It is never exposed through the edge proxy.
func (s *Service) InternalHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /internal/worker/v1/register", s.register)
	authed := http.NewServeMux()
	authed.HandleFunc("POST /internal/worker/v1/lease", s.lease)
	authed.HandleFunc("POST /internal/worker/v1/jobs/{id}/heartbeat", s.heartbeat)
	authed.HandleFunc("POST /internal/worker/v1/jobs/{id}/results", s.uploadResult)
	authed.HandleFunc("POST /internal/worker/v1/jobs/{id}/complete", s.complete)
	authed.HandleFunc("POST /internal/worker/v1/jobs/{id}/release", s.release)
	authed.HandleFunc("GET /internal/worker/v1/jobs/{id}/source", s.jobSource)
	authed.HandleFunc("GET /internal/worker/v1/jobs/{id}/target-file", s.jobTargetFile)
	authed.HandleFunc("POST /internal/worker/v1/jobs/{id}/imports", s.jobImports)
	authed.HandleFunc("POST /internal/worker/v1/jobs/{id}/changes", s.jobChanges)
	authed.HandleFunc("POST /internal/worker/v1/jobs/{id}/events", s.workerEvents)
	authed.HandleFunc("POST /internal/worker/v1/fix-lease", s.fixLease)
	authed.HandleFunc("POST /internal/worker/v1/fix-jobs/{id}/result", s.fixResult)
	s.registerAIFixWorker(authed)
	s.registerWorkerProvenance(authed)
	s.registerWorkerSecretValidation(authed)
	s.mountWorkerRoutes(authed)
	mux.Handle("/internal/worker/v1/", s.workerAuth(authed))
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok")) })
	return mux
}

func bearer(r *http.Request) string {
	t, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	return strings.TrimSpace(t)
}

func (s *Service) workerAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok := bearer(r)
		if len(tok) < 32 {
			httpx.WriteError(w, r, s.Log, httpx.ErrUnauthenticated)
			return
		}
		var wk Worker
		var sc []byte
		var orgStatus string
		// The worker's organization is not known before the token is: look
		// the hash up in system scope, then scope the whole request to the
		// worker's organization (row-level security). A worker never sees
		// another organization's jobs, sources or results.
		err := s.DB.QueryRow(tenant.WithSystem(r.Context()), `UPDATE workers w SET last_seen_at = now() WHERE token_sha256 = $1 AND revoked_at IS NULL
			RETURNING id, organization_id, name, family, version, scanners,
			          (SELECT o.status FROM organizations o WHERE o.id = w.organization_id)`, hashToken(tok)).
			Scan(&wk.ID, &wk.orgID, &wk.Name, &wk.Family, &wk.Version, &sc, &orgStatus)
		if err != nil {
			httpx.WriteError(w, r, s.Log, httpx.ErrUnauthenticated)
			return
		}
		if orgStatus != "active" {
			httpx.WriteError(w, r, s.Log, httpx.E(http.StatusForbidden, "organization_suspended", "the worker's organization is suspended"))
			return
		}
		_ = json.Unmarshal(sc, &wk.Scanners)
		ctx := tenant.WithOrg(context.WithValue(r.Context(), workerCtxKey{}, &wk), wk.orgID)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

var workerNameRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,100}$`)

type registerRequest struct {
	Name     string            `json:"name"`
	Family   string            `json:"family"`
	Version  string            `json:"version"`
	Scanners map[string]string `json:"scanners"`
	// Organization is the slug of the organization the worker serves
	// (GOVERNED_CODE_WORKER_ORGANIZATION); empty: the default organization
	// (GOVERNED_CODE_ORG_SLUG). A worker serves exactly one organization.
	Organization string `json:"organization"`
	// Plugins describes the declarative adapters among Scanners (v1
	// workers).
	Plugins map[string]pluginMeta `json:"plugins"`
	// Tools describes the manifest tools among Scanners: first-party
	// manifests of family images (catalog keys) and operator plugins.
	Tools map[string]ToolManifest `json:"tools"`
}

// ToolManifest is what a worker advertises about a manifest tool (never
// its command or arguments).
type ToolManifest struct {
	Name          string   `json:"name"`
	Category      string   `json:"category"`
	ScanTypes     []string `json:"scan_types"`
	LicenseSPDX   string   `json:"license_spdx"`
	Homepage      string   `json:"homepage"`
	Family        string   `json:"family"`
	Targets       []string `json:"targets"`
	Network       string   `json:"network"`
	Intrusive     bool     `json:"intrusive"`
	RequiresBuild bool     `json:"requires_build"`
	Parser        string   `json:"parser"`
	FirstParty    bool     `json:"first_party"`
}

var (
	manifestTargets = []string{"repository", "image", "url", "api", "mobile-app", "binary", "model", "llm-endpoint"}
	spdxRe          = regexp.MustCompile(`^[A-Za-z0-9.+:() -]{1,100}$`)
	familyRe        = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,39}$`)
)

// validManifest checks an advertised manifest of scanner key and
// normalizes it.
func validManifest(key string, m *ToolManifest) bool {
	if scanners.IsPluginKey(key) {
		sc, _ := scanners.ResolvePlugin(key)
		if m.FirstParty || m.Category != sc.Category {
			return false
		}
	} else {
		sc, ok := scanners.Lookup(key)
		if !ok || !scanners.ManifestRouted(key) || !m.FirstParty {
			return false
		}
		m.Category = sc.Category
	}
	if len(m.Name) > 100 || len(m.Homepage) > 300 || (m.Homepage != "" && !strings.HasPrefix(m.Homepage, "https://")) ||
		(m.LicenseSPDX != "" && !spdxRe.MatchString(m.LicenseSPDX)) || (m.Family != "" && !familyRe.MatchString(m.Family)) ||
		len(m.Parser) > 60 || len(m.ScanTypes) > 10 || len(m.Targets) > len(manifestTargets) {
		return false
	}
	for _, t := range m.ScanTypes {
		if _, ok := scanners.LookupScanType(t); !ok {
			return false
		}
	}
	for _, t := range m.Targets {
		if !slices.Contains(manifestTargets, t) {
			return false
		}
	}
	if len(m.Targets) == 0 {
		m.Targets = []string{"repository"}
	}
	switch m.Network {
	case "", "none":
		m.Network = "none"
	case "target", "registry":
	default:
		return false
	}
	if m.Intrusive {
		m.Network = "target"
	}
	if m.ScanTypes == nil {
		m.ScanTypes = []string{}
	}
	return true
}

type pluginMeta struct {
	Name     string `json:"name"`
	Homepage string `json:"homepage"`
}

// register exchanges a registration token for a per-worker credential. A
// worker name that an administrator revoked cannot re-register until the
// record is deleted.
//
// Two kinds of registration token are accepted:
//   - an organization registration token (worker_registration_tokens): the
//     worker serves that token's organization and no other;
//   - the installation bootstrap token (GOVERNED_CODE_WORKER_BOOTSTRAP_TOKEN): the
//     worker serves the default organization (GOVERNED_CODE_ORG_SLUG) only.
//
// The per-worker credential is bound to that organization: every request
// it authenticates runs in the organization's scope (workerAuth).
func (s *Service) register(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var req registerRequest
	tok := bearer(r)
	if len(tok) < 32 {
		httpx.WriteError(w, r, s.Log, httpx.ErrUnauthenticated.WithDiag("GC-WORK-1003"))
		return
	}
	grant, err := s.registrationGrant(ctx, tok)
	if err != nil {
		httpx.WriteError(w, r, s.Log, err)
		return
	}
	if err := httpx.DecodeJSON(w, r, &req); err != nil {
		httpx.WriteError(w, r, s.Log, err)
		return
	}
	if !workerNameRe.MatchString(req.Name) || req.Family == "" || len(req.Family) > 40 || len(req.Version) > 100 || len(req.Scanners) > 700 || len(req.Organization) > 63 {
		httpx.WriteError(w, r, s.Log, httpx.BadRequest("invalid worker registration").WithDiag("GC-WORK-1003"))
		return
	}
	orgID := grant.orgID
	if req.Organization != "" {
		// The organization a worker names must be the one its token
		// belongs to: a token never registers a worker elsewhere.
		var named uuid.UUID
		var status string
		err := s.DB.QueryRow(tenant.WithSystem(ctx), `SELECT id, status FROM organizations WHERE slug = $1`, req.Organization).Scan(&named, &status)
		if err != nil || status != "active" {
			httpx.WriteError(w, r, s.Log, httpx.BadRequest("unknown or suspended organization").WithDiag("GC-WORK-1003"))
			return
		}
		if named != orgID {
			httpx.WriteError(w, r, s.Log, errRegistrationOtherOrg)
			return
		}
	}
	ctx = tenant.WithOrg(ctx, orgID)
	plugins := map[string]pluginMeta{}
	tools := map[string]ToolManifest{}
	for k, v := range req.Scanners {
		if len(v) > 100 {
			delete(req.Scanners, k)
			continue
		}
		if m, ok := req.Tools[k]; ok && validManifest(k, &m) {
			tools[k] = m
			if scanners.IsPluginKey(k) {
				plugins[k] = pluginMeta{Name: m.Name, Homepage: m.Homepage}
			}
			continue
		}
		if _, ok := scanners.Lookup(k); ok {
			continue
		}
		if meta, ok := req.Plugins[k]; ok && scanners.IsPluginKey(k) && len(meta.Name) <= 100 && len(meta.Homepage) <= 300 {
			plugins[k] = meta
			continue
		}
		delete(req.Scanners, k)
	}
	toolsJSON, _ := json.Marshal(tools)
	raw := make([]byte, 32)
	_, _ = rand.Read(raw)
	token := base64.RawURLEncoding.EncodeToString(raw)
	sc, _ := json.Marshal(req.Scanners)
	var id uuid.UUID
	err = db.InTx(ctx, s.DB, func(tx pgx.Tx) error {
		var revoked *time.Time
		err := tx.QueryRow(ctx, `SELECT id, revoked_at FROM workers WHERE organization_id = $1 AND name = $2 FOR UPDATE`, orgID, req.Name).Scan(&id, &revoked)
		switch {
		case err == nil && revoked != nil:
			return httpx.E(http.StatusForbidden, "worker_revoked", "this worker was revoked by an administrator")
		case err == nil:
			_, err = tx.Exec(ctx, `UPDATE workers SET token_sha256 = $2, family = $3, version = $4, scanners = $5, tools = $6, last_seen_at = now(),
				registration_token_id = $7 WHERE id = $1`,
				id, hashToken(token), req.Family, req.Version, sc, toolsJSON, grant.tokenID)
			if err != nil {
				return err
			}
		case errors.Is(err, pgx.ErrNoRows):
			id = uuid.Must(uuid.NewV7())
			if _, err := tx.Exec(ctx, `INSERT INTO workers (id, organization_id, name, family, version, token_sha256, scanners, tools, last_seen_at, registration_token_id)
				VALUES ($1, $2, $3, $4, $5, $6, $7, $8, now(), $9)`, id, orgID, req.Name, req.Family, req.Version, hashToken(token), sc, toolsJSON, grant.tokenID); err != nil {
				return err
			}
		default:
			return err
		}
		// Declarative adapters become selectable in scan profiles.
		for k, meta := range plugins {
			sc, _ := scanners.ResolvePlugin(k)
			name := meta.Name
			if name == "" {
				name = sc.Name
			}
			m, v2 := tools[k]
			if !v2 {
				m = ToolManifest{Targets: []string{"repository"}, Network: "none", ScanTypes: []string{}, Parser: "sarif"}
			}
			format := "sarif"
			if m.Parser != "" && m.Parser != "sarif" {
				format = m.Parser
			}
			if _, err := tx.Exec(ctx, `SELECT governedcode_register_tool_manifest($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`, k, name, sc.Category,
				meta.Homepage, firstNonEmpty(m.LicenseSPDX, "NOASSERTION"), m.ScanTypes, m.Targets, m.Network, m.Intrusive, format); err != nil {
				return err
			}
		}
		// Jobs leased by a previous incarnation of this worker are requeued.
		if _, err := tx.Exec(ctx, `UPDATE scan_jobs SET status = 'queued', leased_by = NULL, lease_expires_at = NULL
			WHERE leased_by = $1 AND status = 'running'`, id); err != nil {
			return err
		}
		return audit.Write(ctx, tx, audit.Entry{OrganizationID: orgID, Action: "worker.register", TargetType: "worker", TargetID: id.String(),
			Metadata: map[string]any{"name": req.Name, "family": req.Family, "version": req.Version, "tools": slices.Sorted(maps.Keys(tools)),
				"registration": grant.kind()}})
	})
	if err != nil {
		httpx.WriteError(w, r, s.Log, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"worker_id": id, "token": token})
}

// leaseDuration is extended by heartbeats.
const leaseDuration = 5 * time.Minute

// LeasedJob is what a worker receives.
type LeasedJob struct {
	JobID          uuid.UUID        `json:"job_id"`
	RepositoryID   uuid.UUID        `json:"repository_id"`
	FullName       string           `json:"full_name"`
	CloneURL       string           `json:"clone_url"`
	Ref            string           `json:"ref"`
	CommitSHA      string           `json:"commit_sha"`
	TimeoutSeconds int              `json:"timeout_seconds"`
	Exclusions     []string         `json:"exclusions"`
	Scanners       []ProfileScanner `json:"scanners"`
	Credential     *scm.Credential  `json:"credential,omitempty"`
	// Public repositories may be cloned anonymously if the credential fails.
	Public bool `json:"public"`
	// Source is set for uploaded repositories: the worker downloads the
	// snapshot from GET /internal/worker/v1/jobs/{id}/source.
	Source      *JobSource `json:"source,omitempty"`
	FullHistory bool       `json:"full_history"`
	// Target replaces the repository source for scan-target jobs.
	Target *LeasedTarget `json:"target,omitempty"`
	// PreviousCommitSHA and CollectAuthors drive material change detection
	// and developer attribution (package insights).
	PreviousCommitSHA string `json:"previous_commit_sha,omitempty"`
	CollectAuthors    bool   `json:"collect_authors,omitempty"`
	// SecretValidation is set when an administrator enabled live secret
	// validation providers (repository branch scans only).
	SecretValidation *SecretValidationLease `json:"secret_validation,omitempty"`
	// Kind is "codegraph" for CodeGraph discovery executions: the worker
	// runs only the graph tool and skips change detection and the source
	// inventories (they belong to scans). "rea" for reverse-engineering
	// executions: only pathos-rea runs, on the raw artifact. "rea_dynamic"
	// for dynamic analyses: only pathos-revm runs (in a throwaway VM).
	Kind string `json:"kind,omitempty"`
}

// JobSource describes a snapshot to download instead of cloning.
type JobSource struct {
	Type   string `json:"type"` // snapshot
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

// WorkerOnlineWindow is how recently a worker must have polled to count as
// online. Workers poll every few seconds while idle.
const WorkerOnlineWindow = 2 * time.Minute

// routingCondition (part of the lease query: $1 organization, $2 leasing
// worker, $4 routed catalog keys, $5 online window) routes jobs that use
// manifest tools. A job's routed tools are its scanners that a tool
// manifest runs (operator plugins and the catalog tools of family images,
// scanners.ManifestRouted); the built-in tools of the core image are not
// routed. A worker leases a job when it advertises every routed tool of
// the job, or when no online worker advertises all of them (the job then
// runs on any worker, and the tools that worker lacks are recorded as
// skipped).
const routingCondition = `(
	NOT EXISTS (SELECT 1 FROM jsonb_array_elements(CASE WHEN jsonb_typeof(q.config_snapshot->'scanners') = 'array' THEN q.config_snapshot->'scanners' ELSE '[]' END) e(s)
	            WHERE (e.s->>'key' LIKE 'plugin-%' OR e.s->>'key' = ANY($4::text[]))
	              AND NOT ((SELECT lw.scanners FROM workers lw WHERE lw.id = $2) ? (e.s->>'key')))
	OR NOT EXISTS (SELECT 1 FROM workers ow
	               WHERE ow.organization_id = $1 AND ow.revoked_at IS NULL AND ow.last_seen_at > now() - $5::interval
	                 AND NOT EXISTS (SELECT 1 FROM jsonb_array_elements(CASE WHEN jsonb_typeof(q.config_snapshot->'scanners') = 'array' THEN q.config_snapshot->'scanners' ELSE '[]' END) e(s)
	                                 WHERE (e.s->>'key' LIKE 'plugin-%' OR e.s->>'key' = ANY($4::text[]))
	                                   AND NOT (ow.scanners ? (e.s->>'key')))))`

// reaLaneCondition (part of the lease query: $2 leasing worker) keeps
// reverse-engineering executions (trigger "rea") in their own lane: only a
// worker that advertises pathos-rea (worker-rea, whose analyser runs in its
// sandbox runner) leases them, and such a worker leases nothing else. There
// is no fallback to other workers: an artifact is never parsed outside the
// sandbox. They also neither wait for nor block the repository's scans.
//
// Dynamic analyses (trigger rea_dynamic, Governed Code 3.1 M11) have a lane of
// their own the same way: only a worker that advertises pathos-revm
// (worker-rea-vm, whose sandbox runner boots the throwaway KVM VM) leases
// them, and it leases nothing else. An artifact is never executed by any
// other worker.
const reaLaneCondition = `((q.trigger = 'rea') = COALESCE((SELECT lw.scanners FROM workers lw WHERE lw.id = $2) ? 'pathos-rea', false))
	AND ((q.trigger = 'rea_dynamic') = COALESCE((SELECT lw.scanners FROM workers lw WHERE lw.id = $2) ? 'pathos-revm', false))`

// laneOf is the lane of a running-execution index (migration 00075): the
// static and the dynamic reverse-engineering lanes, and everything else.
func laneOf(alias string) string {
	return `(CASE WHEN ` + alias + `.trigger IN ('rea', 'rea_dynamic') THEN ` + alias + `.trigger ELSE '' END)`
}

// RequeueExpired returns expired leases to the queue (or fails them). The
// lease handler and the scheduler both call it, so jobs held by a dead worker
// recover even when no other worker is polling.
func RequeueExpired(ctx context.Context, q db.Querier) error { return requeueExpired(ctx, q) }

// requeueExpired: a job cannot return to the queue while an execution of the same scan
// (repository, profile version, target and pull request: the key of
// scan_jobs_queued_uq) is already queued; such a job is failed instead,
// since the queued one replaces it. Before, it was skipped and stayed
// "running" for good, and because one execution per repository runs at a
// time, every later scan of the repository waited forever (seen when
// workers were recreated while scans ran and the same scans had been
// queued again).
func requeueExpired(ctx context.Context, q db.Querier) error {
	_, err := q.Exec(ctx, `
		UPDATE scan_jobs j SET
		  status = CASE WHEN j.attempts >= j.max_attempts OR dup.id IS NOT NULL THEN 'failed' ELSE 'queued' END,
		  error = CASE WHEN j.attempts >= j.max_attempts THEN 'worker lease expired ' || j.attempts || ' times'
		               WHEN dup.id IS NOT NULL THEN 'worker lease expired; the same scan is queued again'
		               ELSE j.error END,
		  finished_at = CASE WHEN j.attempts >= j.max_attempts OR dup.id IS NOT NULL THEN now() ELSE NULL END,
		  stage = CASE WHEN j.attempts >= j.max_attempts OR dup.id IS NOT NULL THEN 'finished' ELSE 'queued' END,
		  leased_by = NULL, lease_expires_at = NULL
		FROM scan_jobs j0 LEFT JOIN LATERAL (
		  SELECT q.id FROM scan_jobs q
		  WHERE q.repository_id = j0.repository_id AND q.profile_version_id = j0.profile_version_id
		    AND q.target_id IS NOT DISTINCT FROM j0.target_id AND q.pull_request IS NOT DISTINCT FROM j0.pull_request
		    AND q.status = 'queued' LIMIT 1) dup ON true
		WHERE j.id = j0.id AND j.status = 'running' AND j.lease_expires_at < now()`)
	return err
}

func (s *Service) lease(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	wk := workerFrom(ctx)
	if err := requeueExpired(ctx, s.DB); err != nil {
		httpx.WriteError(w, r, s.Log, err)
		return
	}
	var job LeasedJob
	var profileVersion uuid.UUID
	var trigger string
	var connID, snapshotID *uuid.UUID
	err := db.InTx(ctx, s.DB, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			UPDATE scan_jobs j SET status = 'running', leased_by = $2, lease_expires_at = now() + $3::interval,
			       attempts = attempts + 1, started_at = now(), error = ''
			WHERE j.id = (
			  SELECT q.id FROM scan_jobs q
			  WHERE q.organization_id = $1 AND q.status = 'queued'
			    AND NOT EXISTS (SELECT 1 FROM scan_jobs x WHERE x.status = 'running'
			                    AND `+laneOf("x")+` = `+laneOf("q")+` AND `+runningConflict+`)
			    AND `+reaLaneCondition+`
			    AND `+routingCondition+`
			  ORDER BY q.priority DESC, q.queued_at FOR UPDATE SKIP LOCKED LIMIT 1)
			RETURNING j.id, j.repository_id, j.ref, j.commit_sha, j.profile_version_id, j.trigger`,
			wk.orgID, wk.ID, leaseDuration.String(), scanners.RoutedCatalogKeys(), WorkerOnlineWindow.String()).
			Scan(&job.JobID, &job.RepositoryID, &job.Ref, &job.CommitSHA, &profileVersion, &trigger)
		if err != nil {
			return err
		}
		// A retried job starts from a clean slate.
		if _, err := tx.Exec(ctx, `DELETE FROM scan_results WHERE scan_job_id = $1`, job.JobID); err != nil {
			return err
		}
		var visibility string
		var targetID *uuid.UUID
		if err := tx.QueryRow(ctx, `SELECT r.full_name, r.clone_url, r.scm_connection_id, r.visibility, r.full_history, j.snapshot_id, j.target_id
			FROM repositories r JOIN scan_jobs j ON j.id = $2 WHERE r.id = $1`, job.RepositoryID, job.JobID).
			Scan(&job.FullName, &job.CloneURL, &connID, &visibility, &job.FullHistory, &snapshotID, &targetID); err != nil {
			return err
		}
		job.Public = visibility == "public"
		if trigger == "codegraph" || trigger == REATrigger || trigger == READynamicTrigger {
			job.Kind = trigger
		}
		if snapshotID != nil {
			var src JobSource
			if err := tx.QueryRow(ctx, `SELECT snapshot_sha256, snapshot_size FROM source_snapshots WHERE id = $1`, *snapshotID).
				Scan(&src.SHA256, &src.Size); err != nil {
				return err
			}
			src.Type = "snapshot"
			job.Source, job.CloneURL, job.FullHistory = &src, "", false
		}
		v, err := scanVersion(tx.QueryRow(ctx, versionSelect+` WHERE v.id = $1`, profileVersion))
		if err != nil {
			return err
		}
		job.TimeoutSeconds, job.Exclusions, job.Scanners = v.TimeoutSeconds, v.Exclusions, v.Scanners
		if targetID != nil {
			connID, snapshotID = nil, nil
			if job.Kind == REATrigger || job.Kind == READynamicTrigger {
				return s.leaseREA(ctx, tx, wk.orgID, *targetID, &job)
			}
			return s.leaseTarget(ctx, tx, wk.orgID, *targetID, &job)
		}
		// Target scanners (image, DAST) never run against a repository.
		job.Scanners = slices.DeleteFunc(job.Scanners, func(ps ProfileScanner) bool { return scanners.IsTargetOnly(ps.Key) })
		if job.Kind == "codegraph" {
			// CodeGraph discovery runs only the graph tool (the system
			// profile lists the mandatory scanners too, as every profile
			// version must).
			job.Scanners = slices.DeleteFunc(job.Scanners, func(ps ProfileScanner) bool { return !scanners.IsGraphTool(ps.Key) })
		}
		// Opengrep receives the custom rule files pinned in the snapshot.
		for i, sc := range job.Scanners {
			if sc.Key != scanners.Opengrep {
				continue
			}
			rules, err := customRulesFor(ctx, tx, job.JobID.String())
			if err != nil {
				return err
			}
			if len(rules) == 0 {
				break
			}
			cfg := map[string]any{}
			_ = json.Unmarshal(sc.Config, &cfg)
			cfg["custom_rules"] = rules
			raw, _ := json.Marshal(cfg)
			job.Scanners[i].Config = raw
		}
		return nil
	})
	// A unique violation means another worker started a conflicting
	// execution at the same moment (scan_jobs_running_uq): no job now.
	if errors.Is(err, pgx.ErrNoRows) || db.IsUniqueViolation(err) {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if err != nil {
		httpx.WriteError(w, r, s.Log, err)
		return
	}
	if s.CloneCredential != nil && connID != nil && job.Source == nil {
		cred, err := s.CloneCredential(ctx, wk.orgID, *connID, job.FullName)
		if err != nil {
			s.Log.Warn("scan failed: no clone credential", "job_id", job.JobID, "request_id", httpx.RequestID(r), "error_code", "GC-SCAN-1001", "err", err)
			s.failJob(ctx, job.JobID, "could not obtain clone credential: "+safeErr(err))
			w.WriteHeader(http.StatusNoContent)
			return
		}
		job.Credential = &cred
	}
	if job.Target == nil && job.Source == nil && job.Kind == "" {
		job.PreviousCommitSHA, job.CollectAuthors = insights.LeaseInfo(ctx, s.DB, wk.orgID, job.JobID)
	}
	if job.Target == nil && job.Kind == "" {
		job.SecretValidation = s.leaseSecretValidation(ctx, wk.orgID, job.JobID)
	}
	if err := AddEvent(ctx, s.DB, wk.orgID, job.JobID, "leased", "", "info", "picked up by worker "+wk.Name); err == nil {
		_ = updateProgress(ctx, s.DB, job.JobID)
	}
	s.Log.Info("scan leased", "job_id", job.JobID, "repository", job.FullName, "worker", wk.Name)
	httpx.WriteJSON(w, http.StatusOK, job)
}

// runningConflict matches a running execution x of the same lane (reverse
// engineering or not, compared by the lease query) that keeps the queued
// execution q waiting (migration 00066, scan_jobs_running_uq and
// scan_jobs_running_target_uq; 00043 in 2.2.x): a target scan waits only
// for a running scan of the same target; a repository scan (and a CodeGraph
// discovery) waits for a running repository scan of the same repository and
// pull request. Result imports and target scans never hold back a
// repository scan.
const runningConflict = `CASE WHEN q.target_id IS NOT NULL THEN x.target_id = q.target_id
	ELSE x.repository_id = q.repository_id AND x.target_id IS NULL AND x.trigger <> 'import'
	     AND COALESCE(x.pull_request, 0) = COALESCE(q.pull_request, 0) END`

func safeErr(err error) string {
	msg := err.Error()
	if len(msg) > 300 {
		msg = msg[:300]
	}
	return msg
}

func (s *Service) failJob(ctx context.Context, id uuid.UUID, msg string) {
	_, _ = s.DB.Exec(ctx, `UPDATE scan_jobs SET status = 'failed', error = $2, finished_at = now(), lease_expires_at = NULL
		WHERE id = $1 AND status = 'running'`, id, msg)
}

// ownedJob checks the job is running and leased by this worker.
func (s *Service) ownedJob(ctx context.Context, wk *Worker, id uuid.UUID) (status string, err error) {
	var leasedBy *uuid.UUID
	err = s.DB.QueryRow(ctx, `SELECT status, leased_by FROM scan_jobs WHERE id = $1 AND organization_id = $2`, id, wk.orgID).Scan(&status, &leasedBy)
	if errors.Is(err, pgx.ErrNoRows) {
		// Another organization's job looks exactly like a missing one.
		return "", httpx.ErrNotFound
	}
	if err != nil {
		return "", err
	}
	if leasedBy == nil || *leasedBy != wk.ID {
		return status, httpx.E(http.StatusConflict, "lease_lost", "this job is not leased by this worker")
	}
	return status, nil
}

func (s *Service) heartbeat(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	wk := workerFrom(ctx)
	id, err := pathID(r, "id")
	if err != nil {
		httpx.WriteError(w, r, s.Log, httpx.ErrNotFound)
		return
	}
	status, err := s.ownedJob(ctx, wk, id)
	if err != nil && status != "cancelled" {
		httpx.WriteError(w, r, s.Log, err)
		return
	}
	if status == "cancelled" {
		httpx.WriteJSON(w, http.StatusOK, map[string]bool{"cancel": true})
		return
	}
	_, _ = s.DB.Exec(ctx, `UPDATE scan_jobs SET lease_expires_at = now() + $2::interval WHERE id = $1 AND status = 'running'`, id, leaseDuration.String())
	httpx.WriteJSON(w, http.StatusOK, map[string]bool{"cancel": false})
}

// ResultUpload is one scanner's output.
type ResultUpload struct {
	Scanner     string `json:"scanner"`
	Version     string `json:"version"`
	Status      string `json:"status"` // succeeded | failed | skipped | timed_out
	DurationMS  int    `json:"duration_ms"`
	Error       string `json:"error"`
	ContentType string `json:"content_type"`
	// OutputGzip is the gzip-compressed raw tool output, base64 encoded.
	OutputGzip string `json:"output_gzip"`
	// Format is the import format of an imported report (never set by
	// workers).
	Format string `json:"-"`
	// Parser is the manifest parser of a tool whose output is not SARIF
	// (import format or JSON mapping); accepted for manifest tools only.
	Parser *scanners.ToolParser `json:"parser,omitempty"`
}

const maxResultBody = 96 << 20

func (s *Service) uploadResult(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	wk := workerFrom(ctx)
	id, err := pathID(r, "id")
	if err != nil {
		httpx.WriteError(w, r, s.Log, httpx.ErrNotFound)
		return
	}
	if status, err := s.ownedJob(ctx, wk, id); err != nil || status != "running" {
		if err == nil {
			err = httpx.Conflict("job is " + status)
		}
		httpx.WriteError(w, r, s.Log, err)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxResultBody)
	var up ResultUpload
	if err := json.NewDecoder(r.Body).Decode(&up); err != nil {
		httpx.WriteError(w, r, s.Log, httpx.BadRequest("invalid result payload"))
		return
	}
	switch up.Status {
	case "succeeded", "failed", "skipped", "timed_out":
	default:
		httpx.WriteError(w, r, s.Log, httpx.BadRequest("invalid status"))
		return
	}
	if _, ok := scanners.Lookup(up.Scanner); !ok && !scanners.IsPluginKey(up.Scanner) {
		httpx.WriteError(w, r, s.Log, httpx.BadRequest("unknown scanner"))
		return
	}
	if up.Parser != nil {
		if !scanners.ManifestRouted(up.Scanner) {
			httpx.WriteError(w, r, s.Log, httpx.BadRequest("a parser applies to manifest tools only"))
			return
		}
		if err := up.Parser.Validate(); err != nil {
			httpx.WriteError(w, r, s.Log, httpx.BadRequest(err.Error()))
			return
		}
		if up.Parser.Kind == "sarif" || up.Parser.Kind == "" {
			up.Parser = nil
		}
	}
	var gz []byte
	if up.OutputGzip != "" {
		if gz, err = base64.StdEncoding.DecodeString(up.OutputGzip); err != nil {
			httpx.WriteError(w, r, s.Log, httpx.BadRequest("output_gzip is not base64"))
			return
		}
	}
	n, err := s.Ingest(ctx, wk.orgID, id, up, gz)
	if err == nil {
		st := map[string]string{"succeeded": "succeeded", "failed": "failed", "skipped": "skipped", "timed_out": "timed_out"}[up.Status]
		if st == "" {
			st = "info"
		}
		msg := up.Error
		if msg == "" {
			msg = up.Scanner + " " + up.Status
		}
		if err := AddEvent(ctx, s.DB, wk.orgID, id, "scanner", up.Scanner, st, logging.RedactString(msg)); err == nil {
			_ = updateProgress(ctx, s.DB, id)
		}
	}
	if err != nil {
		var he *httpx.Error
		if !errors.As(err, &he) {
			s.Log.Error("result ingestion failed", "job_id", id, "scanner", up.Scanner, "err", err,
				"request_id", httpx.RequestID(r), "error_code", "GC-SCAN-1003")
			err = httpx.E(http.StatusInternalServerError, "internal", "internal server error").WithDiag("GC-SCAN-1003")
		}
		httpx.WriteError(w, r, s.Log, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]int{"findings": n})
}

// gunzipLimited decompresses with a size cap (zip bomb protection).
func gunzipLimited(gz []byte, limit int64) ([]byte, error) {
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		return nil, httpx.BadRequest("output is not gzip")
	}
	defer zr.Close()
	out, err := io.ReadAll(io.LimitReader(zr, limit+1))
	if err != nil {
		return nil, httpx.BadRequest("output is corrupt")
	}
	if int64(len(out)) > limit {
		return nil, httpx.E(http.StatusRequestEntityTooLarge, "too_large", "decompressed output exceeds the limit")
	}
	return out, nil
}

type completeRequest struct {
	Status string `json:"status"` // succeeded | failed
	Error  string `json:"error"`
	// CommitSHA is the commit the worker actually scanned (Git sources).
	CommitSHA string `json:"commit_sha"`
}

// jobSource streams the decrypted snapshot of an uploaded repository to
// the worker that holds the job's lease.
func (s *Service) jobSource(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	wk := workerFrom(ctx)
	id, err := pathID(r, "id")
	if err != nil {
		httpx.WriteError(w, r, s.Log, httpx.ErrNotFound)
		return
	}
	if status, err := s.ownedJob(ctx, wk, id); err != nil || status != "running" {
		if err == nil {
			err = httpx.Conflict("job is " + status)
		}
		httpx.WriteError(w, r, s.Log, err)
		return
	}
	var snapshotID *uuid.UUID
	if err := s.DB.QueryRow(ctx, `SELECT snapshot_id FROM scan_jobs WHERE id = $1`, id).Scan(&snapshotID); err != nil || snapshotID == nil || s.OpenSnapshot == nil {
		httpx.WriteError(w, r, s.Log, httpx.E(http.StatusNotFound, "no_snapshot", "this job has no source snapshot"))
		return
	}
	rc, _, size, err := s.OpenSnapshot(ctx, wk.orgID, *snapshotID)
	if err != nil {
		httpx.WriteError(w, r, s.Log, err)
		return
	}
	defer rc.Close()
	// Snapshots can be large; extend the listener's write timeout.
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(time.Hour))
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
	w.WriteHeader(http.StatusOK)
	// Decryption errors surface as a short body; the worker verifies the
	// SHA-256 and size before scanning.
	if _, err := io.Copy(w, rc); err != nil {
		s.Log.Warn("snapshot stream interrupted", "job_id", id, "err", err)
	}
}

func (s *Service) complete(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	wk := workerFrom(ctx)
	id, err := pathID(r, "id")
	if err != nil {
		httpx.WriteError(w, r, s.Log, httpx.ErrNotFound)
		return
	}
	if status, err := s.ownedJob(ctx, wk, id); err != nil || status != "running" {
		if err == nil {
			err = httpx.Conflict("job is " + status)
		}
		httpx.WriteError(w, r, s.Log, err)
		return
	}
	var req completeRequest
	if err := httpx.DecodeJSON(w, r, &req); err != nil {
		httpx.WriteError(w, r, s.Log, err)
		return
	}
	if shaRe.MatchString(req.CommitSHA) {
		_, _ = s.DB.Exec(ctx, `UPDATE scan_jobs SET commit_sha = $2 WHERE id = $1 AND (commit_sha = '' OR $2 LIKE commit_sha || '%')`, id, req.CommitSHA)
	}
	job, err := s.Finalize(ctx, id, req.Status == "failed", req.Error)
	if err != nil {
		httpx.WriteError(w, r, s.Log, err)
		return
	}
	_ = AddEvent(ctx, s.DB, wk.orgID, id, "finalize", "", map[bool]string{true: "failed", false: "succeeded"}[job.Status == "failed"],
		"scan "+job.Status)
	_ = updateProgress(ctx, s.DB, id)
	s.Log.Info("scan finished", "job_id", id, "status", job.Status, "new", job.FindingsNew, "fixed", job.FindingsFixed)
	if job.PullRequest > 0 {
		s.postPRStatus(context.WithoutCancel(ctx), id)
	} else if s.OnScanFinished != nil && job.Status != "failed" {
		s.OnScanFinished(context.WithoutCancel(ctx), wk.orgID, id)
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"status": job.Status})
}

// release returns a running job to the queue: its worker is stopping
// (SIGTERM) and hands the job back instead of letting it wait for the lease
// to expire (VALIDATION_REPORT O9). Like an expired lease, a job that has
// used its attempts, or whose scan is already queued again, is failed.
func (s *Service) release(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	wk := workerFrom(ctx)
	id, err := pathID(r, "id")
	if err != nil {
		httpx.WriteError(w, r, s.Log, httpx.ErrNotFound)
		return
	}
	if status, err := s.ownedJob(ctx, wk, id); err != nil || status != "running" {
		if err == nil {
			err = httpx.Conflict("job is " + status)
		}
		httpx.WriteError(w, r, s.Log, err)
		return
	}
	var req struct {
		Reason string `json:"reason"`
	}
	if err := httpx.DecodeJSON(w, r, &req); err != nil {
		httpx.WriteError(w, r, s.Log, err)
		return
	}
	reason := truncate(strings.TrimSpace(req.Reason), 300)
	if reason == "" {
		reason = "worker " + wk.Name + " stopped"
	}
	var status string
	err = s.DB.QueryRow(ctx, `
		UPDATE scan_jobs j SET
		  status = CASE WHEN j.attempts >= j.max_attempts OR dup.id IS NOT NULL THEN 'failed' ELSE 'queued' END,
		  error = CASE WHEN j.attempts >= j.max_attempts OR dup.id IS NOT NULL THEN $3 ELSE '' END,
		  finished_at = CASE WHEN j.attempts >= j.max_attempts OR dup.id IS NOT NULL THEN now() ELSE NULL END,
		  started_at = CASE WHEN j.attempts >= j.max_attempts OR dup.id IS NOT NULL THEN j.started_at ELSE NULL END,
		  leased_by = NULL, lease_expires_at = NULL
		FROM scan_jobs j0 LEFT JOIN LATERAL (
		  SELECT q.id FROM scan_jobs q
		  WHERE q.repository_id = j0.repository_id AND q.profile_version_id = j0.profile_version_id
		    AND q.target_id IS NOT DISTINCT FROM j0.target_id AND q.pull_request IS NOT DISTINCT FROM j0.pull_request
		    AND q.status = 'queued' AND q.id <> j0.id LIMIT 1) dup ON true
		WHERE j.id = j0.id AND j.id = $1 AND j.leased_by = $2 AND j.status = 'running'
		RETURNING j.status`, id, wk.ID, reason).Scan(&status)
	if errors.Is(err, pgx.ErrNoRows) {
		httpx.WriteError(w, r, s.Log, httpx.Conflict("job is no longer leased by this worker"))
		return
	}
	if err != nil {
		httpx.WriteError(w, r, s.Log, err)
		return
	}
	msg := reason + "; returned to the queue"
	evStatus := "info"
	if status == "failed" {
		msg, evStatus = reason+"; failed (no attempts left or the same scan is queued again)", "failed"
	}
	_ = AddEvent(ctx, s.DB, wk.orgID, id, "leased", "", evStatus, msg)
	_ = updateProgress(ctx, s.DB, id)
	s.Log.Info("job released by its worker", "job_id", id, "worker", wk.Name, "status", status)
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"status": status})
}

// --- admin -----------------------------------------------------------------

func (s *Service) registerWorkersAdmin(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/workers", s.listWorkers)
	mux.HandleFunc("POST /api/v1/workers/{id}/revoke", s.revokeWorker)
	mux.HandleFunc("DELETE /api/v1/workers/{id}", s.deleteWorker)
}

func (s *Service) listWorkers(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p := s.Principal(ctx)
	if !p.HasAnywhere(authz.PermScansRead) {
		s.fail(w, r, authz.ErrForbidden)
		return
	}
	rows, err := s.DB.Query(ctx, `SELECT id, name, family, version, scanners, last_seen_at, revoked_at, created_at,
		(SELECT count(*) FROM scan_jobs j WHERE j.leased_by = wk.id AND j.status = 'running')
		FROM workers wk WHERE organization_id = $1 ORDER BY name`, p.OrganizationID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (Worker, error) {
		var wk Worker
		var sc []byte
		err := row.Scan(&wk.ID, &wk.Name, &wk.Family, &wk.Version, &sc, &wk.LastSeenAt, &wk.RevokedAt, &wk.CreatedAt, &wk.ActiveJobs)
		_ = json.Unmarshal(sc, &wk.Scanners)
		wk.Online = wk.RevokedAt == nil && wk.LastSeenAt != nil && time.Since(*wk.LastSeenAt) < WorkerOnlineWindow
		return wk, err
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if out == nil {
		out = []Worker{}
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"items": out})
}

func (s *Service) workerAdminAction(w http.ResponseWriter, r *http.Request, action, sql string) {
	ctx := r.Context()
	p := s.Principal(ctx)
	if err := s.Authz.Require(ctx, p, authz.PermScannersManage, s.orgScope(p)); err != nil {
		s.fail(w, r, err)
		return
	}
	id, err := pathID(r, "id")
	if err != nil {
		s.fail(w, r, err)
		return
	}
	err = db.InTx(ctx, s.DB, func(tx pgx.Tx) error {
		var name string
		if err := tx.QueryRow(ctx, sql, id, p.OrganizationID).Scan(&name); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE scan_jobs SET status = 'queued', leased_by = NULL, lease_expires_at = NULL
			WHERE leased_by = $1 AND status = 'running'
			  AND NOT EXISTS (SELECT 1 FROM scan_jobs q WHERE q.repository_id = scan_jobs.repository_id AND q.status = 'queued')`, id); err != nil {
			return err
		}
		return audit.Write(ctx, tx, audit.Entry{OrganizationID: p.OrganizationID, ActorID: &p.UserID, ActorEmail: p.Email,
			Action: action, TargetType: "worker", TargetID: id.String(), Metadata: map[string]any{"name": name}})
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Service) revokeWorker(w http.ResponseWriter, r *http.Request) {
	s.workerAdminAction(w, r, "worker.revoke",
		`UPDATE workers SET revoked_at = now() WHERE id = $1 AND organization_id = $2 AND revoked_at IS NULL RETURNING name`)
}

func (s *Service) deleteWorker(w http.ResponseWriter, r *http.Request) {
	s.workerAdminAction(w, r, "worker.delete", `DELETE FROM workers WHERE id = $1 AND organization_id = $2 RETURNING name`)
}

var shaRe = regexp.MustCompile(`^[0-9a-f]{40}([0-9a-f]{24})?$`)

// jobTargetFile serves an SBOM target to the worker that holds the job.
func (s *Service) jobTargetFile(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	wk := workerFrom(ctx)
	id, err := pathID(r, "id")
	if err != nil {
		httpx.WriteError(w, r, s.Log, httpx.ErrNotFound)
		return
	}
	if status, err := s.ownedJob(ctx, wk, id); err != nil || status != "running" {
		if err == nil {
			err = httpx.Conflict("job is " + status)
		}
		httpx.WriteError(w, r, s.Log, err)
		return
	}
	var gz []byte
	var key *string
	if err := s.DB.QueryRow(ctx, `SELECT COALESCE(t.sbom_gzip, t.artifact_gzip), t.artifact_key FROM scan_jobs j JOIN scan_targets t ON t.id = j.target_id
		WHERE j.id = $1 AND t.kind IN ('sbom', 'artifact', 'mobile-app')`, id).Scan(&gz, &key); err != nil || (len(gz) == 0 && key == nil) {
		httpx.WriteError(w, r, s.Log, httpx.E(http.StatusNotFound, "no_target_file", "this job has no uploaded target file"))
		return
	}
	if key != nil {
		if gz, err = objstore.Load(ctx, s.Artifacts, key, nil); err != nil {
			httpx.WriteError(w, r, s.Log, err)
			return
		}
	}
	raw, err := gunzipLimited(gz, maxArtifactBytes+1)
	if err != nil {
		httpx.WriteError(w, r, s.Log, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(raw)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

// jobImports stores a repository's code inventory (from the worker holding
// the job) and recomputes the reachability of its dependency findings.
func (s *Service) jobImports(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	wk := workerFrom(ctx)
	id, err := pathID(r, "id")
	if err != nil {
		httpx.WriteError(w, r, s.Log, httpx.ErrNotFound)
		return
	}
	if status, err := s.ownedJob(ctx, wk, id); err != nil || status != "running" {
		if err == nil {
			err = httpx.Conflict("job is " + status)
		}
		httpx.WriteError(w, r, s.Log, err)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8<<20)
	var inv struct {
		Version      int                 `json:"version"`
		FilesScanned int                 `json:"files_scanned"`
		Imports      map[string][]string `json:"imports"`
		Strings      map[string][]string `json:"strings"`
	}
	if err := json.NewDecoder(r.Body).Decode(&inv); err != nil || inv.Version != 1 {
		httpx.WriteError(w, r, s.Log, httpx.BadRequest("invalid import inventory"))
		return
	}
	var repoID uuid.UUID
	var target *uuid.UUID
	var pr *int
	if err := s.DB.QueryRow(ctx, `SELECT repository_id, target_id, pull_request FROM scan_jobs WHERE id = $1`, id).Scan(&repoID, &target, &pr); err != nil {
		httpx.WriteError(w, r, s.Log, err)
		return
	}
	if pr != nil {
		// The repository's code inventory tracks its scan branch.
		httpx.WriteJSON(w, http.StatusOK, map[string]int{"findings_updated": 0})
		return
	}
	if target != nil {
		httpx.WriteError(w, r, s.Log, httpx.BadRequest("scan target jobs have no code inventory"))
		return
	}
	var changed int
	err = db.InTx(ctx, s.DB, func(tx pgx.Tx) error {
		if err := reach.StoreInventory(ctx, tx, wk.orgID, repoID, inv.Imports, inv.Strings, max(inv.FilesScanned, 0)); err != nil {
			return err
		}
		var err error
		changed, err = reach.Update(ctx, tx, repoID)
		return err
	})
	if err != nil {
		httpx.WriteError(w, r, s.Log, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]int{"findings_updated": changed})
}
