// Package worker is the scan worker agent that runs inside worker images.
//
// It talks only to the Governed Code internal worker API (lease, heartbeat,
// results, complete). It never connects to PostgreSQL, Redis or Keycloak
// and holds no platform secrets: only its own worker token and, for the
// duration of one job, a clone credential.
package worker

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"governedcode/internal/material"
	"governedcode/internal/scanners"
)

// Config configures the agent.
type Config struct {
	APIURL         string // e.g. http://api:8081
	BootstrapToken string
	Name           string
	Family         string
	// Organization is the slug of the organization this worker serves
	// (multi-tenancy); empty: the installation's default organization.
	Organization string
	WorkDir      string // tmpfs workspace root
	CacheDir     string // vulnerability DB cache
	// Offline: use only cached vulnerability databases (air-gapped).
	Offline bool
	// PluginsDir holds declarative scanner adapter definitions.
	PluginsDir string
	// ToolsDir holds the first-party tool manifests shipped read-only in
	// family worker images (trusted).
	ToolsDir string
	// ClamAVAddress is clamd's host:port for malware scanning of
	// repository content ("" = the clamav scanner is skipped).
	ClamAVAddress string
	// SandboxDir is the volume shared with the sandbox runner ("" = no
	// runner: tools that run repository code are skipped).
	SandboxDir   string
	RulesDirs    []string
	PollInterval time.Duration
	MaxRepoBytes int64
	Version      string
}

// Agent runs jobs.
type Agent struct {
	cfg   Config
	log   *slog.Logger
	http  *http.Client
	token string
	tools map[string]Tool
	// plugins are the declarative adapters among tools.
	plugins []PluginDef
	// sandbox runs repository code (nil without a runner).
	sandbox *Sandbox
	// reportInterval is how often execution events and logs are flushed
	// (default 3s).
	reportInterval time.Duration
}

// New builds an agent with the tools available in this image.
func New(cfg Config, log *slog.Logger) *Agent {
	if cfg.PollInterval == 0 {
		cfg.PollInterval = 5 * time.Second
	}
	if cfg.MaxRepoBytes == 0 {
		cfg.MaxRepoBytes = 2 << 30
	}
	// Tools run with HOME=/tmp/home; /tmp is a tmpfs in the worker
	// containers, so the directory is created at start.
	_ = os.MkdirAll("/tmp/home", 0o700)
	tools := Tools(cfg)
	var sandbox *Sandbox
	if cfg.SandboxDir != "" {
		s, err := OpenSandbox(cfg.SandboxDir)
		if err != nil {
			log.Error("sandbox unavailable: tools that run repository code are skipped", "err", err, "error_code", "GC-WORK-1004")
		} else {
			sandbox = s
		}
	}
	// Reverse engineering (worker-rea image): pathos-rea runs only in the
	// sandbox runner. Other images lack the binary, so the tool's version
	// check fails and it is not advertised.
	tools[REAKey] = reaTool{sandbox: sandbox}
	// Reverse engineering, sandbox tier (worker-rea-vm image): pathos-revm
	// runs only in the sandbox runner, which boots a throwaway KVM VM.
	tools[REVMKey] = revmTool{sandbox: sandbox, egressProxy: os.Getenv(REVMEgressProxyEnv)}
	// First-party manifests first. Neither kind can replace a built-in
	// tool, and operator plugin keys (plugin-<category>-<name>) never
	// collide with first-party ones (catalog keys).
	var plugins []PluginDef
	for _, p := range append(LoadToolManifests(cfg.ToolsDir, log), LoadPlugins(cfg.PluginsDir, log)...) {
		if _, dup := tools[p.Key()]; dup {
			log.Warn("tool manifest ignored: the key is already provided", "key", p.Key())
			continue
		}
		tools[p.Key()] = pluginTool{def: p, cacheDir: cfg.CacheDir, sandbox: sandbox}
		plugins = append(plugins, p)
	}
	return &Agent{cfg: cfg, log: log, http: &http.Client{Timeout: 5 * time.Minute}, tools: tools, plugins: plugins, sandbox: sandbox}
}

// apiError carries the HTTP status of a failed API call.
type apiError struct {
	Status int
	Body   string
}

func (e *apiError) Error() string { return fmt.Sprintf("worker API returned %d: %s", e.Status, e.Body) }

func (a *Agent) call(ctx context.Context, method, path, token string, in, out any) (int, error) {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return 0, err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(a.cfg.APIURL, "/")+path, body)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := a.http.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 && resp.StatusCode != http.StatusNoContent {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return resp.StatusCode, &apiError{Status: resp.StatusCode, Body: strings.TrimSpace(string(msg))}
	}
	if out != nil && resp.StatusCode != http.StatusNoContent {
		if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
			return resp.StatusCode, err
		}
	}
	return resp.StatusCode, nil
}

func (a *Agent) register(ctx context.Context) error {
	versions := map[string]string{}
	for key, t := range a.tools {
		v, err := t.Version(ctx)
		if err != nil {
			a.log.Warn("tool unavailable", "scanner", key, "err", err)
			continue
		}
		versions[key] = v
	}
	var out struct {
		Token string `json:"token"`
	}
	// Manifest tools are advertised with their metadata (never their
	// command): the API routes jobs that use them to this worker.
	plugins := map[string]map[string]string{}
	manifests := map[string]toolAdvert{}
	for _, p := range a.plugins {
		if _, ok := versions[p.Key()]; ok {
			if !p.FirstParty {
				plugins[p.Key()] = map[string]string{"name": firstNonEmptyStr(p.DisplayName, p.Name), "homepage": p.Homepage}
			}
			manifests[p.Key()] = p.advert()
		}
	}
	reg := map[string]any{
		"name": a.cfg.Name, "family": a.cfg.Family, "version": a.cfg.Version, "scanners": versions, "plugins": plugins, "tools": manifests,
	}
	if a.cfg.Organization != "" {
		// Sent only when set: older API servers reject unknown fields.
		reg["organization"] = a.cfg.Organization
	}
	if _, err := a.call(ctx, http.MethodPost, "/internal/worker/v1/register", a.cfg.BootstrapToken, reg, &out); err != nil {
		return err
	}
	a.token = out.Token
	a.log.Info("registered", "name", a.cfg.Name, "scanners", versions)
	return nil
}

// Run registers and processes jobs until ctx is cancelled.
func (a *Agent) Run(ctx context.Context) error {
	backoff := time.Second
	for {
		if err := a.register(ctx); err != nil {
			var ae *apiError
			if errors.As(err, &ae) && ae.Status == http.StatusForbidden {
				return fmt.Errorf("registration refused: %w", err)
			}
			a.log.Warn("registration failed, retrying", "err", err, "in", backoff)
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(backoff):
			}
			backoff = min(backoff*2, time.Minute)
			continue
		}
		break
	}
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		var job Job
		status, err := a.call(ctx, http.MethodPost, "/internal/worker/v1/lease", a.token, map[string]any{}, &job)
		switch {
		case err != nil:
			var ae *apiError
			if errors.As(err, &ae) && ae.Status == http.StatusUnauthorized {
				a.log.Warn("worker token rejected; re-registering")
				if err := a.register(ctx); err != nil {
					return err
				}
				continue
			}
			a.log.Warn("lease failed", "err", err)
		case status == http.StatusOK:
			a.runJob(ctx, job)
			continue
		case a.cfg.Family == JobKindREA || a.cfg.Family == FamilyREAVM:
			// The reverse-engineering lanes run nothing else: they have no
			// route to SCM hosts or the egress proxy.
		default:
			// No scan waiting: fix pull request jobs (manifest edits).
			if a.tryFix(ctx) {
				continue
			}
			// Then AI fix verification (apply, re-scan, sandboxed tests).
			if a.tryAIFix(ctx) {
				continue
			}
			// Then fix verification of remediation items (targeted rescan).
			if a.tryRemediation(ctx) {
				continue
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(a.cfg.PollInterval):
		}
	}
}

// Job is a leased scan job.
type Job struct {
	JobID          string         `json:"job_id"`
	FullName       string         `json:"full_name"`
	CloneURL       string         `json:"clone_url"`
	Ref            string         `json:"ref"`
	CommitSHA      string         `json:"commit_sha"`
	TimeoutSeconds int            `json:"timeout_seconds"`
	Scanners       []JobScanner   `json:"scanners"`
	Credential     *JobCredential `json:"credential"`
	Public         bool           `json:"public"`
	// Source, when set, replaces the clone: the job scans an uploaded
	// snapshot served by the worker API.
	Source *JobSource `json:"source"`
	// FullHistory clones the complete history and makes Gitleaks scan it
	// (git mode). Default: shallow clone without history.
	FullHistory bool `json:"full_history"`
	// Target, when set, replaces the source entirely: the job scans a
	// container image, URL, API or SBOM instead of a repository.
	Target *JobTarget `json:"target,omitempty"`
	// PreviousCommitSHA is the commit of the repository's previous
	// successful branch scan (material change detection); CollectAuthors
	// lists commit author names for developer attribution.
	PreviousCommitSHA string `json:"previous_commit_sha"`
	CollectAuthors    bool   `json:"collect_authors"`
	// SecretValidation lists the providers an administrator enabled for
	// live secret validation (nil: off, the default).
	SecretValidation *SecretValidationConfig `json:"secret_validation,omitempty"`
	// Kind is "codegraph" for CodeGraph discovery: only the graph tool
	// runs; change detection and the source inventories are skipped.
	// "rea" for reverse engineering: only pathos-rea runs, on the raw
	// artifact.
	Kind string `json:"kind,omitempty"`
}

// JobCredential is the clone credential handed to a worker for one job:
// HTTPS (user name + token, Basic or Bearer), or an SSH key with the pinned
// known_hosts entries (Generic Git), and an optional private CA bundle.
type JobCredential struct {
	Username string `json:"username"`
	Token    string `json:"token"`
	Scheme   string `json:"scheme"` // basic (default) | bearer
	// SSHPrivateKey and SSHKnownHosts: Generic Git over SSH.
	SSHPrivateKey string `json:"ssh_private_key,omitempty"`
	SSHKnownHosts string `json:"ssh_known_hosts,omitempty"`
	// CABundle is the connection's private CA (PEM).
	CABundle string `json:"ca_bundle,omitempty"`
}

// JobKindCodeGraph marks CodeGraph discovery executions (JobKindREA,
// rea.go, marks reverse-engineering executions).
const JobKindCodeGraph = "codegraph"

// JobSource identifies a non-Git source for a job.
type JobSource struct {
	Type   string `json:"type"`   // "snapshot"
	SHA256 string `json:"sha256"` // hex SHA-256 of the snapshot as served
	Size   int64  `json:"size"`   // snapshot bytes (0 = unknown)
}

// JobScanner is one scanner to run.
type JobScanner struct {
	Key    string          `json:"key"`
	Config json.RawMessage `json:"config"`
}

func (a *Agent) runJob(parent context.Context, job Job) {
	log := a.log.With("job_id", job.JobID, "repository", job.FullName)
	log.Info("job started", "ref", job.Ref, "scanners", len(job.Scanners))
	ctx, cancel := context.WithTimeout(parent, time.Duration(job.TimeoutSeconds)*time.Second)
	defer cancel()

	// The reporter is created while the credential is still known so that
	// it can be redacted from everything sent; it is closed (flushed)
	// before the job's complete call.
	rep := a.newReporter(job)
	defer rep.close()
	rep.logf("info", "job started on worker %s (ref %s, %d scanners, timeout %ds)", a.cfg.Name, job.Ref, len(job.Scanners), job.TimeoutSeconds)
	finish := func(failure, commitSHA string) {
		if parent.Err() != nil {
			// The worker is stopping (SIGTERM): hand the job back instead
			// of reporting partial results as a finished scan (O9).
			rep.logf("warn", "worker %s is stopping; returning the job to the queue", a.cfg.Name)
			rep.close()
			a.release(job, "worker "+a.cfg.Name+" stopped (SIGTERM) before the scan finished")
			return
		}
		if failure != "" {
			rep.logf("error", "job failed: %s", failure)
		} else {
			rep.logf("info", "job finished")
		}
		rep.close()
		a.complete(parent, job, failure, commitSHA)
	}
	sourceFailed := func(msg string) {
		rep.event("source", "", "failed", msg)
		finish(msg, "")
	}

	// Heartbeats keep the lease and deliver cancellation.
	var cancelled bool
	var mu sync.Mutex
	hbDone := make(chan struct{})
	go func() {
		defer close(hbDone)
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				var out struct {
					Cancel bool `json:"cancel"`
				}
				_, err := a.call(ctx, http.MethodPost, "/internal/worker/v1/jobs/"+job.JobID+"/heartbeat", a.token, map[string]any{}, &out)
				var ae *apiError
				if out.Cancel || (errors.As(err, &ae) && ae.Status == http.StatusConflict) {
					mu.Lock()
					cancelled = true
					mu.Unlock()
					log.Info("job cancelled or lease lost; stopping")
					rep.logf("warn", "job cancelled or lease lost; stopping")
					cancel()
					return
				}
			}
		}
	}()

	ws := filepath.Join(a.cfg.WorkDir, job.JobID)
	defer func() {
		cancel()
		<-hbDone
		if err := os.RemoveAll(ws); err != nil {
			log.Error("workspace cleanup failed", "err", err)
		}
	}()

	src := filepath.Join(ws, "src")
	gitDir := filepath.Join(ws, "git") // full-history object store, outside src
	out := filepath.Join(ws, "out")
	if err := os.MkdirAll(out, 0o700); err != nil {
		finish("workspace: "+err.Error(), "")
		return
	}
	commit := ""
	targetFile := ""
	var changes *ChangeReport
	if job.Target != nil {
		job.Credential, job.Source = nil, nil
		rep.event("source", "", "started", "preparing "+job.Target.Kind+" target "+job.Target.Reference)
		var err error
		if targetFile, err = a.prepareTarget(ctx, job, filepath.Join(ws, "target")); err != nil {
			log.Warn("target preparation failed", "err", err)
			sourceFailed("target preparation failed: " + err.Error())
			return
		}
		rep.event("source", "", "succeeded", job.Target.Kind+" target "+job.Target.Reference+" ready")
		rep.logf("info", "scanning %s target %s", job.Target.Kind, job.Target.Reference)
	} else if job.Source != nil {
		job.Credential = nil
		if job.Source.Type != "snapshot" {
			sourceFailed("unsupported source type")
			return
		}
		start := time.Now()
		rep.event("source", "", "started", "downloading snapshot sha256:"+job.Source.SHA256)
		rep.logf("info", "downloading snapshot sha256:%s (%d bytes)", job.Source.SHA256, job.Source.Size)
		if err := a.fetchSnapshot(ctx, job, src); err != nil {
			log.Warn("snapshot download failed", "err", err)
			sourceFailed("snapshot download failed: " + err.Error())
			return
		}
		log.Info("snapshot extracted", "duration_ms", time.Since(start).Milliseconds())
		msg := fmt.Sprintf("snapshot sha256:%s verified and extracted in %s", job.Source.SHA256, time.Since(start).Round(time.Millisecond))
		rep.event("source", "", "succeeded", msg)
		rep.logf("info", "%s", msg)
		if job.Kind != JobKindCodeGraph {
			changes = &ChangeReport{Version: 1, Status: "unavailable", Reason: "uploaded snapshots have no Git history to compare with", Changes: []material.Change{}}
		}
	} else {
		cloneStart := time.Now()
		mode := "shallow"
		if job.FullHistory {
			mode = "full history"
		}
		target := job.Ref
		if job.CommitSHA != "" {
			target += " @ " + job.CommitSHA
		}
		rep.event("source", "", "started", fmt.Sprintf("cloning %s (%s, %s)", job.FullName, target, mode))
		rep.logf("info", "cloning %s, ref %s (%s clone)", job.FullName, target, mode)
		var err error
		anonymous := job.Credential == nil
		commit, err = clone(ctx, job, src, gitDir, a.cfg.MaxRepoBytes)
		if err != nil && job.Public && job.Credential != nil && ctx.Err() == nil {
			// An expired or wrong credential should not block scanning public
			// code; private repositories never fall back.
			log.Warn("authenticated clone failed; retrying anonymously (public repository)", "err", err)
			rep.logf("warn", "authenticated clone failed; retrying anonymously (public repository): %v", err)
			job.Credential = nil
			_ = os.RemoveAll(src)
			_ = os.RemoveAll(gitDir)
			commit, err = clone(ctx, job, src, gitDir, a.cfg.MaxRepoBytes)
		}
		if err != nil {
			job.Credential = nil
			log.Warn("clone failed", "err", err)
			if anonymous {
				err = anonymousCloneError(err)
			}
			sourceFailed("clone failed: " + err.Error())
			return
		}
		// Material changes since the previous scan (may fetch the two
		// commits, so it runs while the credential is known). CodeGraph
		// discovery is not a scan and reports none.
		if job.Kind != JobKindCodeGraph {
			changes = detectChanges(ctx, job, commit, gitDir, filepath.Join(ws, "changes"))
		}
		job.Credential = nil // not needed past this point
		if changes != nil {
			rep.logf("info", "material change detection: %s", changeSummary(changes))
		}
		log.Info("cloned", "duration_ms", time.Since(cloneStart).Milliseconds(), "commit", commit, "full_history", job.FullHistory)
		msg := fmt.Sprintf("cloned %s at commit %s (%s) in %s", job.Ref, commit, mode, time.Since(cloneStart).Round(time.Millisecond))
		rep.event("source", "", "succeeded", msg)
		rep.logf("info", "%s", msg)
	}

	sbomPath := ""
	if job.Target != nil && job.Target.Kind == "sbom" {
		sbomPath = targetFile // Grype matches the imported SBOM
	}
	ordered := orderScanners(job.Scanners)
	keys := make([]string, 0, len(ordered))
	for _, js := range ordered {
		keys = append(keys, js.Key)
	}
	rep.logf("info", "running scanners: %s", strings.Join(keys, ", "))
	for _, js := range ordered {
		mu.Lock()
		stop := cancelled
		mu.Unlock()
		if stop {
			return
		}
		if parent.Err() != nil {
			break // shutting down: finish releases the job
		}
		tool, ok := a.tools[js.Key]
		res := ResultUpload{Scanner: js.Key}
		start := time.Now()
		rep.event("scanner", js.Key, "started", "")
		if !ok {
			// The API makes the execution partial on this exact text
			// (scans.ToolUnavailable, VALIDATION_REPORT O15).
			res.Status, res.Error = "skipped", "scanner not available in this worker image"
		} else {
			res.Version, _ = tool.Version(ctx)
			rep.logf("info", "%s %s started", js.Key, res.Version)
			outFile := filepath.Join(out, js.Key+".out")
			tctx := withCollector(ctx, &lineCollector{rep: rep, source: js.Key, stdout: stdoutSafe[js.Key]})
			skipped, err := tool.Run(tctx, RunInput{Src: src, Out: outFile, SBOM: sbomPath, Config: js.Config,
				GitHistory: job.FullHistory && job.Source == nil && job.Target == nil, Target: job.Target, TargetFile: targetFile})
			switch {
			case skipped != "":
				res.Status, res.Error = "skipped", skipped
			case errors.Is(ctx.Err(), context.DeadlineExceeded):
				res.Status, res.Error = "timed_out", "scan timeout reached"
			case err != nil:
				res.Status, res.Error = "failed", err.Error()
			default:
				res.Status = "succeeded"
				if js.Key == "syft" {
					sbomPath = outFile
				}
			}
			// A failed or timed-out tool's report is uploaded too: the API
			// keeps the findings of a partial report (a stopped Nuclei run).
			if res.Status == "succeeded" || res.Status == "failed" || res.Status == "timed_out" {
				// #nosec G304 -- report path is created by the worker in its job directory
				if data, err := os.ReadFile(outFile); err == nil && len(data) > 0 {
					res.ContentType = "application/json"
					res.OutputGzip = gzipB64(data)
				}
				// The tool's own output is uploaded unchanged; the API
				// parses it with the manifest's parser.
				if p, ok := a.manifestParser(js.Key); ok && p.Kind != "sarif" {
					res.Parser = &p
				}
			}
		}
		res.DurationMS = int(time.Since(start).Milliseconds())
		if len(res.Error) > 2000 {
			res.Error = res.Error[:2000]
		}
		took := time.Duration(res.DurationMS) * time.Millisecond
		switch res.Status {
		case "failed", "timed_out":
			rep.event("scanner", js.Key, res.Status, res.Error)
			rep.logf("error", "%s %s after %s: %s", js.Key, strings.ReplaceAll(res.Status, "_", " "), took, res.Error)
		case "skipped":
			rep.logf("warn", "%s skipped: %s", js.Key, res.Error)
		default:
			rep.logf("info", "%s succeeded in %s", js.Key, took)
		}
		if _, err := a.call(parent, http.MethodPost, "/internal/worker/v1/jobs/"+job.JobID+"/results", a.token, res, nil); err != nil {
			log.Error("result upload failed", "scanner", js.Key, "err", err, "error_code", "GC-WORK-1005")
			rep.logf("error", "uploading %s results failed: %v", js.Key, err)
		}
		log.Info("scanner finished", "scanner", js.Key, "status", res.Status, "duration_ms", res.DurationMS)
	}
	mu.Lock()
	stop := cancelled
	mu.Unlock()
	if parent.Err() != nil {
		finish("", commit)
		return
	}
	if !stop && job.Target == nil && job.Kind != JobKindCodeGraph {
		// Import inventory for dependency reachability (reads source only).
		inv := collectImports(src)
		if _, err := a.call(parent, http.MethodPost, "/internal/worker/v1/jobs/"+job.JobID+"/imports", a.token, inv, nil); err != nil {
			log.Warn("import inventory upload failed", "err", err)
			rep.logf("warn", "import inventory upload failed: %v", err)
		} else {
			rep.logf("info", "import inventory: %d source files, %d npm, %d Python, %d Go imports", inv.FilesScanned,
				len(inv.Imports["npm"]), len(inv.Imports["pypi"]), len(inv.Imports["go"]))
		}
		// Declared runtimes and base images (end-of-life matching).
		rt := collectRuntimes(src)
		if _, err := a.call(parent, http.MethodPost, "/internal/worker/v1/jobs/"+job.JobID+"/runtimes", a.token, rt, nil); err != nil {
			log.Warn("runtime inventory upload failed", "err", err)
			rep.logf("warn", "runtime inventory upload failed: %v", err)
		} else {
			rep.logf("info", "runtime inventory: %d runtimes and base images declared", len(rt.Runtimes))
		}
		// Live validation of the secrets found (only when enabled).
		a.validateSecrets(ctx, parent, job, src, out, keys, rep)
		// Introducing commits of code findings (Git sources only).
		if job.Source == nil {
			a.uploadBlame(ctx, parent, job, src, out, keys, rep)
		}
	}
	if !stop && changes != nil {
		if _, err := a.call(parent, http.MethodPost, "/internal/worker/v1/jobs/"+job.JobID+"/changes", a.token, changes, nil); err != nil {
			log.Warn("material change upload failed", "err", err)
			rep.logf("warn", "material change upload failed: %v", err)
		}
	}
	if !stop {
		finish("", commit)
	}
}

// uploadBlame records the introducing commit of each code finding: git
// blame with full history, "unknown (shallow clone)" otherwise.
func (a *Agent) uploadBlame(ctx, parent context.Context, job Job, src, out string, keys []string, rep *reporter) {
	locs := blameLocations(out, keys, a.manifestParser)
	if len(locs) == 0 {
		return
	}
	br := BlameReport{Version: 1, Mode: "shallow", Entries: []BlameEntry{}}
	if job.FullHistory {
		start := time.Now()
		br = blame(ctx, src, locs)
		rep.logf("info", "git blame: %d of %d code finding locations attributed in %s", len(br.Entries), len(br.Entries)+len(br.Missing),
			time.Since(start).Round(time.Millisecond))
	} else {
		rep.logf("info", "introducing commits unknown: shallow clone (enable full history on the repository to record them)")
	}
	if _, err := a.call(parent, http.MethodPost, "/internal/worker/v1/jobs/"+job.JobID+"/blame", a.token, br, nil); err != nil {
		a.log.Warn("blame upload failed", "job_id", job.JobID, "err", err)
		rep.logf("warn", "introducing commit upload failed: %v", err)
	}
}

// orderScanners runs Syft before Grype (Grype consumes the SBOM).
func orderScanners(in []JobScanner) []JobScanner {
	out := make([]JobScanner, 0, len(in))
	for _, s := range in {
		if s.Key == "syft" {
			out = append(out, s)
		}
	}
	for _, s := range in {
		if s.Key != "syft" {
			out = append(out, s)
		}
	}
	return out
}

// complete reports the job outcome. commitSHA is the commit actually
// scanned (empty for snapshots or when unknown).
// detachedTimeout bounds the calls a stopping worker still makes (Docker
// gives a container 10 s after SIGTERM by default).
const detachedTimeout = 8 * time.Second

// release returns a job to the queue when the worker stops in the middle of
// it (SIGTERM during an upgrade or restart). The call does not use the
// cancelled job context. An API without the release endpoint (before
// 2.2.2) gets the job reported as failed instead, so the execution never
// waits for the lease to expire.
func (a *Agent) release(job Job, reason string) {
	ctx, cancel := context.WithTimeout(context.Background(), detachedTimeout)
	defer cancel()
	_, err := a.call(ctx, http.MethodPost, "/internal/worker/v1/jobs/"+job.JobID+"/release", a.token, map[string]string{"reason": reason}, nil)
	var ae *apiError
	if errors.As(err, &ae) && (ae.Status == http.StatusNotFound || ae.Status == http.StatusMethodNotAllowed) {
		_, err = a.call(ctx, http.MethodPost, "/internal/worker/v1/jobs/"+job.JobID+"/complete", a.token,
			map[string]string{"status": "failed", "error": reason + "; retry the execution"}, nil)
	}
	if err != nil {
		a.log.Error("releasing the job on shutdown failed; it is requeued when its lease expires", "job_id", job.JobID, "err", err)
		return
	}
	a.log.Info("job released on shutdown", "job_id", job.JobID)
}

func (a *Agent) complete(ctx context.Context, job Job, failure, commitSHA string) {
	// Reported even if ctx was cancelled meanwhile.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	body := map[string]string{"status": "succeeded"}
	if failure != "" {
		body = map[string]string{"status": "failed", "error": failure}
	}
	if commitSHA != "" {
		body["commit_sha"] = commitSHA
	}
	if _, err := a.call(ctx, http.MethodPost, "/internal/worker/v1/jobs/"+job.JobID+"/complete", a.token, body, nil); err != nil {
		a.log.Error("complete failed", "job_id", job.JobID, "err", err, "error_code", "GC-WORK-1005")
	}
}

// ResultUpload mirrors scans.ResultUpload.
type ResultUpload struct {
	Scanner     string `json:"scanner"`
	Version     string `json:"version"`
	Status      string `json:"status"`
	DurationMS  int    `json:"duration_ms"`
	Error       string `json:"error"`
	ContentType string `json:"content_type"`
	OutputGzip  string `json:"output_gzip"`
	// Parser is the manifest parser of a tool whose output is not SARIF.
	Parser *scanners.ToolParser `json:"parser,omitempty"`
}

// manifestParser returns the output parser of a manifest tool.
func (a *Agent) manifestParser(key string) (scanners.ToolParser, bool) {
	for _, p := range a.plugins {
		if p.Key() == key {
			return p.ToolParser(), true
		}
	}
	return scanners.ToolParser{}, false
}

func gzipB64(data []byte) string {
	var b bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&b, gzip.BestSpeed)
	_, _ = zw.Write(data)
	_ = zw.Close()
	return base64.StdEncoding.EncodeToString(b.Bytes())
}

func firstNonEmptyStr(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}
