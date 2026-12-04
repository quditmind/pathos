// Command governedcode runs the Governed Code platform in one of its roles:
//
//	governedcode            # role from GOVERNED_CODE_ROLE (api | jobs | scheduler)
//	governedcode healthcheck [url]  # container health probe (distroless has no curl)
package main

import (
	"context"
	"errors"
	"fmt"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"governedcode/internal/connectors"
	"governedcode/internal/eol"
	"governedcode/internal/platform/buildinfo"
	"governedcode/internal/platform/envcompat"
	"governedcode/internal/platform/sourcestore"
	"governedcode/internal/policy"
	"governedcode/internal/pushprotect"
	"governedcode/internal/releases"
	"governedcode/internal/reporting"
	"governedcode/internal/repos"
	"governedcode/internal/risk"
	"governedcode/internal/rollup"
	"governedcode/internal/tickets"
	"governedcode/internal/upgrade"
	"governedcode/internal/vault"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/redis/go-redis/v9"

	"governedcode/internal/ai"
	"governedcode/internal/auth"
	"governedcode/internal/authz"
	"governedcode/internal/codegraph"
	"governedcode/internal/identity"
	"governedcode/internal/mcp"
	"governedcode/internal/monitoring"
	"governedcode/internal/notify"
	"governedcode/internal/org"
	"governedcode/internal/platform/admission"
	"governedcode/internal/platform/config"
	"governedcode/internal/platform/crypto"
	"governedcode/internal/platform/db"
	"governedcode/internal/platform/logging"
	"governedcode/internal/platform/objstore"
	"governedcode/internal/platform/ratelimit"
	"governedcode/internal/platform/telemetry"
	"governedcode/internal/platform/tenant"
	"governedcode/internal/scans"
	"governedcode/internal/schedule"
	"governedcode/internal/scm"
	"governedcode/internal/secrets"
	"governedcode/internal/server"
	"governedcode/internal/tenancy"
	"governedcode/internal/vuln"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "healthcheck" {
		os.Exit(healthcheck(os.Args[2:]))
	}
	if len(os.Args) > 1 && os.Args[1] == "version" {
		fmt.Println(buildinfo.Version)
		return
	}
	// PATHOS_* variables are aliases of GOVERNED_CODE_* (docs/UPGRADING-4.0.md).
	compat := envcompat.Apply()
	cfg, err := config.Load()
	if err != nil {
		fmt.Fprintf(os.Stderr, "configuration error:\n%v\n", err)
		os.Exit(2)
	}
	log := logging.New(os.Stdout, cfg.LogLevel).With("service", "governedcode", "role", string(cfg.Role), "version", buildinfo.Version, "commit", buildinfo.ShortCommit())
	slog.SetDefault(log)
	rollup.SetEnabled(cfg.FindingRollups)
	compat.Log(log)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	host, _ := os.Hostname()
	shutdownTelemetry, err := telemetry.Setup(ctx, cfg.OTLPEndpoint, string(cfg.Role), buildinfo.Version, host)
	if err != nil {
		log.Error("telemetry setup failed", "err", err)
		os.Exit(1)
	}
	if cfg.OTLPEndpoint != "" {
		log.Info("OpenTelemetry export enabled", "endpoint", cfg.OTLPEndpoint)
	}
	defer func() {
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = shutdownTelemetry(sctx)
	}()

	var runErr error
	switch cfg.Role {
	case config.RoleAPI:
		runErr = runAPI(ctx, cfg, log)
	case config.RoleJobs:
		runErr = runJobs(ctx, cfg, log)
	case config.RoleScheduler:
		runErr = runScheduler(ctx, cfg, log)
	}
	if runErr != nil && !errors.Is(runErr, context.Canceled) {
		log.Error("exiting", "err", runErr)
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = shutdownTelemetry(sctx)
		cancel()
		os.Exit(1)
	}
}

func runAPI(ctx context.Context, cfg *config.Config, log *slog.Logger) error {
	pool, err := db.Connect(ctx, cfg.DatabaseURL, log)
	if err != nil {
		return err
	}
	defer pool.Close()

	ropt, err := redis.ParseURL(cfg.RedisURL)
	if err != nil {
		return fmt.Errorf("GOVERNED_CODE_REDIS_URL: %w", err)
	}
	rdb := redis.NewClient(ropt)
	defer rdb.Close()

	orgID, multi, err := tenancyStartup(ctx, pool, cfg, log)
	if err != nil {
		return err
	}

	authSvc := &auth.Service{
		Cfg: cfg, DB: pool, Log: log, OrgID: orgID, MultiTenant: multi,
		Sessions:   &auth.SessionStore{R: rdb, IdleTTL: cfg.SessionIdleTTL, AbsoluteTTL: cfg.SessionAbsoluteTTL},
		HTTPClient: &http.Client{Timeout: 15 * time.Second},
	}
	var prov identity.Provisioner
	if cfg.OIDC.ProvisionerClientID != "" && cfg.OIDC.ProvisionerClientSecret != "" && cfg.OIDC.AdminBaseURL != "" {
		prov = &identity.KeycloakProvisioner{
			BaseURL: cfg.OIDC.AdminBaseURL, Realm: cfg.OIDC.Realm,
			ClientID: cfg.OIDC.ProvisionerClientID, ClientSecret: cfg.OIDC.ProvisionerClientSecret,
			// Must be registered on the governedcode-web client (deploy/keycloak/governedcode-realm.json).
			ActionsClientID: cfg.OIDC.ClientID, ActionsRedirectURI: cfg.PublicURL.String() + "/login",
			MFAForNewUsers: cfg.RequireMFA,
		}
		log.Info("keycloak user provisioning enabled")
	}
	if kp, ok := prov.(*identity.KeycloakProvisioner); ok && cfg.RequireMFA {
		// Existing users too: every active/invited account without an
		// authenticator must enrol at its next sign-in. Hourly, idempotent.
		go func() {
			t := time.NewTicker(time.Hour)
			defer t.Stop()
			for {
				if n, err := identity.EnforceMFA(tenant.WithSystem(ctx), pool, kp, log); err != nil {
					log.Error("MFA enforcement failed", "err", err)
				} else if n > 0 {
					log.Info("MFA now required for existing users", "count", n)
				}
				select {
				case <-ctx.Done():
					return
				case <-t.C:
				}
			}
		}()
	}

	keys, err := crypto.NewKeyring(cfg.MasterKeys)
	if err != nil {
		return err
	}

	artifacts, err := artifactStore(ctx, cfg, log)
	if err != nil {
		return err
	}
	orgs, err := tenancy.ListOrganizations(ctx, pool)
	if err != nil {
		return err
	}
	for _, o := range orgs {
		// Per-organization registry entries and classifications (idempotent;
		// covers organizations created since the last start).
		octx := tenant.WithOrg(ctx, o.ID)
		if err := mcp.EnsureBuiltIn(octx, pool, o.ID, cfg.PublicURL.String()); err != nil {
			return fmt.Errorf("seed MCP registry (%s): %w", o.Slug, err)
		}
		if err := repos.EnsureAssetDefaults(octx, pool, o.ID); err != nil {
			return fmt.Errorf("seed asset classifications (%s): %w", o.Slug, err)
		}
	}
	sources, err := sourceStore(cfg, keys, log)
	if err != nil {
		return err
	}
	handlers := server.Build(server.Deps{DB: pool, Redis: rdb, Auth: authSvc, Provisioner: prov, OrgID: orgID, MultiTenant: multi, Log: log, Offline: cfg.Offline,
		Secrets: &secrets.Store{Keys: keys, Refs: vaultRefs(cfg)}, SCMNet: scm.NetPolicy{AllowPrivate: cfg.SCMAllowPrivate, AllowHTTP: cfg.SCMAllowHTTP},
		PublicURL: cfg.PublicURL.String(), WorkerBootstrapToken: cfg.WorkerBootstrapToken,
		RateLimiter: rateLimiter(cfg, rdb, log), RateLimitPolicy: scaledPolicy(cfg.RateLimitScale), Artifacts: artifacts,
		Sources: sources, Limits: importLimits(cfg), EgressProxyURL: cfg.EgressProxyURL, ConnectorCheckInterval: cfg.ConnectorCheckInterval,
		ObjectStoreMeta: objectStoreMeta(cfg),
		Admission: admission.New(admission.Config{Concurrency: cfg.AggregateConcurrency, QueueWait: cfg.AggregateQueueWait,
			Timeout: cfg.AggregateTimeout}, log)})
	srv := &http.Server{
		Addr:              cfg.HTTPAddr,
		Handler:           handlers.Public,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
	// Internal worker API on its own listener and network; never proxied.
	workerSrv := &http.Server{
		Addr:              cfg.WorkerAPIAddr,
		Handler:           handlers.Worker,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       5 * time.Minute, // large result uploads
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	errc := make(chan error, 2)
	go func() {
		log.Info("listening", "addr", cfg.HTTPAddr)
		errc <- srv.ListenAndServe()
	}()
	// Workers register with an organization registration token or, for
	// the default organization, with the installation bootstrap token.
	if cfg.WorkerBootstrapToken == "" {
		log.Warn("GOVERNED_CODE_WORKER_BOOTSTRAP_TOKEN not set: only organization worker registration tokens can register workers")
	}
	go func() {
		log.Info("worker API listening", "addr", cfg.WorkerAPIAddr)
		errc <- workerSrv.ListenAndServe()
	}()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	defer workerSrv.Close()
	log.Info("shutting down")
	sctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	return srv.Shutdown(sctx)
}

// runJobs runs background work: maintenance, AI review, notification
// delivery, risk-acceptance expiry and nightly SCM metadata re-sync.
func runJobs(ctx context.Context, cfg *config.Config, log *slog.Logger) error {
	pool, err := db.Connect(ctx, cfg.DatabaseURL, log)
	if err != nil {
		return err
	}
	defer pool.Close()
	if _, _, err := tenancyStartup(ctx, pool, cfg, log); err != nil {
		return err
	}
	// Background jobs work across organizations: every job carries the
	// organization of each row it processes (system scope; see
	// docs/MULTI_TENANCY.md). Work done for one organization narrows the
	// scope with tenant.WithOrg (repository imports).
	ctx = tenant.WithSystem(ctx)
	artifacts, err := artifactStore(ctx, cfg, log)
	if err != nil {
		return err
	}
	tick := func() {
		if err := org.EnsureAuditPartitions(ctx, pool); err != nil {
			log.Error("audit partition maintenance failed", "err", err)
		}
		if n, err := scans.PruneArtifacts(ctx, pool, artifacts); err != nil {
			log.Error("artifact retention failed", "err", err)
		} else if n > 0 {
			log.Info("pruned scan artifacts past retention", "count", n)
		}
		// CodeGraph: settle finished builds and archive snapshots beyond
		// each organization's keep_snapshots.
		if n, err := codegraph.Retain(ctx, pool, artifacts); err != nil {
			log.Error("CodeGraph retention failed", "err", err)
		} else if n > 0 {
			log.Info("archived CodeGraph snapshots past retention", "count", n)
		}
		// AI evidence: purge redacted prompts and responses past each
		// organization's retention (default 180 days).
		if n, err := ai.Retain(ctx, pool); err != nil {
			log.Error("AI evidence retention failed", "err", err, "error_code", "GC-AI-1205")
		} else if n > 0 {
			log.Info("purged AI evidence payloads past retention", "count", n)
		}
		// Continuous monitoring feed: events are kept for a year.
		if n, err := monitoring.Prune(ctx, pool, 365); err != nil {
			log.Error("monitoring feed retention failed", "err", err, "error_code", "GC-MON-1105")
		} else if n > 0 {
			log.Info("pruned monitoring events past retention", "count", n)
		}
	}
	// Minimal health listener for container health checks.
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		pctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		if err := pool.Ping(pctx); err != nil {
			http.Error(w, "db unreachable", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	hs := &http.Server{Addr: cfg.HTTPAddr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		if err := hs.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("health listener", "err", err)
		}
	}()
	defer hs.Close()

	// AI review worker (no-op until a provider and configuration exist).
	keys, err := crypto.NewKeyring(cfg.MasterKeys)
	if err != nil {
		return err
	}
	az := &authz.Authorizer{}
	aiSvc := server.NewAIService(server.Deps{DB: pool, Log: log, Secrets: &secrets.Store{Keys: keys, Refs: vaultRefs(cfg)},
		SCMNet: scm.NetPolicy{AllowPrivate: cfg.SCMAllowPrivate}}, az)
	go aiSvc.RunWorker(ctx)
	// 4.0 upgrade: re-encrypt credentials and AI evidence sealed by PATHOS
	// 3.x under the new label (resumable; audited as upgrade.reencrypt).
	go upgrade.RunBackground(ctx, pool, keys, log, time.Hour)

	// Notifications: outbox dispatch, email delivery, SLA breach detection.
	store := &secrets.Store{Keys: keys, Refs: vaultRefs(cfg)}
	go (&notify.Dispatcher{Pool: pool, Secrets: store, Sender: notify.SMTPSender{}, BaseURL: cfg.PublicURL.String(), Log: log}).Run(ctx)

	var orgID uuid.UUID
	if err := pool.QueryRow(ctx, `SELECT id FROM organizations WHERE slug = $1`, cfg.OrgSlug).Scan(&orgID); err != nil {
		return fmt.Errorf("organization %q not found; run `governedcodectl migrate` first: %w", cfg.OrgSlug, err)
	}
	sources, err := sourceStore(cfg, keys, log)
	if err != nil {
		return err
	}
	// Repository imports authorize placements against the hierarchy.
	repoAz := &authz.Authorizer{H: &org.Hierarchy{DB: pool, OrgID: orgID}}
	reposSvc := server.NewReposService(server.Deps{DB: pool, Log: log, Secrets: store,
		SCMNet: scm.NetPolicy{AllowPrivate: cfg.SCMAllowPrivate, AllowHTTP: cfg.SCMAllowHTTP}, PublicURL: cfg.PublicURL.String(),
		Sources: sources, Limits: importLimits(cfg)}, repoAz)
	if err := repos.EnsureAssetDefaults(tenant.WithOrg(ctx, orgID), pool, orgID); err != nil {
		return fmt.Errorf("seed asset classifications: %w", err)
	}
	host, _ := os.Hostname()
	go reposSvc.RunImportWorkers(ctx, cfg.ImportConcurrency, host)
	// SCM inventory for the unmanaged-asset report (daily per connection).
	go reposSvc.RunInventory(ctx)
	// Secret push protection: scan the commits of verified push webhooks.
	go (&pushprotect.Service{DB: pool, Log: log, Diff: reposSvc.PushDiffReader}).RunBackground(ctx)
	log.Info("repository import workers started", "concurrency", cfg.ImportConcurrency)
	// Human Review: automatic queue ingestion, capture of the original
	// scanner output before retention prunes it, overdue notifications.
	reviewSvc := server.NewReviewService(server.Deps{DB: pool, Log: log, Artifacts: artifacts}, repoAz, nil, nil)
	go reviewSvc.RunBackground(ctx)
	// Vulnerability intelligence feeds (EPSS, CISA KEV) and contextual risk
	// scores.
	go server.NewIntelService(server.Deps{DB: pool, Log: log, Offline: cfg.Offline}).RunBackground(ctx)
	go risk.RunBackground(ctx, pool, log)
	// Finding rollups: fold the change log into the rollup tables.
	go rollup.RunBackground(ctx, pool, log, 10*time.Second)
	// Kubernetes and registry inventories (only connections an
	// administrator added) and the runtime links of findings.
	rtSvc := server.NewRuntimeService(server.Deps{DB: pool, Log: log, Secrets: store,
		SCMNet: scm.NetPolicy{AllowHTTP: cfg.SCMAllowHTTP}}, repoAz)
	go rtSvc.RunBackground(ctx)
	// Connectors hub: scheduled health checks of every connector of the
	// organizations with the "connectors" flag on, and the "Check now"
	// requests of the kinds the API server never calls (Kubernetes,
	// registries, egress proxy).
	connEnv := server.ConnectorEnv(server.Deps{DB: pool, Log: log, Secrets: store, Offline: cfg.Offline, Artifacts: artifacts,
		SCMNet: scm.NetPolicy{AllowPrivate: cfg.SCMAllowPrivate, AllowHTTP: cfg.SCMAllowHTTP}, EgressProxyURL: cfg.EgressProxyURL,
		ConnectorCheckInterval: cfg.ConnectorCheckInterval, ObjectStoreMeta: objectStoreMeta(cfg)}, "jobs", reposSvc, aiSvc, rtSvc)
	go (&connectors.Background{Env: connEnv}).Run(ctx)
	go releases.RunBackground(ctx, pool, log) // component (SBOM) policies, hourly
	// Fix pull requests: record merged/closed state (findings are resolved by scans only).
	go scans.RunFixPRTracker(ctx, pool, log, server.FixPRTarget(reposSvc), 15*time.Minute)
	// Remediation feedback loop (flag "remediation_workspace"): a merged fix
	// pull request queues a targeted rescan of its remediation items.
	go server.NewRemediationService(server.Deps{DB: pool, Log: log}, az, &scans.Service{DB: pool, Log: log}, nil).RunBackground(ctx)
	// End-of-life status changes with the calendar: recomputed daily.
	go eol.RunBackground(ctx, pool, log)
	go func() {
		// OAuth tokens are refreshed before they expire; expired uploads
		// are removed.
		tk := time.NewTicker(10 * time.Minute)
		defer tk.Stop()
		n := 0
		for {
			reposSvc.RefreshExpiringTokens(ctx, 30*time.Minute)
			if n%6 == 0 {
				reposSvc.CleanupUploads(ctx)
				if _, err := pool.Exec(ctx, `DELETE FROM repository_sync_runs WHERE started_at < now() - interval '180 days'`); err != nil {
					log.Warn("sync history retention failed", "err", err)
				}
				for _, t := range []string{"scan_job_logs", "scan_job_events"} {
					// t is one of two constants.
					if _, err := pool.Exec(ctx, `DELETE FROM `+t+` WHERE at < now() - make_interval(days => $1)`, cfg.ScanLogRetentionDays); err != nil {
						log.Warn("scan log retention failed", "table", t, "err", err)
					}
				}
			}
			n++
			select {
			case <-ctx.Done():
				return
			case <-tk.C:
			}
		}
	}()

	expire := func() {
		if n, err := vuln.ExpireSuppressionRules(ctx, pool); err != nil {
			log.Warn("suppression rule expiry failed", "err", err)
		} else if n > 0 {
			log.Info("suppression rules expired", "rules", n)
		}
		if n, err := vuln.ExpireAcceptances(ctx, pool); err != nil {
			log.Error("risk acceptance expiry failed", "err", err)
		} else if n > 0 {
			log.Info("expired risk acceptances; findings reopened", "count", n)
		}
		if n, err := reporting.RunDue(ctx, pool); err != nil {
			log.Warn("scheduled reports failed", "err", err, "error_code", "GC-REP-1004")
		} else if n > 0 {
			log.Info("scheduled reports sent", "count", n)
		}
		// Ticket statuses (Jira, ServiceNow) for the finding drawer.
		ts := &tickets.Service{DB: pool, Secrets: store, Log: log}
		if n, err := ts.Sync(ctx); err != nil {
			log.Warn("ticket status sync failed", "err", err)
		} else if n > 0 {
			log.Debug("ticket statuses synced", "count", n)
		}
		// Security policies follow changes between scans (risk scores,
		// intelligence, repository context, finding age).
		var orgs []uuid.UUID
		if rows, err := pool.Query(ctx, `SELECT DISTINCT organization_id FROM security_policies WHERE enabled`); err == nil {
			orgs, _ = pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
		}
		for _, org := range orgs {
			var n int
			err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
				var err error
				n, err = policy.Evaluate(ctx, tx, org, nil)
				return err
			})
			if err != nil {
				log.Warn("security policy evaluation failed", "err", err)
			} else {
				log.Debug("security policies evaluated", "open_violations", n)
			}
		}
	}
	tick()
	expire()
	t := time.NewTicker(6 * time.Hour)
	defer t.Stop()
	te := time.NewTicker(10 * time.Minute)
	defer te.Stop()
	tr := time.NewTicker(24 * time.Hour)
	defer tr.Stop()
	log.Info("jobs runner started")
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
			tick()
		case <-te.C:
			expire()
		case <-tr.C:
			reposSvc.ResyncAll(ctx)
		}
	}
}

// runScheduler runs the leader-elected scan scheduler. Replicas are safe:
// one holds a Postgres advisory lock, the others wait as standbys.
// artifactStore connects the S3 object store when configured (nil keeps
// artifacts in PostgreSQL). The bucket is created if missing.
func artifactStore(ctx context.Context, cfg *config.Config, log *slog.Logger) (objstore.Store, error) {
	if cfg.S3Bucket == "" {
		return nil, nil
	}
	st, err := objstore.NewS3(objstore.Config{Endpoint: cfg.S3Endpoint, Region: cfg.S3Region, Bucket: cfg.S3Bucket,
		AccessKey: cfg.S3AccessKey, SecretKey: cfg.S3SecretKey, PathStyle: cfg.S3PathStyle})
	if err != nil {
		return nil, err
	}
	var lastErr error
	for range 30 { // the object store may still be starting
		cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		lastErr = st.EnsureBucket(cctx)
		cancel()
		if lastErr == nil {
			log.Info("scan artifacts stored in object storage", "endpoint", cfg.S3Endpoint, "bucket", cfg.S3Bucket)
			return st, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
	return nil, fmt.Errorf("object store %s/%s unavailable: %w", cfg.S3Endpoint, cfg.S3Bucket, lastErr)
}

// objectStoreMeta describes the object store for the Connectors hub
// (never the keys).
func objectStoreMeta(cfg *config.Config) map[string]string {
	if cfg.S3Bucket == "" {
		return nil
	}
	host := cfg.S3Endpoint
	if host == "" {
		host = "https://s3." + cfg.S3Region + ".amazonaws.com"
	}
	if u, err := url.Parse(host); err == nil && u.Host != "" {
		host = u.Scheme + "://" + u.Host
	}
	return map[string]string{"host": host, "bucket": cfg.S3Bucket, "region": cfg.S3Region, "auth_method": "access_key"}
}

// sourceStore opens the encrypted store for uploads and snapshots: S3 when
// GOVERNED_CODE_S3_BUCKET is set, otherwise GOVERNED_CODE_SOURCE_STORE_DIR.
func sourceStore(cfg *config.Config, keys *crypto.Keyring, log *slog.Logger) (repos.SourceStore, error) {
	if cfg.S3Bucket != "" {
		st, err := sourcestore.NewS3(objstore.Config{Endpoint: cfg.S3Endpoint, Region: cfg.S3Region, Bucket: cfg.S3Bucket,
			AccessKey: cfg.S3AccessKey, SecretKey: cfg.S3SecretKey, PathStyle: cfg.S3PathStyle}, cfg.SourceS3Prefix, keys)
		if err != nil {
			return nil, err
		}
		st.TempDir = cfg.ImportWorkDir
		log.Info("source snapshots stored in object storage", "bucket", cfg.S3Bucket, "prefix", cfg.SourceS3Prefix)
		// Objects written to disk before object storage was enabled stay
		// readable from the sources volume (new ones go to S3 only).
		if cfg.SourceStoreDir != "" {
			if fi, err := os.Stat(cfg.SourceStoreDir); err == nil && fi.IsDir() {
				disk, err := sourcestore.NewFS(cfg.SourceStoreDir, keys)
				if err != nil {
					return nil, fmt.Errorf("GOVERNED_CODE_SOURCE_STORE_DIR: %w", err)
				}
				log.Info("source snapshots written before object storage was enabled are read from disk", "dir", cfg.SourceStoreDir)
				return sourcestore.Fallback{Primary: st, Secondary: disk}, nil
			}
		}
		return st, nil
	}
	if cfg.SourceStoreDir == "" {
		log.Warn("no source store configured: local uploads disabled")
		return nil, nil
	}
	st, err := sourcestore.NewFS(cfg.SourceStoreDir, keys)
	if err != nil {
		return nil, fmt.Errorf("GOVERNED_CODE_SOURCE_STORE_DIR: %w", err)
	}
	log.Info("source snapshots stored on disk (encrypted)", "dir", cfg.SourceStoreDir)
	return st, nil
}

func importLimits(cfg *config.Config) repos.Limits {
	return repos.Limits{UploadMaxBytes: cfg.UploadMaxBytes, MaxFiles: cfg.ImportMaxFiles, MaxExtractedBytes: cfg.ImportMaxExtractedBytes,
		MaxFileBytes: cfg.ImportMaxFileBytes, ImportTimeout: cfg.ImportTimeout, ClamAVAddress: cfg.ClamAVAddress,
		ClamAVRequired: cfg.ClamAVRequired, WorkDir: cfg.ImportWorkDir}
}

// rateLimiter returns the shared Valkey limiter, or nil when disabled.
func rateLimiter(cfg *config.Config, rdb redis.UniversalClient, log *slog.Logger) ratelimit.Limiter {
	if cfg.RateLimitScale == 0 {
		log.Warn("API rate limiting disabled (GOVERNED_CODE_RATE_LIMIT_SCALE=0)")
		return nil
	}
	return &ratelimit.Redis{R: rdb, Prefix: "governedcode:rl:"}
}

func scaledPolicy(f float64) ratelimit.Policy {
	p := ratelimit.DefaultPolicy()
	for _, r := range []*ratelimit.Rule{&p.Auth, &p.Anonymous, &p.Read, &p.Write, &p.Webhook, &p.MCP} {
		r.PerSecond *= f
		r.Burst = max(1, int(float64(r.Burst)*f))
	}
	return p
}

func runScheduler(ctx context.Context, cfg *config.Config, log *slog.Logger) error {
	pool, err := db.Connect(ctx, cfg.DatabaseURL, log)
	if err != nil {
		return err
	}
	defer pool.Close()
	if _, _, err := tenancyStartup(ctx, pool, cfg, log); err != nil {
		return err
	}
	// The scheduler plans scans for every organization (system scope);
	// each schedule carries its organization.
	ctx = tenant.WithSystem(ctx)
	host, _ := os.Hostname()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		pctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		if err := pool.Ping(pctx); err != nil {
			http.Error(w, "db unreachable", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	hs := &http.Server{Addr: cfg.HTTPAddr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		if err := hs.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("health listener", "err", err)
		}
	}()
	defer hs.Close()
	log.Info("scheduler started", "holder", host)
	sch := &schedule.Scheduler{Pool: pool, Log: log, Holder: host, Interval: 15 * time.Second}
	if err := schedule.RegisterMetrics(pool, sch.IsLeader); err != nil {
		return err
	}
	return sch.Run(ctx)
}

// tenancyStartup resolves the default organization (GOVERNED_CODE_ORG_SLUG) and
// the tenancy mode. Single-organization installs scope unscoped queries to
// the default organization (no behaviour change); with multi-tenancy every
// tenant table must enforce row-level security and unscoped queries see
// nothing.
func tenancyStartup(ctx context.Context, pool *pgxpool.Pool, cfg *config.Config, log *slog.Logger) (uuid.UUID, bool, error) {
	var orgID uuid.UUID
	if err := pool.QueryRow(tenant.WithSystem(ctx), `SELECT id FROM organizations WHERE slug = $1`, cfg.OrgSlug).Scan(&orgID); err != nil {
		return orgID, false, fmt.Errorf("organization %q not found; run `governedcodectl migrate` first: %w", cfg.OrgSlug, err)
	}
	multi, err := tenancy.CheckStartup(ctx, pool)
	if err != nil {
		return orgID, multi, err
	}
	db.SetRowLevelSecurity(multi)
	// Organization-chosen private destinations (an integration's "allow
	// private network", self-hosted AI, SMTP relay): with multi-tenancy an
	// organization administrator must not reach the platform's internal
	// network unless the operator allows it.
	allowOrgPrivate := !multi || cfg.MultiTenantAllowPrivate
	scm.SetOrgPrivateGate(func() bool { return allowOrgPrivate })
	if multi && !cfg.MultiTenantAllowPrivate {
		log.Info("multi-tenancy: organizations' integrations cannot reach private addresses (GOVERNED_CODE_MULTI_TENANT_ALLOW_PRIVATE_NETWORKS=false)")
	}
	if multi {
		log.Info("multi-tenancy enabled: row-level security enforced on every tenant table")
	} else {
		db.SetDefaultOrganization(pool, orgID)
	}
	return orgID, multi, nil
}

func healthcheck(args []string) int {
	url := "http://127.0.0.1:8080/healthz"
	if len(args) > 0 {
		url = args[0]
	}
	c := &http.Client{Timeout: 3 * time.Second}
	// #nosec G704 -- container health probe; URL comes from the healthcheck command line (localhost)
	resp, err := c.Get(url)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		fmt.Fprintln(os.Stderr, "status", resp.StatusCode)
		return 1
	}
	return 0
}

// vaultRefs is the process-wide resolver of "vault:" secret references.
// Its Source (the organization's Vault/OpenBao connection) is set by the
// connectors wiring; until then references fail with GC-CONN-1608.
func vaultRefs(cfg *config.Config) *vault.Resolver {
	vault.Default.AllowHTTP = cfg.SCMAllowHTTP
	return vault.Default
}
