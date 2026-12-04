// Command governedcodectl performs administrative operations.
//
//	governedcodectl migrate [--dry-run] 4.0 database upgrade step (PATHOS 3.x names), then
//	                                    apply migrations, sync RBAC catalog, ensure organization
//	governedcodectl upgrade plan|status|reencrypt [--dry-run]
//	                                    the PATHOS 3.x -> 4.0 upgrade (docs/UPGRADING-4.0.md)
//	governedcodectl migrate-status      print current and latest migration versions
//	governedcodectl gen-key             print a new random master key (base64)
//	governedcodectl rotate-master-key   re-wrap all secret DEKs with the current master key
//	governedcodectl rewrap-sources      re-wrap stored source archives and evidence files (resumable)
//	governedcodectl multi-tenancy enable|disable|status
//	governedcodectl installation-admin grant|revoke <email> | list
//	governedcodectl organizations       list organizations
//	governedcodectl worker-tokens create|list|revoke  organization worker registration tokens
//	governedcodectl version             print the version and build metadata
package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"governedcode/internal/ai"
	"governedcode/internal/audit"
	"governedcode/internal/authz"
	"governedcode/internal/keyrotation"
	"governedcode/internal/notify"
	"governedcode/internal/org"
	"governedcode/internal/platform/buildinfo"
	"governedcode/internal/platform/config"
	"governedcode/internal/platform/crypto"
	"governedcode/internal/platform/db"
	"governedcode/internal/platform/envcompat"
	"governedcode/internal/platform/logging"
	"governedcode/internal/platform/objstore"
	"governedcode/internal/platform/sourcestore"
	"governedcode/internal/platform/tenant"
	"governedcode/internal/review"
	"governedcode/internal/rollup"
	"governedcode/internal/scanners"
	"governedcode/internal/scans"
	"governedcode/internal/secrets"
	"governedcode/internal/tenancy"
	"governedcode/internal/upgrade"
	"governedcode/internal/vuln"
)

func usage() {
	fmt.Fprintln(os.Stderr, `usage: governedcodectl <command>

commands:
  migrate [--dry-run] rename the PATHOS 3.x database objects (first 4.0 start; needs
                      GOVERNED_CODE_UPGRADE_DATABASE_URL), apply migrations, sync the RBAC
                      catalog, ensure the organization exists; --dry-run only prints the plan
  upgrade plan        print what the 4.0 database upgrade step would change
  upgrade status      count the rows still encrypted under the PATHOS 3.x label
  upgrade reencrypt [--dry-run]
                      re-encrypt them now (the jobs service also does it in the background)
  migrate-status      print current and latest migration versions
  migrate-down <ver>  roll back migrations above version <ver> (release rollback; may delete data)
  migrate-artifacts   move scan artifacts stored in PostgreSQL to the configured S3 bucket
  gen-key             print a new random 32-byte master key (base64)
  rbac-matrix         print the role/permission matrix as Markdown
  rotate-master-key   re-wrap every secret's data key with the current master key
  rewrap-sources [--dry-run] [--restart] [--batch N]
                      re-wrap stored source archives, snapshots and Human Eye evidence files
                      with the current master key (batched, resumable, audited); run it in the
                      jobs service; --dry-run reports what still needs a previous key
  multi-tenancy enable|disable|status
                      turn multi-tenancy (row-level security on every tenant table) on or off
  installation-admin grant <email> | revoke <email> | list
                      manage installation administrators (the person must have signed in once)
  organizations       list organizations with their status
  worker-tokens create <org-slug> <name> [expires-in-days] | list <org-slug> | revoke <org-slug> <id> [--revoke-workers]
                      manage worker registration tokens of an organization (a worker
                      registered with one serves that organization only)
  rollups rebuild|compact|verify
                      recompute the finding rollups of the aggregate pages from the findings
                      table, fold their change log, or compare them with the findings table
  version             print the version and build metadata`)
}

func main() {
	// PATHOS_* variables are aliases of GOVERNED_CODE_* (docs/UPGRADING-4.0.md).
	compat := envcompat.Apply()
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	cmd := os.Args[1]
	if cmd == "version" || cmd == "--version" || cmd == "-v" {
		fmt.Println(buildinfo.Banner())
		return
	}
	if cmd == "rbac-matrix" {
		fmt.Print(authz.MarkdownMatrix())
		return
	}
	if cmd == "gen-key" {
		k := make([]byte, 32)
		if _, err := rand.Read(k); err != nil {
			panic(err)
		}
		fmt.Println(base64.StdEncoding.EncodeToString(k))
		return
	}

	// Admin commands need only the database and master key, which is the
	// scheduler role's configuration (no web settings, no public URL).
	if os.Getenv("GOVERNED_CODE_ROLE") == "" {
		_ = os.Setenv("GOVERNED_CODE_ROLE", "scheduler")
	}
	cfg, err := config.Load()
	if err != nil {
		fmt.Fprintf(os.Stderr, "configuration error:\n%v\n", err)
		os.Exit(2)
	}
	log := logging.New(os.Stdout, cfg.LogLevel).With("service", "governedcodectl", "command", cmd)
	compat.Log(log)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// The 4.0 database upgrade step runs before the first connection with
	// the Governed Code role names (which do not exist yet on a PATHOS 3.x
	// database).
	dryRun := len(os.Args) > 2 && os.Args[2] == "--dry-run"
	if cmd == "upgrade" && len(os.Args) > 2 && os.Args[2] == "plan" {
		cmd, dryRun = "migrate", true
	}
	if cmd == "migrate" {
		done, err := upgradeDatabase(ctx, cfg, log, dryRun)
		if err != nil {
			log.Error("4.0 database upgrade failed", "err", err, "error_code", upgrade.CodeStepFailed)
			os.Exit(1)
		}
		if dryRun {
			if !done {
				fmt.Println("Migrations: listed after the rename (the database still has the PATHOS 3.x names).")
				return
			}
		}
	}

	pool, err := db.Connect(ctx, cfg.DatabaseURL, log)
	if err != nil {
		log.Error("connect", "err", err)
		os.Exit(1)
	}
	defer pool.Close()

	switch cmd {
	case "migrate":
		if dryRun {
			var cur, latest int64
			if cur, latest, err = db.MigrationStatus(ctx, pool); err == nil {
				fmt.Printf("Migrations: current=%d latest=%d pending=%d (not applied: --dry-run)\n", cur, latest, latest-cur)
			}
			break
		}
		err = migrate(ctx, pool, cfg, log)
	case "upgrade":
		err = upgradeCmd(ctx, pool, cfg, os.Args[2:], log)
	case "migrate-down":
		if len(os.Args) < 3 {
			usage()
			os.Exit(2)
		}
		var v int64
		if v, err = strconv.ParseInt(os.Args[2], 10, 64); err != nil || v < 0 {
			fmt.Fprintln(os.Stderr, "migrate-down: version must be a non-negative integer")
			os.Exit(2)
		}
		err = db.MigrateDownTo(ctx, pool, v, log)
	case "migrate-status":
		var cur, latest int64
		cur, latest, err = db.MigrationStatus(ctx, pool)
		if err == nil {
			fmt.Printf("current=%d latest=%d pending=%t\n", cur, latest, cur < latest)
		}
	case "rotate-master-key":
		err = rotate(ctx, pool, cfg, log)
	case "rewrap-sources":
		err = rewrapSources(ctx, pool, cfg, os.Args[2:], log)
	case "multi-tenancy":
		err = multiTenancy(ctx, pool, os.Args[2:], log)
	case "installation-admin":
		err = installationAdmin(ctx, pool, os.Args[2:], log)
	case "organizations":
		err = listOrganizations(ctx, pool)
	case "worker-tokens":
		err = workerTokens(ctx, pool, os.Args[2:], log)
	case "rollups":
		err = rollups(ctx, pool, os.Args[2:])
	case "migrate-artifacts":
		if cfg.S3Bucket == "" {
			err = fmt.Errorf("GOVERNED_CODE_S3_BUCKET is not set; configure object storage first")
			break
		}
		var st *objstore.S3
		if st, err = objstore.NewS3(objstore.Config{Endpoint: cfg.S3Endpoint, Region: cfg.S3Region, Bucket: cfg.S3Bucket,
			AccessKey: cfg.S3AccessKey, SecretKey: cfg.S3SecretKey, PathStyle: cfg.S3PathStyle}); err != nil {
			break
		}
		if err = st.EnsureBucket(ctx); err != nil {
			break
		}
		var n int
		n, err = scans.MigrateArtifacts(ctx, pool, st, 200)
		log.Info("artifacts moved to object storage", "count", n, "bucket", cfg.S3Bucket)
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		log.Error("failed", "err", err)
		os.Exit(1)
	}
}

func migrate(ctx context.Context, pool *pgxpool.Pool, cfg *config.Config, log *slog.Logger) error {
	if err := db.Migrate(ctx, pool, log); err != nil {
		return err
	}
	if err := org.SyncCatalog(ctx, pool); err != nil {
		return fmt.Errorf("sync rbac catalog: %w", err)
	}
	if err := scanners.Sync(ctx, pool); err != nil {
		return fmt.Errorf("sync scanner catalog: %w", err)
	}
	id, created, err := org.EnsureOrganization(ctx, pool, cfg.OrgName, cfg.OrgSlug)
	if err != nil {
		return fmt.Errorf("ensure organization: %w", err)
	}
	if err := vuln.EnsureDefaults(ctx, pool, id); err != nil {
		return fmt.Errorf("seed SLA and license policies: %w", err)
	}
	kr, err := crypto.NewKeyring(cfg.MasterKeys)
	if err != nil {
		return err
	}
	if err := notify.EnsureDefaults(ctx, pool, &secrets.Store{Keys: kr}, id); err != nil {
		return fmt.Errorf("seed notification rules: %w", err)
	}
	if err := scans.EnsureDefaultProfile(ctx, pool, id); err != nil {
		return fmt.Errorf("ensure default scan profile: %w", err)
	}
	// The Quick, Standard and Comprehensive profiles of every organization
	// (idempotent; seeded once per organization and template).
	orgRows, err := pool.Query(ctx, `SELECT id FROM organizations ORDER BY id`)
	if err != nil {
		return err
	}
	orgIDs, err := pgx.CollectRows(orgRows, pgx.RowTo[uuid.UUID])
	if err != nil {
		return err
	}
	for _, oid := range orgIDs {
		if err := scans.EnsureTierProfiles(ctx, pool, oid); err != nil {
			return fmt.Errorf("seed scan profile tiers: %w", err)
		}
	}
	if err := review.EnsureSettings(ctx, pool, id); err != nil {
		return fmt.Errorf("ensure Human Eye settings: %w", err)
	}
	if err := org.EnsureAuditPartitions(ctx, pool); err != nil {
		return err
	}
	if _, err := pool.Exec(ctx, `SELECT governedcode_apply_app_grants()`); err != nil {
		return fmt.Errorf("apply grants: %w", err)
	}
	log.Info("migrate complete", "organization_id", id, "organization_created", created)
	return nil
}

func rotate(ctx context.Context, pool *pgxpool.Pool, cfg *config.Config, log *slog.Logger) error {
	kr, err := crypto.NewKeyring(cfg.MasterKeys)
	if err != nil {
		return err
	}
	store := &secrets.Store{Keys: kr}
	var n int
	err = db.InTx(ctx, pool, func(tx pgx.Tx) error {
		if n, err = store.RewrapAll(ctx, tx); err != nil {
			return err
		}
		// AI evidence payloads (Governed Code 3.0 M7) use the same master key.
		var m int
		m, err = ai.RewrapPayloads(ctx, tx, kr)
		n += m
		return err
	})
	if err == nil {
		log.Info("rotation complete", "rewrapped", n, "key_version", kr.CurrentVersion())
		// Stored source archives and Human Eye evidence files (object
		// storage or the sources volume) are rewrapped by a separate,
		// resumable command that runs where the store is mounted.
		log.Warn("keep the previous master keys in GOVERNED_CODE_MASTER_KEYS_PREVIOUS until stored source archives and evidence files are rewrapped: run `governedcodectl rewrap-sources` in the jobs service, and remove a previous key only after `governedcodectl rewrap-sources --dry-run` reports nothing remaining")
	}
	return err
}

// rewrapSources rewraps the encrypted source store (S3 and/or the sources
// directory) under the current master key.
func rewrapSources(ctx context.Context, pool *pgxpool.Pool, cfg *config.Config, args []string, log *slog.Logger) error {
	fs := flag.NewFlagSet("rewrap-sources", flag.ContinueOnError)
	dryRun := fs.Bool("dry-run", false, "only report objects that still need a previous master key")
	restart := fs.Bool("restart", false, "ignore the last checkpoint and scan from the beginning")
	batch := fs.Int("batch", 200, "objects per checkpoint")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *batch < 1 || *batch > 10000 {
		return fmt.Errorf("--batch must be between 1 and 10000")
	}
	kr, err := crypto.NewKeyring(cfg.MasterKeys)
	if err != nil {
		return err
	}
	var stores []keyrotation.Store
	if cfg.S3Bucket != "" {
		st, err := sourcestore.NewS3(objstore.Config{Endpoint: cfg.S3Endpoint, Region: cfg.S3Region, Bucket: cfg.S3Bucket,
			AccessKey: cfg.S3AccessKey, SecretKey: cfg.S3SecretKey, PathStyle: cfg.S3PathStyle}, cfg.SourceS3Prefix, kr)
		if err != nil {
			return err
		}
		st.TempDir = cfg.ImportWorkDir
		if err := os.MkdirAll(st.TempDir, 0o700); err != nil {
			return fmt.Errorf("GOVERNED_CODE_IMPORT_WORK_DIR: %w", err)
		}
		stores = append(stores, keyrotation.Store{Name: "s3", Store: st})
	}
	if cfg.SourceStoreDir != "" {
		if fi, err := os.Stat(cfg.SourceStoreDir); err == nil && fi.IsDir() {
			st, err := sourcestore.NewFS(cfg.SourceStoreDir, kr)
			if err != nil {
				return fmt.Errorf("GOVERNED_CODE_SOURCE_STORE_DIR: %w", err)
			}
			stores = append(stores, keyrotation.Store{Name: "disk", Store: st})
		} else if cfg.S3Bucket == "" {
			return fmt.Errorf("GOVERNED_CODE_SOURCE_STORE_DIR %s is not mounted here: run the command in the jobs service", cfg.SourceStoreDir)
		}
	}
	if len(stores) == 0 {
		log.Info("no source store configured: nothing to rewrap")
		return nil
	}
	results, err := keyrotation.RewrapSources(ctx, pool, stores, kr, keyrotation.Options{BatchSize: *batch, DryRun: *dryRun,
		Restart: *restart, Actor: "governedcodectl"}, log)
	remaining := false
	for _, r := range results {
		fmt.Printf("%s: scanned=%d rewrapped=%d current=%d failed=%d foreign=%d vanished=%d remaining=%v\n", r.Store,
			r.Stats.Scanned, r.Stats.Rewrapped, r.Stats.Current, r.Stats.Failed, r.Stats.Foreign, r.Stats.Vanished, r.Stats.Remaining)
		remaining = remaining || !r.Done()
	}
	if err != nil {
		return err
	}
	switch {
	case *dryRun && remaining:
		log.Warn("objects still need a previous master key: run `governedcodectl rewrap-sources`", "key_version", kr.CurrentVersion())
	case remaining:
		log.Warn("some objects could not be rewrapped (see the log lines with error_code GC-PLAT-1014); keep the key versions listed as remaining")
	default:
		log.Info("every stored object uses the current master key; previous keys are no longer needed by the source store",
			"key_version", kr.CurrentVersion())
	}
	return nil
}

// multiTenancy turns multi-tenancy on or off (governedcode_set_multi_tenant).
// Restart the api, jobs and scheduler services afterwards: they read the
// mode at startup.
func multiTenancy(ctx context.Context, pool *pgxpool.Pool, args []string, log *slog.Logger) error {
	if len(args) != 1 {
		return fmt.Errorf("usage: governedcodectl multi-tenancy enable|disable|status")
	}
	switch args[0] {
	case "enable", "disable":
		if _, err := pool.Exec(ctx, `SELECT governedcode_set_multi_tenant($1)`, args[0] == "enable"); err != nil {
			return err
		}
		log.Info("multi-tenancy changed; restart the api, jobs and scheduler services", "enabled", args[0] == "enable")
		fallthrough
	case "status":
		on, err := tenancy.MultiTenant(ctx, pool)
		if err != nil {
			return err
		}
		gaps, err := tenancy.RLSGaps(ctx, pool)
		if err != nil {
			return err
		}
		fmt.Printf("multi_tenant=%t rls_gaps=%d\n", on, len(gaps))
		for _, g := range gaps {
			fmt.Println("  not isolated:", g)
		}
		return nil
	}
	return fmt.Errorf("usage: governedcodectl multi-tenancy enable|disable|status")
}

// installationAdmin grants, revokes or lists installation administrators. A person
// is identified by the identity-provider subject of any of their users
// rows, so they must have signed in once.
func installationAdmin(ctx context.Context, pool *pgxpool.Pool, args []string, log *slog.Logger) error {
	if len(args) == 1 && args[0] == "list" {
		admins, err := tenancy.ListInstallationAdmins(ctx, pool)
		if err != nil {
			return err
		}
		for _, a := range admins {
			fmt.Printf("%s\t%s\t%s\n", a.Email, a.Subject, a.CreatedAt.Format(time.RFC3339))
		}
		return nil
	}
	if len(args) != 2 || (args[0] != "grant" && args[0] != "revoke") {
		return fmt.Errorf("usage: governedcodectl installation-admin grant|revoke <email> | list")
	}
	email := strings.ToLower(strings.TrimSpace(args[1]))
	rows, err := pool.Query(ctx, `SELECT DISTINCT keycloak_subject FROM users WHERE email = $1 AND keycloak_subject IS NOT NULL`, email)
	if err != nil {
		return err
	}
	subs, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	if len(subs) != 1 {
		return fmt.Errorf("found %d identities for %s; the person must have signed in once (and the email must be unambiguous)", len(subs), email)
	}
	var changed bool
	if args[0] == "grant" {
		changed, err = tenancy.GrantInstallationAdmin(ctx, pool, subs[0], email, "governedcodectl")
	} else {
		changed, err = tenancy.RevokeInstallationAdmin(ctx, pool, subs[0])
	}
	if err != nil {
		return err
	}
	_ = tenancy.WriteInstallationAudit(ctx, pool, tenancy.InstallationAuditEntry{ActorSubject: "governedcodectl", Action: "installation_admin." + args[0],
		Metadata: map[string]any{"email": email, "changed": changed}})
	log.Info("installation administrator updated", "action", args[0], "email", email, "changed", changed)
	return nil
}

func listOrganizations(ctx context.Context, pool *pgxpool.Pool) error {
	orgs, err := tenancy.ListOrganizations(ctx, pool)
	if err != nil {
		return err
	}
	for _, o := range orgs {
		fmt.Printf("%s\t%s\t%s\tusers=%d\trepositories=%d\t%s\n", o.Slug, o.Status, o.ID, o.Users, o.Repositories, o.Name)
	}
	return nil
}

// workerTokens manages organization worker registration tokens
// (internal/scans/worker_tokens.go).
func workerTokens(ctx context.Context, pool *pgxpool.Pool, args []string, log *slog.Logger) error {
	const use = "usage: governedcodectl worker-tokens create <org-slug> <name> [expires-in-days] | list <org-slug> | revoke <org-slug> <id> [--revoke-workers]"
	if len(args) < 2 {
		return errors.New(use)
	}
	o, err := tenancy.GetOrganizationBySlug(ctx, pool, args[1])
	if err != nil {
		return fmt.Errorf("organization %q: %w", args[1], err)
	}
	ctx = tenant.WithOrg(ctx, o.ID)
	switch {
	case args[0] == "list" && len(args) == 2:
		toks, err := scans.ListRegistrationTokens(ctx, pool, o.ID)
		if err != nil {
			return err
		}
		for _, t := range toks {
			state := "active"
			switch {
			case t.RevokedAt != nil:
				state = "revoked"
			case t.ExpiresAt != nil && t.ExpiresAt.Before(time.Now()):
				state = "expired"
			}
			fmt.Printf("%s\t%s\t%s\tworkers=%d\t%s\n", t.ID, state, t.CreatedAt.Format(time.RFC3339), t.Workers, t.Name)
		}
		return nil
	case args[0] == "create" && (len(args) == 3 || len(args) == 4):
		var ttl time.Duration
		if len(args) == 4 {
			days, err := strconv.Atoi(args[3])
			if err != nil || days < 1 || days > 3650 {
				return errors.New("expires-in-days must be between 1 and 3650")
			}
			ttl = time.Duration(days) * 24 * time.Hour
		}
		var t scans.RegistrationToken
		err := db.InTx(ctx, pool, func(tx pgx.Tx) error {
			var err error
			if t, err = scans.CreateRegistrationToken(ctx, tx, o.ID, args[2], ttl, nil); err != nil {
				return err
			}
			return audit.Write(ctx, tx, audit.Entry{OrganizationID: o.ID, ActorEmail: "governedcodectl", Action: "worker_registration_token.create",
				TargetType: "worker_registration_token", TargetID: t.ID.String(), Metadata: map[string]any{"name": t.Name, "expires_at": t.ExpiresAt}})
		})
		if err != nil {
			return err
		}
		log.Info("worker registration token created; it is shown only once", "organization", o.Slug, "id", t.ID)
		// The secret goes to stdout alone, for scripts.
		fmt.Println(t.Token)
		return nil
	case args[0] == "revoke" && (len(args) == 3 || (len(args) == 4 && args[3] == "--revoke-workers")):
		id, err := uuid.Parse(args[2])
		if err != nil {
			return errors.New("revoke: the token id must be a UUID (see worker-tokens list)")
		}
		var n int64
		err = db.InTx(ctx, pool, func(tx pgx.Tx) error {
			var name string
			var err error
			if name, n, err = scans.RevokeRegistrationToken(ctx, tx, o.ID, id, len(args) == 4); err != nil {
				return err
			}
			return audit.Write(ctx, tx, audit.Entry{OrganizationID: o.ID, ActorEmail: "governedcodectl", Action: "worker_registration_token.revoke",
				TargetType: "worker_registration_token", TargetID: id.String(), Metadata: map[string]any{"name": name, "workers_revoked": n}})
		})
		if err != nil {
			return err
		}
		log.Info("worker registration token revoked", "organization", o.Slug, "id", id, "workers_revoked", n)
		return nil
	}
	return errors.New(use)
}

// rollups maintains the finding rollups (migration 00072, docs/OPERATIONS.md
// "Aggregate pages"). Runs as the schema owner, like migrate.
func rollups(ctx context.Context, pool *pgxpool.Pool, args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("usage: governedcodectl rollups rebuild|compact|verify")
	}
	t := time.Now()
	switch args[0] {
	case "rebuild":
		n, err := rollup.Rebuild(ctx, pool)
		if err != nil {
			return err
		}
		fmt.Printf("finding rollups rebuilt: %d findings in %.1f s\n", n, time.Since(t).Seconds())
	case "compact":
		n, err := rollup.CompactAll(ctx, pool, 50000)
		if err != nil {
			return err
		}
		fmt.Printf("finding rollup log folded: %d rows in %.1f s\n", n, time.Since(t).Seconds())
	case "verify":
		diffs, err := rollup.Verify(ctx, pool)
		if err != nil {
			return err
		}
		for _, d := range diffs {
			fmt.Println(d)
		}
		if len(diffs) > 0 {
			return fmt.Errorf("%d rollup rows differ from the findings table; run governedcodectl rollups rebuild", len(diffs))
		}
		fmt.Printf("finding rollups match the findings table (%.1f s)\n", time.Since(t).Seconds())
	default:
		return fmt.Errorf("usage: governedcodectl rollups rebuild|compact|verify")
	}
	return nil
}

// upgradeDatabase runs (or with dryRun prints) the 4.0 database step. done
// reports whether the database already has the Governed Code names.
func upgradeDatabase(ctx context.Context, cfg *config.Config, log *slog.Logger, dryRun bool) (done bool, err error) {
	superURL := os.Getenv("GOVERNED_CODE_UPGRADE_DATABASE_URL")
	if superURL == "" {
		if upgrade.LegacyPresent(ctx, cfg.DatabaseURL) {
			return false, upgrade.ErrNeedSuperuser
		}
		if dryRun {
			fmt.Println("4.0 database upgrade: no superuser connection configured (GOVERNED_CODE_UPGRADE_DATABASE_URL); no PATHOS 3.x names found with the configured role.")
		}
		return true, nil
	}
	target, err := upgrade.TargetFromURL(cfg.DatabaseURL, os.Getenv("GOVERNED_CODE_DB_APP_PASSWORD"))
	if err != nil {
		return false, err
	}
	connect, err := upgrade.SuperuserConnector(superURL)
	if err != nil {
		return false, err
	}
	// The superuser connection may come up after the container starts.
	deadline := time.Now().Add(60 * time.Second)
	for {
		c, cerr := connect(ctx, "postgres")
		if cerr == nil {
			_ = c.Close(ctx)
			break
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			return false, fmt.Errorf("connect with GOVERNED_CODE_UPGRADE_DATABASE_URL: %w", cerr)
		}
		log.Warn("waiting for database (superuser)", "err", cerr)
		time.Sleep(2 * time.Second)
	}
	if dryRun {
		acts, err := upgrade.Plan(ctx, connect, target)
		if err != nil {
			return false, err
		}
		fmt.Print(upgrade.Describe(acts))
		for _, a := range acts {
			for _, s := range a.SQL {
				if len(s) > 160 {
					s = s[:157] + "..."
				}
				fmt.Printf("       %s\n", strings.ReplaceAll(s, "\n", " "))
			}
		}
		return len(acts) == 0, nil
	}
	n, err := upgrade.Apply(ctx, connect, target, log)
	if err == nil && n == 0 {
		log.Info("4.0 database upgrade: nothing to do")
	}
	return err == nil, err
}

func upgradeCmd(ctx context.Context, pool *pgxpool.Pool, cfg *config.Config, args []string, log *slog.Logger) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: governedcodectl upgrade plan|status|reencrypt [--dry-run]")
	}
	switch args[0] {
	case "status":
		st, err := upgrade.GetStatus(ctx, pool)
		if err != nil {
			return err
		}
		fmt.Printf("rows still encrypted under the PATHOS 3.x label: secrets=%d ai_evidence_payloads=%d\n", st.LegacySecrets, st.LegacyPayloads)
		return nil
	case "reencrypt":
		dry := len(args) > 1 && args[1] == "--dry-run"
		kr, err := crypto.NewKeyring(cfg.MasterKeys)
		if err != nil {
			return err
		}
		rep, ran, err := upgrade.Reencrypt(ctx, pool, kr, 200, dry)
		if err != nil {
			return err
		}
		if !ran {
			return fmt.Errorf("another re-encryption run is in progress (jobs service); try again later")
		}
		verb := "re-encrypted"
		if dry {
			verb = "would re-encrypt"
		}
		fmt.Printf("%s: secrets=%d ai_evidence_payloads=%d relabeled=%d failed=%d remaining=%d\n",
			verb, rep.SecretsDone, rep.PayloadsDone, rep.Relabeled, len(rep.Failed), rep.Remaining)
		for _, id := range rep.Failed {
			fmt.Printf("  cannot decrypt %s (%s)\n", id, upgrade.CodeReencrypt)
		}
		if len(rep.Failed) > 0 {
			return fmt.Errorf("%d row(s) open under neither label", len(rep.Failed))
		}
		return nil
	}
	return fmt.Errorf("unknown upgrade command %q", args[0])
}
