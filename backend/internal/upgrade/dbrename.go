// Package upgrade moves a PATHOS 3.x installation to Governed Code 4.0.
//
// Database step (run by `governedcodectl migrate` before the migrations,
// with a superuser connection, GOVERNED_CODE_UPGRADE_DATABASE_URL):
//
//  1. roles pathos_owner and pathos_app are renamed to governedcode_owner and
//     governedcode_app. A rename keeps the role's OID, so every grant, owner,
//     default privilege and row-level security policy (stored by OID) stays
//     correct; SCRAM passwords survive a rename (an MD5 password is cleared
//     and set again from the configuration).
//  2. database pathos is renamed to governedcode (new connections are
//     refused while the other sessions are ended, then allowed again).
//  3. in the renamed database, functions, triggers, policies and relations
//     whose names start with pathos_ are renamed, and every function whose
//     body names an old identifier (a function, a role or a pathos.*
//     setting) is recreated from its own definition with the new names
//     (CREATE OR REPLACE keeps the OID, owner and grants, so triggers and
//     policies that use it are unchanged).
//
// Every step checks the catalog first, so the step is idempotent and resumes
// after a failure. Plan lists what is left without changing anything.
//
// Re-encryption job (jobs service, also `governedcodectl upgrade reencrypt`):
// see reencrypt.go.
package upgrade

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// Names of the PATHOS 3.x objects and their Governed Code names.
const (
	LegacyDatabase = "pathos"
	LegacyPrefix   = "pathos_"
	NewPrefix      = "governedcode_"
)

// Codes of the error catalogue (internal/platform/diag).
const (
	CodeStepFailed    = "GC-PLAT-1404"
	CodeNeedSuperuser = "GC-PLAT-1405"
)

// ErrNeedSuperuser: the database still has PATHOS 3.x names and no
// superuser connection is configured.
var ErrNeedSuperuser = errors.New(CodeNeedSuperuser + ": the database still uses the PATHOS 3.x names (role pathos_owner / database pathos); " +
	"set GOVERNED_CODE_UPGRADE_DATABASE_URL to a superuser connection for the first 4.0 start (docs/UPGRADING-4.0.md)")

// Action is one change of the database step.
type Action struct {
	Database string // "" = maintenance database (roles, databases)
	Desc     string
	SQL      []string
	// Retry: statements that fail while other sessions are connected
	// (database rename) are retried.
	Retry bool
}

func (a Action) String() string {
	where := "cluster"
	if a.Database != "" {
		where = "database " + a.Database
	}
	return fmt.Sprintf("[%s] %s", where, a.Desc)
}

// Target describes the Governed Code names the configuration expects.
type Target struct {
	Database  string // from GOVERNED_CODE_DATABASE_URL, e.g. governedcode
	OwnerRole string // the user of GOVERNED_CODE_DATABASE_URL of migrate, e.g. governedcode_owner
	AppRole   string // governedcode_app
	// Passwords to restore when a rename cleared an MD5 password (optional).
	OwnerPassword, AppPassword string
}

// TargetFromURL derives the target names from the owner connection URL used
// for migrations.
func TargetFromURL(ownerURL, appPassword string) (Target, error) {
	u, err := url.Parse(ownerURL)
	if err != nil || u.User == nil {
		return Target{}, fmt.Errorf("GOVERNED_CODE_DATABASE_URL: cannot read the role and database name")
	}
	t := Target{Database: strings.TrimPrefix(u.Path, "/"), OwnerRole: u.User.Username(), AppRole: NewPrefix + "app", AppPassword: appPassword}
	t.OwnerPassword, _ = u.User.Password()
	if t.Database == "" || t.OwnerRole == "" {
		return Target{}, fmt.Errorf("GOVERNED_CODE_DATABASE_URL: role and database name are required")
	}
	return t, nil
}

// legacyName maps a Governed Code name to its PATHOS 3.x name ("" when the
// name has no Governed Code part, e.g. a custom role name).
func legacyName(n string) string {
	if !strings.Contains(n, "governedcode") {
		return ""
	}
	return strings.ReplaceAll(n, "governedcode", "pathos")
}

// Connector opens a superuser connection to a database of the cluster.
type Connector func(ctx context.Context, database string) (*pgx.Conn, error)

// SuperuserConnector returns a Connector for the superuser URL (its
// database is replaced per connection).
func SuperuserConnector(superURL string) (Connector, error) {
	base, err := url.Parse(superURL)
	if err != nil || base.Host == "" {
		return nil, errors.New("GOVERNED_CODE_UPGRADE_DATABASE_URL is not a valid postgres:// URL")
	}
	return func(ctx context.Context, database string) (*pgx.Conn, error) {
		u := *base
		if database != "" {
			u.Path = "/" + database
		}
		return pgx.Connect(ctx, u.String())
	}, nil
}

func exists(ctx context.Context, c *pgx.Conn, sql string, args ...any) (bool, error) {
	var ok bool
	err := c.QueryRow(ctx, "SELECT EXISTS ("+sql+")", args...).Scan(&ok)
	return ok, err
}

// Plan lists the actions left. It never changes anything.
func Plan(ctx context.Context, connect Connector, t Target) ([]Action, error) {
	maint, err := connect(ctx, "postgres")
	if err != nil {
		return nil, fmt.Errorf("connect as superuser: %w", err)
	}
	defer maint.Close(ctx)
	var acts []Action

	for _, role := range []string{t.OwnerRole, t.AppRole} {
		old := legacyName(role)
		if old == "" {
			continue
		}
		hasOld, err := exists(ctx, maint, `SELECT 1 FROM pg_roles WHERE rolname = $1`, old)
		if err != nil {
			return nil, err
		}
		hasNew, err := exists(ctx, maint, `SELECT 1 FROM pg_roles WHERE rolname = $1`, role)
		if err != nil {
			return nil, err
		}
		switch {
		case hasOld && hasNew:
			return nil, fmt.Errorf("%s: both roles %s and %s exist; rename or drop one of them by hand (docs/UPGRADING-4.0.md)", CodeStepFailed, old, role)
		case hasOld:
			acts = append(acts, Action{Desc: fmt.Sprintf("rename role %s to %s", old, role),
				SQL: []string{fmt.Sprintf("ALTER ROLE %s RENAME TO %s", pgx.Identifier{old}.Sanitize(), pgx.Identifier{role}.Sanitize())}})
		}
	}

	if oldDB := legacyName(t.Database); oldDB != "" {
		hasOld, err := exists(ctx, maint, `SELECT 1 FROM pg_database WHERE datname = $1`, oldDB)
		if err != nil {
			return nil, err
		}
		hasNew, err := exists(ctx, maint, `SELECT 1 FROM pg_database WHERE datname = $1`, t.Database)
		if err != nil {
			return nil, err
		}
		switch {
		case hasOld && hasNew:
			return nil, fmt.Errorf("%s: both databases %s and %s exist; keep the one with the data and drop the other (docs/UPGRADING-4.0.md)", CodeStepFailed, oldDB, t.Database)
		case hasOld:
			o, n := pgx.Identifier{oldDB}.Sanitize(), pgx.Identifier{t.Database}.Sanitize()
			acts = append(acts, Action{Desc: fmt.Sprintf("rename database %s to %s (other sessions on %s are ended)", oldDB, t.Database, oldDB), Retry: true,
				SQL: []string{
					fmt.Sprintf("ALTER DATABASE %s WITH ALLOW_CONNECTIONS false", o),
					fmt.Sprintf("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = %s AND pid <> pg_backend_pid()", quoteLiteral(oldDB)),
					fmt.Sprintf("ALTER DATABASE %s RENAME TO %s", o, n),
					fmt.Sprintf("ALTER DATABASE %s WITH ALLOW_CONNECTIONS true", n),
				}})
			// The schema step needs the renamed database; plan it from the
			// old one (same objects).
			more, err := schemaPlan(ctx, connect, oldDB, t.Database)
			if err != nil {
				return nil, err
			}
			return append(acts, more...), nil
		case hasNew:
			// Resume: a rename that stopped before connections were allowed again.
			var allow bool
			if err := maint.QueryRow(ctx, `SELECT datallowconn FROM pg_database WHERE datname = $1`, t.Database).Scan(&allow); err != nil {
				return nil, err
			}
			if !allow {
				acts = append(acts, Action{Desc: "allow connections to " + t.Database + " again (an earlier rename stopped half-way)",
					SQL: []string{fmt.Sprintf("ALTER DATABASE %s WITH ALLOW_CONNECTIONS true", pgx.Identifier{t.Database}.Sanitize())}})
			}
		}
	}
	more, err := schemaPlan(ctx, connect, t.Database, t.Database)
	if err != nil {
		return nil, err
	}
	return append(acts, more...), nil
}

// schemaPlan plans the object renames of one database. readDB is where the
// catalog is read; the actions run on applyDB.
func schemaPlan(ctx context.Context, connect Connector, readDB, applyDB string) ([]Action, error) {
	c, err := connect(ctx, readDB)
	if err != nil {
		// A database that does not exist yet (fresh install before the
		// init script) has nothing to rename.
		return nil, fmt.Errorf("connect to database %s: %w", readDB, err)
	}
	defer c.Close(ctx)
	var acts []Action
	add := func(desc, sql string) { acts = append(acts, Action{Database: applyDB, Desc: desc, SQL: []string{sql}}) }

	// Functions named pathos_*.
	rows, err := c.Query(ctx, `SELECT p.oid::regprocedure::text, p.proname FROM pg_proc p
		JOIN pg_namespace n ON n.oid = p.pronamespace AND n.nspname = 'public'
		WHERE p.proname LIKE 'pathos\_%' ORDER BY 1`)
	if err != nil {
		return nil, err
	}
	type fn struct{ sig, name string }
	fns, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (fn, error) {
		var f fn
		return f, r.Scan(&f.sig, &f.name)
	})
	if err != nil {
		return nil, err
	}
	for _, f := range fns {
		nn := NewPrefix + strings.TrimPrefix(f.name, LegacyPrefix)
		add(fmt.Sprintf("rename function %s to %s", f.sig, nn), fmt.Sprintf("ALTER FUNCTION %s RENAME TO %s", f.sig, pgx.Identifier{nn}.Sanitize()))
	}

	// Triggers, policies and relations (tables, indexes, sequences, views).
	type obj struct{ kind, name, table string }
	rows, err = c.Query(ctx, `
		SELECT 'trigger', t.tgname, t.tgrelid::regclass::text FROM pg_trigger t
		  JOIN pg_class r ON r.oid = t.tgrelid JOIN pg_namespace n ON n.oid = r.relnamespace AND n.nspname = 'public'
		  WHERE NOT t.tgisinternal AND t.tgname LIKE 'pathos\_%'
		UNION ALL
		SELECT 'policy', p.polname, p.polrelid::regclass::text FROM pg_policy p
		  JOIN pg_class r ON r.oid = p.polrelid JOIN pg_namespace n ON n.oid = r.relnamespace AND n.nspname = 'public'
		  WHERE p.polname LIKE 'pathos\_%'
		UNION ALL
		SELECT 'relation', c.relname, '' FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace AND n.nspname = 'public'
		  WHERE c.relname LIKE 'pathos\_%' AND c.relkind IN ('r', 'p', 'i', 'S', 'v', 'm')
		ORDER BY 1, 2`)
	if err != nil {
		return nil, err
	}
	objs, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (obj, error) {
		var o obj
		return o, r.Scan(&o.kind, &o.name, &o.table)
	})
	if err != nil {
		return nil, err
	}
	for _, o := range objs {
		nn := pgx.Identifier{NewPrefix + strings.TrimPrefix(o.name, LegacyPrefix)}.Sanitize()
		on := pgx.Identifier{o.name}.Sanitize()
		switch o.kind {
		case "trigger":
			add("rename trigger "+o.name+" on "+o.table, fmt.Sprintf("ALTER TRIGGER %s ON %s RENAME TO %s", on, o.table, nn))
		case "policy":
			add("rename policy "+o.name+" on "+o.table, fmt.Sprintf("ALTER POLICY %s ON %s RENAME TO %s", on, o.table, nn))
		default:
			add("rename relation "+o.name, fmt.Sprintf("ALTER TABLE %s RENAME TO %s", on, nn)) // ALTER TABLE renames any relation kind
		}
	}

	// Function bodies that name old identifiers. Read after the renames
	// above have been planned: the definition is rewritten as a whole.
	rows, err = c.Query(ctx, `SELECT p.oid::regprocedure::text, pg_get_functiondef(p.oid) FROM pg_proc p
		JOIN pg_namespace n ON n.oid = p.pronamespace AND n.nspname = 'public'
		WHERE p.prokind = 'f' AND (p.prosrc ~ 'pathos_' OR p.prosrc ~ '''pathos\.' OR p.proname LIKE 'pathos\_%') ORDER BY 1`)
	if err != nil {
		return nil, err
	}
	type def struct{ sig, src string }
	defs, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (def, error) {
		var d def
		return d, r.Scan(&d.sig, &d.src)
	})
	if err != nil {
		return nil, err
	}
	for _, d := range defs {
		nd := RewriteDefinition(d.src)
		if nd == d.src {
			continue
		}
		acts = append(acts, Action{Database: applyDB, Desc: "recreate function " + RewriteDefinition(d.sig) + " with the new names", SQL: []string{nd}})
	}
	return acts, nil
}

var (
	legacyIdentRe = regexp.MustCompile(`\bpathos_`)
	legacyGUCRe   = regexp.MustCompile(`'pathos\.`)
)

// RewriteDefinition maps the PATHOS 3.x identifiers in a function
// definition to their Governed Code names: pathos_<x> (functions, roles)
// and 'pathos.<setting>' (session settings). Values such as scanner keys
// (pathos-reach) are data and stay unchanged.
func RewriteDefinition(src string) string {
	src = legacyIdentRe.ReplaceAllString(src, NewPrefix)
	return legacyGUCRe.ReplaceAllString(src, "'governedcode.")
}

func quoteLiteral(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

// Apply runs the database step: plans, then executes every action in order
// (one transaction per action; the database rename runs outside a
// transaction and is retried while other sessions reconnect). It ends by
// restoring passwords that a rename cleared.
func Apply(ctx context.Context, connect Connector, t Target, log *slog.Logger) (int, error) {
	acts, err := Plan(ctx, connect, t)
	if err != nil {
		return 0, err
	}
	if len(acts) == 0 {
		return 0, nil
	}
	log.Info("4.0 database upgrade: starting", "actions", len(acts))
	conns := map[string]*pgx.Conn{}
	defer func() {
		for _, c := range conns {
			_ = c.Close(context.Background())
		}
	}()
	get := func(db string) (*pgx.Conn, error) {
		if db == "" {
			db = "postgres"
		}
		if c, ok := conns[db]; ok {
			return c, nil
		}
		c, err := connect(ctx, db)
		if err != nil {
			return nil, err
		}
		conns[db] = c
		return c, nil
	}
	for i, a := range acts {
		c, err := get(a.Database)
		if err != nil {
			return i, fmt.Errorf("%s: %s: %w", CodeStepFailed, a, err)
		}
		if a.Retry {
			err = runRetry(ctx, c, a.SQL, log)
		} else {
			err = pgx.BeginFunc(ctx, c, func(tx pgx.Tx) error {
				for _, s := range a.SQL {
					if _, err := tx.Exec(ctx, s); err != nil {
						return err
					}
				}
				return nil
			})
		}
		if err != nil {
			return i, fmt.Errorf("%s: %s: %w", CodeStepFailed, a, err)
		}
		log.Info("4.0 database upgrade: done step", "step", a.String())
	}
	if err := restorePasswords(ctx, conns, connect, t, log); err != nil {
		return len(acts), err
	}
	log.Info("4.0 database upgrade: done", "actions", len(acts))
	return len(acts), nil
}

// runRetry runs a database rename: refuse new connections, end the other
// sessions, rename, allow connections. Sessions that reconnect in between
// make the rename fail; it is retried for up to a minute.
func runRetry(ctx context.Context, c *pgx.Conn, stmts []string, log *slog.Logger) error {
	var last error
	for attempt := 1; attempt <= 30; attempt++ {
		last = nil
		for _, s := range stmts {
			if _, err := c.Exec(ctx, s); err != nil {
				last = err
				break
			}
		}
		if last == nil {
			return nil
		}
		log.Warn("4.0 database upgrade: database rename retried (sessions still connected)", "attempt", attempt, "err", last)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
	return last
}

// restorePasswords sets the configured password on a renamed role whose
// password was cleared (MD5 passwords use the role name as salt).
func restorePasswords(ctx context.Context, conns map[string]*pgx.Conn, connect Connector, t Target, log *slog.Logger) error {
	c, ok := conns["postgres"]
	if !ok {
		var err error
		if c, err = connect(ctx, "postgres"); err != nil {
			return err
		}
		conns["postgres"] = c
	}
	for role, pw := range map[string]string{t.OwnerRole: t.OwnerPassword, t.AppRole: t.AppPassword} {
		if pw == "" {
			continue
		}
		var cleared bool
		err := c.QueryRow(ctx, `SELECT rolpassword IS NULL FROM pg_authid WHERE rolname = $1`, role).Scan(&cleared)
		if errors.Is(err, pgx.ErrNoRows) || !cleared {
			continue
		}
		if err != nil {
			return err
		}
		if _, err := c.Exec(ctx, fmt.Sprintf("ALTER ROLE %s PASSWORD %s", pgx.Identifier{role}.Sanitize(), quoteLiteral(pw))); err != nil {
			return fmt.Errorf("%s: restore the password of %s: %w", CodeStepFailed, role, err)
		}
		log.Info("4.0 database upgrade: password restored after the rename (it was MD5)", "role", role)
	}
	return nil
}

// LegacyPresent reports, with an owner (non-superuser) connection string,
// whether the cluster still has the PATHOS 3.x names: used to explain a
// failing connection when no superuser URL is configured.
func LegacyPresent(ctx context.Context, ownerURL string) bool {
	u, err := url.Parse(ownerURL)
	if err != nil || u.User == nil {
		return false
	}
	old := legacyName(u.User.Username())
	if old == "" {
		return false
	}
	pw, _ := u.User.Password()
	u.User = url.UserPassword(old, pw)
	if db := legacyName(strings.TrimPrefix(u.Path, "/")); db != "" {
		u.Path = "/" + db
	}
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	c, err := pgx.Connect(cctx, u.String())
	if err != nil {
		return false
	}
	_ = c.Close(ctx)
	return true
}
