package upgrade

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"governedcode/internal/ai"
	"governedcode/internal/platform/crypto"
	"governedcode/internal/platform/tenant"
	"governedcode/internal/secrets"
)

// CodeReencrypt is the catalogue code of re-encryption failures.
const CodeReencrypt = "GC-PLAT-1403"

// Status counts the rows still sealed with the PATHOS 3.x label.
type Status struct {
	LegacySecrets  int `json:"legacy_secrets"`
	LegacyPayloads int `json:"legacy_ai_evidence_payloads"`
}

// Remaining is the number of rows left.
func (s Status) Remaining() int { return s.LegacySecrets + s.LegacyPayloads }

// GetStatus counts the legacy rows of every organization.
func GetStatus(ctx context.Context, pool *pgxpool.Pool) (Status, error) {
	var s Status
	err := pool.QueryRow(tenant.WithSystem(ctx), `SELECT
		(SELECT count(*) FROM secrets WHERE aad_version = 1),
		(SELECT count(*) FROM ai_evidence_payloads WHERE aad_version = 1)`).Scan(&s.LegacySecrets, &s.LegacyPayloads)
	return s, err
}

// Report is the outcome of one re-encryption run.
type Report struct {
	DryRun          bool        `json:"dry_run"`
	SecretsDone     int         `json:"secrets_reencrypted"`
	PayloadsDone    int         `json:"ai_evidence_payloads_reencrypted"`
	Relabeled       int         `json:"relabeled"`
	Failed          []uuid.UUID `json:"failed"`
	Remaining       int         `json:"remaining"`
	DurationSeconds float64     `json:"duration_seconds"`
}

// reencryptLock serializes runs across jobs replicas (pg advisory lock key).
const reencryptLock = 0x47430401 // "GC" 4.0 #1

// Reencrypt moves every secret and AI evidence payload sealed with the
// PATHOS 3.x label to the current label, in batches of batch rows (one
// transaction per batch, rows locked with SKIP LOCKED, so it can run while
// the platform is in use and resumes where it stopped). dryRun only checks
// that each row opens. The run is recorded in installation_audit_logs
// (action upgrade.reencrypt). ok is false when another run holds the lock.
func Reencrypt(ctx context.Context, pool *pgxpool.Pool, keys *crypto.Keyring, batch int, dryRun bool) (rep Report, ok bool, err error) {
	if batch <= 0 {
		batch = 200
	}
	ctx = tenant.WithSystem(ctx)
	conn, err := pool.Acquire(ctx)
	if err != nil {
		return rep, false, err
	}
	defer conn.Release()
	if err := conn.QueryRow(ctx, `SELECT pg_try_advisory_lock($1)`, reencryptLock).Scan(&ok); err != nil || !ok {
		return rep, false, err
	}
	defer conn.Exec(context.Background(), `SELECT pg_advisory_unlock($1)`, reencryptLock) //nolint:errcheck // released with the session anyway

	start := time.Now()
	rep.DryRun = dryRun
	store := &secrets.Store{Keys: keys}
	for after := uuid.Nil; ; {
		var res secrets.ReencryptResult
		var last uuid.UUID
		err := pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
			var e error
			res, last, e = store.ReencryptLegacy(ctx, tx, after, batch, dryRun)
			return e
		})
		if err != nil {
			return rep, true, record(ctx, pool, rep, err)
		}
		rep.SecretsDone += res.Reencrypted
		rep.Relabeled += res.Relabeled
		rep.Failed = append(rep.Failed, res.Failed...)
		if last == after {
			break
		}
		after = last
	}
	for after := uuid.Nil; ; {
		var done, relabeled int
		var failed []uuid.UUID
		var last uuid.UUID
		err := pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
			var e error
			done, relabeled, failed, last, e = ai.ReencryptLegacyPayloads(ctx, tx, keys, after, batch, dryRun)
			return e
		})
		if err != nil {
			return rep, true, record(ctx, pool, rep, err)
		}
		rep.PayloadsDone += done
		rep.Relabeled += relabeled
		rep.Failed = append(rep.Failed, failed...)
		if last == after {
			break
		}
		after = last
	}
	st, err := GetStatus(ctx, pool)
	if err != nil {
		return rep, true, err
	}
	rep.Remaining = st.Remaining()
	rep.DurationSeconds = time.Since(start).Seconds()
	return rep, true, record(ctx, pool, rep, nil)
}

// record writes the run to the installation audit log (not for dry runs
// and not for runs that found nothing to do).
func record(ctx context.Context, pool *pgxpool.Pool, rep Report, runErr error) error {
	if rep.DryRun || (runErr == nil && rep.SecretsDone+rep.PayloadsDone+rep.Relabeled+len(rep.Failed) == 0) {
		return runErr
	}
	outcome := "success"
	if runErr != nil || len(rep.Failed) > 0 {
		outcome = "failure"
	}
	md := map[string]any{"report": rep}
	if runErr != nil {
		md["error"] = runErr.Error()
		md["error_code"] = CodeReencrypt
	} else if len(rep.Failed) > 0 {
		md["error_code"] = CodeReencrypt
	}
	b, err := json.Marshal(md)
	if err != nil {
		return err
	}
	host, _ := os.Hostname()
	_, err = pool.Exec(tenant.WithSystem(ctx), `INSERT INTO installation_audit_logs (id, actor_subject, actor_email, action, outcome, metadata)
		VALUES ($1, $2, '', 'upgrade.reencrypt', $3, $4)`, uuid.Must(uuid.NewV7()), "system:"+host, outcome, b)
	if runErr != nil {
		return runErr
	}
	return err
}

// RunBackground re-encrypts PATHOS 3.x data from the jobs service: shortly
// after start, then every interval while rows are left. It stops checking
// once nothing is left (a restart checks again).
func RunBackground(ctx context.Context, pool *pgxpool.Pool, keys *crypto.Keyring, log *slog.Logger, interval time.Duration) {
	timer := time.NewTimer(30 * time.Second)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		st, err := GetStatus(ctx, pool)
		if err != nil {
			log.Error("re-encryption of PATHOS 3.x data: status", "err", err, "error_code", CodeReencrypt)
			timer.Reset(interval)
			continue
		}
		if st.Remaining() == 0 {
			log.Debug("re-encryption of PATHOS 3.x data: nothing left")
			return
		}
		log.Info("re-encryption of PATHOS 3.x data: starting", "legacy_secrets", st.LegacySecrets, "legacy_ai_evidence_payloads", st.LegacyPayloads)
		rep, ran, err := Reencrypt(ctx, pool, keys, 200, false)
		switch {
		case err != nil:
			log.Error("re-encryption of PATHOS 3.x data failed; retried later", "err", err, "error_code", CodeReencrypt)
		case !ran:
			log.Info("re-encryption of PATHOS 3.x data: another jobs replica is running it")
		case len(rep.Failed) > 0:
			log.Warn("re-encryption of PATHOS 3.x data: rows open under neither label (still readable rows were re-encrypted)",
				"failed", len(rep.Failed), "remaining", rep.Remaining, "error_code", CodeReencrypt)
		default:
			log.Info("re-encryption of PATHOS 3.x data: done", "secrets", rep.SecretsDone, "ai_evidence_payloads", rep.PayloadsDone,
				"relabeled", rep.Relabeled, "remaining", rep.Remaining)
		}
		if err == nil && ran && rep.Remaining == 0 {
			return
		}
		timer.Reset(interval)
	}
}

// Describe formats a plan for the dry run.
func Describe(acts []Action) string {
	if len(acts) == 0 {
		return "4.0 database upgrade: nothing to do (names are already the Governed Code names)\n"
	}
	out := fmt.Sprintf("4.0 database upgrade: %d step(s) left\n", len(acts))
	for i, a := range acts {
		out += fmt.Sprintf("%3d. %s\n", i+1, a)
	}
	return out
}
