// Package keyrotation runs the master key rotation of stored objects:
// it rewraps the data keys of source archives, source snapshots and Human
// Eye evidence files (the encrypted source store) under the current master
// key, so previous master keys can be removed.
//
// The run is batched and resumable: after every batch it appends a
// checkpoint to the installation audit log (append-only), which is also the
// audit trail of the run. A run that stops (error, signal, crash) resumes
// after the last checkpointed object; objects already on the current key are
// skipped anyway, so resuming from an older checkpoint is safe.
package keyrotation

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"

	"governedcode/internal/platform/crypto"
	"governedcode/internal/platform/db"
	"governedcode/internal/platform/sourcestore"
	"governedcode/internal/tenancy"
)

// Installation audit actions of a source store rewrap run.
const (
	ActionStarted   = "master_key.rewrap_sources.started"
	ActionBatch     = "master_key.rewrap_sources.batch"
	ActionCompleted = "master_key.rewrap_sources.completed"
	ActionFailed    = "master_key.rewrap_sources.failed"
)

// Error codes logged by the run (backend/internal/platform/diag).
const (
	CodeObjectUnreadable = "GC-PLAT-1014"
	CodeRunFailed        = "GC-PLAT-1015"
)

// Store is one store to rewrap; Name identifies it in checkpoints
// ("s3", "disk").
type Store struct {
	Name  string
	Store sourcestore.Rewrapper
}

// Options controls RewrapSources.
type Options struct {
	BatchSize int
	// DryRun only reports what is left on previous key versions; it
	// writes nothing (no objects, no audit entries).
	DryRun bool
	// Restart ignores the last checkpoint and scans from the beginning.
	Restart bool
	// Actor names who started the run in the audit log.
	Actor string
}

// Result is the outcome for one store.
type Result struct {
	Store        string
	ResumedAfter string
	Stats        sourcestore.RewrapStats
}

// Done reports whether no object of the store needs a previous key.
func (r Result) Done() bool { return len(r.Stats.Remaining) == 0 }

type checkpoint struct {
	Store      string                  `json:"store"`
	KeyVersion int                     `json:"key_version"`
	DryRun     bool                    `json:"dry_run,omitempty"`
	Stats      sourcestore.RewrapStats `json:"stats"`
	Error      string                  `json:"error,omitempty"`
}

// checkpointWindow is how many of the newest installation audit entries
// LastCheckpoint looks at. Older checkpoints are not needed: without one the
// run starts over, which is safe (objects already on the current key are
// skipped) and only slower.
const checkpointWindow = 500

// LastCheckpoint returns the resume point of an unfinished run of store
// for keyVersion: ok is false when there is none (no run, or the last run
// completed or rotated to another version). It reads the installation audit
// log through tenancy.ListInstallationAudit (the reviewed system-scope read).
func LastCheckpoint(ctx context.Context, q db.Querier, store string, keyVersion int) (sourcestore.RewrapStats, bool, error) {
	entries, err := tenancy.ListInstallationAudit(ctx, q, checkpointWindow)
	if err != nil {
		return sourcestore.RewrapStats{}, false, err
	}
	for _, e := range entries { // newest first
		switch e.Action {
		case ActionStarted, ActionBatch, ActionCompleted, ActionFailed:
		default:
			continue
		}
		raw, err := json.Marshal(e.Metadata)
		if err != nil {
			return sourcestore.RewrapStats{}, false, err
		}
		var cp checkpoint
		if err := json.Unmarshal(raw, &cp); err != nil {
			return sourcestore.RewrapStats{}, false, err
		}
		if cp.Store != store {
			continue
		}
		if e.Action == ActionCompleted || cp.KeyVersion != keyVersion || cp.Stats.LastKey == "" {
			return sourcestore.RewrapStats{}, false, nil
		}
		return cp.Stats, true, nil
	}
	return sourcestore.RewrapStats{}, false, nil
}

// RewrapSources rewraps every store in turn. It stops at the first store
// error (the checkpoint keeps the progress); per-object problems are
// counted in the stats and logged with CodeObjectUnreadable.
func RewrapSources(ctx context.Context, q db.Querier, stores []Store, kr *crypto.Keyring, opts Options, log *slog.Logger) ([]Result, error) {
	cur := kr.CurrentVersion()
	var out []Result
	for _, s := range stores {
		res := Result{Store: s.Name}
		ro := sourcestore.RewrapOptions{BatchSize: opts.BatchSize, DryRun: opts.DryRun,
			OnObjectError: func(key string, version int, err error) {
				log.Error("stored object cannot be rewrapped", "error_code", CodeObjectUnreadable, "store", s.Name,
					"key", key, "key_version", version, "err", err)
			}}
		if !opts.DryRun && !opts.Restart {
			st, ok, err := LastCheckpoint(ctx, q, s.Name, cur)
			if err != nil {
				return out, fmt.Errorf("read checkpoint of %s: %w", s.Name, err)
			}
			if ok {
				ro.After, ro.Initial = st.LastKey, &st
				res.ResumedAfter = st.LastKey
				log.Info("resuming source store rewrap", "store", s.Name, "after", st.LastKey)
			}
		}
		audit := func(ctx context.Context, action, outcome string, st sourcestore.RewrapStats, runErr error) error {
			if opts.DryRun {
				return nil
			}
			cp := checkpoint{Store: s.Name, KeyVersion: cur, Stats: st}
			if runErr != nil {
				cp.Error = runErr.Error()
			}
			md := map[string]any{}
			b, err := json.Marshal(cp)
			if err == nil {
				err = json.Unmarshal(b, &md)
			}
			if err != nil {
				return err
			}
			md["actor"] = opts.Actor
			return tenancy.WriteInstallationAudit(ctx, q, tenancy.InstallationAuditEntry{ActorSubject: opts.Actor,
				Action: action, Outcome: outcome, Metadata: md})
		}
		start := sourcestore.RewrapStats{LastKey: ro.After}
		if ro.Initial != nil {
			start = *ro.Initial
		}
		if err := audit(ctx, ActionStarted, "", start, nil); err != nil {
			return out, fmt.Errorf("audit: %w", err)
		}
		ro.Checkpoint = func(ctx context.Context, st sourcestore.RewrapStats) error {
			log.Info("source store rewrap progress", "store", s.Name, "scanned", st.Scanned, "rewrapped", st.Rewrapped,
				"failed", st.Failed, "last_key", st.LastKey)
			return audit(ctx, ActionBatch, "", st, nil)
		}
		st, err := sourcestore.RunRewrap(ctx, s.Store, cur, ro)
		res.Stats = st
		out = append(out, res)
		if err != nil {
			log.Error("source store rewrap stopped; run the command again to resume", "error_code", CodeRunFailed,
				"store", s.Name, "last_key", st.LastKey, "err", err)
			// The run's context may be cancelled: record the stop anyway.
			if aerr := audit(context.WithoutCancel(ctx), ActionFailed, "failure", st, err); aerr != nil {
				err = errors.Join(err, aerr)
			}
			return out, err
		}
		outcome := ""
		if st.Failed > 0 {
			outcome = "failure"
		}
		if err := audit(ctx, ActionCompleted, outcome, st, nil); err != nil {
			return out, fmt.Errorf("audit: %w", err)
		}
	}
	return out, nil
}
