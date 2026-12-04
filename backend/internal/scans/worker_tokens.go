package scans

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"governedcode/internal/audit"
	"governedcode/internal/authz"
	"governedcode/internal/platform/db"
	"governedcode/internal/platform/httpx"
	"governedcode/internal/platform/tenant"
)

// Worker registration tokens (migration 00068). A registration token
// belongs to one organization; a worker registered with it serves that
// organization only. The installation bootstrap token
// (GOVERNED_CODE_WORKER_BOOTSTRAP_TOKEN) registers workers of the default
// organization only.

// RegistrationTokenPrefix starts every organization registration token
// (it tells them apart from the installation bootstrap token in logs and
// configuration; the rest is 32 random bytes).
const RegistrationTokenPrefix = "pwreg_"

// maxRegistrationTokenTTL bounds expires_in_days.
const maxRegistrationTokenTTL = 3650 * 24 * time.Hour

var errRegistrationOtherOrg = httpx.E(http.StatusForbidden, "worker_token_other_organization",
	"this registration token does not register workers for that organization").WithDiag("GC-WORK-1007")

// registrationGrant is what a registration token allows: registering a
// worker of one organization.
type registrationGrant struct {
	orgID   uuid.UUID
	tokenID *uuid.UUID // nil: the installation bootstrap token
}

func (g registrationGrant) kind() string {
	if g.tokenID == nil {
		return "installation_token"
	}
	return "organization_token"
}

// registrationGrant resolves a registration token. The installation
// bootstrap token is compared in constant time; organization tokens are
// looked up by hash (system scope: the organization is not known yet).
func (s *Service) registrationGrant(ctx context.Context, tok string) (registrationGrant, error) {
	if s.BootstrapToken != "" && subtle.ConstantTimeCompare([]byte(tok), []byte(s.BootstrapToken)) == 1 {
		return registrationGrant{orgID: s.OrgID}, nil
	}
	if !strings.HasPrefix(tok, RegistrationTokenPrefix) {
		return registrationGrant{}, httpx.ErrUnauthenticated.WithDiag("GC-WORK-1003")
	}
	var g registrationGrant
	var id uuid.UUID
	var status string
	err := s.DB.QueryRow(tenant.WithSystem(ctx), `UPDATE worker_registration_tokens t SET last_used_at = now()
		WHERE token_sha256 = $1 AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > now())
		RETURNING id, organization_id, (SELECT o.status FROM organizations o WHERE o.id = t.organization_id)`, hashToken(tok)).
		Scan(&id, &g.orgID, &status)
	if err != nil {
		if !errors.Is(err, pgx.ErrNoRows) {
			s.Log.Error("registration token lookup failed", "err", err)
		}
		return registrationGrant{}, httpx.ErrUnauthenticated.WithDiag("GC-WORK-1003")
	}
	if status != "active" {
		return registrationGrant{}, httpx.E(http.StatusForbidden, "organization_suspended", "the worker's organization is suspended").WithDiag("GC-WORK-1003")
	}
	g.tokenID = &id
	return g, nil
}

// RegistrationToken is an organization's worker registration token (the
// secret itself is returned once, at creation).
type RegistrationToken struct {
	ID         uuid.UUID  `json:"id"`
	Name       string     `json:"name"`
	CreatedAt  time.Time  `json:"created_at"`
	ExpiresAt  *time.Time `json:"expires_at"`
	LastUsedAt *time.Time `json:"last_used_at"`
	RevokedAt  *time.Time `json:"revoked_at"`
	Workers    int        `json:"workers"`
	Token      string     `json:"token,omitempty"`
}

// NewRegistrationTokenSecret returns a new random registration token.
func NewRegistrationTokenSecret() string {
	raw := make([]byte, 32)
	_, _ = rand.Read(raw)
	return RegistrationTokenPrefix + base64.RawURLEncoding.EncodeToString(raw)
}

// CreateRegistrationToken stores a new registration token of orgID and
// returns it with its secret. createdBy may be nil (governedcodectl).
func CreateRegistrationToken(ctx context.Context, q db.Querier, orgID uuid.UUID, name string, ttl time.Duration, createdBy *uuid.UUID) (RegistrationToken, error) {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 100 {
		return RegistrationToken{}, httpx.BadRequest("name must be 1 to 100 characters")
	}
	if ttl < 0 || ttl > maxRegistrationTokenTTL {
		return RegistrationToken{}, httpx.BadRequest("expires_in_days must be between 1 and 3650")
	}
	t := RegistrationToken{ID: uuid.Must(uuid.NewV7()), Name: name, Token: NewRegistrationTokenSecret()}
	var expires *time.Time
	if ttl > 0 {
		e := time.Now().Add(ttl)
		expires = &e
	}
	err := q.QueryRow(ctx, `INSERT INTO worker_registration_tokens (id, organization_id, name, token_sha256, created_by, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6) RETURNING created_at, expires_at`, t.ID, orgID, name, hashToken(t.Token), createdBy, expires).
		Scan(&t.CreatedAt, &t.ExpiresAt)
	return t, err
}

// ListRegistrationTokens lists orgID's registration tokens (never their
// secrets) with the number of workers registered with each.
func ListRegistrationTokens(ctx context.Context, q db.Querier, orgID uuid.UUID) ([]RegistrationToken, error) {
	rows, err := q.Query(ctx, `SELECT t.id, t.name, t.created_at, t.expires_at, t.last_used_at, t.revoked_at,
		(SELECT count(*) FROM workers w WHERE w.registration_token_id = t.id AND w.revoked_at IS NULL)
		FROM worker_registration_tokens t WHERE t.organization_id = $1 ORDER BY t.created_at`, orgID)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (RegistrationToken, error) {
		var t RegistrationToken
		err := row.Scan(&t.ID, &t.Name, &t.CreatedAt, &t.ExpiresAt, &t.LastUsedAt, &t.RevokedAt, &t.Workers)
		return t, err
	})
	if out == nil {
		out = []RegistrationToken{}
	}
	return out, err
}

// RevokeRegistrationToken revokes a registration token of orgID; with
// revokeWorkers the workers registered with it are revoked too (their
// running jobs return to the queue). It returns the token's name and the
// number of workers revoked.
func RevokeRegistrationToken(ctx context.Context, tx pgx.Tx, orgID, id uuid.UUID, revokeWorkers bool) (string, int64, error) {
	var name string
	if err := tx.QueryRow(ctx, `UPDATE worker_registration_tokens SET revoked_at = COALESCE(revoked_at, now())
		WHERE id = $1 AND organization_id = $2 RETURNING name`, id, orgID).Scan(&name); err != nil {
		return "", 0, err
	}
	if !revokeWorkers {
		return name, 0, nil
	}
	if _, err := tx.Exec(ctx, `UPDATE scan_jobs SET status = 'queued', leased_by = NULL, lease_expires_at = NULL
		WHERE status = 'running' AND leased_by IN (SELECT w.id FROM workers w WHERE w.registration_token_id = $1 AND w.organization_id = $2 AND w.revoked_at IS NULL)`,
		id, orgID); err != nil {
		return "", 0, err
	}
	tag, err := tx.Exec(ctx, `UPDATE workers SET revoked_at = now() WHERE registration_token_id = $1 AND organization_id = $2 AND revoked_at IS NULL`, id, orgID)
	if err != nil {
		return "", 0, err
	}
	return name, tag.RowsAffected(), nil
}

func (s *Service) registerWorkerTokensAdmin(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/worker-registration-tokens", s.listRegistrationTokens)
	mux.HandleFunc("POST /api/v1/worker-registration-tokens", s.createRegistrationToken)
	mux.HandleFunc("POST /api/v1/worker-registration-tokens/{id}/revoke", s.revokeRegistrationToken)
}

func (s *Service) listRegistrationTokens(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p := s.Principal(ctx)
	if err := s.Authz.Require(ctx, p, authz.PermScannersManage, s.orgScope(p)); err != nil {
		s.fail(w, r, err)
		return
	}
	out, err := ListRegistrationTokens(ctx, s.DB, p.OrganizationID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"items": out})
}

func (s *Service) createRegistrationToken(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p := s.Principal(ctx)
	if err := s.Authz.Require(ctx, p, authz.PermScannersManage, s.orgScope(p)); err != nil {
		s.fail(w, r, err)
		return
	}
	var req struct {
		Name          string `json:"name"`
		ExpiresInDays int    `json:"expires_in_days"`
	}
	if err := httpx.DecodeJSON(w, r, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	if req.ExpiresInDays < 0 || req.ExpiresInDays > 3650 {
		s.fail(w, r, httpx.BadRequest("expires_in_days must be between 1 and 3650 (0: no expiry)"))
		return
	}
	var t RegistrationToken
	err := db.InTx(ctx, s.DB, func(tx pgx.Tx) error {
		var err error
		if t, err = CreateRegistrationToken(ctx, tx, p.OrganizationID, req.Name, time.Duration(req.ExpiresInDays)*24*time.Hour, &p.UserID); err != nil {
			return err
		}
		return audit.Write(ctx, tx, audit.Entry{OrganizationID: p.OrganizationID, ActorID: &p.UserID, ActorEmail: p.Email,
			Action: "worker_registration_token.create", TargetType: "worker_registration_token", TargetID: t.ID.String(),
			Metadata: map[string]any{"name": t.Name, "expires_at": t.ExpiresAt}})
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusCreated, t)
}

func (s *Service) revokeRegistrationToken(w http.ResponseWriter, r *http.Request) {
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
	revokeWorkers := r.URL.Query().Get("revoke_workers") == "true"
	err = db.InTx(ctx, s.DB, func(tx pgx.Tx) error {
		name, n, err := RevokeRegistrationToken(ctx, tx, p.OrganizationID, id, revokeWorkers)
		if err != nil {
			return err
		}
		return audit.Write(ctx, tx, audit.Entry{OrganizationID: p.OrganizationID, ActorID: &p.UserID, ActorEmail: p.Email,
			Action: "worker_registration_token.revoke", TargetType: "worker_registration_token", TargetID: id.String(),
			Metadata: map[string]any{"name": name, "workers_revoked": n}})
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
