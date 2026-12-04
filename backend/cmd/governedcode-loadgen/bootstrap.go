package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/url"

	"github.com/jackc/pgx/v5"

	"governedcode/internal/identity"
	"governedcode/internal/org"
	"governedcode/internal/platform/db"
	"governedcode/internal/review"
	"governedcode/internal/scanners"
	"governedcode/internal/scans"
	"governedcode/internal/vuln"
)

// bootstrap prepares a bare PostgreSQL server for seed without a full stack:
// it creates the governedcode_owner and governedcode_app roles and the governedcode database,
// applies the migrations as the owner, creates the organization with its
// defaults (what governedcodectl migrate does) and provisions the administrator as
// the first sign-in would. superDSN is a superuser URL whose database is
// replaced by "governedcode". Used by the aggregate benchmark (aggbench) on a
// throwaway database container; never point it at a real installation.
func bootstrap(ctx context.Context, superDSN, adminEmail string) error {
	if superDSN == "" {
		return errors.New("-db is required")
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	admin, err := pgx.Connect(ctx, superDSN)
	if err != nil {
		return err
	}
	defer admin.Close(ctx)
	var exists bool
	if err := admin.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_database WHERE datname = 'governedcode')`).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		for _, stmt := range []string{
			`DO $$ BEGIN
			   IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'governedcode_owner') THEN CREATE ROLE governedcode_owner LOGIN PASSWORD 'owner'; END IF;
			   IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'governedcode_app') THEN CREATE ROLE governedcode_app LOGIN PASSWORD 'app'; END IF;
			 END $$`,
			`CREATE DATABASE governedcode OWNER governedcode_owner`,
			`GRANT CONNECT ON DATABASE governedcode TO governedcode_app`,
		} {
			if _, err := admin.Exec(ctx, stmt); err != nil {
				return err
			}
		}
		c, err := pgx.Connect(ctx, withDatabase(superDSN, "governedcode", "", ""))
		if err != nil {
			return err
		}
		_, err = c.Exec(ctx, `REVOKE CREATE ON SCHEMA public FROM PUBLIC; ALTER SCHEMA public OWNER TO governedcode_owner; CREATE EXTENSION IF NOT EXISTS pg_stat_statements`)
		_ = c.Close(ctx)
		if err != nil {
			return err
		}
	}
	owner, err := db.Connect(ctx, withDatabase(superDSN, "governedcode", "governedcode_owner", "owner"), log)
	if err != nil {
		return err
	}
	defer owner.Close()
	if err := db.Migrate(ctx, owner, log); err != nil {
		return err
	}
	if err := org.SyncCatalog(ctx, owner); err != nil {
		return err
	}
	if err := scanners.Sync(ctx, owner); err != nil {
		return err
	}
	orgID, _, err := org.EnsureOrganization(ctx, owner, "Default Organization", "default")
	if err != nil {
		return err
	}
	if err := vuln.EnsureDefaults(ctx, owner, orgID); err != nil {
		return err
	}
	if err := scans.EnsureDefaultProfile(ctx, owner, orgID); err != nil {
		return err
	}
	if err := review.EnsureSettings(ctx, owner, orgID); err != nil {
		return err
	}
	if _, err := owner.Exec(ctx, `SELECT governedcode_apply_app_grants()`); err != nil {
		return err
	}
	if err := db.InTx(ctx, owner, func(tx pgx.Tx) error {
		_, err := identity.ProvisionOnLogin(ctx, tx, orgID, identity.LoginIdentity{
			Subject: "loadgen-admin", Email: adminEmail, EmailVerified: true, Name: "Loadgen administrator"}, adminEmail)
		return err
	}); err != nil {
		return err
	}
	fmt.Printf("database governedcode ready: organization %s, administrator %s\n", orgID, adminEmail)
	return nil
}

// withDatabase replaces the database (and optionally the user) of a URL.
func withDatabase(dsn, name, user, pass string) string {
	u, err := url.Parse(dsn)
	if err != nil {
		return dsn
	}
	u.Path = "/" + name
	if user != "" {
		u.User = url.UserPassword(user, pass)
	}
	return u.String()
}
