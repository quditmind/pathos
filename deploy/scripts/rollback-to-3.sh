#!/usr/bin/env bash
# Prepare a rollback from Governed Code 4.0 to PATHOS 3.x.
#
#   deploy/scripts/rollback-to-3.sh <backup-dir> --yes
#
# <backup-dir> is the backup upgrade.sh took before the upgrade (it holds
# pathos.dump). Data written after the upgrade is lost: the 3.x restore
# replaces both databases with the backup.
#
# Steps (run in the 4.0 checkout, data volumes are kept):
#   1. stops every service and starts only postgres
#   2. renames the database roles and the application database back to the
#      PATHOS 3.x names (governedcode_owner -> pathos_owner,
#      governedcode_app -> pathos_app, governedcode -> pathos), which the 3.x
#      restore.sh expects
#   3. stops postgres and puts back the .env saved by upgrade.sh
#      (.env.pre-4.0-<time>; the 4.0 .env is kept as .env.4.0-<time>)
# Then: check out the 3.x release and run its restore.sh with the backup
# (the script prints the commands).
set -euo pipefail
# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"

src="" yes=0
while [ $# -gt 0 ]; do
  case "$1" in
    --yes) yes=1; shift ;;
    -h|--help) sed -n '2,20p' "$0"; exit 0 ;;
    -*) die "unknown option $1" ;;
    *) src="$1"; shift ;;
  esac
done
[ -n "$src" ] && [ -f "$src/pathos.dump" ] || die "usage: rollback-to-3.sh <backup-dir with pathos.dump> --yes"
[ "$yes" = 1 ] || die "this stops Governed Code and prepares the PATHOS 3.x restore; re-run with --yes"
envbak="$(ls -1 .env.pre-4.0-* 2>/dev/null | sort | tail -1 || true)"
[ -n "$envbak" ] || die "no .env.pre-4.0-* found (written by upgrade.sh); restore the 3.x .env by hand first"

log "stopping services"
compose stop >/dev/null 2>&1 || true
compose up -d --wait postgres >/dev/null

rename_role() { # old new
  if [ "$(psql_admin postgres "SELECT 1 FROM pg_roles WHERE rolname = '$1'")" = 1 ] &&
     [ "$(psql_admin postgres "SELECT 1 FROM pg_roles WHERE rolname = '$2'")" != 1 ]; then
    psql_admin postgres "ALTER ROLE $1 RENAME TO $2" >/dev/null
    log "role $1 -> $2"
  fi
}
rename_role governedcode_owner pathos_owner
rename_role governedcode_app pathos_app
if [ "$(psql_admin postgres "SELECT 1 FROM pg_database WHERE datname = 'governedcode'")" = 1 ] &&
   [ "$(psql_admin postgres "SELECT 1 FROM pg_database WHERE datname = 'pathos'")" != 1 ]; then
  psql_admin postgres "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = 'governedcode' AND pid <> pg_backend_pid()" >/dev/null
  psql_admin postgres "ALTER DATABASE governedcode RENAME TO pathos" >/dev/null
  log "database governedcode -> pathos"
fi
# MD5 passwords are cleared by a rename; set them again from the saved .env.
for pair in "pathos_owner:PATHOS_DB_OWNER_PASSWORD" "pathos_app:PATHOS_DB_APP_PASSWORD"; do
  role="${pair%%:*}" var="${pair#*:}"
  pw="$(grep -E "^$var=" "$envbak" | tail -1 | cut -d= -f2-)"
  if [ -n "$pw" ] && [ "$(psql_admin postgres "SELECT rolpassword IS NULL FROM pg_authid WHERE rolname = '$role'")" = t ]; then
    compose exec -T postgres psql -v ON_ERROR_STOP=1 -U postgres -d postgres -v pw="$pw" -c "ALTER ROLE $role PASSWORD :'pw'" >/dev/null
    log "password of $role set again"
  fi
done

log "stopping postgres"
compose stop postgres >/dev/null
stamp="$(date -u +%Y%m%dT%H%M%SZ)"
cp -p .env ".env.4.0-$stamp"
cp -p "$envbak" .env
log "restored $envbak as .env (the 4.0 .env is .env.4.0-$stamp)"
cat <<MSG

Now switch to PATHOS 3.x and restore the backup:

  git checkout v3.1.0        # or the 3.x release you ran before
  deploy/scripts/restore.sh $src --yes

The Governed Code 4.0 images and containers are not used by 3.x and can be
removed later (docker image prune).
MSG
