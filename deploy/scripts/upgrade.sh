#!/usr/bin/env bash
# Upgrade Governed Code in place with a safety backup.
#
#   deploy/scripts/upgrade.sh [--no-backup] [--pull]
#
# Run it after checking out (or downloading) the new release:
#   0. upgrade from PATHOS 3.x only: moves .env to the Governed Code names
#      (backup .env.pre-4.0-<time>; see migrate_env_from_3x below)
#   1. validates the compose configuration
#   2. takes a backup (deploy/scripts/backup.sh) unless --no-backup
#   3. builds the images, or pulls signed release images with --pull
#      (set GOVERNED_CODE_IMAGE_PREFIX=ghcr.io/quditmind/ and GOVERNED_CODE_VERSION in .env)
#   4. recreates the services; the one-shot "migrate" service applies new
#      database migrations before api/jobs/scheduler start
#   5. waits for every health check and prints the version change
#
# If anything fails, the previous state is restorable with:
#   deploy/scripts/restore.sh <backup printed below> --yes
# after checking out the previous release.
set -euo pipefail
# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"

backup=1 pull=0
while [ $# -gt 0 ]; do
  case "$1" in
    --no-backup) backup=0; shift ;;
    --pull) pull=1; shift ;;
    -h|--help) sed -n '2,18p' "$0"; exit 0 ;;
    *) die "unknown option $1" ;;
  esac
done

# PATHOS 3.x -> Governed Code 4.0: rename the PATHOS_* settings in .env and
# pin the names an existing installation keeps (docs/UPGRADING-4.0.md):
#   COMPOSE_PROJECT_NAME          the 3.x project ("pathos"), so the running
#                                 containers are replaced in place
#   GOVERNED_CODE_VOLUME_PREFIX   the same, so the existing volumes
#                                 (pathos_pg_data, ...) are used; nothing is copied
#   GOVERNED_CODE_KEYCLOAK_REALM, GOVERNED_CODE_OIDC_CLIENT_ID,
#   GOVERNED_CODE_KEYCLOAK_PROVISIONER_CLIENT_ID, GOVERNED_CODE_OIDC_ORGANIZATION_PREFIX
#                                 the existing Keycloak realm, clients and groups
# Values are kept as they are (passwords, keys, bucket names). Idempotent.
migrate_env_from_3x() {
  grep -qE '^PATHOS_[A-Z0-9_]+=' .env || return 0
  local stamp bak proj
  stamp="$(date -u +%Y%m%dT%H%M%SZ)"
  bak=".env.pre-4.0-$stamp"
  (umask 077 && cp -p .env "$bak")
  proj="$(envval COMPOSE_PROJECT_NAME)"
  proj="${proj:-pathos}"
  log "moving .env from PATHOS 3.x to the Governed Code names (backup: $bak)"
  # A variable set under both names keeps the new one.
  local tmp; tmp="$(mktemp .env.XXXXXX)"
  awk '
    /^GOVERNED_CODE_[A-Z0-9_]+=/ { split($0, kv, "="); seen[kv[1]] = 1 }
    { lines[NR] = $0 }
    END {
      for (i = 1; i <= NR; i++) {
        l = lines[i]
        if (l ~ /^PATHOS_[A-Z0-9_]+=/) {
          n = "GOVERNED_CODE_" substr(l, 8)
          split(n, kv, "=")
          if (kv[1] in seen) { print "# (PATHOS 3.x, superseded) " l; continue }
          l = n
        }
        print l
      }
    }' .env > "$tmp"
  {
    echo
    echo "# --- Added by deploy/scripts/upgrade.sh (PATHOS 3.x -> Governed Code 4.0, $stamp) ---"
    echo "# This installation keeps the names it was created with (docs/UPGRADING-4.0.md)."
  } >> "$tmp"
  add() { grep -qE "^$1=" "$tmp" || echo "$1=$2" >> "$tmp"; }
  add COMPOSE_PROJECT_NAME "$proj"
  add GOVERNED_CODE_VOLUME_PREFIX "$proj"
  add GOVERNED_CODE_KEYCLOAK_REALM pathos
  add GOVERNED_CODE_OIDC_CLIENT_ID pathos-web
  add GOVERNED_CODE_KEYCLOAK_PROVISIONER_CLIENT_ID pathos-provisioner
  add GOVERNED_CODE_OIDC_ORGANIZATION_PREFIX /pathos/
  chmod 600 "$tmp"
  mv "$tmp" .env
  local ver; ver="$(envval GOVERNED_CODE_VERSION)"
  case "$ver" in
    3.*|2.*|1.*) log "note: GOVERNED_CODE_VERSION is $ver; set it to the 4.x release you install (e.g. 4.0.0) before --pull" ;;
  esac
}
migrate_env_from_3x

log "validating configuration"
compose config -q

before_schema="$(schema_version)"
before_version="$(app_version || echo unknown)"
log "current: Governed Code ${before_version:-unknown}, schema $before_schema"

last=""
if [ "$backup" = 1 ]; then
  if compose ps --status running --services | grep -qx postgres; then
    "$(dirname "$0")/backup.sh"
    last="$(ls -1d backups/governedcode-* | sort | tail -1)"
    if [ -f "$last/pathos.dump" ]; then
      log "this backup has the PATHOS 3.x names; roll back with deploy/scripts/rollback-to-3.sh $last (docs/UPGRADING-4.0.md)"
    fi
  else
    log "postgres is not running; skipping the pre-upgrade backup"
  fi
fi

if [ "$pull" = 1 ]; then
  [ -n "$(envval GOVERNED_CODE_IMAGE_PREFIX)" ] || die "--pull needs GOVERNED_CODE_IMAGE_PREFIX (e.g. ghcr.io/quditmind/) and GOVERNED_CODE_VERSION in .env"
  case "$(envval GOVERNED_CODE_VERSION)" in
    3.*|2.*|1.*|"") die "--pull: set GOVERNED_CODE_VERSION in .env to the Governed Code release to install (4.0.0 or later)" ;;
  esac
  log "pulling images $(envval GOVERNED_CODE_IMAGE_PREFIX)*:$(envval GOVERNED_CODE_VERSION)"
  # Not --ignore-buildable: every Governed Code image also has a build section.
  compose pull
else
  log "building images"
  compose build -q
fi

log "recreating services (migrations run first)"
if ! compose up -d --wait --remove-orphans; then
  echo
  compose ps
  echo "Upgrade did not become healthy. Inspect: docker compose logs migrate api" >&2
  [ -n "$last" ] && echo "Roll back: check out the previous release, then deploy/scripts/restore.sh $last --yes" >&2
  exit 1
fi

after_schema="$(schema_version)"
after_version="$(app_version || echo unknown)"
log "upgraded: Governed Code ${before_version:-?} -> ${after_version:-?}, schema $before_schema -> $after_schema"
[ -n "$last" ] && log "pre-upgrade backup: $last"
