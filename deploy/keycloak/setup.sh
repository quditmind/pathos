#!/bin/bash
# Idempotent configuration of the Governed Code realm that the realm import does not
# cover (the import runs only when the realm does not exist yet, so existing
# installations get these settings here too). Runs once after Keycloak is
# healthy, with the bootstrap administrator; Governed Code's own service account
# keeps only user-management rights.
set -euo pipefail
KCADM=/opt/keycloak/bin/kcadm.sh
# Installations upgraded from PATHOS 3.x keep their realm ("pathos") and
# client IDs (docs/UPGRADING-4.0.md); deploy/scripts/upgrade.sh sets them.
REALM=${GOVERNED_CODE_KEYCLOAK_REALM:-governedcode}
WEB_CLIENT=${GOVERNED_CODE_OIDC_CLIENT_ID:-governedcode-web}
SERVER=${KEYCLOAK_URL:-http://keycloak:8080/auth}

for i in $(seq 1 30); do
  if "$KCADM" config credentials --server "$SERVER" --realm master \
      --user "$KC_BOOTSTRAP_ADMIN_USERNAME" --password "$KC_BOOTSTRAP_ADMIN_PASSWORD" >/dev/null 2>&1; then
    break
  fi
  [ "$i" = 30 ] && { echo "keycloak-setup: cannot sign in to Keycloak" >&2; exit 1; }
  sleep 2
done

# set_requirement FLOW PROVIDER REQUIREMENT: set an execution's requirement.
# The update must carry the execution's priority: Keycloak treats a missing
# priority as 0 and would move the execution to the top of its sub-flow.
set_requirement() {
  local flow="$1" provider="$2" want="$3" line id cur prio
  line=$("$KCADM" get "authentication/flows/$flow/executions" -r "$REALM" --format csv --noquotes \
    --fields id,providerId,priority,requirement | grep ",$provider," || true)
  if [ -z "$line" ]; then
    echo "keycloak-setup: $provider not found in the $flow flow; skipped"
    return
  fi
  IFS=, read -r id _ prio cur <<<"$line"
  if [ "$cur" = "$want" ]; then
    echo "keycloak-setup: $provider already $want"
    return
  fi
  "$KCADM" update "authentication/flows/$flow/executions" -r "$REALM" \
    -b "{\"id\":\"$id\",\"requirement\":\"$want\",\"priority\":$prio}"
  echo "keycloak-setup: $provider $cur -> $want (priority $prio kept)"
}

flow=$("$KCADM" get "realms/$REALM" --fields browserFlow --format csv --noquotes)

# 4.0 upgrade: a realm created by PATHOS 3.x still names the "pathos" login
# theme, which is now "governedcode", and shows the old display name. Only
# these two settings change; users, credentials, clients and identity
# providers are untouched.
theme=$("$KCADM" get "realms/$REALM" --fields loginTheme --format csv --noquotes 2>/dev/null || true)
if [ "$theme" = "pathos" ]; then
  "$KCADM" update "realms/$REALM" -s loginTheme=governedcode
  echo "keycloak-setup: login theme pathos -> governedcode"
fi
dname=$("$KCADM" get "realms/$REALM" --fields displayName --format csv --noquotes 2>/dev/null || true)
if [ "$dname" = "PATHOS" ]; then
  "$KCADM" update "realms/$REALM" -s displayName="Governed Code" -s 'smtpServer.fromDisplayName=Governed Code' 2>/dev/null \
    || "$KCADM" update "realms/$REALM" -s displayName="Governed Code"
  echo "keycloak-setup: realm display name PATHOS -> Governed Code"
fi

# MFA recovery codes: a user who lost the authenticator signs in with a
# one-time recovery code instead of the TOTP code ("Try another way").
set_requirement "$flow" auth-recovery-authn-code-form ALTERNATIVE

# The recovery-codes enrolment action must be registered and enabled (it is
# by default). Only checked: an update would replace the whole registration.
ra=$("$KCADM" get authentication/required-actions -r "$REALM" --format csv --noquotes --fields providerId,alias,enabled \
  | grep '^CONFIGURE_RECOVERY_AUTHN_CODES,' || true)
if [ "$ra" != "CONFIGURE_RECOVERY_AUTHN_CODES,CONFIGURE_RECOVERY_AUTHN_CODES,true" ]; then
  echo "keycloak-setup: WARNING: the recovery codes required action is not registered and enabled ($ra);" \
    "enable 'Recovery Authentication Codes' in the realm's Required actions" >&2
fi
# Multi-tenancy: the ID token carries the user's group paths in "groups";
# Governed Code maps /governedcode/<slug> to organization memberships
# (docs/MULTI_TENANCY.md). Ignored by single-organization installs.
cid=$("$KCADM" get clients -r "$REALM" -q clientId="$WEB_CLIENT" --fields id --format csv --noquotes 2>/dev/null || true)
if [ -n "$cid" ]; then
  if "$KCADM" get "clients/$cid/protocol-mappers/models" -r "$REALM" --fields name --format csv --noquotes 2>/dev/null | grep -qx groups; then
    echo "keycloak-setup: groups claim mapper present"
  elif "$KCADM" create "clients/$cid/protocol-mappers/models" -r "$REALM" -s name=groups -s protocol=openid-connect \
      -s protocolMapper=oidc-group-membership-mapper -s 'config."claim.name"=groups' -s 'config."full.path"=true' \
      -s 'config."id.token.claim"=true' -s 'config."access.token.claim"=false' -s 'config."userinfo.token.claim"=false' >/dev/null; then
    echo "keycloak-setup: groups claim mapper added to $WEB_CLIENT"
  else
    echo "keycloak-setup: WARNING: could not add the groups claim mapper; add it to the $WEB_CLIENT client (docs/MULTI_TENANCY.md)" >&2
  fi
fi
# Least-privilege tokens: Governed Code's clients do not get "Full scope allowed",
# so their tokens carry only the roles mapped to them. Governed Code authorizes with
# its own roles (in PostgreSQL) and reads only the user's identity from the ID
# token (sub, email, email_verified, name, preferred_username, groups), which
# does not depend on role scope. The provisioner's service account needs its
# realm-management roles in the access token to call the admin API, so those
# are mapped to it explicitly before full scope is turned off.
client_uuid() {
  "$KCADM" get clients -r "$REALM" -q clientId="$1" --fields id --format csv --noquotes 2>/dev/null | head -n1
}

# map_client_roles CLIENT ROLE_CLIENT ROLE...: add the roles of ROLE_CLIENT to
# CLIENT's scope mappings (only the missing ones). Returns 1 on failure.
map_client_roles() {
  local client="$1" role_client="$2" have role rid
  shift 2
  have=$("$KCADM" get "clients/$client/scope-mappings/clients/$role_client" -r "$REALM" \
    --fields name --format csv --noquotes 2>/dev/null) || return 1
  for role in "$@"; do
    if grep -qx "$role" <<<"$have"; then
      continue
    fi
    rid=$("$KCADM" get "clients/$role_client/roles/$role" -r "$REALM" --fields id --format csv --noquotes 2>/dev/null) || return 1
    "$KCADM" create "clients/$client/scope-mappings/clients/$role_client" -r "$REALM" \
      -b "[{\"id\":\"$rid\",\"name\":\"$role\"}]" >/dev/null || return 1
    echo "keycloak-setup: scope mapping realm-management/$role added to governedcode-provisioner"
  done
}

# restrict_scope CLIENT_ID: turn off "Full scope allowed" for the client.
restrict_scope() {
  local id="$1" name="$2" full
  full=$("$KCADM" get "clients/$id" -r "$REALM" --fields fullScopeAllowed --format csv --noquotes 2>/dev/null || true)
  if [ "$full" = "false" ]; then
    echo "keycloak-setup: $name full scope already off"
  elif "$KCADM" update "clients/$id" -r "$REALM" -s fullScopeAllowed=false >/dev/null; then
    echo "keycloak-setup: $name full scope turned off"
  else
    echo "keycloak-setup: WARNING: could not turn off 'Full scope allowed' for $name" >&2
  fi
}

web=$(client_uuid governedcode-web)
[ -n "$web" ] && restrict_scope "$web" governedcode-web

prov=$(client_uuid governedcode-provisioner)
rm_client=$(client_uuid realm-management)
if [ -n "$prov" ] && [ -n "$rm_client" ]; then
  if map_client_roles "$prov" "$rm_client" manage-users view-users query-users; then
    restrict_scope "$prov" governedcode-provisioner
  else
    # Without the mappings the provisioner's token would lose its
    # user-management roles: keep full scope rather than break invitations.
    echo "keycloak-setup: WARNING: could not map the realm-management roles to governedcode-provisioner;" \
      "'Full scope allowed' left on (docs/OPERATIONS.md#keycloak-client-scopes)" >&2
  fi
fi
echo "keycloak-setup: done"
