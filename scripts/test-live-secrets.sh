#!/usr/bin/env bash
# Opt-in live test of live secret validation (backend/internal/worker/
# secretcheck_live_test.go, build tag live_secrets).
#
#   scripts/test-live-secrets.sh [worker-core image]   (make test-live-secrets)
#
# Runs the test binary in the worker-core image (CA certificates, UID
# 10001, read-only, no capabilities) behind a real Squid egress proxy with
# Governed Code's squid.conf, whose allowlist holds only the providers' check
# hosts (the operator adds these hosts to deploy/egress/allowlist.txt when
# enabling secret validation):
#   - invalid path: one random, never-valid credential per provider, in
#     the provider's format, sent to the provider's real read-only endpoint
#     (11 providers, about 12 requests, one per second); every verdict must
#     be "inactive";
#   - valid path: a local HTTPS mock of every provider, through a CONNECT
#     proxy, with a CA made for the run; every verdict must be "active".
# The valid path against the real providers is not tested (it needs real
# live credentials). Needs outbound HTTPS from the Squid container.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
IMAGE="${1:-governedcode-worker-core:dev}"
SQUID_IMAGE="ubuntu/squid:7.2-26.04_edge@sha256:385450caa9d4d97cb6f98736964884918445241e1489a8eefbbc7c48086db2e3"
P="governedcode-live-secrets-$$"
WORK="$ROOT/.live-secrets-$$"
mkdir -p "$WORK"
cleanup() {
  docker rm -f "$P-egress" >/dev/null 2>&1 || true
  docker network rm "$P-scan" "$P-edge" >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT

# The checkable providers' hosts (backend/internal/scanners/secretproviders.go),
# without Azure Storage (not contacted by the test).
cat > "$WORK/allowlist.txt" <<'EOF'
api.github.com
gitlab.com
slack.com
api.stripe.com
api.openai.com
api.anthropic.com
api.sendgrid.com
api.twilio.com
registry.npmjs.org
generativelanguage.googleapis.com
sts.amazonaws.com
EOF
chmod 0755 "$WORK"
chmod 0644 "$WORK/allowlist.txt"

echo "== test binary"
GOFLAGS="-tags=live_secrets" GO_DOCKER_ARGS="-e CGO_ENABLED=0" \
  "$ROOT/scripts/go.sh" test -c -o "/repo/.live-secrets-$$/worker.test" ./internal/worker
chmod 0755 "$WORK/worker.test"

echo "== egress proxy (Squid, deploy/egress/squid.conf)"
docker network create --internal "$P-scan" >/dev/null
docker network create "$P-edge" >/dev/null
docker create --name "$P-egress" --network "$P-edge" \
  -v "$ROOT/deploy/egress/squid.conf:/etc/squid/squid.conf:ro" -v "$WORK/allowlist.txt:/etc/squid/allowlist.txt:ro" \
  -v "$ROOT/deploy/egress/conf.d:/etc/squid/conf.d:ro" --tmpfs /var/log/squid:mode=1777 "$SQUID_IMAGE" >/dev/null
docker network connect --alias egress "$P-scan" "$P-egress"
docker start "$P-egress" >/dev/null
for i in $(seq 1 60); do
  docker exec "$P-egress" perl -MIO::Socket::INET -e 'exit(IO::Socket::INET->new(PeerAddr => q(127.0.0.1:3128), Timeout => 2) ? 0 : 1)' 2>/dev/null && break
  [ "$i" -eq 60 ] && { echo "FAIL: Squid did not start"; docker logs "$P-egress"; exit 1; }
  sleep 1
done

echo "== live secret validation tests (worker on the internal scan network only)"
rc=0
docker run --rm --network "$P-scan" --read-only --cap-drop ALL --security-opt no-new-privileges:true --user 10001:10001 \
  --tmpfs /tmp:size=64m,mode=1777 -e HOME=/tmp -e TMPDIR=/tmp -e GOVERNED_CODE_LIVE_SECRETS=true \
  -e HTTPS_PROXY=http://egress:3128 -e HTTP_PROXY=http://egress:3128 \
  -v "$WORK/worker.test:/e2e/worker.test:ro" --entrypoint /e2e/worker.test "$IMAGE" \
  -test.run '^TestLiveSecretValidation' -test.v -test.timeout 10m || rc=$?
echo "== egress access log"
docker exec "$P-egress" cat /var/log/squid/access.log 2>/dev/null | awk '{print $4, $6, $7}' || true
exit "$rc"
