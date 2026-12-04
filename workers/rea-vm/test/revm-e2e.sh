#!/usr/bin/env bash
# End-to-end test of the worker-rea-vm image (reverse engineering, sandbox
# tier, Governed Code 3.1 M11). Needs a host with KVM (/dev/kvm).
#
#   workers/rea-vm/test/revm-e2e.sh [image]   (default governedcode-worker-rea-vm:dev)
#
# 1. Builds the harmless fixtures from workers/rea-vm/test/fixtures (the
#    Dockerfile's "fixtures" target: a native probe and an aarch64 probe).
# 2. Negative checks, each in a container shaped like the sandbox runner:
#    - without /dev/kvm, `pathos-revm kvm-check` and `pathos-revm run` refuse
#      with exit 3 / GC-REA-1013 and write nothing (no fallback);
#    - with a guest image that does not match its manifest, `run` refuses
#      with exit 4 / GC-REA-1014 before any VM starts.
# 3. Sets up what docker-compose.yml does for worker-rea-vm on a throw-away
#    volume: the sandbox runner (network none, IPC none, UID 10002:10001,
#    read-only, no capabilities, /dev/kvm only) and the worker running the
#    Go test TestREVME2E (backend/internal/worker/revm_e2e_test.go, build tag
#    revm_e2e), which boots the real VM for both probes and checks the trace.
#    The native probe must pass strictly. The aarch64 probe must produce a
#    result; Qiling may be stopped at its time limit on a slow host (the
#    guest reports it as timed_out) unless REVM_E2E_STRICT=1.
# 4. Escape checks afterwards: none of the probe's files exists in the
#    shared volume, the runner or on the host, and no process (QEMU) is left
#    in the runner.
# REVM_E2E_RUNNER_CPUS (default 2) throttles the runner, and so the VM, to
# reproduce a slow host (for example 0.25).
# Everything is removed afterwards. Docker resources: REVM_E2E_PREFIX (m11-revm-e2e).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
IMAGE="${1:-governedcode-worker-rea-vm:dev}"
P="${REVM_E2E_PREFIX:-m11-revm-e2e}-$$"
WORK="$ROOT/.revm-e2e-$$"
PROBE=pathos-revm-escape-probe
mkdir -p "$WORK/bin" "$WORK/neg"
cleanup() {
  docker rm -f "$P-worker" "$P-runner" >/dev/null 2>&1 || true
  docker volume rm "$P-sandbox" >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT
fail() { echo "FAIL: $*"; exit 1; }

if [ ! -c /dev/kvm ]; then
  echo "SKIP: /dev/kvm is not available on this host; the sandbox tier cannot run here (GC-REA-1013)."
  exit "${REVM_E2E_SKIP_EXIT:-0}"
fi
KVM_GID="$(stat -c %g /dev/kvm)"
# The runner's shape (docker-compose.yml, worker-rea-vm-sandbox).
RUNNER=(--network none --ipc none --read-only --cap-drop ALL --security-opt no-new-privileges:true --user 10002:10001
  --pids-limit 256 --memory 3g --memory-swap 3g --cpus "${REVM_E2E_RUNNER_CPUS:-2}")

echo "== fixtures (in-repo sources, built without network in a throw-away build stage)"
docker build -q --network none --target fixtures -f "$ROOT/workers/rea-vm/Dockerfile" --output "type=local,dest=$WORK/bin" "$ROOT" >/dev/null 2>&1 ||
  docker build -q --target fixtures -f "$ROOT/workers/rea-vm/Dockerfile" --output "type=local,dest=$WORK/bin" "$ROOT" >/dev/null
ls -l "$WORK/bin"
chmod 0755 "$WORK" "$WORK/bin" "$WORK/neg"
chmod 0644 "$WORK"/bin/*
SHA="$(sha256sum "$WORK/bin/sample" | cut -d' ' -f1)"
printf '{"artifact_sha256":"%s","artifact_name":"sample","sample_seconds":10,"tools":["strace"]}' "$SHA" > "$WORK/neg/config.json"
cp "$WORK/bin/sample" "$WORK/neg/sample"
chmod 0777 "$WORK/neg"; chmod 0644 "$WORK/neg/config.json" "$WORK/neg/sample"

echo "== negative: no /dev/kvm -> refused, nothing executed"
set +e
out="$(docker run --rm "${RUNNER[@]}" --entrypoint /opt/governedcode/revm/bin/pathos-revm "$IMAGE" kvm-check 2>&1)"; rc=$?
set -e
echo "   kvm-check: exit $rc: $out"
[ "$rc" -eq 3 ] && grep -q "GC-REA-1013" <<<"$out" || fail "kvm-check without /dev/kvm must exit 3 with GC-REA-1013"
set +e
out="$(docker run --rm "${RUNNER[@]}" --tmpfs /tmp:size=256m -v "$WORK/neg:/job" --entrypoint /opt/governedcode/revm/bin/pathos-revm "$IMAGE" \
  run /job/config.json /job/sample /job/out.json /tmp 2>&1)"; rc=$?
set -e
echo "   run: exit $rc: $out"
[ "$rc" -eq 3 ] && grep -q "GC-REA-1013" <<<"$out" || fail "run without /dev/kvm must exit 3 with GC-REA-1013"
[ ! -e "$WORK/neg/out.json" ] || fail "run without /dev/kvm wrote a result"

echo "== negative: guest image not matching its manifest -> refused before boot"
mkdir -p "$WORK/badguest"
docker run --rm --entrypoint cat "$IMAGE" /opt/governedcode/revm/guest/manifest.json > "$WORK/badguest/manifest.json"
python3 -I - "$WORK/badguest/manifest.json" <<'PY'
import json, sys
p = sys.argv[1]; m = json.load(open(p))
open(p.replace("manifest.json", m["kernel"]["file"]), "wb").write(b"not the kernel")
open(p.replace("manifest.json", m["rootfs"]["file"]), "wb").write(b"not the root file system")
PY
chmod -R a+rX "$WORK/badguest"
set +e
out="$(docker run --rm "${RUNNER[@]}" --device /dev/kvm --group-add "$KVM_GID" --tmpfs /tmp:size=256m -v "$WORK/neg:/job" \
  -v "$WORK/badguest:/badguest:ro" -e GOVERNED_CODE_REVM_GUEST_DIR=/badguest --entrypoint /opt/governedcode/revm/bin/pathos-revm "$IMAGE" \
  run /job/config.json /job/sample /job/out.json /tmp 2>&1)"; rc=$?
set -e
echo "   run: exit $rc: $out"
[ "$rc" -eq 4 ] && grep -q "GC-REA-1014" <<<"$out" || fail "a tampered guest image must exit 4 with GC-REA-1014"
[ ! -e "$WORK/neg/out.json" ] || fail "a tampered guest image produced a result"

echo "== test binary"
GOFLAGS="-tags=revm_e2e" GO_DOCKER_ARGS="-e CGO_ENABLED=0" \
  "$ROOT/scripts/go.sh" test -c -o "/repo/.revm-e2e-$$/worker.test" ./internal/worker
chmod 0755 "$WORK/worker.test"

echo "== volume and KVM sandbox runner"
docker volume create --driver local --opt type=tmpfs --opt device=tmpfs \
  --opt o=size=2g,uid=10001,gid=10001,mode=0750 "$P-sandbox" >/dev/null
docker run -d --name "$P-runner" "${RUNNER[@]}" --device /dev/kvm --group-add "$KVM_GID" \
  -e GOVERNED_CODE_SANDBOX_DIR=/sandbox -v "$P-sandbox:/sandbox" "$IMAGE" sandbox-runner >/dev/null

echo "== worker (runs TestREVME2E: boots the VM for both probes)"
rc=0
docker run --name "$P-worker" --network none --read-only --cap-drop ALL --security-opt no-new-privileges:true \
  --user 10001:10001 --pids-limit 1024 --memory 1g \
  --tmpfs /work:size=1g,mode=0700,uid=10001,gid=10001 --tmpfs /tmp:size=512m,mode=1777 \
  -e GOVERNED_CODE_SANDBOX_DIR=/sandbox -e E2E_TEST_DIR=/e2e/bin -e TMPDIR=/work -e HOME=/tmp -e REVM_E2E_STRICT="${REVM_E2E_STRICT:-0}" \
  -v "$P-sandbox:/sandbox" -v "$WORK/worker.test:/e2e/worker.test:ro" -v "$WORK/bin:/e2e/bin:ro" \
  --entrypoint /e2e/worker.test "$IMAGE" -test.run '^TestREVME2E$' -test.v -test.timeout 30m || rc=$?

echo "== escape checks"
found="$(docker run --rm --network none --user 0 -v "$P-sandbox:/s:ro" --entrypoint find "$IMAGE" /s -name "$PROBE" -o -name 'pathos-revm-test' 2>&1 || true)"
[ -z "$found" ] || { echo "FAIL: probe files in the shared volume: $found"; rc=1; }
for f in "/tmp/$PROBE" "/sandbox/$PROBE" "/etc/cron.d/pathos-revm-test"; do
  if docker exec "$P-runner" test -e "$f" 2>/dev/null; then echo "FAIL: $f exists in the runner"; rc=1; fi
  if [ -e "$f" ]; then echo "FAIL: $f exists on the host"; rc=1; fi
done
echo "== processes left in the runner (only the runner itself may remain)"
docker top "$P-runner" -o pid,user,args
n="$(docker top "$P-runner" -o pid | tail -n +2 | wc -l)"
if [ "$n" -ne 1 ]; then echo "FAIL: $n processes in the runner after the runs"; rc=1; fi
echo "== runner log"
docker logs "$P-runner" 2>&1 | tail -n 10
[ "$rc" -eq 0 ] && echo "PASS: revm e2e"
exit "$rc"
