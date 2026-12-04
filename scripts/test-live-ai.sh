#!/usr/bin/env bash
# Opt-in live test of the AI flows against a real model server (no stubs).
#
#   scripts/test-live-ai.sh            (make test-live-ai)
#
# 1. TestLiveAI (backend/internal/worker/ai_live_test.go, build tag
#    live_ai), in the worker-sast image: a real Opengrep finding, triage
#    (prompt, model, strict validation, approval policy), a fix proposal
#    and its verification (diff applied, Opengrep before and after).
# 2. TestLiveAIService (backend/test/integration/ai_live_test.go, tags
#    integration live_ai) against a throw-away PostgreSQL: provider
#    connection check, configuration, review request, review worker, stored
#    review and evidence record.
#
# Model server:
#   GOVERNED_CODE_LIVE_AI_URL  an OpenAI-compatible base URL reachable from
#                       containers (e.g. http://host.docker.internal:11434/v1
#                       for Ollama on this host). When unset, a throw-away
#                       Ollama container is started on its own network
#                       (models cached in ~/.cache/governedcode-live-ollama;
#                       LIVE_AI_GPU=true passes --gpus all).
#   GOVERNED_CODE_LIVE_AI_MODEL (qwen2.5-coder:3b) pulled into the throw-away
#                       Ollama; must already exist on your own server.
#   GOVERNED_CODE_LIVE_AI_REQUIRE_VERIFIED=true  fail when the model's fix does not
#                       pass verification (default: report it).
#   LIVE_AI_SAST_IMAGE  worker-sast image (governedcode-worker-sast:dev).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
MODEL="${GOVERNED_CODE_LIVE_AI_MODEL:-qwen2.5-coder:3b}"
SAST_IMAGE="${LIVE_AI_SAST_IMAGE:-governedcode-worker-sast:dev}"
OLLAMA_IMAGE="ollama/ollama:0.40.15@sha256:0e59999e0e8f9fd4e704bd788a89b7e4cad399367fb1365f8c102ac662288761"
P="governedcode-live-ai-$$"
WORK="$ROOT/.live-ai-$$"
mkdir -p "$WORK"
cleanup() {
  docker rm -f "$P-ollama" >/dev/null 2>&1 || true
  docker network rm "$P" >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT

docker network create "$P" >/dev/null
URL="${GOVERNED_CODE_LIVE_AI_URL:-}"
if [ -z "$URL" ]; then
  echo "== throw-away Ollama ($MODEL)"
  MODELS="${GOVERNED_CODE_LIVE_OLLAMA_CACHE:-$HOME/.cache/governedcode-live-ollama}"
  mkdir -p "$MODELS"
  GPU=(); [ "${LIVE_AI_GPU:-false}" = true ] && GPU=(--gpus all)
  docker run -d --name "$P-ollama" --network "$P" --network-alias ollama "${GPU[@]}" \
    -v "$MODELS:/root/.ollama" "$OLLAMA_IMAGE" >/dev/null
  for i in $(seq 1 60); do
    docker exec "$P-ollama" ollama list >/dev/null 2>&1 && break
    [ "$i" -eq 60 ] && { echo "FAIL: Ollama did not start"; docker logs "$P-ollama"; exit 1; }
    sleep 1
  done
  docker exec "$P-ollama" ollama pull "$MODEL"
  URL="http://ollama:11434/v1"
fi
echo "== model server $URL, model $MODEL"

echo "== worker test (TestLiveAI) in $SAST_IMAGE"
GOFLAGS="-tags=live_ai" GO_DOCKER_ARGS="-e CGO_ENABLED=0" \
  "$ROOT/scripts/go.sh" test -c -o "/repo/.live-ai-$$/worker.test" ./internal/worker
chmod 0755 "$WORK" "$WORK/worker.test"
docker run --rm --network "$P" --add-host host.docker.internal:host-gateway --read-only --cap-drop ALL \
  --security-opt no-new-privileges:true --tmpfs /tmp:size=1g,mode=1777 -e HOME=/tmp -e TMPDIR=/tmp \
  -e GOVERNED_CODE_LIVE_AI_URL="$URL" -e GOVERNED_CODE_LIVE_AI_MODEL="$MODEL" -e GOVERNED_CODE_LIVE_AI_KEY="${GOVERNED_CODE_LIVE_AI_KEY:-}" \
  -e GOVERNED_CODE_LIVE_AI_REQUIRE_VERIFIED="${GOVERNED_CODE_LIVE_AI_REQUIRE_VERIFIED:-}" \
  -v "$WORK/worker.test:/e2e/worker.test:ro" -v "$ROOT/backend/internal/worker/testdata:/e2e/testdata:ro" -w /e2e \
  --entrypoint /e2e/worker.test "$SAST_IMAGE" -test.run '^TestLiveAI$' -test.v -test.timeout 30m

echo "== service test (TestLiveAIService) against a throw-away PostgreSQL"
GO_DOCKER_ARGS="--network $P --add-host host.docker.internal:host-gateway -e GOVERNED_CODE_LIVE_AI_URL=$URL -e GOVERNED_CODE_LIVE_AI_MODEL=$MODEL" \
  "$ROOT/scripts/test-integration.sh" -tags integration,live_ai -run '^TestLiveAIService$' -v ./test/integration/...
