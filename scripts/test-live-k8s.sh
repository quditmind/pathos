#!/usr/bin/env bash
# Live test of the Kubernetes and registry runtime context (opt-in:
# make test-live-k8s). Creates a throwaway kind cluster and a TLS registry
# (basic auth, private CA) on the "kind" docker network, pushes two fixture
# images, deploys fixture workloads, applies the shipped least-privilege
# ClusterRole (deploy/kubernetes/governedcode-reader-clusterrole.yaml), and runs
# backend/internal/runtimectx/live_k8s_test.go (-tags live) with the
# governedcode-reader service-account token, from the Go container on the kind
# network. The cluster, the registry and the work directory are always
# deleted afterwards (KEEP=1 keeps them for debugging).
#
# Needs: docker, kind and kubectl on PATH (no sudo: put them in ~/.local/bin,
# see docs/RUNTIME_CONTEXT.md "Live test"). Pulls kindest/node, registry,
# httpd (htpasswd only), crane and registry.k8s.io/pause.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CLUSTER="${CLUSTER:-governedcode-live-k8s}"
REG_NAME="${CLUSTER}-registry"
REG="${REG_NAME}:5000"
NS=governedcode-live-app
REGISTRY_IMAGE="${REGISTRY_IMAGE:-registry:3.0.0}"
HTTPD_IMAGE="${HTTPD_IMAGE:-httpd:2.4-alpine}"
CRANE_IMAGE="${CRANE_IMAGE:-gcr.io/go-containerregistry/crane:v0.22.1}"
PAUSE="${PAUSE:-registry.k8s.io/pause:3.10}"
# The kind node image (kind's default for this kind release when empty).
KIND_NODE_IMAGE="${KIND_NODE_IMAGE:-}"

for b in docker kind kubectl openssl; do
  command -v "$b" >/dev/null || { echo "test-live-k8s: $b is not installed" >&2; exit 2; }
done
mkdir -p "$HOME/.cache"
WORK="$(mktemp -d "$HOME/.cache/governedcode-live-k8s.XXXXXX")"
KCFG="$WORK/admin.kubeconfig"
k() { kubectl --kubeconfig "$KCFG" "$@"; }

cleanup() {
  rc=$?
  if [ "${KEEP:-0}" = 1 ]; then
    echo "KEEP=1: cluster $CLUSTER, registry $REG_NAME and $WORK kept" >&2
    exit $rc
  fi
  kind delete cluster --name "$CLUSTER" >/dev/null 2>&1 || true
  docker rm -f "$REG_NAME" >/dev/null 2>&1 || true
  rm -rf "$WORK"
  exit $rc
}
trap cleanup EXIT INT TERM

echo "== registry CA, certificate and htpasswd"
cd "$WORK"
mkdir -p certs auth "certs.d/$REG"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=governedcode live test CA" \
  -keyout ca.key -out certs/ca.crt 2>/dev/null
openssl req -newkey rsa:2048 -nodes -subj "/CN=$REG_NAME" -keyout certs/registry.key -out registry.csr 2>/dev/null
printf 'subjectAltName=DNS:%s\nextendedKeyUsage=serverAuth\n' "$REG_NAME" > san.ext
openssl x509 -req -in registry.csr -CA certs/ca.crt -CAkey ca.key -CAcreateserial -days 1 \
  -extfile san.ext -out certs/registry.crt 2>/dev/null
chmod 644 certs/registry.key
REG_USER=governedcode-live
REG_PASS="$(openssl rand -hex 16)"
docker run --rm --entrypoint htpasswd "$HTTPD_IMAGE" -Bbn "$REG_USER" "$REG_PASS" > auth/htpasswd
cp certs/ca.crt "certs.d/$REG/ca.crt"
cat > "certs.d/$REG/hosts.toml" <<EOF
server = "https://$REG"
[host."https://$REG"]
  capabilities = ["pull", "resolve"]
  ca = "/etc/containerd/certs.d/$REG/ca.crt"
EOF

echo "== kind cluster $CLUSTER"
cat > kind.yaml <<EOF
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
containerdConfigPatches:
  - |-
    [plugins."io.containerd.cri.v1.images".registry]
      config_path = "/etc/containerd/certs.d"
nodes:
  - role: control-plane
    extraMounts:
      - hostPath: $WORK/certs.d
        containerPath: /etc/containerd/certs.d
        readOnly: true
EOF
kind create cluster --name "$CLUSTER" --config kind.yaml --kubeconfig "$KCFG" --wait 120s \
  ${KIND_NODE_IMAGE:+--image "$KIND_NODE_IMAGE"}

echo "== registry $REG"
docker rm -f "$REG_NAME" >/dev/null 2>&1 || true
docker run -d --name "$REG_NAME" --network kind \
  -v "$WORK/certs:/certs:ro" -v "$WORK/auth:/auth:ro" \
  -e REGISTRY_HTTP_ADDR=0.0.0.0:5000 \
  -e REGISTRY_HTTP_TLS_CERTIFICATE=/certs/registry.crt -e REGISTRY_HTTP_TLS_KEY=/certs/registry.key \
  -e REGISTRY_AUTH=htpasswd -e REGISTRY_AUTH_HTPASSWD_REALM=governedcode-live -e REGISTRY_AUTH_HTPASSWD_PATH=/auth/htpasswd \
  "$REGISTRY_IMAGE" >/dev/null

echo "== fixture images (crane)"
mkdir -p docker
printf '{"auths":{"%s":{"auth":"%s"}}}' "$REG" "$(printf '%s:%s' "$REG_USER" "$REG_PASS" | base64 -w0)" > docker/config.json
chmod 644 docker/config.json
crane() {
  docker run --rm --network kind -v "$WORK/certs/ca.crt:/ca.crt:ro" -e SSL_CERT_FILE=/ca.crt \
    -v "$WORK/docker:/docker:ro" -e DOCKER_CONFIG=/docker "$CRANE_IMAGE" "$@"
}
for i in $(seq 1 20); do
  crane catalog "$REG" >/dev/null 2>&1 && break
  [ "$i" = 20 ] && { echo "registry did not start" >&2; docker logs "$REG_NAME" >&2; exit 1; }
  sleep 1
done
# live/pause:3.10: an image index (multi-platform), as published.
crane copy "$PAUSE" "$REG/live/pause:3.10"
# live/app:1 and :2: single-platform images with OCI source/revision labels.
crane mutate --platform linux/amd64 \
  --label org.opencontainers.image.source=https://github.com/quditmind/governedcode-live-fixture \
  --label org.opencontainers.image.revision=0123456789abcdef0123456789abcdef01234567 \
  -t "$REG/live/app:1" "$REG/live/pause:3.10"
crane mutate --platform linux/amd64 --label org.opencontainers.image.revision=2222222222222222222222222222222222222222 \
  --label org.opencontainers.image.source=https://github.com/quditmind/governedcode-live-fixture \
  -t "$REG/live/app:2" "$REG/live/pause:3.10"

echo "== least-privilege reader (shipped ClusterRole) and fixture workloads"
k apply -f "$ROOT/deploy/kubernetes/governedcode-reader-clusterrole.yaml"
k create namespace "$NS"
k -n "$NS" create secret docker-registry regcred --docker-server="$REG" \
  --docker-username="$REG_USER" --docker-password="$REG_PASS"
k -n "$NS" apply -f - <<EOF
apiVersion: v1
kind: ServiceAccount
metadata: {name: default}
imagePullSecrets: [{name: regcred}]
EOF
k -n "$NS" apply -f - <<EOF
apiVersion: apps/v1
kind: Deployment
metadata: {name: web}
spec:
  replicas: 2
  selector: {matchLabels: {app: web}}
  template:
    metadata: {labels: {app: web}}
    spec:
      securityContext: {runAsNonRoot: true, runAsUser: 65532}
      containers: [{name: web, image: "$REG/live/app:1"}]
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: pause-index}
spec:
  replicas: 1
  selector: {matchLabels: {app: pause-index}}
  template:
    metadata: {labels: {app: pause-index}}
    spec:
      containers: [{name: pause, image: "$REG/live/pause:3.10"}]
---
apiVersion: apps/v1
kind: StatefulSet
metadata: {name: store}
spec:
  serviceName: store
  replicas: 1
  selector: {matchLabels: {app: store}}
  template:
    metadata: {labels: {app: store}}
    spec:
      containers: [{name: store, image: "$REG/live/app:2"}]
---
apiVersion: v1
kind: Pod
metadata: {name: privileged, labels: {app: privileged}}
spec:
  containers:
    - name: priv
      image: "$REG/live/app:1"
      securityContext: {privileged: true, runAsUser: 0}
---
apiVersion: batch/v1
kind: CronJob
metadata: {name: nightly}
spec:
  schedule: "0 3 * * *"
  suspend: true
  jobTemplate:
    spec:
      template:
        spec:
          restartPolicy: Never
          containers: [{name: job, image: "$REG/live/app:2"}]
---
apiVersion: v1
kind: Service
metadata: {name: web}
spec:
  type: NodePort
  selector: {app: web}
  ports: [{port: 80, targetPort: 8080}]
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata: {name: web}
spec:
  rules:
    - host: live.governedcode.test
      http:
        paths:
          - path: /
            pathType: Prefix
            backend: {service: {name: web, port: {number: 80}}}
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: web-ingress}
spec:
  podSelector: {matchLabels: {app: web}}
  policyTypes: [Ingress]
  ingress: [{from: [{podSelector: {}}]}]
EOF
# A service account without any role (403 path).
k create namespace governedcode-noperm
k -n governedcode-noperm create serviceaccount noperm
k -n governedcode-noperm apply -f - <<EOF
apiVersion: v1
kind: Secret
metadata:
  name: noperm-token
  annotations: {kubernetes.io/service-account.name: noperm}
type: kubernetes.io/service-account-token
EOF
k -n "$NS" rollout status deploy/web --timeout=180s
k -n "$NS" rollout status deploy/pause-index --timeout=180s
k -n "$NS" rollout status statefulset/store --timeout=180s
k -n "$NS" wait --for=condition=Ready pod/privileged --timeout=180s

echo "== service-account kubeconfigs (as an operator pastes them into Governed Code)"
SERVER="https://${CLUSTER}-control-plane:6443"
sa_kubeconfig() { # namespace secret out
  local tok=""
  for _ in $(seq 1 30); do
    tok="$(k -n "$1" get secret "$2" -o jsonpath='{.data.token}' 2>/dev/null || true)"
    [ -n "$tok" ] && break
    sleep 1
  done
  [ -n "$tok" ] || { echo "no token in $1/$2" >&2; return 1; }
  local ca; ca="$(k -n "$1" get secret "$2" -o jsonpath='{.data.ca\.crt}')"
  cat > "$3" <<EOF
apiVersion: v1
kind: Config
clusters: [{name: live, cluster: {server: "$SERVER", certificate-authority-data: "$ca"}}]
users: [{name: reader, user: {token: "$(printf %s "$tok" | base64 -d)"}}]
contexts: [{name: live, context: {cluster: live, user: reader}}]
current-context: live
EOF
  chmod 644 "$3"
}
sa_kubeconfig governedcode-reader governedcode-reader-token "$WORK/reader.kubeconfig"
sa_kubeconfig governedcode-noperm noperm-token "$WORK/noperm.kubeconfig"

echo "== go test -tags live ./internal/runtimectx"
GO_DOCKER_ARGS="--network kind -v $WORK:/live:ro \
 -e GOVERNED_CODE_LIVE_KUBECONFIG=/live/reader.kubeconfig -e GOVERNED_CODE_LIVE_NOPERM_KUBECONFIG=/live/noperm.kubeconfig \
 -e GOVERNED_CODE_LIVE_REGISTRY=https://$REG -e GOVERNED_CODE_LIVE_REGISTRY_CA=/live/certs/ca.crt \
 -e GOVERNED_CODE_LIVE_REGISTRY_USER=$REG_USER -e GOVERNED_CODE_LIVE_REGISTRY_PASSWORD=$REG_PASS \
 -e GOVERNED_CODE_LIVE_NAMESPACE=$NS" \
  "$ROOT/scripts/go.sh" test -tags live -count=1 -v -run 'TestLive' ./internal/runtimectx/
