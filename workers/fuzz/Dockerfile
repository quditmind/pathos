# syntax=docker/dockerfile:1
# Governed Code worker-fuzz: the core worker image plus coverage-guided fuzzing of
# the fuzz harnesses a repository contains: Go native fuzzing (the Go
# toolchain) and Atheris (Python). The tools are defined only by manifests
# (workers/fuzz/tools.d, installed read-only at /opt/governedcode/tools.d).
# Build context: repository root.
#
# These tools build and run repository code. The worker never runs them
# itself: the same image also runs as the sandbox runner
# (`governedcode-worker sandbox-runner`, compose service worker-fuzz-sandbox:
# network_mode none, UID 10002, no worker token, its own CPU, memory and
# pids limits), which executes them for the worker through a shared
# volume. bin/governedcode-fuzz adds CPU, address space, file size and time
# limits per target.
#
# The family image extends the core image (CORE_IMAGE, the worker-core
# image of the same Governed Code version), so it also runs every core tool.
# Every download is pinned: the Go toolchain by image digest, Atheris by
# version and SHA-256 (pip --require-hashes).

ARG CORE_IMAGE=governedcode-worker-core:dev

FROM python:3.13-slim-trixie@sha256:e48f59cdba69a3cbd9ed2cf0f348d90d45a8d350d98134cf1070bc106ee9ed90 AS python-tools
COPY workers/fuzz/requirements.txt /tmp/requirements.txt
RUN --mount=type=cache,target=/root/.cache/pip set -eux; \
    python -m venv /opt/governedcode/fuzz; \
    /opt/governedcode/fuzz/bin/pip install --no-compile --require-hashes --no-deps -r /tmp/requirements.txt; \
    /opt/governedcode/fuzz/bin/python -c "import atheris"; \
    /opt/governedcode/fuzz/bin/python -m pip uninstall -y pip; \
    find /opt/governedcode/fuzz -name '__pycache__' -prune -exec rm -rf {} +

# The Go toolchain of the official image (the version Governed Code is built
# with), without its test data and API files.
FROM golang:1.27.4-trixie@sha256:f18c3d73a184fb0582828510722e723b63a93f7188d11dd223d9be6f6880e65d AS go
RUN set -eux; \
    cp -a /usr/local/go /out-go; \
    rm -rf /out-go/test /out-go/api /out-go/doc /out-go/misc; \
    /out-go/bin/go version | grep -q 'go1.27.4 linux/amd64'

FROM ${CORE_IMAGE}
USER root
COPY --from=python-tools /opt/governedcode/fuzz/ /opt/governedcode/fuzz/
COPY --from=go /out-go/ /opt/governedcode/fuzz/go/
COPY --chmod=0755 workers/fuzz/bin/governedcode-fuzz /opt/governedcode/fuzz/bin/governedcode-fuzz
# AI fix verification: runs a repository's tests (go, python) with and
# without a proposed fix, when an administrator enabled it for the repository.
COPY --chmod=0755 workers/fuzz/bin/governedcode-fixtest /opt/governedcode/fuzz/bin/governedcode-fixtest
COPY workers/fuzz/tools.d/ /opt/governedcode/tools.d/
RUN set -eux; \
    chmod -R go-w /opt/governedcode/fuzz /opt/governedcode/tools.d; \
    for t in /opt/governedcode/fuzz/bin/governedcode-fuzz /opt/governedcode/fuzz/bin/governedcode-fixtest /opt/governedcode/fuzz/go/bin/go; do test -x "$t"; done; \
    for t in go atheris; do /opt/governedcode/fuzz/bin/governedcode-fuzz version "$t"; done
USER 10001:10001
ENV GOVERNED_CODE_WORKER_FAMILY=fuzz GOVERNED_CODE_TOOLS_DIR=/opt/governedcode/tools.d \
    PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/opt/governedcode/fuzz/bin
ENTRYPOINT ["/usr/local/bin/governedcode-worker"]
