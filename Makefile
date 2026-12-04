# Developer shortcuts. Every target runs its toolchain in a container.
.PHONY: help install up down logs test test-go test-web test-integration test-live-ai test-live-secrets test-live-k8s test-jetbrains-ui test-rules lint smoke build rbac-matrix docs-errors e2e

# Build metadata of locally built images (docs/OPERATIONS.md, "Build metadata").
GOVERNED_CODE_COMMIT ?= $(shell git rev-parse HEAD 2>/dev/null || echo unknown)
GOVERNED_CODE_BUILD_DATE ?= $(shell TZ=UTC git log -1 --format=%cd --date=format-local:%Y-%m-%dT%H:%M:%SZ 2>/dev/null || echo unknown)
export GOVERNED_CODE_COMMIT GOVERNED_CODE_BUILD_DATE

help:
	@grep -E '^[a-z0-9-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  %-18s %s\n", $$1, $$2}'

install: ## Create .env with generated secrets
	./deploy/scripts/install.sh

up: ## Build and start the stack, waiting for health
	docker compose up -d --build --wait

down: ## Stop the stack (keeps data)
	docker compose down

logs: ## Follow API logs
	docker compose logs -f api

build: ## Build images
	docker compose build

test: test-go test-web ## Unit tests (Go + frontend)

test-go:
	scripts/go.sh vet ./...
	scripts/go.sh test ./...

test-web:
	scripts/npm.sh ci --no-audit --no-fund
	scripts/npm.sh run typecheck
	scripts/npm.sh test

test-integration: ## Go integration tests against a throwaway PostgreSQL
	scripts/test-integration.sh

test-live-ai: ## Opt-in: AI triage and verified fix against a real model server (GOVERNED_CODE_LIVE_AI_URL, or a throw-away Ollama)
	LIVE_AI_SAST_IMAGE=$(or $(IMAGE),governedcode-worker-sast:dev) scripts/test-live-ai.sh

test-live-secrets: ## Opt-in: live secret validation against real provider endpoints (invalid credentials only) and an HTTPS mock
	scripts/test-live-secrets.sh $(or $(IMAGE),governedcode-worker-core:dev)

test-live-k8s: ## Opt-in: runtime context against a throwaway kind cluster and TLS registry (needs kind, kubectl)
	scripts/test-live-k8s.sh

test-jetbrains-ui: ## Opt-in: JetBrains plugin UI test in a real IntelliJ IDEA (Xvfb, Remote-Robot, stub API; container)
	scripts/jetbrains-ui-test.sh

test-rules: ## Run the Governed Code Opengrep rules (Java/Python SAST, framework configuration, crypto, database, AI, CI/CD) against their fixtures (worker-core image)
	scripts/test-opengrep-rules.py

security: ## Security self-tests: gosec, govulncheck, npm audit, Trivy (images), ZAP baseline
	scripts/security-scan.sh

load-test: ## k6 load test against the running stack (see docs/OPERATIONS.md)
	scripts/load/run.sh

e2e: ## Browser end-to-end tests (Playwright) against the running stack
	scripts/e2e.sh

dast: ## Authenticated active ZAP API scan. DESTRUCTIVE: disposable stacks only
	scripts/dast.sh --destructive-ok

SINCE ?= 3h
triage: ## Draft: grouped, redacted errors from the last SINCE (3h) of logs
	scripts/log-triage.py --since $(SINCE)

triage-create: ## File the reviewed triage findings as GitHub issues (bug, from-logs)
	scripts/log-triage.py --since $(SINCE) --create

smoke: ## End-to-end test against the running stack
	python3 scripts/smoke-test.py

docs-errors: ## Regenerate docs/troubleshooting/*.md from the error catalogue (backend/internal/platform/diag)
	scripts/go.sh run ./cmd/governedcode-docgen -out ../docs/troubleshooting

threat-frameworks: ## Update the bundled ATT&CK, CAPEC, CWE and D3FEND data from the pinned, checksum-verified releases (backend/internal/threatmodel/frameworks/sources.json)
	scripts/go.sh run ./cmd/governedcode-frameworks

rbac-matrix: ## Print the RBAC matrix for docs/RBAC_MATRIX.md
	scripts/go.sh run ./cmd/governedcodectl rbac-matrix
