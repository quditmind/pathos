# syntax=docker/dockerfile:1
# Governed Code API image: governedcode (api|jobs roles) + governedcodectl on distroless static.
FROM golang:1.27.4-alpine@sha256:0a5f7fe796599ff487605987432e7619ae45beeb2fba4c2ce0b907879932aebf AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY . .
# Build metadata (docs/OPERATIONS.md, "Build metadata"): served by
# GET /api/v1/meta and printed by `governedcodectl version`.
ARG VERSION=dev
ARG COMMIT=unknown
ARG BUILD_DATE=unknown
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    BI=governedcode/internal/platform/buildinfo; \
    LDFLAGS="-s -w -X ${BI}.Version=${VERSION} -X ${BI}.Commit=${COMMIT} -X ${BI}.BuildDate=${BUILD_DATE}"; \
    CGO_ENABLED=0 go build -trimpath -ldflags "${LDFLAGS}" -o /out/governedcode ./cmd/governedcode && \
    CGO_ENABLED=0 go build -trimpath -ldflags "${LDFLAGS}" -o /out/governedcodectl ./cmd/governedcodectl && \
    mkdir -p /out/state/sources /out/state/work

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
COPY --from=build /out/governedcode /out/governedcodectl /usr/local/bin/
# Mount points for the encrypted source store and import scratch space;
# named volumes inherit this ownership on first use.
COPY --from=build --chown=65532:65532 --chmod=0700 /out/state /var/lib/governedcode
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/governedcode"]
