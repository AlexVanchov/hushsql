# syntax=docker/dockerfile:1
# Pinned by digest (multi-arch index); Dependabot proposes updates.
# The compiler runs on the build machine and cross-compiles: no emulation for other platforms.
FROM --platform=$BUILDPLATFORM golang:1.26@sha256:32e4116251cf38ec753a68834050bf4c973d3fd6678ffc02a0d932d1bcd4b0f3 AS build
ARG TARGETOS
ARG TARGETARCH
ARG HUSH_UID=65532
ARG HUSH_GID=65532
# Shown by "hushsql version" and in the start-up log line.
ARG VERSION=dev
ARG COMMIT=
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY . .
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH} go build -trimpath -ldflags "-s -w -X main.version=${VERSION} -X main.commit=${COMMIT}" -o /out/hushsql ./cmd/hushsql
# A new volume mounted here takes this owner and mode, so the server can write to it.
RUN install -d -m 0700 -o ${HUSH_UID} -g ${HUSH_GID} /out/data

# No shell and no other files: the binary is static.
FROM scratch
ARG HUSH_UID=65532
ARG HUSH_GID=65532
ENV PATH=/usr/local/bin
COPY --from=build /out/hushsql /usr/local/bin/hushsql
COPY --from=build --chown=${HUSH_UID}:${HUSH_GID} --chmod=0700 /out/data /var/lib/hushsql
USER ${HUSH_UID}:${HUSH_GID}
ENTRYPOINT ["/usr/local/bin/hushsql"]
CMD ["-config", "/etc/hushsql/hushsql.yaml"]
