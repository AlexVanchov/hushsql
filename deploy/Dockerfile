# syntax=docker/dockerfile:1
FROM golang:1.26 AS build
ARG HUSH_UID=65532
ARG HUSH_GID=65532
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY . .
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 go build -trimpath -o /out/hushsql ./cmd/hushsql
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
