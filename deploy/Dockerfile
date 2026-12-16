# syntax=docker/dockerfile:1
FROM golang:1.26 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY . .
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 go build -o /out/hushsql ./cmd/hushsql

FROM debian:bookworm-slim
RUN mkdir -p /var/lib/hushsql /etc/hushsql
COPY --from=build /out/hushsql /usr/local/bin/hushsql
ENTRYPOINT ["/usr/local/bin/hushsql"]
CMD ["-config", "/etc/hushsql/hushsql.yaml"]
