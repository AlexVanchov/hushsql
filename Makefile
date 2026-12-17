ifneq ($(wildcard $(HOME)/sdk/go/bin),)
export PATH := $(HOME)/sdk/go/bin:$(PATH)
endif

# The server container runs as the invoking user so it can read the mode-600 key files.
export HUSH_UID ?= $(shell id -u)
export HUSH_GID ?= $(shell id -g)

COMPOSE := docker compose -f deploy/docker-compose.yml

# Stamped into the binary: "hushsql version".
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT ?= $(shell git rev-parse HEAD 2>/dev/null)

.PHONY: build unit up down image gate-0 gate-1 gate-2 gate-3 gate-4 gate-5 gate-6

build:
	go build ./...

unit:
	go test ./internal/... ./cmd/...

up:
	scripts/gen-keys.sh
	$(COMPOSE) up -d --build --wait

down:
	$(COMPOSE) down -v

# The server image as a release builds it: non-root uid 65532, static binary, nothing else.
image:
	docker build -f deploy/Dockerfile --build-arg VERSION=$(VERSION) --build-arg COMMIT=$(COMMIT) -t hushsql:$(VERSION) .

gate-0:
	scripts/gate-0.sh

gate-1: gate-0
	scripts/gate-1.sh

gate-2: gate-1
	scripts/gate-2.sh

gate-3: gate-2
	scripts/gate-3.sh

gate-4: gate-3
	scripts/gate-4.sh

gate-5: gate-4
	scripts/gate-5.sh

gate-6: gate-5
	scripts/gate-6.sh
