ifneq ($(wildcard $(HOME)/sdk/go/bin),)
export PATH := $(HOME)/sdk/go/bin:$(PATH)
endif

# The server container runs as the invoking user so it can read the mode-600 key files.
export HUSH_UID ?= $(shell id -u)
export HUSH_GID ?= $(shell id -g)

COMPOSE := docker compose -f deploy/docker-compose.yml

.PHONY: build unit up down gate-0 gate-1 gate-2 gate-3 gate-4 gate-5

build:
	go build ./...

unit:
	go test ./internal/... ./cmd/...

up:
	scripts/gen-keys.sh
	$(COMPOSE) up -d --build --wait

down:
	$(COMPOSE) down -v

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
