ifneq ($(wildcard $(HOME)/sdk/go/bin),)
export PATH := $(HOME)/sdk/go/bin:$(PATH)
endif

COMPOSE := docker compose -f deploy/docker-compose.yml

.PHONY: build unit up down gate-0 gate-1 gate-2 gate-3 gate-4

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
