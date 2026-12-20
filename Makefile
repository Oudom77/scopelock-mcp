# ScopeLock MCP — developer tasks (Linux/macOS/WSL/Git Bash with make).
# Windows without make: use scripts\dev.ps1 with the same task names.

BIN      := bin
CLI      := $(BIN)/scopelock
ADMIN    := $(BIN)/scopelock-admin
APPROVAL := $(BIN)/scopelock-approval
GATEWAY  := $(BIN)/scopelock-gateway
MOCK     := $(BIN)/mock-tool-server
DEMO     := $(BIN)/scopelock-demo

.PHONY: help setup build test test-race fuzz vet eval up opencode run run-dynamic issue demo demo-live demo-real docker-setup docker-up docker-down clean

help:
	@echo "up           launch after setup: backend + approval UI (:8095) + gateway (:8090)"
	@echo "opencode     launch OpenCode cleanly (auto-starts services if not running, injects orch token)"
	@echo "setup        build, generate issuer keys & connection secrets, pin contracts, issue task capability"
	@echo "build        build all binaries into ./bin"
	@echo "test         go test ./..."
	@echo "test-race    go test -race ./..."
	@echo "fuzz         fuzz Biscuit wire/parser boundary for 5s"
	@echo "vet          go vet ./..."
	@echo "eval         run reproducible security & performance evaluation into eval/results/"
	@echo "run          start mock backend and gateway (static pre-issued task.cap mode)"
	@echo "run-dynamic  start mock backend, trusted approval UI (:8095), and gateway (dynamic prompt approval)"
	@echo "issue        re-issue the 30-minute task capability"
	@echo "demo         deterministic demo against an in-process lab (no setup needed)"
	@echo "demo-live    the same demo against the services started by 'make run' or Docker"
	@echo "demo-real    one-command real-tools demo (filesystem + git MCP servers, isolated workspace)"
	@echo "docker-setup keys + secrets + pins + capability for Docker Compose deployment"
	@echo "docker-up    start backend and gateway containers"
	@echo "clean        remove bin/, task.cap and audit.log (keeps registry and trusted state)"

build:
	go build -o $(BIN)/ ./cmd/...

test:
	go test ./...

test-race:
	go test -race ./...

fuzz:
	go test ./internal/auth -fuzz FuzzCapabilityDoesNotPanic -fuzztime 5s

vet:
	go vet ./...

eval:
	go run ./eval/cmd/scopelock-eval --repo . --out eval/results --chain-iters 200 --bench-iters 500 --warmup 25
	go test -run='^$$' -bench='^Benchmark' -benchmem -benchtime=500x -count=1 ./eval > eval/results/go_benchmarks.txt

secrets/issuer.key: | build
	$(ADMIN) keygen --dir secrets

secrets/backend.secret: | build
	$(ADMIN) secrets --dir secrets

setup: build secrets/issuer.key secrets/backend.secret
	@test -f state/registry.json || $(ADMIN) upstream add lab --url http://127.0.0.1:9000/mcp --credential backend.secret --lab-profiles
	$(ADMIN) issue --key secrets/issuer.key --policy configs/root-policy.json --out state/task.cap
	@echo "setup complete. Next: make up  (or: ./bin/scopelock opencode)"

issue: build
	$(ADMIN) issue --key secrets/issuer.key --policy configs/root-policy.json --out state/task.cap

up: build
	$(CLI) up

opencode: build
	$(CLI) opencode

run: build issue
	@test -f state/registry.json || { echo "run 'make setup' first"; exit 1; }
	@$(MOCK) --listen 127.0.0.1:9000 --control-listen 127.0.0.1:9001 --secret-file secrets/backend.secret --exec-log state/backend-exec.jsonl & echo $$! > .mock.pid; \
	  trap 'kill `cat .mock.pid` 2>/dev/null; rm -f .mock.pid' EXIT INT TERM; \
	  $(GATEWAY) --listen 127.0.0.1:8090 --audit-log audit.log

run-dynamic: build
	@test -f state/registry.json || { echo "run 'make setup' first"; exit 1; }
	@$(ADMIN) secrets --dir secrets >/dev/null
	@$(MOCK) --listen 127.0.0.1:9000 --control-listen 127.0.0.1:9001 --secret-file secrets/backend.secret --exec-log state/backend-exec.jsonl & echo $$! > .mock.pid; \
	  $(APPROVAL) --listen 127.0.0.1:8095 --key secrets/issuer.key --ceiling configs/root-policy.json --revocations state/revoked.json --open-browser & echo $$! > .approval.pid; \
	  sleep 1; \
	  trap 'kill `cat .mock.pid` `cat .approval.pid` 2>/dev/null; rm -f .mock.pid .approval.pid' EXIT INT TERM; \
	  $(GATEWAY) --listen 127.0.0.1:8090 --approval-url http://127.0.0.1:8095 --task-capability "" --audit-log audit.log

demo:
	go run ./cmd/scopelock-demo

demo-live: build
	$(DEMO) --gateway http://127.0.0.1:8090 --control http://127.0.0.1:9001

demo-real:
	scripts/demo/demo-up.sh

docker-setup: build secrets/issuer.key secrets/backend.secret
	mkdir -p state/disabled
	docker compose up -d --build backend
	@test -f state/registry.json || $(ADMIN) upstream add lab --url http://backend:9000/mcp --credential backend.secret --lab-profiles
	$(ADMIN) issue --key secrets/issuer.key --policy configs/root-policy.json --out state/task.cap

docker-up:
	docker compose up -d --build backend gateway
	@echo "gateway: http://127.0.0.1:8090   logs: docker compose logs -f gateway"

docker-down:
	docker compose down

clean:
	rm -rf $(BIN) state/task.cap audit.log .mock.pid .approval.pid
