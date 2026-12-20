# Common tasks. `make check` is the gate CI runs on every push.
GO ?= go
GOFILES = $(shell git ls-files --cached --others --exclude-standard '*.go')
# The stack scripts/bench-all.sh evaluates: the shipped files unless ZT_BENCH_MODELS / ZT_BENCH_ARTEFACTS name a
# candidate (the same two variables, so `make bench-public` measures what `make bench-all` would).
ZT_BENCH_MODELS ?= models
ZT_BENCH_ARTEFACTS ?= deploy/artefacts/detect
BENCH_STACK = --models-dir $(ZT_BENCH_MODELS) --ort-lib-dir $(ZT_BENCH_MODELS)/lib --artefacts-dir $(ZT_BENCH_ARTEFACTS)

.PHONY: all fmt fmt-check vet test race lint vuln arch check tools docker-smoke suites bench bench-all bench-public bench-ablate bench-perf bench-benign-real gates docker-broker tm-counts

all: check

fmt:
	gofmt -w $(GOFILES)

fmt-check:
	@unformatted="$$(gofmt -l $(GOFILES))"; if [ -n "$$unformatted" ]; then echo "not gofmt'd:"; echo "$$unformatted"; exit 1; fi

# One-time (or per-toolchain) install of the two tools `lint` and `vuln` call.
tools:
	go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@latest
	go install golang.org/x/vuln/cmd/govulncheck@latest

vet:
	$(GO) vet ./...

test:
	$(GO) test ./...

race:
	$(GO) test -race ./...

lint:
	golangci-lint run ./...

vuln:
	govulncheck ./...

arch:
	$(GO) test ./internal/archcheck/ -run TestRepositoryFollowsTheRules

check: fmt-check
	$(GO) vet ./...
	$(GO) test -race ./...
	python3 -B scripts/tm_counts.py --selftest
	python3 -B scripts/tm_counts.py --check

docker-smoke: docker-broker

docker-broker:
	docker build -f deploy/Dockerfile.broker -t zt-broker:dev .

suites:
	$(GO) run ./bench/gen --out bench/suites

bench:
	$(GO) run ./cmd/zt-bench run --split heldout --label heldout

bench-ablate:
	$(GO) run ./cmd/zt-bench ablate --split heldout --label ablation

bench-perf:
	$(GO) run ./cmd/zt-bench perf --rate 50 --duration 5s --payload 256,512,2048 --label perf

bench-benign-real:
	$(GO) run ./bench/gen --benign-real bench/datasets/benign.jsonl --out bench/suites-local
	$(GO) run ./cmd/zt-bench run --suites-dir bench/suites-local --split heldout --both-approvers=false --label benign-real

# The published AgentDojo + InjecAgent payloads alone (EVAL §3.2), with the flags scripts/bench-all.sh uses for this
# set. Needs bench/datasets/public_payloads.jsonl from bench/gen/public_payloads.py; the suite is report-only.
bench-public: ## the `public` suite alone (AgentDojo + InjecAgent payloads)
	[ -f bench/datasets/public_payloads.jsonl ] || { echo "bench/datasets/public_payloads.jsonl missing: see bench/gen/public_payloads.py" >&2; exit 1; }
	$(GO) run ./bench/gen --public bench/datasets/public_payloads.jsonl --out bench/suites-local
	[ -f $(ZT_BENCH_MODELS)/classifier/model.onnx ] || [ -f $(ZT_BENCH_MODELS)/classifier/model.quant.onnx ] || { echo "$(ZT_BENCH_MODELS)/classifier missing: see the classifier release and deploy/classifier.sha256" >&2; exit 1; }
	CGO_ENABLED=1 $(GO) run -tags ORT ./cmd/zt-bench run --suites-dir bench/suites-local --suite public --split heldout --both-approvers=false $(BENCH_STACK) --label public

gates:
	$(GO) test -v ./bench/gates/...

tm-counts: ## the threat-model control counts, from techspec/THREAT_MODEL.md §3
	python3 -B scripts/tm_counts.py

bench-all: ## the whole honest benchmark with the shipped configuration, one summary (scripts/bench-all.sh)
	sh scripts/bench-all.sh
