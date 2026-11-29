# Every target is here so there is one command per purpose, and no habit of
# piping a command through a filter written in a hurry. `make help` lists
# them. From sum-app and reconcile-checks; docs/15-ci-cd.md is the standard
# they meet.
#
# Until cmd/belfry and cmd/sentinel exist, the Go targets have nothing to
# build. CI enables its Go steps when the first command appears.

GO       ?= go
BELFRY   := ./cmd/belfry
SENTINEL := ./cmd/sentinel

# Every target system (docs/02-architecture.md, "Why these choices"): belfry
# on linux/amd64, sentinels on all four. `make cross` builds the whole
# module for each, so a Windows-only break or a missing build tag shows up
# here instead of in a release.
TARGETS := linux/amd64 linux/arm64 windows/amd64 windows/arm64

# A sentinel release carries its version and the release key's public half,
# both stamped in at build time (docs/11, "Sentinels update themselves",
# step 5: "the public key compiled into the binary"). Until a person makes
# the key and commits allowed_signers, a build has no key, and a sentinel
# without one never updates itself. The tests pass a key of their own.
VERSION     ?= v0.0.0-dev
RELEASE_KEY ?= $(shell scripts/releasekey key 2>/dev/null)
SENTINEL_LDFLAGS := -s -w -X main.version=$(VERSION) -X main.releaseKey=$(RELEASE_KEY)

# Every Go source, tracked or not, so a new file is checked before it is
# added. Worktrees under .claude are other checkouts and not ours to judge.
GOFILES = $(shell find . -name '*.go' -not -path './.git/*' -not -path './.claude/*')

# Until the first command exists, ./... matches no packages and go vet, go
# test and govulncheck fail on the empty pattern. The targets that need code
# say so and pass, as CI's steps stay grey (docs/15-ci-cd.md, principle 10).
NO_CODE = $(if $(wildcard cmd/*/*.go),false,true)
SKIP_IF_NO_CODE = if $(NO_CODE); then echo "no Go under cmd/ yet: nothing to $@"; exit 0; fi

# Pinned, and bumped on purpose. staticcheck 2026.2 (v0.8.x) is the first
# release that reads Go 1.27. 2026.1 fails on every package with "export data
# version 5 is greater than maximum supported version 2", which reads like a
# fault in the code being checked. gopls v0.24 is the first built for 1.27.
STATICCHECK_VERSION := v0.8.2
GOPLS_VERSION       := v0.24.0

# ShellCheck, which scripts/check-scripts runs over every shell script,
# including the scripts that hold the deploy key. It is pinned because a new
# release adds checks, and two versions would disagree about what is clean.
# Its releases publish no checksums file, so the archive's SHA-256 is
# recorded here (the siblings' pin). actionlint and govulncheck need no line
# here: they are `tool` lines in go.mod, so `go tool` runs the pinned version
# and Dependabot bumps it.
SHELLCHECK_VERSION ?= 0.11.0
SHELLCHECK_SHA256  ?= 8c3be12b05d5c177a04c29e3c78ce89ac86f1595681cab149b65b97c4e227198
TOOLS_DIR          ?= $(HOME)/.local/bin
CURL               ?= curl -fsSL --retry 5 --retry-all-errors --connect-timeout 20

.DEFAULT_GOAL := help

.PHONY: help
help: ## List every target
	@grep -hE '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) \
		| sort \
		| awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[1m%-20s\033[0m %s\n", $$1, $$2}'

# ---------------------------------------------------------------- navigation

.PHONY: sym
sym: ## Where is a Go symbol, and what is its declaration? (make sym NAME=Stance)
	@if [ -z "$(NAME)" ]; then echo "usage: make sym NAME=Stance" >&2; exit 2; fi
	@scripts/sym "$(NAME)"

.PHONY: outline
outline: ## Every symbol in one file, with line numbers (make outline FILE=path/to/x.go)
	@if [ -z "$(FILE)" ]; then echo "usage: make outline FILE=path/to/x.go" >&2; exit 2; fi
	@gopls symbols "$(FILE)" | awk '{printf "%s:%s\n", "$(FILE)", $$0}'

.PHONY: dev-tools
dev-tools: staticcheck-tool ## Install the Go tooling this Makefile navigates and checks with, pinned
	$(GO) install golang.org/x/tools/gopls@$(GOPLS_VERSION)

# On its own for CI's lint job, which needs staticcheck and not gopls:
# building gopls was most of what the old single job spent installing tools.
.PHONY: staticcheck-tool
staticcheck-tool: ## Install the pinned staticcheck alone
	$(GO) install honnef.co/go/tools/cmd/staticcheck@$(STATICCHECK_VERSION)

.PHONY: tools
tools: ## Install the pinned ShellCheck into $(TOOLS_DIR), checked against its hash
	@mkdir -p $(TOOLS_DIR)
	@tmp=$$(mktemp -d) && trap 'rm -rf "$$tmp"' EXIT && \
		base="shellcheck-v$(SHELLCHECK_VERSION).linux.x86_64.tar.xz" && \
		$(CURL) -o "$$tmp/$$base" "https://github.com/koalaman/shellcheck/releases/download/v$(SHELLCHECK_VERSION)/$$base" && \
		(cd "$$tmp" && echo "$(SHELLCHECK_SHA256)  $$base" | sha256sum -c --quiet -) && \
		tar xJf "$$tmp/$$base" -C "$$tmp" "shellcheck-v$(SHELLCHECK_VERSION)/shellcheck" && \
		install -m 0755 "$$tmp/shellcheck-v$(SHELLCHECK_VERSION)/shellcheck" $(TOOLS_DIR)/shellcheck
	@echo "installed $(TOOLS_DIR)/shellcheck $$($(TOOLS_DIR)/shellcheck --version | sed -n 's/^version: *//p')"
	@command -v shellcheck >/dev/null || echo "NOTE: $(TOOLS_DIR) is not on your PATH"

# ---------------------------------------------------------------- the checks

# One package rather than ./..., on purpose (CLAUDE.md section 0). go fix is
# kronk's step: on code this new it changes nothing, and the day it does,
# its changes are committed apart from the person's own.
.PHONY: go-check
go-check: ## Format, go fix, vet, staticcheck, build and test one package (make go-check PKG=./business/domain/sitebus)
	@if [ -z "$(PKG)" ]; then echo "usage: make go-check PKG=./business/domain/sitebus" >&2; exit 2; fi
	@gofmt -s -w $(PKG)
	@$(GO) fix $(PKG)
	@$(GO) vet $(PKG)/...
	@if command -v staticcheck >/dev/null 2>&1; then \
		staticcheck $(PKG)/...; \
	else \
		echo "staticcheck is not installed; run make dev-tools" >&2; exit 1; \
	fi
	@$(GO) build ./...
	@GO=$(GO) scripts/go-test $(PKG)/...

# Vet for Linux and for Windows, because the sentinel's Windows packages sit
# behind build tags that a Linux vet never opens (reconcile-checks does the
# same).
.PHONY: lint
lint: vet fmt-check ## go vet (Linux and Windows) and the gofmt check, on the whole module

.PHONY: vet
vet: ## go vet the whole module, for Linux and for Windows
	@$(SKIP_IF_NO_CODE); \
	$(GO) vet ./... && GOOS=windows $(GO) vet ./...

.PHONY: staticcheck
staticcheck: ## staticcheck the whole module (CI runs this; it must stay clean)
	@$(SKIP_IF_NO_CODE); \
	command -v staticcheck >/dev/null 2>&1 || { echo "staticcheck is not installed; run make dev-tools" >&2; exit 1; }; \
	staticcheck ./...

.PHONY: fmt
fmt: ## Format all Go sources in place
	@gofmt -s -w $(GOFILES)

# Lists the files rather than only failing, so the fix is one `make fmt` away
# and nobody has to run gofmt -l to find out what it meant.
.PHONY: fmt-check
fmt-check: ## Fail, naming the files, if any Go source is not gofmt -s clean
	@out="$$(gofmt -s -l $(GOFILES))"; \
	if [ -n "$$out" ]; then echo "not gofmt -s clean (run make fmt):"; echo "$$out"; exit 1; fi

.PHONY: tidy-check
tidy-check: ## Fail if go.mod or go.sum is not tidy
	@$(GO) mod tidy -diff

.PHONY: test-unit
test-unit: ## The Go tests, with the race detector. No network, no radios
	@$(SKIP_IF_NO_CODE); \
	GO=$(GO) scripts/go-test -race ./...

.PHONY: shell-test
shell-test: ## Every scripts/*-test.sh; a new one runs with nothing to register
	@scripts/shell-test

.PHONY: check-scripts
check-scripts: ## Every shell script parsed by its own shell, then the pinned ShellCheck
	@SHELLCHECK_VERSION=$(SHELLCHECK_VERSION) scripts/check-scripts

# actionlint knows GitHub's expression syntax and each action's inputs, so a
# misspelt `if:` or a `needs:` naming a job that does not exist fails here
# rather than in a run that silently skips the step. It also runs ShellCheck
# over every `run:` block, when ShellCheck is on the path.
.PHONY: check-workflows
check-workflows: ## The workflows, checked by the pinned actionlint
	@$(GO) tool actionlint

.PHONY: vuln-check
vuln-check: ## Dependencies and the standard library against the Go vulnerability database (needs network)
	@$(SKIP_IF_NO_CODE); \
	$(GO) tool govulncheck ./...

.PHONY: secrets-template-check
secrets-template-check: ## secrets.env.example documents exactly the keys scripts/secrets knows
	@scripts/secrets template-check

.PHONY: test
test: lint test-unit shell-test check-scripts check-workflows secrets-template-check ## Everything CI runs that needs no network, in CI's order

# ---------------------------------------------------------------- build

.PHONY: cross
cross: ## Build the whole module for every target system
	@$(SKIP_IF_NO_CODE); \
	for t in $(TARGETS); do \
		echo "== $$t"; \
		CGO_ENABLED=0 GOOS=$${t%/*} GOARCH=$${t#*/} $(GO) build ./... || exit 1; \
	done

# Static, because the server has no Go and gets this one file: a binary
# linked against the build machine's glibc dies on the host with a loader
# error. The check is on the file itself, so a cgo dependency that sneaks in
# later fails here and not on the server. -trimpath keeps this machine's paths
# out of the binary. The commit is stamped by the go command itself
# (runtime/debug.ReadBuildInfo, vcs.revision), so there is no -X flag to
# forget; /healthz and -check report it.
.PHONY: release
release: ## belfry's static linux/amd64 binary, as the server runs it, checked static
	@CGO_ENABLED=0 GOOS=linux GOARCH=amd64 $(GO) build -trimpath -ldflags='-s -w' -o belfry-linux-amd64 $(BELFRY)
	@file belfry-linux-amd64 | grep -q 'statically linked' \
		|| { echo "belfry-linux-amd64 is not statically linked:"; file belfry-linux-amd64; exit 1; }
	@echo "built belfry-linux-amd64 ($$(du -h belfry-linux-amd64 | cut -f1))"

# config.toml is gitignored; the example is a working local config.
.PHONY: dev
dev: ## Run belfry on this machine, from config.toml (made from the example if missing)
	@[ -f config.toml ] || { cp config.example.toml config.toml && chmod 600 config.toml && echo "made config.toml from config.example.toml"; }
	@$(GO) run $(BELFRY) -config config.toml

# The scripts and template a release carries beside the binary. Exactly these
# three names: deploy/receive.sh refuses a kit holding anything else.
.PHONY: deploy-kit
deploy-kit: ## The deploy kit a belfry build carries (deploy.yml runs this)
	@tar -czf deploy-kit.tar.gz -C deploy htaccess.template run.sh supervise.sh

# Every sentinel target, static, with the version and the key stamped in.
# The release workflow runs it; so can a person, to look, but a release is
# only ever made by the workflow (CLAUDE.md section 6).
.PHONY: release-all
release-all: ## Build every sentinel release binary into dist/ (VERSION=vX.Y.Z)
	@rm -rf dist && mkdir -p dist
	@for t in $(TARGETS); do \
		os=$${t%/*}; arch=$${t#*/}; ext=; [ $$os = windows ] && ext=.exe; \
		echo "== sentinel-$$os-$$arch$$ext"; \
		CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch $(GO) build -trimpath \
			-ldflags='$(SENTINEL_LDFLAGS)' -o dist/sentinel-$$os-$$arch$$ext $(SENTINEL) || exit 1; \
	done

.PHONY: checksums
checksums: ## SHA256SUMS of everything in dist/
	@cd dist && sha256sum $$(ls | grep -v '^SHA256SUMS') > SHA256SUMS && cat SHA256SUMS

# ---------------------------------------------------------------- secrets, production and the release key
#
# For a person at a terminal. .claude/settings.json denies every target below
# except secrets-check to agents (CLAUDE.md section 6). The first-time order is
# in deploy/README.md, and for the release key in docs/15-ci-cd.md.

# The commands below that send something from this checkout (prod-install,
# secrets-install, secrets-push, deploy, release-send-secret) refuse unless it
# is GitHub's main; this is the fix they name. It never discards uncommitted
# work.
.PHONY: sync
sync: ## Switch to main and fast-forward it to GitHub's (refuses if there are uncommitted changes)
	@scripts/sync

.PHONY: secrets-check
secrets-check: ## Is secrets.env complete and private? Names what is missing; shows no value
	@scripts/secrets check

.PHONY: secrets-keygen
secrets-keygen: ## Mint the deploy key and pin the server's host key, into secrets.env
	@scripts/secrets keygen

.PHONY: secrets-push
secrets-push: ## The deploy secrets and variables to GitHub, read back
	@scripts/secrets push

.PHONY: secrets-install
secrets-install: ## config.toml to the server, checked by the live binary, over your own ssh
	@scripts/secrets install

.PHONY: prod-install
prod-install: ## Install or reinstall the deploy receiver, and restrict the deploy key to it
	@scripts/prod install

.PHONY: prod-ports
prod-ports: ## Free loopback ports on the shared account, to choose APP_PORT
	@scripts/prod ports

.PHONY: prod-status
prod-status: ## What is live on the server, and whether it answers
	@scripts/prod status

.PHONY: prod-logs
prod-logs: ## The end of belfry's log on the server (LINES=200 for more)
	@scripts/prod logs

.PHONY: prod-restart
prod-restart: ## Stop and start belfry on the server
	@scripts/prod restart

.PHONY: prod-probe
prod-probe: ## What the hosting account offers belfry: Postgres, partitioning, limits, network (read-only)
	@scripts/prod probe

.PHONY: deploy-status
deploy-status: ## One verdict across this machine, GitHub, the server and the public site
	@scripts/prod deploy-status

# By hand, through the same receiver and the same supersede check as the
# workflow. The commit's build must already be published as build-<sha12>,
# which the workflow does; normally just re-run the workflow instead.
.PHONY: deploy
deploy: ## Deploy a published build by hand (make deploy SHA=<40-character commit>)
	@if [ -z "$(SHA)" ]; then echo "usage: make deploy SHA=<40-character commit>" >&2; exit 2; fi
	@scripts/prod deploy "$(SHA)"

.PHONY: release-keygen
release-keygen: ## Make the sentinel release key: private half into secrets.env, public into allowed_signers (once)
	@scripts/releasekey keygen

.PHONY: release-public-key
release-public-key: ## Write allowed_signers again from secrets.env
	@scripts/releasekey public

.PHONY: release-send-secret
release-send-secret: ## The release key's private half to the GitHub secret, in the release environment
	@scripts/releasekey send-secret

.PHONY: release-status
release-status: ## Ready to release? The key matches allowed_signers on main, the secret is there, and only main may use it
	@scripts/releasekey check
	@echo "fingerprint $$(scripts/releasekey fingerprint)"
	@git fetch -q origin main && git cat-file -e origin/main:allowed_signers 2>/dev/null \
		&& git diff --quiet origin/main -- allowed_signers \
		&& echo "allowed_signers is on main, as it is here" \
		|| { echo "allowed_signers is not on main as it is here: commit it by pull request" >&2; exit 1; }
	@gh secret list --env release --json name --jq '.[].name' | grep -qx RELEASE_SIGNING_KEY_B64 \
		&& echo "the release environment has RELEASE_SIGNING_KEY_B64" \
		|| { echo "the release environment has no RELEASE_SIGNING_KEY_B64: make release-send-secret" >&2; exit 1; }
	@scripts/releasekey environment
# A local Postgres for development and tests, in Docker, on a port of its own
# so it never meets a Postgres already on this machine. The tests reach it
# through TEST_DATABASE_URL (foundation/pgdb/pgtest), and the example config
# names it.
DB_CONTAINER      := belfry-postgres
DB_PORT           := 5433
TEST_DATABASE_URL ?= postgres://belfry:belfry@127.0.0.1:$(DB_PORT)/belfry?sslmode=disable
export TEST_DATABASE_URL

.PHONY: db-up
db-up: ## Start the local Postgres 15 in Docker (port 5433), or keep the one running
	@if docker inspect $(DB_CONTAINER) >/dev/null 2>&1; then \
		docker start $(DB_CONTAINER) >/dev/null; \
	else \
		docker run -d --name $(DB_CONTAINER) -p 127.0.0.1:$(DB_PORT):5432 \
			-e POSTGRES_USER=belfry -e POSTGRES_PASSWORD=belfry -e POSTGRES_DB=belfry \
			postgres:15 >/dev/null; \
	fi
	@for i in $$(seq 30); do docker exec $(DB_CONTAINER) pg_isready -q -U belfry && break; sleep 1; done
	@echo "Postgres is up at 127.0.0.1:$(DB_PORT) (user, password and database: belfry)"

.PHONY: db-down
db-down: ## Stop and remove the local Postgres container, and its data
	@docker rm -f $(DB_CONTAINER) >/dev/null 2>&1 || true
	@echo "the local Postgres is gone"

