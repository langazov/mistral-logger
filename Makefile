.PHONY: all build run test test-race test-verbose vet cover lint clean fmt tidy \
        release-snapshot release install help

BINARY   = mistral-logger
VERSION  = $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
MODULE   = github.com/langazov/mistral-logger
CMD      = ./cmd/mistral-logger
PKG      = ./pkg/logger
LDFLAGS  = -s -w -X main.Version=$(VERSION)

TARGETS  := \
	linux/amd64 linux/arm64 \
	darwin/amd64 darwin/arm64 \
	windows/amd64 windows/arm64

DIST_DIR  = dist

# ──────────────────────────────── Default ────────────────────────────────
all: test build

# ──────────────────────────────── Build ──────────────────────────────────
build: ## Build the CLI binary for the current platform
	go build -trimpath -ldflags "$(LDFLAGS)" -o $(BINARY) $(CMD)

run: build ## Build and run the CLI (reads from stdin)
	./$(BINARY)

example: ## Run the feature-demonstration example
	go run ./cmd/example

install: ## go install the CLI to $GOPATH/bin
	go install -ldflags "$(LDFLAGS)" $(CMD)

# ──────────────────────────────── Test ───────────────────────────────────
test: ## Run all tests
	go test -count=1 -timeout 60s ./...

test-race: ## Run tests with the race detector
	go test -race -count=1 -timeout 120s ./...

test-verbose: ## Run tests with verbose output
	go test -count=1 -v -timeout 60s ./...

vet: ## Run go vet
	go vet ./...

cover: ## Run tests and show coverage
	go test -count=1 -coverprofile=$(DIST_DIR)/cover.out ./...
	go tool cover -func $(DIST_DIR)/cover.out

cover-html: ## Generate HTML coverage report
	go test -count=1 -coverprofile=$(DIST_DIR)/cover.out ./...
	go tool cover -html $(DIST_DIR)/cover.out

# ──────────────────────────────── Quality ────────────────────────────────
fmt: ## Format all Go source
	gofmt -s -w .

tidy: ## Run go mod tidy
	go mod tidy

lint: vet ## Vet (add golangci-lint if installed)
	@command -v golangci-lint >/dev/null 2>&1 && golangci-lint run ./... || echo "golangci-lint not installed, skipping"

govulncheck: ## Run govulncheck (must be installed)
	@command -v govulncheck >/dev/null 2>&1 && govulncheck ./... || echo "govulncheck not installed: go install golang.org/x/vuln/cmd/govulncheck@latest"

# ──────────────────────────────── Release ────────────────────────────────
release-snapshot: ## Cross-compile all release binaries into dist/
	@mkdir -p $(DIST_DIR)
	@for target in $(TARGETS); do \
		os=$${target%/*}; arch=$${target#*/}; \
		ext=""; [ $$os = windows ] && ext=".exe"; \
		out=$(DIST_DIR)/$(BINARY)-$$os-$$arch$$ext; \
		printf "  building %-20s → %s\n" "$$os/$$arch" "$$out"; \
		GOOS=$$os GOARCH=$$arch CGO_ENABLED=0 \
			go build -trimpath -ldflags "$(LDFLAGS)" -o $$out $(CMD) || exit 1; \
	done
	@cd $(DIST_DIR) && sha256sum * | tee checksums.txt
	@echo "\nDone. Artifacts in $(DIST_DIR)/"

release: ## Tag a release and push (usage: make release v=v0.2.0)
	@if [ -z "$(v)" ]; then echo "Usage: make release v=v0.2.0"; exit 1; fi
	@echo "Creating tag $(v)…"
	git tag $(v)
	git push origin $(v)
	@echo "Pushed $(v). The release workflow will build the binaries."

# ──────────────────────────────── Clean ──────────────────────────────────
clean: ## Remove build artifacts
	rm -rf $(BINARY) $(DIST_DIR)

# ──────────────────────────────── Help ───────────────────────────────────
help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-16s\033[0m %s\n", $$1, $$2}'
