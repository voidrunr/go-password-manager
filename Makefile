GO ?= go
VERSION ?= dev
BUILD_DATE ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
COMMIT ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
LDFLAGS := -s -w -X github.com/voidrunr/gophkeeper/internal/buildinfo.Version=$(VERSION) -X github.com/voidrunr/gophkeeper/internal/buildinfo.Date=$(BUILD_DATE) -X github.com/voidrunr/gophkeeper/internal/buildinfo.Commit=$(COMMIT)

BUILD_DIR ?= build
COMPOSE ?= podman compose

## all: build and test
all: build test

## build: build server and client for the current platform
build:
	@mkdir -p $(BUILD_DIR)
	$(GO) build -trimpath -ldflags "$(LDFLAGS)" -o $(BUILD_DIR)/gophkeeperd ./cmd/gophkeeperd
	$(GO) build -trimpath -ldflags "$(LDFLAGS)" -o $(BUILD_DIR)/gophkeeper ./cmd/gophkeeper

## build-all: cross-compile client for linux, windows and darwin
build-all:
	@mkdir -p $(BUILD_DIR)
	@for target in linux/amd64 darwin/amd64 darwin/arm64 windows/amd64; do \
		os=$${target%/*}; arch=$${target#*/}; ext=""; \
		if [ "$$os" = "windows" ]; then ext=".exe"; fi; \
		echo "building $$os/$$arch"; \
		CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch $(GO) build -trimpath -ldflags "$(LDFLAGS)" \
			-o $(BUILD_DIR)/gophkeeper-$$os-$$arch$$ext ./cmd/gophkeeper || exit 1; \
	done
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o $(BUILD_DIR)/gophkeeperd ./cmd/gophkeeperd

## run-server: start the server locally
run-server:
	$(GO) run ./cmd/gophkeeperd

## run-client: start the TUI client locally
run-client:
	$(GO) run ./cmd/gophkeeper tui

## test: run unit tests
test:
	$(GO) test ./...

## cover: run unit tests and print coverage excluding generated protobuf stubs
cover:
	$(GO) test ./... -covermode=atomic -coverprofile=coverage.out
	@grep -v '/api/gophkeeper/v1/' coverage.out > coverage.clean.out || true
	$(GO) tool cover -func=coverage.clean.out

## cover-html: generate HTML coverage report excluding generated protobuf stubs
cover-html:
	$(GO) test ./... -covermode=atomic -coverprofile=coverage.out
	@grep -v '/api/gophkeeper/v1/' coverage.out > coverage.clean.out || true
	$(GO) tool cover -html=coverage.clean.out -o coverage.html

## lint: run golangci-lint if installed, otherwise go vet
lint:
	@if command -v golangci-lint >/dev/null 2>&1; then golangci-lint run ./...; else $(GO) vet ./...; fi

## vet: run go vet
vet:
	$(GO) vet ./...

## fmt: format code and tidy dependencies
fmt:
	$(GO) fmt ./...
	$(GO) mod tidy

## proto: lint and regenerate protobuf code with buf
proto:
	$(GO) run github.com/bufbuild/buf/cmd/buf@v1.75.0 lint
	$(GO) run github.com/bufbuild/buf/cmd/buf@v1.75.0 generate

## swagger: validate the OpenAPI document
swagger:
	$(GO) test ./internal/server/httpapi -run TestOpenAPIDocument -count=1

## web: rebuild the embedded browser client (needs Node.js and npm)
web:
	cd web && npm ci
	cd web && npm run build

## web-test: exercise the WebAssembly crypto bridge under Node.js
web-test:
	cd web && npm test

## docker-up: start PostgreSQL with Podman Compose
docker-up:
	$(COMPOSE) up -d

## docker-down: stop PostgreSQL with Podman Compose
docker-down:
	$(COMPOSE) down

## docker-reset: remove the PostgreSQL volume for a clean re-init (dev only)
docker-reset:
	$(COMPOSE) down -v

toxiproxy-up:
	$(COMPOSE) --profile toxiproxy up -d postgres server toxiproxy

toxiproxy-latency:
	./scripts/toxiproxy-latency.sh

toxiproxy-down:
	$(COMPOSE) --profile toxiproxy stop toxiproxy

## test-int: run integration tests (requires TEST_DATABASE_DSN)
test-int:
	$(GO) test -tags=integration ./integration_test/... -count=1 -v

## clean: remove build artifacts
clean:
	rm -rf $(BUILD_DIR) coverage.out coverage.clean.out coverage.html

## help: show this help
help:
	@grep -E '^## ' $(MAKEFILE_LIST) | sed -e 's/## //' -e 's/:/ -/'

.PHONY: all build build-all run-server run-client test cover cover-html lint vet fmt proto swagger web web-test docker-up docker-down docker-reset toxiproxy-up toxiproxy-latency toxiproxy-down test-int clean help
