VERSION ?= 0.0.0-dev
MODULE := github.com/selectel/secrets-store-csi-driver-provider-selectel
LDFLAGS := -X $(MODULE)/internal/version.Version=$(VERSION)
IMAGE ?= selectel/secrets-store-csi-driver-provider-selectel:$(VERSION)
CHART := charts/secrets-store-csi-driver-provider-selectel

# Tools run through `go run` with pinned versions: nothing to install, the same version everywhere.
GOLANGCI_LINT := go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.16.0
GO_LICENSES := go run github.com/google/go-licenses/v2@v2.0.1
ACTIONLINT := go run github.com/rhysd/actionlint/cmd/actionlint@v1.7.12

# Licenses allowed for the dependencies compiled into the provider binary.
ALLOWED_LICENSES := Apache-2.0,BSD-2-Clause,BSD-3-Clause,ISC,MIT,MPL-2.0

.DEFAULT_GOAL := help
.PHONY: help build test lint fmt licenses actionlint helm-lint check tidy image e2e

help: ## list targets
	@awk 'BEGIN {FS = ":.*## "} /^[a-z0-9-]+:.*## / {printf "  %-11s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

build: ## build bin/provider
	go build -trimpath -ldflags "$(LDFLAGS)" -o bin/provider ./cmd/provider

test: ## unit tests with the race detector, no test cache
	go test -race -count=1 -timeout=5m ./...

lint: ## golangci-lint: vet, staticcheck, gosec, misspell, gofmt, goimports and more
	$(GOLANGCI_LINT) run ./...

fmt: ## format the code (gofmt, goimports)
	$(GOLANGCI_LINT) fmt ./...

licenses: ## check licenses of the dependencies shipped in the binary
	$(GO_LICENSES) check ./cmd/provider --allowed_licenses=$(ALLOWED_LICENSES)

actionlint: ## lint GitHub Actions workflows
	$(ACTIONLINT)

helm-lint: ## helm lint and template checks of the chart
	helm lint $(CHART)
	helm template t $(CHART) > /dev/null
	helm template t $(CHART) --set securityContext.container.readOnlyRootFilesystem=true --set securityContext.pod.runAsUser=0 > /dev/null

check: lint test licenses actionlint helm-lint ## every check that needs no Docker

tidy: ## go mod tidy
	go mod tidy

image: ## build the container image, IMAGE=<name:tag>
	docker buildx build --load --build-arg VERSION=$(VERSION) -t $(IMAGE) .

e2e: ## end-to-end test in kind with the fake Selectel backend
	bash e2e/kind.sh
