.DEFAULT_GOAL := help

SHELL := /bin/bash

GOPKG := github.com/veraison/gen-corim/...

# The default, ".", lints the root package only.
GOMODS := ./...

include mk/lint.mk

.PHONY: build
build:
	go build ./...

.PHONY: test
test:
	go test -race $(GOPKG)

.PHONY: test-cover
# The root package is only main(), which the per-package minimum in CI would fail.
test-cover:
	go test -cover $$(go list ./... | grep -v '/gen-corim$$')

.PHONY: presubmit
presubmit: test-cover lint

.PHONY: help
help:
	@echo "Available targets:"
	@echo "  * build:          build gen-corim"
	@echo "  * test:           run unit tests"
	@echo "  * test-cover:     run unit tests and measure coverage"
	@echo "  * lint:           lint sources using default configuration and some extra checkers"
	@echo "  * presubmit:      check you are ready to push your local branch to remote"
	@echo "  * help:           print this menu"
