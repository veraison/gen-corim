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
# The root package is only main() and schemetest only test helpers, which the
# per-package minimum in CI would fail.
test-cover:
	go test -cover $$(go list ./... | grep -v -e '/gen-corim$$' -e '/schemetest$$')

.PHONY: regen-testdata
# Only the scheme packages carry golden files, and so define -update. go test
# forwards the flag to every binary it builds, and one that does not define it
# fails to parse it, which is why this cannot use $(GOPKG).
regen-testdata:
	go test ./schemes/... -update

.PHONY: presubmit
presubmit: test-cover lint

.PHONY: help
help:
	@echo "Available targets:"
	@echo "  * build:          build gen-corim"
	@echo "  * test:           run unit tests"
	@echo "  * test-cover:     run unit tests and measure coverage"
	@echo "  * regen-testdata: regenerate the golden CoRIMs under data/"
	@echo "  * lint:           lint sources using default configuration and some extra checkers"
	@echo "  * presubmit:      check you are ready to push your local branch to remote"
	@echo "  * help:           print this menu"
