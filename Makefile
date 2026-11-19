# Gates, cheapest first. See AGENTS.md and docs/PLAN.md, Part 4.
#
#   make check        before a step is called done, and before every commit; needs no network
#   make check-slow   longer fuzzing and the vulnerability check; needs the network
#   make browsers     real headless browsers against the system on loopback
#   make tools        build the pinned test certificate authority into bin/
#   make units        verify the unit files under deploy/ with systemd-analyze
#   make man          check that the manual pages format with no warning

GO       ?= go
TOOLS    := -modfile=tools/go.mod
FUZZTIME ?= 30s
PEBBLE   := github.com/letsencrypt/pebble/v2

.PHONY: check check-slow fmt-check vet staticcheck test tools smoke browsers units man clean test-tpm

check: fmt-check vet staticcheck man test

# The formatter is the one that came with the Go in use, so that it is found
# when go is not on the PATH, and the check fails if it cannot be run: a
# formatter that is missing must not pass for code that is formatted.
GOFMT ?= $(shell $(GO) env GOROOT)/bin/gofmt

fmt-check:
	@test -x "$(GOFMT)" || { echo "fmt-check: no gofmt at $(GOFMT)"; exit 1; }; \
	out=$$(git ls-files -co --exclude-standard '*.go' | xargs -r "$(GOFMT)" -l) || { echo "fmt-check: gofmt failed"; exit 1; }; \
	if [ -n "$$out" ]; then echo "gofmt needed on:"; echo "$$out"; exit 1; fi

vet:
	$(GO) vet ./...

staticcheck:
	$(GO) tool $(TOOLS) staticcheck ./...

test: tools
	$(GO) test -race -count=1 ./...

tools: bin/pebble

bin/pebble: tools/go.mod tools/go.sum
	$(GO) build $(TOOLS) -o bin/pebble $(PEBBLE)/cmd/pebble
	@d=$$($(GO) list $(TOOLS) -m -f '{{.Dir}}' $(PEBBLE)); mkdir -p bin/pebble-certs; \
	cp $$d/test/certs/localhost/cert.pem $$d/test/certs/localhost/key.pem $$d/test/certs/pebble.minica.pem bin/pebble-certs/; \
	chmod -R u+w bin/pebble-certs

smoke: tools
	test/smoke/smoke.sh

browsers: tools
	$(GO) test -tags browsers -count=1 -timeout 10m ./test/browsers/

# systemd-analyze verify complains when an ExecStart program is missing, and
# here the installed paths do not exist. So the units are copied to a
# temporary directory with each ExecStart pointed at /bin/true, and the copies
# are verified; everything else in them is checked as written. A unit's
# drop-in directory (deploy/<unit>.d/) is copied beside it, where verify
# reads it.
units:
	@if ! command -v systemd-analyze >/dev/null 2>&1; then \
	  echo "units: systemd-analyze is not installed; unit files not verified"; exit 0; fi; \
	tmp=$$(mktemp -d); trap 'rm -rf "$$tmp"' EXIT; \
	for f in deploy/*.service deploy/*.timer; do \
	  sed 's|^ExecStart=.*|ExecStart=/bin/true|' "$$f" >"$$tmp/$$(basename $$f)"; \
	done; \
	for d in deploy/*.service.d; do [ -d "$$d" ] && cp -R "$$d" "$$tmp/"; done; \
	cd "$$tmp" && systemd-analyze verify ./*.service ./*.timer && echo "units: ok"

# The manual pages must format with no warning at all. Where groff is not
# installed the pages are not checked, and the target says so.
man:
	@if ! command -v groff >/dev/null 2>&1; then \
	  echo "man: groff is not installed; manual pages not checked"; exit 0; fi; \
	for f in man/*.[0-9]; do \
	  out=$$(groff -man -ww -z "$$f" 2>&1); \
	  if [ -n "$$out" ]; then echo "$$f:"; echo "$$out"; exit 1; fi; \
	done; echo "man: ok"

# The TPM tests against the host's real TPM, as root from this checkout:
#   sudo make test-tpm GO=/path/to/go
# Nothing is written into the working tree: no version stamp is read, and the
# build cache and test binaries are in a temporary directory removed after.
# Modules come from root's module cache; pass GOMODCACHE=<dir> to use another.
# TEST_TPM=<socket> runs the same tests against a software TPM instead.
TEST_TPM ?= /dev/tpmrm0
test-tpm:
	@tmp=$$(mktemp -d) || exit 1; \
	PORTALGUN_TEST_TPM=$(TEST_TPM) GOFLAGS=-buildvcs=false GOCACHE="$$tmp/cache" GOTMPDIR="$$tmp" \
	  $(GO) test -p 1 -count=1 -run TPM ./internal/signed/ ./internal/admin/; \
	status=$$?; rm -rf "$${tmp:?}"; exit $$status

check-slow: check
	@set -e; for pkg in $$($(GO) list ./...); do \
	  for f in $$($(GO) test -list '^Fuzz' $$pkg | grep '^Fuzz' || true); do \
	    echo "fuzz $$pkg $$f for $(FUZZTIME)"; \
	    if ! $(GO) test -run '^$$' -fuzz "^$$f\$$" -fuzztime $(FUZZTIME) $$pkg >bin/fuzz.out 2>&1; then \
	      cat bin/fuzz.out; \
	      if grep -q 'context deadline exceeded' bin/fuzz.out && ! grep -q 'Failing input written' bin/fuzz.out; then \
	        echo "fuzz $$pkg $$f: the fuzzing engine ran out of time with no failing input; once more"; \
	        $(GO) test -run '^$$' -fuzz "^$$f\$$" -fuzztime $(FUZZTIME) $$pkg; \
	      else exit 1; fi; \
	    else tail -2 bin/fuzz.out; fi; \
	  done; \
	done
	$(GO) tool $(TOOLS) govulncheck ./...

clean:
	rm -rf bin
