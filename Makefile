# Gates, cheapest first. See AGENTS.md and docs/PLAN.md, Part 4.
#
#   make check        before a step is called done, and before every commit; needs no network
#   make check-slow   longer fuzzing and the vulnerability check; needs the network
#   make browsers     real headless browsers against the system on loopback
#   make tools        build the pinned test certificate authority into bin/
#   make units        verify the unit files under deploy/ with systemd-analyze

GO       ?= go
TOOLS    := -modfile=tools/go.mod
FUZZTIME ?= 30s
PEBBLE   := github.com/letsencrypt/pebble/v2

.PHONY: check check-slow fmt-check vet staticcheck test tools smoke browsers units clean

check: fmt-check vet staticcheck test

fmt-check:
	@out=$$(git ls-files -co --exclude-standard '*.go' | xargs -r gofmt -l); \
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
# are verified; everything else in them is checked as written.
units:
	@if ! command -v systemd-analyze >/dev/null 2>&1; then \
	  echo "units: systemd-analyze is not installed; unit files not verified"; exit 0; fi; \
	tmp=$$(mktemp -d); trap 'rm -rf "$$tmp"' EXIT; \
	for f in deploy/*.service deploy/*.timer; do \
	  sed 's|^ExecStart=.*|ExecStart=/bin/true|' "$$f" >"$$tmp/$$(basename $$f)"; \
	done; \
	cd "$$tmp" && systemd-analyze verify ./*.service ./*.timer && echo "units: ok"

check-slow: check
	@set -e; for pkg in $$($(GO) list ./...); do \
	  for f in $$($(GO) test -list '^Fuzz' $$pkg | grep '^Fuzz' || true); do \
	    echo "fuzz $$pkg $$f for $(FUZZTIME)"; \
	    $(GO) test -run '^$$' -fuzz "^$$f\$$" -fuzztime $(FUZZTIME) $$pkg; \
	  done; \
	done
	$(GO) tool $(TOOLS) govulncheck ./...

clean:
	rm -rf bin
