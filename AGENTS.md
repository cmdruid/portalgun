# Working in this repository

portalgun publishes services on private machines at public names. Three
programs, one module: `portalgun` (admin), `portal-red` (public host),
`portal-blue` (private machine).

- `docs/SPEC.md` says what is built and why. It is the authority.
- `docs/PLAN.md` says in what order, how it is tested, and where the work
  stands (the status table at its end). Read both before starting.

## Gates

Run the cheapest gate that covers what you changed, and stop at the first
failure.

| Gate | Command | When |
|---|---|---|
| Inner | `go build ./... && go vet ./... && go test ./internal/<pkg>/` | after each small edit |
| Slice | `go test -race -count=1 ./internal/<pkg>/`, and `go test -run '^$' -fuzz '^FuzzX$' -fuzztime 10s ./internal/<pkg>/` for each fuzz test whose code changed | when a unit of behaviour is complete |
| Full | `make check` | before a step is called done, and before every commit |
| Slow | `make check-slow` | at the end of a step that adds a fuzz test, and of each phase |
| Smoke | `make smoke` | when a command, its output or a program's start-up changed: the built programs, run as an operator would, on loopback |
| Browsers | `make browsers` | when blue's HTTP handling changes, and at the end of each phase: headless Chromium and Firefox against the system on loopback |

`make check` needs no network. It builds the pinned test certificate
authority into `bin/` the first time. If `go` is not on your `PATH`, pass
`GO=/path/to/go` to `make`. The Go version is the one in `go.mod`, exactly.

## Layout

```
cmd/                 one directory for each program
internal/names       what counts as a name
internal/state       files replaced by write-and-rename
internal/testutil    helpers for tests: the test certificate authority, waiting
internal/pinned      holds chosen dependencies until real code imports them
test/e2e             the programs on loopback against the test authority
test/smoke           the operator's commands against the built programs
tools/               a separate module that pins the check tools
docs/                the specification and the plan
```

Packages are added as the plan's steps reach them; `docs/PLAN.md` lists
them all.

## Rules

1. **The specification decides.** If it is wrong or silent on something you
   need, stop work on that point, write down what you found, and ask. Do
   not change text marked **Decided**, and do not guess.
2. **Input from another machine is hostile.** Anything that parses bytes
   from the network, from another account or from a file another machine
   wrote has a fuzz test, a size limit, and errors that never repeat the
   input.
3. **Rules live in pure functions**, tested by tables: no network, no disk,
   no clock. Each refusal the specification names has a row.
4. **No clock, no global state.** Code that depends on time takes a clock
   from its caller. Nothing is kept in package-level variables, and library
   defaults that are shared between instances are not used.
5. **Tests wait for conditions, never for time.** Use the waiting helper
   with a deadline. No `time.Sleep` to let something happen.
6. **Each test names the rule it proves**, in a comment of this exact form
   on the test function or table row: `// Proves SPEC §5: a label is at
   most 63 bytes.` A rule without such a comment counts as untested.
7. **A fuzz input that ever failed is committed** under the package's
   `testdata/fuzz/` and stays.
8. **Nothing private is committed**: no real host names, addresses, zones,
   account numbers or tokens. Tests and examples use reserved names such
   as `example.test`.
9. **Dependencies are chosen in the plan.** Do not add one. `go.mod`,
   `go.sum`, the `Makefile`, `internal/testutil`, `test/e2e` and `tools/`
   are changed only by whoever is integrating the work.
10. **One purpose for each change.** Note unrelated problems; do not fix
    them in passing.
