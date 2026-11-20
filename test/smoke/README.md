# Smoke script

`smoke.sh` runs the commands an operator types, against the three built programs
(`portalgun`, `portal-red`, `portal-blue`) on one machine's loopback. It proves the programs,
as built without cgo, set up a published name, serve it through red on a certificate blue
obtained, show it, and stop serving it after `close`; that a restricted portal takes keys
from `key generate` and from `key add` (a file of mode 0600 and standard input), lists and
revokes them, and refuses what `key add` must refuse; and that `push` is accepted.

Run it with `make tools` done once, then `make smoke` (or `test/smoke/smoke.sh`, from anywhere).
It takes no arguments, uses a temporary directory, and removes everything it started.

Stand-ins (the block marked STAND-IN in `smoke.sh`, plus `standin/` and the generated `fake-ssh`):
the test certificate authority and its DNS, a DNS-over-HTTPS resolver with a "published" CAA
file, a fake `ssh` that runs `portal-red receive`, and a local web service on loopback.
Later steps replace them with real SSH and the locked account, a public resolver, the
authority's staging service, and real browsers; the operator's commands do not change.

Test programs: `portalgun`, `portal-red run` and `portal-blue run` are run as the test variants
built from `test/programs/`, the same mains with the hooks no real program can be given: the
admin's table of known authorities holds `localhost`, red's relay may reach the authority on
loopback and its port, and blue's start-up self-test sends nothing (`PORTALGUN_TEST_PROBE`). The
certificates come through red's relay on its port 80, which the script checks in red's log.

`real-confined.sh <gateway address>`, as root on a real private machine, checks read-only that
the installed portal-blue runs confined, one PASS or FAIL line each.
