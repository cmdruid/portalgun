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
