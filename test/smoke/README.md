# Smoke script

`smoke.sh` runs the commands an operator types, against the three built programs
(`portalgun`, `portal-red`, `portal-blue`) on one machine's loopback. It proves the programs,
as built without cgo, set up a published name, serve it through red on a certificate blue
obtained, show it, and stop serving it after `close`; and that `push` is accepted.

Run it with `make tools` done once, then `make smoke` (or `test/smoke/smoke.sh`, from anywhere).
It takes no arguments, uses a temporary directory, and removes everything it started.

Stand-ins (the block marked STAND-IN in `smoke.sh`, plus `standin/` and the generated `fake-ssh`):
the test certificate authority and its DNS, a DNS-over-HTTPS resolver with a "published" CAA
file, a fake `ssh` that runs `portal-red receive`, and a local web service on loopback.
Later steps replace them with real SSH and the locked account, a public resolver, the
authority's staging service, and real browsers; the operator's commands do not change.

`mixed.sh <dir>` is not run by `make`: it runs this tree's `portalgun` against a previous build's
`portal-red` and `portal-blue` (in `<dir>`, driven with their own command words), then replaces
the gateway and the machine in upgrade order, and checks that a portal needing grant format 2 is
refused with the right sentence until both read it. `MIXED_LOGS=<dir>` keeps the logs.

`real-ask.sh` is run by hand on the admin's host against the real machines, with the settings in
`real.env` (see `real.env.example`): `--prepare` makes two throwaway accounts on the private
machine and starts the first one's test service on a socket named after it; a plain run has that
account `ask` for an unlisted portal with key access to the socket, has the admin list it with
`requests` and approve it with `--yes`, makes a key and uses it, and withdraws a second request
with `ask --cancel`; `--remove` revokes, closes, withdraws and deletes the accounts. It proves with
real accounts and the real kernel what `TestAskEndToEnd` can show on loopback only with the
accounts played: that another account cannot ask for a socket named after this one, nor for one
whose file is this account's but whose accepting process is another's, nor see the portal or make
its keys. Exit status 0 passed, 1 a step failed, 2 not set up.
