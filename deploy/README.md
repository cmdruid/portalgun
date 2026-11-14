# Installing portalgun

Which file goes on which machine, and in what order. Names here are
reserved ones such as `example.test`.

| File | Machine | What it is |
|---|---|---|
| `portal-blue.service`, `install-blue.sh` | private machine | the service and the script that installs it |
| `portalgun-push.service`, `.timer`, `portalgun-check.service`, `.timer`, `portalgun-notify.example`, `install-admin.sh` | admin host | the two timers, an example notify program, and the script that installs them with `portalgun` |
| `portal-hello.service` | any machine used for trials | a test service, built from `cmd/portal-hello` |

Nothing for the public host is here: `portalgun red init` installs
`portal-red` and its units there.

## Order

1. On the admin host, build the three programs from a tagged commit, in a
   directory no agent can write to:
   `CGO_ENABLED=0 go build -trimpath -o bin/ ./cmd/portalgun ./cmd/portal-red ./cmd/portal-blue`.
   Note each one's SHA-256 (`sha256sum bin/*`).
2. On the public host: run `portalgun red init` from the admin host. It
   copies and installs `portal-red`, and prints the zone's DNS records.
   Before a wildcard can get a certificate, red must answer DNS on port 53
   of the host's own public address, and of no other: as root on the host,
   put the line `PORTAL_RED_DNS=<address>:53` (for example
   `PORTAL_RED_DNS=192.0.2.7:53`) in `/etc/portal-red/dns.conf`, then
   `systemctl restart portal-red`. Without it red answers no DNS. If the
   host runs `ufw`, `red init` says when port 53 is not allowed there; allow
   it over UDP and TCP (`ufw allow 53`), as 80 and 443 must be.
3. On the private machine: copy `portal-blue`, `install-blue.sh` and
   `portal-blue.service` there, with the invite from `portalgun red show`.
   As root, run `./install-blue.sh ./portal-blue`. It also makes the group
   `portal-blue-sock` (with the account `portal-blue` as its only member)
   and installs the `tmpfiles.d` line for `/run/portal-blue-sockets`, the
   directory where socket destinations live; it restarts blue only if blue
   was running and the account just joined the group. It prints the binary's
   SHA-256; compare it with the one from step 1. It does not start the
   service. Then, as the `portal-blue` account, run
   `portal-blue init <invite> --agree-tos` (add `--staging` while trying
   things). It prints a pairing string.
4. Back on the admin host: `portalgun blue add <blue> --red <red> --pair <string>`.
5. On the private machine: `systemctl enable --now portal-blue`.
6. When the owner decides, on the admin host, as root:
   `./install-admin.sh <path to portalgun>`. It installs `portalgun` as
   `/usr/local/sbin/portalgun`, the four timer units and, if none exists,
   the example notify program as `/usr/local/sbin/portalgun-notify`. It
   enables nothing and writes no `sudoers` file. It prints the two
   `systemctl enable --now` commands and a `sudoers` line to add by hand
   with `visudo`. Replace the example notify program with one that
   reaches you: it must be an absolute path, owned by root and writable by
   nobody else.

To try a name with the test service, build `go build ./cmd/portal-hello`, copy it
to the private machine as `/usr/local/bin/portal-hello`, install
`portal-hello.service` to `/etc/systemd/system/`, and run
`systemctl enable --now portal-hello`. Then follow `test/smoke/real.env.example`
and run `test/smoke/real.sh`.

## A service behind a socket

A name whose destination is a socket (`portalgun name add ... --socket <name>`)
is served from `/run/portal-blue-sockets/<name>.sock`. `install-blue.sh` makes
the directory, and by hand the same is:

```sh
getent group portal-blue-sock >/dev/null || groupadd --system portal-blue-sock
usermod -aG portal-blue-sock portal-blue          # this account, and no other
install -m 0644 deploy/portal-blue-sockets.conf /etc/tmpfiles.d/
systemd-tmpfiles --create /etc/tmpfiles.d/portal-blue-sockets.conf
systemctl try-restart portal-blue                 # only if the group list changed
```

The directory must be owned by `portal-blue`, group `portal-blue-sock` (a
group whose only member is `portal-blue`, and that is nobody's primary
group), mode 3733.

The service runs as the name's account and creates
`/run/portal-blue-sockets/<name>.sock` with mode 0660. Its group is then
`portal-blue-sock` (the directory's set-group-ID bit), so only the account and
blue can open it. For a systemd service, `UMask=0007` is not enough by itself
if the program sets its own mode: the program must `chmod` the socket to 0660
after it listens (as `portal-hello --socket` does), or leave the mode to the
umask and have the umask give 0660 (`UMask=0117`). The file must not be
set-id or sticky, and not open to others. With socket activation, the socket
unit has:

```
ListenStream=/run/portal-blue-sockets/<name>.sock
SocketUser=<account>
SocketGroup=portal-blue-sock
SocketMode=0660
```

and the service it starts must `accept` as the name's account (`User=<account>`
in the service unit): blue asks the kernel which account accepted each
connection and refuses a service of another.

Blue checks `/etc/passwd` and `/etc/group` every 15 seconds and logs its
verdict: `journalctl -u portal-blue | grep -i socket`. Either "the directory of
sockets passes; socket destinations are served" or "the directory of sockets
does not pass; no socket destination is served" with one reason, one of:
the directory of sockets cannot be looked at; the account files cannot be
read; the directory of sockets is not a directory; is not blue's; is not in
the socket group; does not have mode 3733; blue's account cannot be named;
the socket group has a member other than blue's account; the account files
cannot be read as expected. A request to a socket is refused, and the log says why, with one of:
the name has no account to own its socket; no such socket; the socket cannot
be looked at; the file is not a socket; socket is not the name's account's;
socket is not in the directory's group; socket open to others; socket has a
set-id or sticky bit; socket closed to blue.

## Undoing

- Private machine: `./install-blue.sh --remove` stops the service and removes
  the unit and the binary. It leaves `/var/lib/portal-blue` and the
  account, because the keys are in that directory, and says so.
  `--remove --purge` removes those too. After removing it, delete the
  portal on the admin host with `portalgun blue rm`.
- Admin host: `./install-admin.sh --remove` disables the timers and removes
  the units and the binary. It leaves `/var/lib/portalgun` (the registry and
  keys) and the notify program.
- Test service: `systemctl disable --now portal-hello`, then delete the unit
  and the binary. It has no account to remove.
- A published name: `test/smoke/real.sh --remove`, or `portalgun name rm`,
  then delete its DNS records.
- Public host: `portalgun red rm <red>` forgets it in the registry; what was installed on that host is removed there by hand.
