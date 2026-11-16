# Installing portalgun

Which file goes on which machine, and in what order. Names here are
reserved ones such as `example.test`.

| File | Machine | What it is |
|---|---|---|
| `portal-blue.service`, `install-blue.sh` | private machine | the service and the script that installs it |
| `portalgun-push.service`, `.timer`, `portalgun-check.service`, `.timer`, `portalgun-notify.example`, `install-admin.sh` | admin host | the two timers, an example notify program, and the script that installs them with `portalgun` |
| `portal-hello.service` | any machine used for trials | a test service, built from `cmd/portal-hello` |

Nothing for the public host is here: `portalgun gateway add` installs
`portal-red` and its units there.

## Order

1. On the admin host, build the three programs from a tagged commit, in a
   directory no agent can write to:
   `CGO_ENABLED=0 go build -trimpath -o bin/ ./cmd/portalgun ./cmd/portal-red ./cmd/portal-blue`.
   Note each one's SHA-256 (`sha256sum bin/*`).
2. On the public host: run `portalgun gateway add` from the admin host. It
   copies and installs `portal-red`, and prints the zone's DNS records.
   Before a wildcard can get a certificate, red must answer DNS on port 53
   of the host's own public address, and of no other: as root on the host,
   put the line `PORTAL_RED_DNS=<address>:53` (for example
   `PORTAL_RED_DNS=192.0.2.7:53`) in `/etc/portal-red/dns.conf`, then
   `systemctl restart portal-red`. Without it red answers no DNS. If the
   host runs `ufw`, `gateway add` says when port 53 is not allowed there; allow
   it over UDP and TCP (`ufw allow 53`), as 80 and 443 must be.
3. On the private machine: copy `portal-blue`, `install-blue.sh` and
   `portal-blue.service` there, with the invite from `portalgun gateway show`.
   As root, run `./install-blue.sh ./portal-blue`. It makes the account
   `portal-blue` and its state directory, installs the binary, the manual
   page and the unit, and removes what an older install made for a shared
   directory of sockets once no socket remains there (see "A service behind
   a socket"). It prints the binary's SHA-256; compare it with the one from
   step 1. It does not start or restart the service. Then, as the
   `portal-blue` account, run `portal-blue setup <invite> --agree-tos` (add
   `--staging` while trying things). It prints a pairing string.
   The service listens for no local command, and no group of accounts may
   ask it anything: what a machine serves is read on the admin host with
   `portalgun status`. The group `portal-blue` is the service account's own and
   grants nothing; an older install made accounts members of it so that they
   could use a control socket, and `install-blue.sh` lists those members so
   that you can remove them (`gpasswd -d <account> portal-blue`).
4. Back on the admin host: `portalgun machine add <machine> --gateway <gateway> --pair <string>`.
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

To try a portal with the test service, build `go build ./cmd/portal-hello`, copy it
to the private machine as `/usr/local/bin/portal-hello`, install
`portal-hello.service` to `/etc/systemd/system/`, and run
`systemctl enable --now portal-hello`. Then follow `test/smoke/real.env.example`
and run `test/smoke/real.sh`.

## A service behind a socket

A portal whose destination is a socket names it by its absolute path:
`portalgun open ... --to socket:<path>`. The path is plain: it begins with
`/`, is at most 256 bytes, and each part between two `/` is 1 to 255 bytes
of `A-Z a-z 0-9 . _ - @ +`, never `.` or `..`; so no empty part, no `/` at
the end and no repeated `/`. `portalgun` refuses any other path with "a
socket is named by its plain absolute path, at most 256 bytes".

There is no shared directory of sockets. The socket lives in a directory of
its service's own, for example `/run/<svc>/<svc>.sock`. Not anywhere:

- not under `/home`, `/root` or `/run/user`: `portal-blue.service` has
  `ProtectHome=yes`, so blue cannot see them (the word is `missing`);
- not under `/tmp` or `/var/tmp`: `PrivateTmp=yes` gives blue a `/tmp` of its
  own (`missing`), and those directories are writable by every account
  anyway (`directory writable`);
- not under `/var/lib/portal-blue` or `/run/portal-blue`, blue's own
  directories, by any path that leads to them (`blue's own directory`).

`ProtectSystem=strict` makes the rest of the machine read-only to blue, which
does not keep it from connecting to a socket there. Nothing in the unit hides
`/proc/self/fd`, which blue needs (below): the unit has no `ProtectProc=` and
no `ProcSubset=`; do not add them.

Before every connection to the socket, and once a minute without connecting,
blue walks the path from `/`: it opens each part on its own, relative to the
one before, never following a symbolic link, and looks at what it opened.
The path passes when:

- no part is a symbolic link (`symbolic link`), each part before the last is
  a directory (`not a directory`), each part exists (`missing`) and blue may
  search each directory (`not reachable`);
- no directory on the way is one of blue's own (`blue's own directory`);
- the last part is a socket (`not a socket`), owned neither by root
  (`owned by root`) nor by `portal-blue` (`owned by portal-blue`);
- every directory from `/` down is owned by root or by the socket's owner
  (`directory owner`), and none is writable by its group or by others
  (`directory writable`; an ACL shows in the group bits and is refused alike).

Blue then connects to the file it opened, through `/proc/self/fd/<n>`, and to
nothing else: if the path is changed between the walk and the connection,
the connection still reaches the socket that was judged, or fails. If
`/proc/self/fd` cannot be used, blue says so once when it starts ("/proc/self/fd
cannot be used; no socket destination can be served") and every connection to a
socket fails with `failed`; it never connects by the path. A connection
that the socket refuses is `nothing listening`; one blue may not make (it may
not write the socket) is `not reachable`; one that takes too long is `timed
out`.

`portalgun status` shows, for each socket portal, the word of the last walk
and of the last connection: `serves <portal>: socket <path>, path <word>,
last connection <word>`. Blue's log says `socket path refused` with the
portal and the word when the minute's walk changes to a refusal (`socket
path passes` when it passes again), and `socket refused` with the portal and
the word when a request's connection is refused (at most once every few
seconds for a portal). The visitor gets 502. Nothing raises an alarm. No log
line holds the path.

To give blue the socket, with `<svc>` the service's account: a group for
the socket whose other member is `portal-blue`, and nobody else, since every
member may connect to the service directly; that group on the socket's
directory and on the socket; the directory searchable by the group (0750)
and the socket writable by it (0660):

```
groupadd --system <svc>-sock
usermod -aG <svc>-sock portal-blue
systemctl restart portal-blue      # blue has a new group only after a restart
```

and in the service's unit:

```
User=<svc>
Group=<svc>-sock
RuntimeDirectory=<svc>
RuntimeDirectoryMode=0750
UMask=0117
```

so that `/run/<svc>` is `<svc>:<svc>-sock` mode 0750 and the socket the
program makes there is mode 0660 in that group (a program that sets its own
mode must leave it 0660, as `portal-hello --socket` does). With socket
activation, the socket unit has:

```
ListenStream=/run/<svc>/<svc>.sock
SocketUser=<svc>
SocketGroup=<svc>-sock
SocketMode=0660
DirectoryMode=0755
Accept=no
```

(the directory it makes is root's, which passes). Check it:

```
namei -l /run/<svc>/<svc>.sock            # each directory root's or <svc>'s, none group- or other-writable
sudo -u portal-blue test -x /run/<svc> && echo searchable
sudo -u portal-blue test -w /run/<svc>/<svc>.sock && echo writable
portalgun status                           # path ok
```

Socket paths are not secret: the gateway sees them in the grant, and every
account on the machine can read `/proc/net/unix`. A path must never hold an
unlisted portal's label, or anything else that is secret.

An older install made a shared directory, `/run/portal-blue-sockets`, with a
mount unit and the group `portal-blue-sock`. Move each service out of it
first (above), and open its portal on the new path; then `install-blue.sh`
removes the mount, its unit, its `tmpfiles.d` line and the group, and says
which step is left while a socket remains there.

## Undoing

- Private machine: `./install-blue.sh --remove` stops the service and removes
  the unit and the binary. It leaves `/var/lib/portal-blue` and the
  account, because the keys are in that directory, and says so.
  `--remove --purge` removes those too, with what an older install left for
  a shared directory of sockets. After removing it, delete the machine on
  the admin host with `portalgun machine rm`.
- Admin host: `./install-admin.sh --remove` disables the timers and removes
  the units and the binary. It leaves `/var/lib/portalgun` (the registry and
  keys) and the notify program.
- Test service: `systemctl disable --now portal-hello`, then delete the unit
  and the binary. It has no account to remove.
- A published portal: `test/smoke/real.sh --remove`, or `portalgun close <portal>`,
  then delete its DNS records.
- Public host: `portalgun gateway rm <gateway>` forgets it in the registry; what was installed on that host is removed there by hand.
