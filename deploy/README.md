# Installing portalgun

Which file goes on which machine, and in what order. Names here are
reserved ones such as `example.test`.

| File | Machine | What it is |
|---|---|---|
| `portal-blue.service`, `portal-blue.service.d/allow-ports.conf`, `install-blue.sh` | private machine | the confined service, the drop-in for a machine that also serves ports, and the script that installs them |
| `portalgun-push.service`, `.timer`, `portalgun-check.service`, `.timer`, `portalgun-notify.example`, `install-admin.sh` | admin host | two services and their two timers (the push is daily, the check hourly), an example notify program, and the script that installs them with `portalgun` |
| `user/portalgun-push.service`, `user/portalgun-push.timer`, `user/portalgun-check.service`, `user/portalgun-check.timer` | admin host, no root | the same two services and two timers for `systemctl --user`, for an admin that runs from an ordinary account |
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
3. On the private machine: copy `portal-blue`, `install-blue.sh`,
   `portal-blue.service` and the directory `portal-blue.service.d` there,
   with the invite from `portalgun gateway show`. As root, run
   `./install-blue.sh ./portal-blue --socket-dir /run/<svc>`, one
   `--socket-dir` for each directory holding a socket a portal will lead to
   ("A service behind a socket", below); add `--allow-ports` for a machine
   whose portals may lead to ports. It makes the account `portal-blue` and
   its state directory, installs the binary, the manual page, the unit and
   its drop-ins. It prints the binary's SHA-256; compare it with the one from
   step 1. It does not start or restart the service. It refuses a state
   directory set up by another version of portalgun ("Setting a machine up
   again"). Then, as the `portal-blue` account, run
   `portal-blue setup <invite> --agree-tos` (the flags are below). It prints
   a pairing string.
   The service listens for no local command, and no group of accounts may
   ask it anything: what a machine serves is read on the admin host with
   `portalgun status`. The group `portal-blue` is the service account's own and
   grants nothing.
4. Back on the admin host: `portalgun machine add <machine> --gateway <gateway>`,
   and paste the pairing string as its standard input, one line (or
   `portalgun machine add jail --gateway edge < pair.txt`). The line is not
   an argument, so the shell never reads text the machine wrote.
5. On the private machine: `systemctl enable --now portal-blue`.
6. When the owner decides, on the admin host, as root:
   `./install-admin.sh <path to portalgun>`. It installs `portalgun` as
   `/usr/local/sbin/portalgun`, the two services and two timers (the push and
   the check) and, if none exists,
   the example notify program as `/usr/local/sbin/portalgun-notify`. It
   enables nothing and writes no `sudoers` file. It prints the two
   `systemctl enable --now` commands and a `sudoers` line to add by hand
   with `visudo`. Replace the example notify program with one that
   reaches you: it must be an absolute path, owned by root and writable by
   nobody else.

   **The push timer must keep running.** `portalgun-push.timer` runs
   `portalgun push` once a day (`OnCalendar=daily`, a random delay of up to an
   hour, `Persistent=true`), and every key and link stops seven days after the
   last push: the machine accepts keys and links only for seven days after a
   grant was signed. `portalgun check` says "no grant has been signed for it
   for more than 26 hours; is portalgun-push.timer running?" when it has not.
   `portalgun-check.timer` runs `portalgun check --notify` every hour.

   An admin that runs from an ordinary account, with no root (the admin
   directory in `~/.local/state/portalgun`, the program in
   `~/.local/bin/portalgun`), uses the user units instead:

   ```
   mkdir -p ~/.config/systemd/user
   cp user/portalgun-push.service user/portalgun-push.timer \
      user/portalgun-check.service user/portalgun-check.timer ~/.config/systemd/user/
   systemctl --user daemon-reload
   systemctl --user enable --now portalgun-push.timer portalgun-check.timer
   ```

   and, once, as root, `loginctl enable-linger <account>`: without lingering a
   user's timers run only while the account is logged in. Edit the paths in
   the two services if yours differ. There is no user unit for `portal-blue`:
   a user's service manager does not apply the unit's mount namespace
   (`TemporaryFileSystem=`, `ProtectProc=`), so blue would run unconfined.

To try a portal with the test service, build `go build ./cmd/portal-hello`, copy it
to the private machine as `/usr/local/bin/portal-hello`, install
`portal-hello.service` to `/etc/systemd/system/`, and run
`systemctl enable --now portal-hello`. Then follow `test/smoke/real.env.example`
and run `test/smoke/real.sh`.

## `portal-blue setup`

```
portal-blue setup <invite> --agree-tos [--state <dir>] [--production | --authority <url>]
    [--authority-roots <file>] [--caa-identity <name>] [--allow-ports] [--allow-unconfined]
```

- **Sockets only, by default.** A machine set up without `--allow-ports`
  serves sockets only: the admin refuses to open a portal to one of its
  ports ("refused: this machine takes sockets only; it was set up without
  --allow-ports"), and blue refuses a whole grant that leads to a port,
  keeping the grant before it. `--allow-ports` lets portals lead to ports on
  `127.0.0.1` as well; install the unit with `install-blue.sh --allow-ports`
  then, which adds `portal-blue.service.d/allow-ports.conf`. Today that
  drop-in loosens nothing, because the unit does not yet confine the
  network; when the network layer comes, it will be what lets blue reach
  `127.0.0.1`.
- **`--allow-unconfined`** is for a host whose service manager cannot
  enforce the unit's network rules (no eBPF for the service manager, for
  example). Today the unit has no network rules and blue runs either way.
  Once the network layer comes, blue checks at each start that the rules
  hold, and a machine set up without this flag refuses to run where they do
  not; with it, blue runs and `portalgun check` reports it.
- **The authority.** The staging authority unless `--production` (below).
- The pairing string carries both choices, and `machine add` records them.
  No command changes either: the machine is set up again.

## Setting a machine up again

A state directory written by another version of portalgun is refused, and
nothing in it is read or changed: `portal-blue` says "the state directory is
of another version of portalgun; nothing was changed", and
`install-blue.sh` refuses to install over it with that line. This version
reads a new configuration, a new pairing string and a new grant, so **every
machine set up before it is set up again, once**:

1. On the admin host: `portalgun list` to note what the machine serves, then
   `portalgun machine rm <machine>`. It prints the CAA records to remove, and
   each active name of its own is held back for the machine key that held it.
2. On the machine: `systemctl stop portal-blue`; move the state directory
   aside; make a new one (`install -d -o portal-blue -g portal-blue -m 0700
   /var/lib/portal-blue`). To take the same names again, copy `portal.pem`,
   `certificate.pem` and `account.pem` from the old `keys/` into the new
   `keys/` (owned by `portal-blue`, mode 0700 for the directory and 0600
   for the files). With new keys instead, the old names refuse ("this name
   was held by another machine and is held back") until they are released
   (`portalgun release`, below). Do not copy `wildcard-account.pem`.
3. Run `install-blue.sh` with the new binary and the socket directories.
4. As `portal-blue`: `portal-blue setup <invite> --agree-tos` with the
   flags the machine needs, and an invite from `portalgun gateway show`. It
   prints a new pairing string.
5. On the admin host: `portalgun machine add <machine> --gateway <gateway>`
   with the pairing string on standard input; on the machine,
   `systemctl start portal-blue`.
6. For each portal: `portalgun open` again with its name; publish the CAA
   record it prints in place of the old one; `portalgun verify`. Make keys
   and links again.
7. For a wildcard: `portalgun machine wildcard` again, its three records,
   `verify`.

## Staging and production certificates

The staging authority's certificates are trusted by no browser; they let a
set-up be tried without spending the production authority's rate limits.
A machine's named portals get their certificates from the authority chosen
at `setup`: the staging authority unless `--production` was given. The
machine's wildcard, and its wildcard portals, get their certificates from
the account that `portal-blue wildcard-issuer` opened and the admin recorded
with `portalgun machine issuer-account <machine>`, which reads the account
line `wildcard-issuer` printed from standard input, as `machine add` reads
the pairing string. `wildcard-issuer` needs `--production` or
`--authority`, refuses `--staging`, and refuses the authority `setup`
chose. The standing decision (2026-11-13, extended 2026-11-18 to the
wildcard portal's label) is that every name but one consumer's unlisted
wildcard portal and that wildcard portal stays on the staging authority
until a review of the whole system.

**Moving a machine from staging to production** cannot be done in place:
`setup` run again on the same state directory with `--production` refuses
("the state directory was set up with another invite or authority; nothing
was changed"), and no command changes the authority or account the registry
holds for a machine. The machine is set up again ("Setting a machine up
again", with `--production` at step 4), and its portals, keys and links are
made again. `wildcard-issuer` is then refused on that machine (the first
authority is the production one), and the wildcard uses the machine's own
account.

## Changing, closing and releasing names

- `portalgun set <portal> --to <socket path | port>` moves a portal to
  another destination in place, keeping its name, access, keys, links and
  certificate; `--route <METHODS>:<path>`, `--no-route` and
  `--max-body <bytes>` change its route. Every connection of the portal is
  cut when the machine takes the new grant; a move with `--to` also ends
  its sessions, and the application's keys now reach the new service
  (`set` says so).
- `portalgun close <portal>` ends a portal; its name is then held back for
  the machine key that held it, and `close` prints the records to remove.
- `portalgun list --held` lists the held-back names: `<name> <machine>
  closed <time> held`, or `… free from <time>` once released.
- `portalgun release <name>` frees a held-back name for another machine. It
  refuses while a CAA record at the name still lets an authority issue for
  it, so remove that record first. The name is free at once when it was
  held under the staging authority, and otherwise only once every
  certificate the old machine could still hold has expired (it prints the
  time). `--accept-old-certificates` frees it at once, and says for how
  long the old machine's keys could still serve the name.

## Blue's alarms

`portal-blue run --alarm <program>` sends each alarm as one line to a
program (SPEC §9). The program runs inside `portal-blue.service`, confined as
blue is: it may write only under `/var/lib/portal-blue`, it sees no socket of
the machine but in the bound directories (no D-Bus, no journal socket, no
mail transport's), it cannot gain a privilege, and a system call outside
blue's filter fails. A program that mails or posts works today only because
the unit does not yet confine the network; with the network layer it fails,
and blue logs "the alarm program did not run to a good end", which is the
only trace. So an alarm program is **local**: it writes the line to a file
under the state directory, and the host, outside the unit, forwards it.
`portalgun-notify.example` does that, as `portal-blue`, to
`/var/lib/portal-blue/alarms.log`. To use it, install it as root-owned
`/usr/local/sbin/portal-blue-alarm`, mode 0755, and add a drop-in
`/etc/systemd/system/portal-blue.service.d/alarm.conf`:

```
[Service]
ExecStart=
ExecStart=/usr/local/bin/portal-blue run --state /var/lib/portal-blue --alarm /usr/local/sbin/portal-blue-alarm
```

A path unit runs a program of yours, as root and outside the confinement,
each time the file changes; it sends the new lines by whatever reaches you
(the admin's notify program, mail, a webhook) and remembers how far it read:

```
# /etc/systemd/system/portal-blue-alarm.path
[Path]
PathModified=/var/lib/portal-blue/alarms.log
[Install]
WantedBy=multi-user.target

# /etc/systemd/system/portal-blue-alarm.service
[Service]
Type=oneshot
ExecStart=/usr/local/sbin/<your forwarder> /var/lib/portal-blue/alarms.log
```

`systemctl enable --now portal-blue-alarm.path`.

## A service behind a socket

A portal whose destination is a socket names it by its absolute path:
`portalgun open <machine> <path> ...`. The path is plain: it begins with
`/`, is at most 256 bytes, and each part between two `/` is 1 to 255 bytes
of `A-Z a-z 0-9 . _ - @ +`, never `.` or `..`; so no empty part, no `/` at
the end and no repeated `/`. `portalgun` refuses any other path with "a
socket is named by its plain absolute path, at most 256 bytes".

### What blue sees

`portal-blue.service` is confined. Blue sees the system read-only, no home
directory, a `/tmp` of its own, no other process, and **an empty `/run` of
its own**: no socket under `/run` is in sight but those in the directories
named in the drop-in `/etc/systemd/system/portal-blue.service.d/sockets.conf`,
each bound read-only into blue's `/run` at the same path. That is a view of
the file system, not a fence round blue. What a compromised blue can still
reach under this unit (stage (ii)):

- **every abstract Unix socket on the host**, such as X11's, containerd
  shims' and some D-Bus session buses': they have no path, the unit has no
  `PrivateNetwork=` (blue dials out) and allows `AF_UNIX`, and
  `/proc/self/net/unix` lists them all;
- every socket outside `/run` that the account `portal-blue` may write
  (below);
- all of loopback's TCP, the local network's and the internet, until the
  network layer of stage (iii);
- **every socket in a bound directory**: the socket walk's rules on owners
  and modes (below) are blue's own policy, which a compromised blue does not
  follow, not confinement. Bind a directory that holds only the one
  service's socket.

It may write only its state directory, its own `/tmp` and `/dev/shm`.
`ProtectProc=` and `ProcSubset=` are ignored on kernels older than 5.8 and
on some container hosts, where blue then sees every process; stage
(iii)'s start-up test checks the network only. Check the view with the
`nsenter` lines under "Check it" below. `install-blue.sh`
writes that drop-in from its `--socket-dir` flags (one for each directory;
given again, they replace the list; not given, the drop-in is kept):

```
./install-blue.sh ./portal-blue --socket-dir /run/notes --socket-dir /run/router
systemctl restart portal-blue          # blue sees a new directory only after a restart
```

The drop-in it writes, which may also be written by hand:

```
[Service]
BindReadOnlyPaths=-/run/notes
BindReadOnlyPaths=-/run/router
```

The socket lives in a directory of its service's own, for example
`/run/<svc>/<svc>.sock`, which is named with `--socket-dir`. Not anywhere:

- not under `/home`, `/root` or `/run/user`: blue cannot see them (`missing`);
- not under `/tmp` or `/var/tmp`: blue has a `/tmp` of its own (`missing`),
  and those directories are writable by every account anyway
  (`directory writable`);
- not under `/var/lib/portal-blue`, blue's own directory, by any path that
  leads to it (`blue's own directory`);
- not in a directory under `/run` that is not bound: blue's `/run` is empty
  (`missing`). `install-blue.sh` refuses `/run` itself, `/run/dbus`,
  `/run/systemd` and `/run/user`;
- not in a directory any of whose parents, up to `/`, is not root's or is
  writable by group or others: the bind follows the path again at each
  start of blue, through whatever is there then, so the owner of a parent
  could put a link to `/run/dbus` in the directory's place. `install-blue.sh`
  refuses such a directory; one written into the drop-in by hand is not
  checked.

A socket outside `/run`, for example under `/var/lib/<svc>`, is in sight
without a drop-in, read-only, which does not keep blue from connecting.

### The directory must stay the same directory

**A bound directory must be the same directory for blue's whole run.** The
bind holds the directory blue saw when it started. A service whose unit has
`RuntimeDirectory=<svc>` without `RuntimeDirectoryPreserve=yes` deletes
`/run/<svc>` when it stops and makes a new one when it starts; blue then
sees the old, deleted, empty directory until blue itself restarts, and the
portal's path word is `directory replaced`. A new socket made inside the
same directory is seen at once. `install-blue.sh --socket-dir` refuses a
directory that a unit makes again at each start ("refused: a unit makes
this directory again at each start; blue would lose it (see
deploy/README.md)"); it can check only the units systemd knows of, and
says so. `RuntimeDirectoryPreserve=restart` is not enough: a stop and a
start remove the directory. Three ways keep it:

1. **Socket activation** (the main recipe): systemd makes the directory
   once, for the `.socket` unit, and keeps it while the service restarts.
2. **A directory made at boot by tmpfiles.d**, for a program that binds its
   own socket.
3. **`RuntimeDirectory=` with `RuntimeDirectoryPreserve=yes`**, for a
   service whose unit must keep making its directory; `install-blue.sh`
   then orders blue after that service.

Each grants `portal-blue` nothing but the socket and the search bit of its
directory. Never put a group that holds `portal-blue` on the service as its
group (`Group=`) or under a `UMask=` that opens its files: the service's
data, logs and new directories would become readable by a group whose other
member is the internet-facing `portal-blue`.

### 1. Socket activation

A group `<svc>-sock` has exactly one member, `portal-blue`, and is set on
nothing but the socket:

```
groupadd --system <svc>-sock
usermod -aG <svc>-sock portal-blue
```

and a socket unit, owned by the machine's administrator, e.g.
`/etc/systemd/system/<svc>.socket`:

```
[Socket]
ListenStream=/run/<svc>/<svc>.sock
SocketUser=<svc>
SocketGroup=<svc>-sock
SocketMode=0660
DirectoryMode=0755
Accept=no

[Install]
WantedBy=sockets.target
```

then `systemctl enable --now <svc>.socket`,
`./install-blue.sh ./portal-blue --socket-dir /run/<svc>` and
`systemctl restart portal-blue` (blue has a new group only after a restart).

The service's unit is unchanged: `User=<svc>` and its own primary group, no
`Group=` and no `UMask=` for the socket. systemd makes `/run/<svc>` itself,
root's and mode 0755, which passes blue's rule (every directory on the path
is root's or the socket owner's, and none is writable by group or others).
`SocketUser=` is needed: by `systemd.socket(5)`, without it the socket file
is owned by root (the invoking user in a user manager), and blue refuses a
socket owned by root (`owned by root`). With `SocketUser=<svc>` the file is
`<svc>:<svc>-sock` mode 0660, which blue passes. Do not also give the
service a `RuntimeDirectory=<svc>`. Socket units start before ordinary
services at boot, so the directory exists when blue starts.

### 2. A program that binds its own socket: tmpfiles.d and ACLs

Keep the service's own primary group. A file of tmpfiles.d makes the
directory at boot, the service's, with an ACL that grants `portal-blue` its
search bit and nothing else; root grants the socket's read and write after
each start:

```
# /etc/tmpfiles.d/<svc>.conf
d  /run/<svc>  0750 <svc> <svc> -
a+ /run/<svc>  -    -     -     - u:portal-blue:x

# the service's unit
[Service]
User=<svc>
ExecStartPost=+/usr/bin/setfacl -m u:portal-blue:rw /run/<svc>/<svc>.sock
```

then `systemd-tmpfiles --create /etc/tmpfiles.d/<svc>.conf`,
`./install-blue.sh ./portal-blue --socket-dir /run/<svc>` and
`systemctl restart portal-blue`. The `+` runs `setfacl` as root at each
start, after the program made its socket again. The service has no
`RuntimeDirectory=`: that would delete the directory at each stop
(`directory replaced`), which is why the recipe of earlier versions, with
`RuntimeDirectory=<svc>`, no longer works. tmpfiles.d runs before ordinary
services at boot.

A named-user entry without write on the directory passes blue's rule
(owner `<svc>`, mask `r-x`, not group- or other-writable); one with write is
refused, so never grant more than `x` on the directory. The socket must
exist when `setfacl` runs: a program that creates its socket late needs
socket activation or a path unit. The service's own umask decides the
socket's mode.

### 3. `RuntimeDirectory=` kept across restarts

```
[Service]
User=<svc>
RuntimeDirectory=<svc>
RuntimeDirectoryMode=0750
RuntimeDirectoryPreserve=yes
ExecStartPost=+/usr/bin/setfacl -m u:portal-blue:x /run/<svc>
ExecStartPost=+/usr/bin/setfacl -m u:portal-blue:rw /run/<svc>/<svc>.sock
```

The directory is made at the service's first start and kept until the
machine restarts; the ACLs are applied at each start. `install-blue.sh
--socket-dir /run/<svc>` adds `After=<svc>.service` to the drop-in, so that
at boot blue starts after the directory is made. A directory missing when
blue starts is skipped (the `-` in the drop-in): its portals say `missing`
until blue is restarted.

### The walk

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

When the socket is missing and the bound directory it was in has been
removed, the word is `directory replaced`: the service made its directory
again (above). Fix the service, then `systemctl restart portal-blue`.

Blue then connects to the file it opened, through `/proc/self/fd/<n>`, and to
nothing else: if the path is changed between the walk and the connection,
the connection still reaches the socket that was judged, or fails. The
unit's `ProtectProc=invisible` and `ProcSubset=pid` hide other processes
and leave `/proc/self/fd`. If `/proc/self/fd` cannot be used, blue says so
once when it starts ("/proc/self/fd cannot be used; no socket destination
can be served") and every connection to a socket fails with `failed`; it
never connects by the path. A connection that the socket refuses is
`nothing listening`; one blue may not make (it may not write the socket) is
`not reachable`; one that takes too long is `timed out`.

`portalgun status` shows, for each socket portal, the word of the last walk
and of the last connection: `machine <machine>: serves <name>: <open|restricted>,
socket <path>, path <word>, last connection <word>`. Blue's log says `socket path refused` with the
portal and the word when the minute's walk changes to a refusal (`socket
path passes` when it passes again), and `socket refused` with the portal and
the word when a request's connection is refused (at most once every few
seconds for a portal). The visitor gets 502. Nothing raises an alarm. No log
line holds the path.

### Check it

```
namei -l /run/<svc>/<svc>.sock            # each directory root's or <svc>'s, none group- or other-writable
sudo -u portal-blue test -x /run/<svc> && echo searchable
sudo -u portal-blue test -w /run/<svc>/<svc>.sock && echo writable
cat /etc/systemd/system/portal-blue.service.d/sockets.conf   # the directory is bound
nsenter -t "$(systemctl show -P MainPID portal-blue)" -m ls -l /run/<svc>   # what blue sees
nsenter -t "$(systemctl show -P MainPID portal-blue)" -m ls -A /run    # only the bound directories
nsenter -t "$(systemctl show -P MainPID portal-blue)" -m -S "$(id -u portal-blue)" -G "$(id -g portal-blue)" ls /proc   # with ProtectProc= honoured, no process but blue's
portalgun status                           # path ok
```

Socket paths are not secret: the gateway sees them in the grant, and every
account on the machine can read `/proc/net/unix`. A path must never hold an
unlisted portal's label, or anything else that is secret.

### Keys

A new service, then, is three commands: `portalgun open <machine> <socket
path>`, which makes a restricted portal (add `--route <METHODS>:<path>` to
narrow it to one route), the grant above so that `portal-blue` can reach the
socket, and a key for its list, where `<portal>` may be the end of the
socket's path:

- `portalgun key add <portal> --file <key file>` lists the application's own
  bearer token, which then reaches the application unchanged in
  `Authorization`, so that it goes on checking it. The file is a regular file
  of the admin's account with mode 0600; without `--file` the key is read
  from standard input, or from a prompt that does not echo. A key must be
  random, at least 80 bits of it: the grant lists its hash and passes through
  the gateway, which could test guesses against it.
- `portalgun key generate <portal>` makes a key of 256 random bits for a
  service with no keys of its own (90 days unless `--ttl` says otherwise);
  the service sees `X-Portalgun-Key` with the key's identifier, not the key.
- `portalgun link generate <portal>` makes a magic link for a person with a
  browser.

A program sends the key as `curl -H "Authorization: Bearer $KEY"
https://<portal>/...`. Ending a key at portalgun takes effect when the
machine receives the grant; an application that made its own key ends it at
once by refusing it.

## A wildcard portal

A wildcard portal gives one label of its own, `*.<label>.<zone>`, to one
destination: every name one label under it (`a.sites.example.test`,
`b.sites.example.test`) reaches the same service, which routes by the name.
It suits a gateway in front of containers, each with its own
authentication. It is open: it has no keys, links or route.

```
portalgun open jail /run/router/http.sock --open --wildcard sites
```

prints three records to publish:

```
*.sites.example.test. A/AAAA <the same address records as tunnel.example.test.>
_acme-challenge.sites.example.test. NS tunnel.example.test.
sites.example.test. CAA 0 issue "<authority>; accounturi=<the wildcard's account>; validationmethods=dns-01"
```

then `portalgun verify '*.sites.example.test'` (quoted for the shell) makes
it active. A label is one label, lower case, not reserved, and neither the
machine wildcard's label nor one a static name already has. Each wildcard
portal counts as one of the machine's names, and its certificate comes
from the wildcard's account (`machine issuer-account`, above). `list`,
`close`, `set --to`, `release` and `check` take it as
`*.sites.example.test`. Only names exactly one label under it are served:
`sites.example.test` and `a.b.sites.example.test` are names nobody holds.

**What the service receives.** `Host` is the name the visitor asked
(lower case), `X-Forwarded-For` the visitor's address as the gateway gave it
(a hostile gateway can forge it), `X-Forwarded-Proto: https`; no
`X-Forwarded-Host` and no `X-Portalgun-*` header, and every such header a
visitor sent is removed. One connection may carry requests for several
names under the label: browsers share it, since one certificate covers
them all. So the service must:

- route by `Host`, and refuse a host it has no site for (404 or 421), since
  any name under the label reaches it, chosen by whoever asks;
- not trust `X-Forwarded-For`;
- set its own cookies with the `__Host-` prefix, with no `Domain`. Every
  site under the label is same-site with every portal of the zone: a site
  there can set a cookie with `Domain=<zone>` that shadows a cookie without
  that prefix of any service in the zone, and can fill the browser's cookie
  jar. Blue's own session cookie is `__Host-` and safe. The owner accepted
  this (2026-11-18) on the condition that no restricted portal of the zone
  runs a service that sets cookies of its own without the prefix.

The gateway counts all names under the label as one name for its limits:
one visitor with ten addresses can fill them, and every site under the
label then waits.

## A service that speaks only TCP

A portal that leads to a port is open to every local account on that machine:
any of them can connect to the port directly, without a key or a link,
and can take the port while the service is down. A restricted portal stops
the internet, and only that. And a machine takes ports only when set up with
`--allow-ports`. If the service can listen only on a TCP port, give it
a socket without giving up the port's privacy: keep the port inside a private
network namespace of the service's own, where no other account can reach it,
and put `systemd-socket-proxyd` in front, listening on a socket in a directory
of the service's own. This is the "namespace example" of
`systemd-socket-proxyd(8)`. The service here is `example`, which listens on
`127.0.0.1:8080`; the socket group is made as above (`example-sock`, with
`portal-blue` as its only member, set on nothing but the socket).

`/etc/systemd/system/example.service`, the service itself, whose port exists
only inside its own network namespace:

```
[Service]
User=example
ExecStart=/usr/local/bin/example-server --listen 127.0.0.1:8080
PrivateNetwork=yes
```

`/etc/systemd/system/example-proxy.socket`, which listens on a path, not a port:

```
[Socket]
ListenStream=/run/example/example.sock
SocketUser=example
SocketGroup=example-sock
SocketMode=0660
DirectoryMode=0755
Accept=no

[Install]
WantedBy=sockets.target
```

`/etc/systemd/system/example-proxy.service`, started by the socket, which
joins the service's namespace and passes each connection to the port in it:

```
[Unit]
Requires=example.service
After=example.service
JoinsNamespaceOf=example.service

[Service]
User=example
ExecStart=/usr/lib/systemd/systemd-socket-proxyd 127.0.0.1:8080
PrivateNetwork=yes
```

Then `systemctl enable --now example-proxy.socket`,
`./install-blue.sh ./portal-blue --socket-dir /run/example`,
`systemctl restart portal-blue`, check it as above, and open the portal on
the socket: `portalgun open <machine> /run/example/example.sock`. The
port is now reachable only from inside `example.service`'s namespace.

A service with a private network cannot make outbound connections of its own:
it has no route out, so it cannot call another service, a database on another
host or an API of the internet. If it must, it needs a socket of its own
(a Unix socket to the thing it calls) or it cannot use this recipe.

## Undoing

- Private machine: `./install-blue.sh --remove` stops the service and removes
  the unit, its two drop-ins (`sockets.conf`, `allow-ports.conf`) and the
  binary. A drop-in written by hand stays. It leaves `/var/lib/portal-blue`
  and the account, because the keys are in that directory, and says so.
  `--remove --purge` removes those too. After removing it, delete the machine on
  the admin host with `portalgun machine rm`.
- Admin host: `./install-admin.sh --remove` disables the timers and removes
  the units and the binary. The user units are removed with
  `systemctl --user disable --now portalgun-push.timer portalgun-check.timer`
  and deleting the four files. It leaves `/var/lib/portalgun` (the registry and
  keys) and the notify program.
- Test service: `systemctl disable --now portal-hello`, then delete the unit
  and the binary. It has no account to remove.
- A published portal: `test/smoke/real.sh --remove`, or `portalgun close <portal>`,
  then delete its DNS records.
- Public host: `portalgun gateway rm <gateway>` forgets it in the registry; what was installed on that host is removed there by hand.
