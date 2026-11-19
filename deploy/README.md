# Installing portalgun

Which file goes on which machine, and in what order. Names here are
reserved ones such as `example.test`.

| File | Machine | What it is |
|---|---|---|
| `portal-blue.service`, `install-blue.sh` | private machine | the service and the script that installs it |
| `portalgun-push.service`, `.timer`, `portalgun-check.service`, `.timer`, `portalgun-notify.example`, `install-admin.sh` | admin host | the two timers (the push is daily, the check hourly), an example notify program, and the script that installs them with `portalgun` |
| `user/portalgun-push.service`, `user/portalgun-push.timer`, `user/portalgun-check.service`, `user/portalgun-check.timer` | admin host, no root | the daily push and the hourly check for `systemctl --user`, for an admin that runs from an ordinary account |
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
   page and the unit. It prints the binary's SHA-256; compare it with the one from
   step 1. It does not start or restart the service. Then, as the
   `portal-blue` account, run `portal-blue setup <invite> --agree-tos`
   (it reaches the staging authority; `--production` selects the production
   authority). It prints a pairing string.
   The service listens for no local command, and no group of accounts may
   ask it anything: what a machine serves is read on the admin host with
   `portalgun status`. The group `portal-blue` is the service account's own and
   grants nothing.
4. Back on the admin host: `portalgun machine add <machine> --gateway <gateway> --pair <string>`.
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
   user's timers run only while the account is logged in. Edit the two paths in
   `portalgun-push.service` if yours differ.

To try a portal with the test service, build `go build ./cmd/portal-hello`, copy it
to the private machine as `/usr/local/bin/portal-hello`, install
`portal-hello.service` to `/etc/systemd/system/`, and run
`systemctl enable --now portal-hello`. Then follow `test/smoke/real.env.example`
and run `test/smoke/real.sh`.

## Staging and production certificates

The staging authority's certificates are trusted by no browser; they let a
set-up be tried without spending the production authority's rate limits.
A machine's named portals get their certificates from the authority chosen
at `setup`: the staging authority unless `--production` was given. The
machine's wildcard gets its certificate from the account that
`portal-blue wildcard-issuer` opened and the admin recorded
(`portalgun machine issuer-account`); that command needs `--production` or
`--authority`, refuses `--staging`, and refuses the authority `setup`
chose. The standing decision (2026-11-13) is that every name but one
consumer's unlisted wildcard portal stays on the staging authority until a
review of the whole system.

**Moving a machine from staging to production** cannot be done in place:
`setup` run again on the same state directory with `--production` refuses
("the state directory was set up with another invite or authority; nothing
was changed"), and no command changes the authority or account the registry
holds for a machine. The machine is paired again; its portals, keys and
links are made again.

1. On the admin host: `portalgun list` to note what the machine serves, then
   `portalgun machine rm <machine>`. It prints the CAA records to remove, and
   each active name of its own is held back for the machine key that held it.
2. On the machine: `systemctl stop portal-blue`; move the state directory
   aside; make a new one (`install -d -o portal-blue -g portal-blue -m 0700
   /var/lib/portal-blue`). To take the same names again, copy `portal.pem`,
   `certificate.pem` and `account.pem` from the old `keys/` into the new
   `keys/` (owned by `portal-blue`, mode 0700 for the directory and 0600
   for the files). With new keys instead, the old names refuse ("this name
   was held by another machine and is held back") and the machine serves
   new names only. Do not copy `wildcard-account.pem`.
3. As `portal-blue`: `portal-blue setup <invite> --agree-tos --production`,
   with an invite from `portalgun gateway show`. It prints a new pairing
   string.
4. On the admin host: `portalgun machine add <machine> --gateway <gateway>
   --pair <string>`; on the machine, `systemctl start portal-blue`.
5. For each portal: `portalgun open` again with its name; publish the CAA
   record it prints (it names the production account) in place of the old
   one; `portalgun verify`. Make keys and links again.
6. For a wildcard: `portalgun machine wildcard` again, its three records,
   `verify`. `wildcard-issuer` is now refused on this machine (the first
   authority is the production one), and the wildcard uses the machine's
   own account.

## A service behind a socket

A portal whose destination is a socket names it by its absolute path:
`portalgun open <machine> <path> ...`. The path is plain: it begins with
`/`, is at most 256 bytes, and each part between two `/` is 1 to 255 bytes
of `A-Z a-z 0-9 . _ - @ +`, never `.` or `..`; so no empty part, no `/` at
the end and no repeated `/`. `portalgun` refuses any other path with "a
socket is named by its plain absolute path, at most 256 bytes".

The socket lives in a directory of its service's own, for example `/run/<svc>/<svc>.sock`. Not anywhere:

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
and of the last connection: `machine <machine>: serves <name>: <open|restricted>,
socket <path>, path <word>, last connection <word>`. Blue's log says `socket path refused` with the
portal and the word when the minute's walk changes to a refusal (`socket
path passes` when it passes again), and `socket refused` with the portal and
the word when a request's connection is refused (at most once every few
seconds for a portal). The visitor gets 502. Nothing raises an alarm. No log
line holds the path.

To give blue the socket, with `<svc>` the service's account, the grant to
`portal-blue` must cover nothing but the socket and the search bit of its
directory. Never put a group that holds `portal-blue` on the service as its
group (`Group=`) or under a `UMask=` that opens its files: the service's
data, logs and new directories would become readable by a group whose other
member is the internet-facing `portal-blue`.

The main recipe is systemd socket activation. A group `<svc>-sock` has
exactly one member, `portal-blue`, and is set on nothing but the socket:

```
groupadd --system <svc>-sock
usermod -aG <svc>-sock portal-blue
systemctl restart portal-blue      # blue has a new group only after a restart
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

The service's unit is unchanged: `User=<svc>` and its own primary group, no
`Group=` and no `UMask=` for the socket. systemd makes `/run/<svc>` itself,
root's and mode 0755, which passes blue's rule (every directory on the path
is root's or the socket owner's, and none is writable by group or others).
`SocketUser=` is needed: by `systemd.socket(5)`, without it the socket file
is owned by root (the invoking user in a user manager), and blue refuses a
socket owned by root (`owned by root`). With `SocketUser=<svc>` the file is
`<svc>:<svc>-sock` mode 0660, which blue passes. Do not also give the
service a `RuntimeDirectory=<svc>`.

For a program that binds its own socket, keep the service's own primary
group, make the directory the service's, and grant `portal-blue` exactly the
directory's search bit and the socket's read and write through ACLs set by
root after each start:

```
User=<svc>
RuntimeDirectory=<svc>
RuntimeDirectoryMode=0750
ExecStartPost=+/usr/bin/setfacl -m u:portal-blue:x /run/<svc>
ExecStartPost=+/usr/bin/setfacl -m u:portal-blue:rw /run/<svc>/<svc>.sock
```

(the `+` runs them as root; they run at each start, so they survive the
runtime directory being recreated). A named-user entry without write on the
directory passes blue's rule; one with write is refused, so never grant
more than `x` on the directory. The socket must exist when the second
command runs: a program that creates its socket late needs the
socket-activation recipe or a path unit. The service's own umask decides the
socket's mode.

Check it:

```
namei -l /run/<svc>/<svc>.sock            # each directory root's or <svc>'s, none group- or other-writable
sudo -u portal-blue test -x /run/<svc> && echo searchable
sudo -u portal-blue test -w /run/<svc>/<svc>.sock && echo writable
portalgun status                           # path ok
```

Socket paths are not secret: the gateway sees them in the grant, and every
account on the machine can read `/proc/net/unix`. A path must never hold an
unlisted portal's label, or anything else that is secret.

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

## A service that speaks only TCP

A portal that leads to a port is open to every local account on that machine:
any of them can connect to the port directly, without a key or a link,
and can take the port while the service is down. A restricted portal stops
the internet, and only that. If the service can listen only on a TCP port, give it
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

Then `systemctl enable --now example-proxy.socket`, check it as above, and
open the portal on the socket:
`portalgun open <machine> /run/example/example.sock`. The
port is now reachable only from inside `example.service`'s namespace.

A service with a private network cannot make outbound connections of its own:
it has no route out, so it cannot call another service, a database on another
host or an API of the internet. If it must, it needs a socket of its own
(a Unix socket to the thing it calls) or it cannot use this recipe.

## Undoing

- Private machine: `./install-blue.sh --remove` stops the service and removes
  the unit and the binary. It leaves `/var/lib/portal-blue` and the
  account, because the keys are in that directory, and says so.
  `--remove --purge` removes those too. After removing it, delete the machine on
  the admin host with `portalgun machine rm`.
- Admin host: `./install-admin.sh --remove` disables the timers and removes
  the units and the binary. The user units are removed with
  `systemctl --user disable --now portalgun-push.timer` and deleting the two
  files. It leaves `/var/lib/portalgun` (the registry and
  keys) and the notify program.
- Test service: `systemctl disable --now portal-hello`, then delete the unit
  and the binary. It has no account to remove.
- A published portal: `test/smoke/real.sh --remove`, or `portalgun close <portal>`,
  then delete its DNS records.
- Public host: `portalgun gateway rm <gateway>` forgets it in the registry; what was installed on that host is removed there by hand.
