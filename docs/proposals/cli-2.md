# Proposal 2: one way to open a portal, and no accounts

Status: **proposal, not decided in detail.** Written 2026-11-16 from the
owner's directions of that day (quoted below). It replaces parts B and C of
`docs/proposals/cli.md` and much of SPEC §6. Nothing here is built. Examples
use `example.test`, a machine `jail`, and a service that runs as `notes`.

## What the owner decided (2026-11-16)

1. **Only the direct way.** The admin opens every portal. Requests go, "a
   hard cut": `ask`, `requests`, `approve`, `dismiss`, and the older request
   for a name.
2. **Required arguments are positional.**
3. **A socket is named by its full path**, wherever the service put it. "I
   would rather the services we were exposing be agnostic to `portalgun`."
4. **Ports stay, and port security stays simple.** "We shouldn't try to
   lock down shared usage of ports at the expense of a complex codebase. If
   users want a more secure option than ports, they can use sockets."
5. **No account is typed for a socket**: the socket file's owner is read by
   default, with an optional override. "I don't really want services to
   interact with `portal-blue` anyway, so I don't see why we would need
   access control."
6. **Refactor to clear the debt** rather than keep what this makes unused.

## The model after the cut

A **portal** is a public name, a destination on one machine, and an access.
Nothing else. There is no "name's account": grants hold no accounts, blue
reads no account file, and no local account has rights over a portal.

- **Destination**: an absolute socket path, or a loopback port.
- **Access**: `public`, `link`, `key` (with its route), `link+key`.
- **Name**: unlisted by default (a random name under the machine's
  wildcard); or chosen with `--name`.
- **Who uses `portal-blue` on the machine**: operators only: root, and
  members of the group `portal-blue`. Any operator may make and end keys and
  links for any portal and sees every portal. Services are not operators and
  never talk to blue; they only receive requests.

### Sockets

Blue forwards to the path the grant names. Before each connection it checks,
and refuses with a fixed reason shown in `status` when a check fails:

- the path is absolute and clean (no `.` or `..`, no repeated `/`), at most
  a fixed length;
- **every directory on the path is owned by root or by the socket's owner
  and is not writable by group or others**; no component is a symbolic
  link;
- the last component is a socket, and its owner is not root, unless the
  portal pins `root` as its owner;
- if the portal pins an owner (`--owner <account>`), the file's owner is
  that account (by number; the admin signs the number).

The owner is otherwise whoever owns the file: it is reported, and shown by
`status`, and nothing depends on it. Because only the owner and root can
create or replace anything along such a path, the checks that the shared
directory needed are dropped: the kernel question about who accepted a
connection, the socket's group and mode, the list of stray sockets, the
kernel's symlink setting, the rule about a socket's name.

Blue runs as its own account, so the machine's administrator must let it
reach the socket: an ACL on the socket's directory and file, or membership
of the service's group. That is one step on the machine for each service,
and none in the service. When blue cannot connect, `status` says so.

The shared directory `/run/portal-blue-sockets`, its mount, its group and
the installer's steps for them are removed.

### Ports

Blue connects to `127.0.0.1:<port>` and forwards. It asks nothing about who
listens. Documented plainly: any local account can reach a loopback port
directly, without the portal's key or link, and any local account can take
a free port first. A machine whose accounts do not trust each other uses
sockets.

### Removed outright

| Removed | Why it existed |
|---|---|
| Requests: `ask`, `requests`, `approve`, `dismiss`; requests in reports; the admin's memory of listed, dismissed and approved requests | a service asking for its own portal |
| Accounts in grants and the registry; `--account`; the wildcard's account; the account file; per-account visibility of unlisted portals | rights of a local account over a name |
| The kernel questions (who owns a port's listener; who accepted on a socket), the alarms built on them | hostile local accounts sharing ports and one sockets directory |
| Random names, `map`, `unmap`, `--random`, `--ports` | an account publishing its own ports without the admin |
| Grant format 1 and 2 side by side | upgrading in place |

**Random names** are in this list as a consequence, and are the owner's to
confirm: they exist so that an account can publish a port by itself, which
decision 5 ends. A preview server is published with `portalgun open` like
anything else.

## The commands

### `portalgun`

```
open <machine> <socket path | port> (--key <METHODS>:<path> | --link | --public)
     [--key <METHODS>:<path> --link]           both ways in
     [--name <label>[.<wildcard label>]] [--owner <account>]
     [--max-body <bytes>] [--key-max-ttl <duration>|<days>d]
close <portal>
list | status [<gateway>] | check [--notify <program>] | push […]
verify <portal>
revoke <portal> --keys | --links | --all
gateway add|upgrade|show|list|rm              unchanged
machine add|list|rm                           unchanged
machine issuer-account <machine> <line>       unchanged
machine wildcard <machine> --label <label>    no account, no random names
```

- A destination that begins with `/` is a socket path; one that is all
  digits is a port. Anything else is refused.
- `--public` needs `--name`: an unlisted name is not a credential.
- `--owner <account>` is `<name>:<number>`, as the admin cannot look the
  number up; it is for an operator who wants the portal to stop working if
  the file ever belongs to someone else.

### `portal-blue`

```
setup <invite> --agree-tos | wildcard-issuer … | run
portals
key  new <portal> [--ttl …] [--payload …] | key list <portal> | key revoke <portal> <id>|--all
link new <portal> […]                     | link list <portal> | link revoke <portal> <id>|--all
```

`<portal>` is a full name, a unique prefix, or the last part of the socket's
path or the port when one portal leads there.

## The flow for a new service

```
jail#   setfacl -m u:portal-blue:x /run/notes && setfacl -m u:portal-blue:rw /run/notes/notes.sock
        (or: usermod -aG notes portal-blue)
admin$  portalgun open jail /run/notes/notes.sock --key POST:/api
        opened k3….red.example.test
        Next, on jail as an operator: portal-blue key new notes.sock
jail#   portal-blue key new notes.sock
        https://k3….red.example.test/<key>/api
```

## What a key or a link still protects, and what it no longer does

- A visitor without a key or link still never reaches the service: that
  check is blue's and does not change.
- The service still receives `X-Portalgun-Key` (the key's identifier) and
  the payload, set by blue after removing whatever the client sent.
- **Gone:** protection of one local account from another. An operator can
  make a key for any portal; with a port, any local account can reach the
  service directly. With a socket, the file's own permissions are the
  protection, and they are the service's and the machine administrator's.

## The cut on the machines that run today

A hard cut: one grant format, readers accept only it; one registry schema,
migrated once (gateways, machines, pairing, the signing key, named portals
and their verified state are kept; accounts and requests are dropped).

1. Upgrade the admin (the registry migrates), the gateway, then the machine,
   and push. Between replacing blue and the push it accepts, every portal on
   that machine is down: minutes.
2. Every key and link ends (their identity included the owner). New keys
   are made afterwards.
3. The consumer's portal leads to a socket in the shared directory, which
   the new rules refuse. Its service moves its socket to a directory of its
   own (for a systemd unit, `RuntimeDirectory=`), blue is given access to
   it, and the portal is re-opened with the new path. Until then that portal
   is not served.
4. No rolling back in place: going back means the old three programs and
   the copies of the registry and of blue's state taken before step 1.

## What must be decided before building

1. Random names, `map` and `unmap` go (see above). Confirm.
2. Operators are root and the group `portal-blue`. Confirm, or root only.
3. The kernel question about who accepted on a socket is dropped, since the
   path rule makes it redundant. Confirm (the reviewer is asked to attack
   this).
4. A root-owned socket is refused unless the portal pins root as owner.

## Order of work, if accepted

1. The rules as a digest; an independent reading before any code.
2. Deletion first, package by package (requests, accounts, the kernel
   questions, random names, the old formats), each leaving the tests green.
3. The new socket rules and the new commands.
4. End to end, smoke, the real-machine scripts; reviews as a hostile
   visitor, a hostile gateway, and a local account (to state exactly what
   is no longer defended); the slow gate.
5. The real machines, with the consumer's socket moved.

## Changes after the independent review (2026-11-16) — these override the text above

- **Blue walks the path by descriptors and connects through them.** Checking
  a path and then connecting to the path leaves a gap in which the socket's
  own owner (not an operator) could swap in a link and make blue connect, as
  blue, to another socket blue can reach: another service's, or blue's own
  control socket. Blue opens each component without following links, checks
  it, and connects to the opened file itself. With that, dropping the kernel
  question about who accepted is free. Blue also refuses a socket owned by
  its own account and any path under its own runtime and state directories.
- **Where a socket may live.** Not "anywhere": blue's unit hides `/home`,
  `/root` and `/run/user` and has a private `/tmp`, and that stays. Supported
  places are directories such as `/run/<service>`, `/srv/…`,
  `/var/lib/<service>`. A directory that is writable by its group (as some
  distributions make them) is refused. The access recipe that survives
  restarts is a group for the service's socket whose only other member is
  `portal-blue`, or a default ACL on a directory that the service manager
  does not recreate.
- **`--owner` is dropped.** A socket owned by root or by blue's own account
  is refused; if a root service must be published, a bare `--root` flag
  allows it.
- **Operators need an audit.** The control socket already admits whoever its
  file mode admits (group `portal-blue`); the per-caller rules are simply
  deleted. Test accounts the real-machine scripts put in that group must be
  removed from it at the cut.
- **What ends a key or a link.** Their identity loses the account and gains
  the destination: a new path or port ends them, as a change of access does.
- **Kept:** a public portal never shares a destination with a protected one
  (it stops an operator's mistake from opening a way round a key).
- **Ports, said plainly in `open`, `status` and the manual:** on a port, any
  local account can reach the service, forge blue's headers, or take the
  port when the service is down and then receive visitors' requests. Key
  and link access on a port still stop the internet, and only that.
- **The gateway sees less.** A socket's owner is not reported; paths are in
  grants, which the gateway relays, so a path should not hold anything
  private.
- **The cut.** A new format number (3), not a reused one, so that old
  programs refuse new bytes and blue never takes up an old stored grant;
  the registry keeps its serial counters; the format negotiation is
  deleted. The migration is given the new path of each socket portal, so an
  unlisted portal keeps its name. The wildcard's issuer account carries
  over byte for byte, or blue would order a new production certificate.
  Order: the service's new socket and blue's access first; the admin; the
  gateway and a push at once; the machine. Down for one to five minutes.
- **The command line.** One of `--key`, `--link`, `--public` is required and
  its absence is a refusal; `--max-body` and `--key-max-ttl` only with
  `--key`; a short `<portal>` is resolved in a stated order (exact name,
  port, socket's last part, unique prefix) and refused when ambiguous.
- **Order of deletion that keeps the tests green:** requests; random names;
  the kernel questions and the stray-socket alarm; accounts (the control
  socket becomes operators'); the new socket rule and paths in the grant;
  format 3 and the registry's migration; the commands. About 15,000 to
  18,000 of 112,000 lines go, and about 5,000 are rewritten.

## The owner's further directions (2026-11-16, second round) — these override the text above

1. **Random names go; a wildcard portal takes their place.** "I would
   rather give the account a wildcard domain, and have the service behind
   the account handle the random names and routing. `portal-blue` doesn't
   have to be involved with issuing random names."
2. **Nobody types into `portal-blue`.** "I'd rather the user interact with
   `portalgun`, and `portal-blue` refers to `portalgun` for policy."
3. A root-owned socket is refused, with no override.
4. The `demo` portal's loss of its listener check is accepted.

### Keys and links are made on the admin host

- `portalgun key new <portal> [--ttl …] [--payload …]` makes the key on the
  admin host, prints the whole address once, and keeps only the key's
  hash. The **hash, identifier, expiry and payload go into the grant**;
  blue checks a visitor's key against the grant. `key list`, `key revoke
  <portal> <id>`, `link new|list|revoke` work the same way. Each is a push.
- Blue keeps no keys of its own and takes no commands. A link's uses and
  its sessions are still counted on the machine and reported; `status`
  shows them.
- **`portal-blue` is left with `setup`, `wildcard-issuer` and `run`.** Its
  control socket, the `portal-blue` group's meaning, and the commands
  `portals`, `key`, `link` are removed. What a machine serves is read with
  `portalgun status`.
- What this changes for security, to be weighed:
  - **Ending a key now depends on the gateway delivering a grant.** Today a
    key can be ended on the machine, at once, whatever the gateway does. A
    gateway that withholds the new grant keeps an ended key alive until
    the grant it holds expires (thirty days). The gateway cannot use a key
    itself (it never sees inside TLS), so this matters when a key leaked
    elsewhere and the gateway is hostile at the same time. `status` and
    `check` show whether the machine holds the newest grant. The last
    resort is stopping blue on the machine.
  - **The gateway sees more**: for each key and link its identifier, hash,
    expiry and payload, and so how many there are. A hash of a 256-bit key
    reveals nothing useful. A payload must not hold a secret.
  - **Fewer and smaller.** Keys and links now share the grant's 256,000
    bytes with everything else. Limits to be set by measurement, of the
    order of 16 keys and 16 links for a portal and a payload of 256 bytes.
  - **Making or ending a key needs the gateway reachable**, as opening a
    portal does.

### A wildcard portal

- `portalgun open <machine> <destination> (--public | --key …) --name '*.<label>'`:
  every name directly under `<label>.<zone>` leads to the one destination,
  and the service routes by the `Host` it is sent.
- It has a label of its own, apart from the label unlisted portals live
  under, so that strangers trying names under the unlisted label are still
  refused at the gateway. Each wildcard label needs its three DNS records
  and has its own certificate. A machine may then hold more than one
  wildcard label (a small fixed number).
- Link access on a wildcard portal is left out at first: a link's session
  is tied to one name.
- **Built after the cut**, as a small addition on the cleaned base, not as
  part of the deletion.

## Changes after the second review (2026-11-16) — these override the text above

- **Keys in the grant are sound.** Each key is listed with a random
  identifier, the hash of the key under a tag of its own, an optional
  expiry and its payload. Hashes and identifiers are unique across a
  grant. Blue keeps nothing of its own for keys.
- **Links need more than the sketch said.** A link that was used up must
  stay used up while the grant still lists it, also after blue restarts or
  loses its links file. So: blue keeps a record of each link's uses, by the
  token's hash, until the link's own expiry; each link in the grant says
  which grant first listed it; when blue's record of links is missing while
  it knows links existed, it refuses every link older than that moment; a
  machine paired again ends all its links. A link's fields never change: a
  change is a new link. A link stays listed until its sessions can no
  longer exist, and removing it ends them; ending all links of a portal is
  removing them all (the generation number goes).
- **Sizes.** The sketch's limits do not fit: with a 256-byte payload,
  sixteen keys and sixteen links on each of forty portals would be about
  900,000 bytes against 256,000. Either a pool of credentials for the whole
  machine (about 190 with payloads of 256 bytes, about 300 with 128), with
  a cap for each portal, measured by the admin before it signs; or small
  fixed numbers for each portal.
- **Ending a key without the gateway's help** is what is lost. Proposed:
  the grant says until when its keys, links and sessions are good, a short
  time after it was signed; public portals keep the grant's ordinary life.
  A gateway that withholds grants then keeps an ended key alive for that
  short time at most. The cost: the admin host must sign and push on a
  timer more often than that time, or key and link portals stop. `check`
  fails when a machine has not taken up the newest grant an hour after a
  push. The last resort stays stopping blue.
- **The wildcard portal** (built after the cut): the gateway pipes exactly
  one label under a wildcard portal's label; its per-name limits count the
  label as one name; a key is good for every name under the label; the
  rule for an issuer of its own becomes "a label under its own issuer
  holds unlisted portals only, or exactly one wildcard portal".
