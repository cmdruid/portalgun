# Proposal: commands and flows that are easier to use

Status: **proposal, not decided.** Written 2026-11-15 at the owner's
request; revised the same day after an independent review (its findings are
folded in and listed at the end). Nothing here is built. Where it disagrees
with `docs/SPEC.md`, the specification stands until the owner decides.

Examples use `example.test`, a machine called `jail`, a public host called
`edge` and a service account called `notes`.

## What is wrong today

1. **`name add` is four commands in one.** A name under the zone, a
   wildcard, a chosen name under a wildcard and a door each take a different
   set of flags, and the usage text lists all of them at once.
2. **The operator types what the system knows.** The account as
   `notes:991`, the full 26-character door name in every later command on
   the machine, the address assembled by hand from name, key and route.
3. **One-time set-up of a machine is spread over five commands on two
   machines** (`wildcard-authority`, `blue wildcard-account`, the wildcard
   `name add`, the DNS records, `name verify`), and nothing says which comes
   next.
4. **Only one account on a machine can have doors.** A machine holds one
   wildcard, and a door takes its account from it. A second service under
   its own account cannot get a door on that machine at all.
5. **A service can ask for a name itself (`register`), but only for a port
   and the modes `open` and `link`.** A service behind a socket and a key,
   the case we care most about, must be added by hand on the admin host.
6. **The words are the builders'**: red, blue, static, fixed, door, name.

## Words

| Today | Proposed | Meaning |
|---|---|---|
| red | **gateway** | the public host; the program stays `portal-red` |
| blue, "a portal" | **machine** | a private machine; the program stays `portal-blue` |
| name (static, fixed, door) | **portal** | one public name that leads to one service |
| door | **unlisted** portal | a random name under the machine's wildcard |
| static name | **named** portal | a chosen name |
| mode | **access** | `public` (today `open`), `link`, `key`, `link+key` |
| register | **ask** | a service asks for a portal |
| wildcard authority's account | **issuer account** | the certificate authority account; "account" alone always means a local Unix account |

"Portal" changes meaning. Today the specification (about 400 places) and
about 30 source files with fixed error texts use it for a blue. They would
all change to "machine". That is a mechanical batch of its own.

Inside grants the mode stays `open`; only the commands say `public`.

## The commands

Usage text shows the groups below and nothing else; `portalgun help
<command>` shows one command's flags. Every command that leaves something to
do prints that next step as a command that can be pasted.

### `portalgun` (the admin host)

```
set-up, once
  gateway add <gateway> <login> --zone <zone> [--by-hand | --prepared <key>]
  gateway upgrade|show|list|rm
  machine add <machine> --gateway <gateway> --pair <string>
  machine wildcard <machine> --label <label>
        --issuer-account <line>                     unlisted portals only, own issuer
      | --account <name>:<number> [--random <n> --ports <low>-<high>]
                                                    random names too, the zone's issuer
  machine show|list|rm
  verify <portal or wildcard name>

every day
  requests                               pending requests, each as <machine>/<id>
  approve <machine>/<id>                 shows every field, asks, then signs
  dismiss <machine>/<id>
  open --on <machine> --to port:<n>|socket:<name> --access <access>
       [--name <label>[.<wildcard label>]] [--account <name>:<number>]
       [--route <METHOD,…>:<path>] [--max-body <bytes>] [--key-max-ttl <d>]
  close <portal>
  list | show <portal>
  revoke <portal> --keys|--links|--all

upkeep
  status | check [--notify <program>] | push [--reset-clock | --take-over]
```

- `open` without `--name` makes an unlisted portal. With `--name www` it
  makes `www.<zone>` and prints the DNS records it needs; with `--name
  web.red` a chosen name under the wildcard `red`.
- An unlisted portal with `--access public` is refused: an unlisted name is
  not a credential.
- `--to` replaces `--port` and `--socket`. `--route POST:/mcp` replaces
  `--route` and `--methods`. `--max-body` keeps today's default (1 MiB).
- `close` and `revoke` take the portal's full name, exactly. `show` and
  `verify` also take a prefix of a name when it matches exactly one.
- Changing a portal's access or destination in place (`name set` in the
  plan) stays in phase D; until then it is `close` and `open`.

### `portal-blue` (the private machine)

```
  setup <invite> --agree-tos
  wildcard-issuer --production --agree-tos        prints the issuer account line
  run
  ask --to port:<n>|socket:<name> --access <access> [--name <label>]
      [--route <METHOD,…>:<path>] [--max-body <bytes>]
  ask --cancel <id>
  portals                                         the caller's portals and requests
  key  new <portal> | list <portal> | revoke <portal> <id>|--all
  link new <portal> | list <portal> | revoke <portal> <id>|--all
  map|unmap                                       unchanged
```

- `key new` and `link new` print the **whole address** alone on the first
  line of standard output (`https://<name>/<key>/<route>`), and keep the
  warning about logs on standard error.
- `<portal>` here is a full name, a unique prefix, or the name of the
  socket it leads to, resolved **only among the portals the caller is shown
  by `portals`**, with one refusal text for every miss, so that a guess
  tells another account nothing.
- The flag that names blue's control socket becomes `--control`, so that
  "socket" means one thing.

### `portal-red`

Unchanged. The operator never runs it by hand.

## The flows, before and after

### A new service behind a key (the common case)

Before (two machines; fails if the wildcard's account is not `notes`):

```
jail#   useradd notes; usermod -aG portal-blue notes
        (the service listens on /run/portal-blue-sockets/notes.sock)
admin$  portalgun name add --door --blue jail --mode key --socket notes \
            --route /api --methods POST
jail$   sudo -u notes portal-blue key new k3…26 characters….red.example.test
        (assemble https://<door>/<key>/api by hand)
```

After, with changes B and C below (the service's installer can do the
first step):

```
jail$   sudo -u notes portal-blue ask --to socket:notes --access key --route POST:/api
        asked: 7f3a9c1e…. The admin sees it with: portalgun requests
admin$  portalgun requests
        jail/7f3a9c1e  notes:991  socket notes  key  POST /api  unlisted
admin$  portalgun approve jail/7f3a9c1e
        machine   jail
        request   7f3a9c1e44d0…(in full), asked 2026-11-15 20:14 UTC
        account   notes (991)
        leads to  socket notes
        name      unlisted (a random name will be made)
        access    key; POST /api; body at most 1048576 bytes; keys never expire
        Sign and publish? [y/N] y
        opened k3….red.example.test. Next, on jail as notes: portal-blue key new notes
jail$   sudo -u notes portal-blue key new notes
        https://k3….red.example.test/<key>/api
```

Nothing on the machine can open a portal by itself: the admin host signs.
`approve` keeps today's rule that only a request it has listed can be
approved, names the machine every time, and stops for an answer before it
signs.

After, with A alone (no `ask` for sockets): the admin's step is
`portalgun open --on jail --to socket:notes --access key --route POST:/api`,
and only the wildcard's account can have unlisted portals.

### A public website on a chosen name

Before: `portalgun name add www.example.test --blue jail --mode open --port
8080`, add two DNS records, `name verify`.

After: `portalgun open --on jail --to port:8080 --access public --name www`,
add the two DNS records it prints, `portalgun verify www`.

### Setting up a machine for unlisted portals (once)

Before: five commands in an order nothing states. After:

```
jail#   portal-blue wildcard-issuer --production --agree-tos
        (prints the issuer account line)
admin$  portalgun machine wildcard jail --label red --issuer-account '<line>'
        (prints the three DNS records) Next: portalgun verify '*.red.example.test'
admin$  portalgun verify '*.red.example.test'
```

The issuer account line is still pasted by hand. It decides which
certificate authority account may issue for the wildcard, and it must not
pass through the gateway.

### Replacing a key

`portal-blue key new notes`, then `portal-blue key revoke notes <id>`.

## What must change underneath

Each of the three is the size of a plan phase, not of a patch.

**A. The commands themselves.** New words, `--to`, `--route M:/p`, usage by
group, next-step lines, exact names for `close` and `revoke`, the whole
address from `key new`, short portal names on the machine.
- No change to grants, the registry or the tunnel.
- Blue's local control protocol does change: its answer about names must
  carry each name's route, and it needs a way to list the caller's
  requests.
- Rewrites, roughly: 16 test files and about 83 call sites in the admin
  package, 4 test files in blue's command package, 11 end-to-end test
  files, 7 smoke and deployment scripts, 3 man pages (checked against the
  usage text by tests), SPEC §9.
- The "portal" to "machine" rename is separate: about 30 source files and
  the specification.

**B. An unlisted portal carries its own account.** The wildcard's account is
then needed only for random names.
- The grant's rule that a name under a wildcard never has an account
  changes, with a new grant format: an old blue refuses such a grant, so
  machines are upgraded first.
- Registry schema 9.
- Every place that takes the wildcard's account as the owner of a name
  under it: blue's requests, links, keys, what `portals` shows to whom, and
  the admin's judging of requests.
- A security review.

**C. `ask` covers sockets, keys and unlisted portals.**
- The request and the report gain the socket, the access `key`, the route
  and the limits (today: name, port, mode, account, time; `open` and
  `link` only). Both are parsed from another machine: fuzz tests.
- Blue proves the asker is the account whose process **accepts** on the
  socket, by the same kernel question it asks before forwarding. Owning
  the file is not enough.
- A request for an unlisted portal has no name. The grant entry must carry
  the request's identifier, so that blue knows the request was granted and
  can tell the asker its name. Cancelling goes by identifier.
- `approve` shows every field it will sign, cleaned as all text from a
  machine is, and asks.
- Reports are signed by the machine's key and checked for age, so the
  gateway cannot forge or alter a request; it can only withhold one. That
  is why `approve` always names the machine and never searches every
  machine for an identifier.
- A security review.

## Order of work, if accepted

1. A, as one batch split by package: admin commands, machine commands,
   documents and scripts. Old command words are removed, not kept as
   aliases: there are no other users and nothing is published.
2. The "portal" to "machine" rename, mechanical, by itself.
3. B, then C, each planned and reviewed as phase work is.
4. The real machines after each: the installed programs are replaced and
   the scripts run.

## Open questions for the owner

1. The words: gateway, machine, portal, unlisted, access (`public`, `link`,
   `key`), ask, issuer account. Any to change? Is the "portal" rename worth
   its cost?
2. Are B and C wanted, or only A?
3. Should the programs themselves be renamed (`portal-red`, `portal-blue`)?
   This proposal leaves them.

## What the review changed

- `approve` had lost the list-first rule and had no point at which to
  decide: restored, with a question before signing.
- A short identifier with no machine could be made to resolve to another
  machine's request while the gateway withheld a report: the machine is
  always named.
- Short portal names could resolve to a portal the operator did not mean,
  or leak unlisted names to other accounts: exact names for `close` and
  `revoke`; on the machine, only among the caller's own portals.
- C rested on file ownership: it uses the accept-side check.
- C needs the grant to carry the request's identifier; A changes blue's
  control protocol. The table had neither.
- A machine holds one wildcard: problem 4 was understated.
- Missing flows restored: random names, chosen names under a wildcard,
  `push` and `check` options, set-up by hand, revoking one key or link.
- Word collisions removed: `open` as both a command and an access, "host",
  two kinds of "account", two kinds of "socket".
- Unlisted plus public access is refused.
- `--max-body` keeps its present default.
