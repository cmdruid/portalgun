# portalgun specification

This document says what portalgun is and does, as it is built at the end
of stage (iii) of phase P (2026-11-20); what is decided and not built is in
§14. It is the authority (`AGENTS.md`): where a
program and this text disagree, one of them is wrong and the
disagreement is raised, not guessed at. Every rule here is stated so
that a test can prove it, and names the constant in the code that holds
its number.

**Decided** marks a rule the owner settled, with the date and, where the
record has them, the owner's own words. The record of how each rule was
reached (drafts 1 to 13, spikes, reviews, phases A to O) is in
`docs/history/SPEC-through-phase-O.md`; the proposals behind phases L, N,
O and P are in `docs/proposals/` (phase P's is `phase-p.md`, "proposal
4"). Section numbers keep the subjects that
test comments cite (`docs/history/section-map.md`).

Words. A **gateway** is a public host and the program on it, `portal-red`
(*red*). A **machine** is a private machine and the program on it,
`portal-blue` (*blue*). The **admin host** runs `portalgun`, the admin. A
**portal** is one public name that leads to one destination on one
machine; a **wildcard portal** is one label of its own whose every name
one level down leads to one destination. A portal is **open** or
**restricted**. A **credential** is a key or a link. Examples use
reserved names only: the zone `example.test`, a gateway `edge`, a machine
`jail`, a service `notes`, a wildcard portal's label `sites`.

## 1. Goals

1. **Subdomain provisioning.** Give a service inside a private network a
   public HTTPS name: a name of its own, `notes.example.test`, set up with
   one visit to the DNS provider; or any number of names under a
   machine's wildcard, `*.apps.example.test`, with no DNS or certificate
   work for each; or, through a wildcard portal `*.sites.example.test`,
   every name under a label to one service that routes by the name.
2. **Access control at the edge of the service.** A restricted portal
   lets in only a program that sends a listed key as a bearer token, or a
   browser that holds a session from a magic link. An open portal lets in
   everyone.

Both are usable by a person and by an agent on the admin host, through
one command line.

## 2. Constraints

- Private machines accept no inbound connections. Blue dials out, over
  TCP to its gateway's address alone, port 443 for the tunnel and port 80
  for the relay to its certificate authority (§5), and nothing depends on
  UDP or a stable source address, so a commercial VPN is enough as a
  machine's only route out.
- The private network's own entry point and coordination host are not
  modified and not used.
- **Neither end of the tunnel is trusted with administration.** The
  gateway is rented and exposed; a machine may confine untrusted agents.
  Everything is decided on the admin host, the operator's own, which
  accepts no connection from anywhere and carries none of the traffic.
- **The gateway is not trusted with content.** It routes encrypted
  connections by the name in the TLS hello and holds no key that can read
  them. §8 says what a hostile gateway can still do.
- Services may use anything HTTP carries over one connection:
  long-polls, streamed answers and WebSockets.
- Publishing one service exposes nothing else on the machine: a portal
  leads to one socket, or, on a machine set up to allow it, one port on
  `127.0.0.1` (§6).
- DNS is edited by hand, and rarely: two records when a zone is set up,
  two for a name of its own, three for a wildcard or a wildcard portal
  (§5). Pairing a machine
  needs none. Nothing at run time needs DNS credentials, and none exist.
- Light: each program is one static binary with one state directory and
  nothing else to install.
- **Critical parts are not written here.** TLS, HTTP, certificate
  issuance, DNS, signatures, stream multiplexing and storage come from the
  Go standard library and established libraries (certmagic, miekg/dns,
  libp2p/go-yamux, modernc.org/sqlite, google/go-tpm, the system's `ssh`).
  portalgun's own code is the decisions and the glue.

## 3. Non-goals

- A VPN, mesh or overlay network.
- A general-purpose web server or tunnel. Red and blue do what this
  document says and nothing else.
- An identity provider. A link identifies whoever holds it, not a person.
- Raw TCP or UDP publishing: HTTP services only.
- Multi-tenant hosting: one operator, a handful of machines.
- Two gateways serving one zone.
- A DNS host: red answers certificate challenges for delegated names and
  nothing else (§5).
- Clients that can use neither a bearer token nor a browser (§8,
  "Accepted exposures").
- Moving between versions. A build reads only what a build of its own
  version wrote; there is no upgrade path (§10, §15).

## 4. Architecture

```
                         admin host
                    ┌──────────────────┐
                    │    portalgun     │  decides everything; signs what
                    └───┬──────────────┘  it decides; listens to nothing
          pushes signed │        ▲
          grants, reads │        ┆ invite out, pairing string back,
          status (SSH)  │        ┆ carried by the operator once
                        ▼        ┆
 browser ══TLS══▶  portal-red ◀══outbound, 443══ portal-blue ──▶ service
 or program       (gateway)                      (machine)        (socket
                  reads the server name,         ends TLS, holds   or port)
                  pipes the encrypted bytes      the certificates,
                                                 judges credentials
```

| Program | Runs on | Job |
|---|---|---|
| `portalgun` | admin host | The registry of gateways, machines, portals and credentials. Signs one grant for each machine and one tunnel statement for each gateway, pushes them, reads back what the gateway and the machines report |
| `portal-red` | public host | Accepts tunnels from the machines its grants name. Reads the server name of each incoming TLS connection and pipes the untouched bytes to the machine whose grant holds that name, or one label under a wildcard portal's, or closes it. Relays grants down and reports up. Answers port 80, with a redirect for browsers and a relay that carries each machine's requests to its certificate authority, and the DNS challenge names of wildcards and wildcard portals |
| `portal-blue` | each private machine | Dials its gateway by address, and reaches nothing else of the network. Ends TLS for its portals, obtains their certificates through the gateway's relay, judges each request against its portal's access, and forwards it to the portal's destination |

One Go module holds the three programs, so that no admin code is
installed on a gateway or a machine, and a fourth, `portal-hello`, a test
service for trials (`cmd/portal-hello`, `internal/hello`).

**Connections, and who starts them.**

- **Admin → gateway**, over SSH with a key that exists only on the admin
  host. It opens a locked account on the public host, `portal-push`,
  whose one command is `portal-red receive`: it takes a pushed file, or
  returns red's status (§10). It is no shell. Red holds no credential for
  the admin host. `gateway add` records the host's SSH key, and every
  later session requires it.
- **Machine → gateway**, outbound TLS 1.3 to the gateway's address on
  port 443 (`run --dial`, an IP address: blue resolves no name), expecting
  the name `tunnel.<zone>`, with the protocol name `portalgun-tunnel/1`
  (`tunnel.Protocol`). One connection carries every browser connection for
  that machine as a stream of its own, and a control stream (§10, "The
  tunnel").
- **Machine → certificate authority**, in `run` only through the
  gateway: an HTTP `CONNECT` to the same address on port 80, signed with
  the machine key, which red relays to an authority host the machine's
  grant lists; TLS is end to end with the authority (§5, §10 "The relay
  request"). `setup` and `wildcard-issuer`, run by hand before any tunnel
  exists and outside the unit, reach the authority directly.
- **Admin → machine: none.** What the admin decides for a machine travels
  as a signed grant, pushed to the gateway and handed down the tunnel.
  Blue trusts the admin's signature, not red.
- **Data path:** client → red → blue → service. Never the admin host.

### Signed grants

**Decided.** For each machine the admin signs one **grant**: the
machine's name and key, the tunnel address, a serial number, the times of
signing and expiry, the end of the credential window, the machine's
wildcard and its issuer if it has one, the hosts of its certificate
authorities, and an entry for each portal with its access, its
destination, its route and the keys and links of its access list, or,
for a wildcard portal, the account its certificate is issued under (§10).
The admin signs with a key that never leaves the admin host (§12).

- Red uses a grant for three things only: whose tunnel to accept, which
  names lead to whom, and which certificate authority hosts it relays to
  for the machine (its `authorities`, §10 "The relay request"). (This
  Decided text said "two things only"; the owner approved the third use
  on 2026-11-18, proposal 4, "Decided text this changes", item 1, and it
  is built.)
- Red hands each machine its grant when the tunnel comes up and whenever
  it changes. Red can delay a grant by withholding it. It cannot alter or
  invent one.
- A grant is valid for 30 days from signing
  (`registry.DefaultGrantLifetime`; the lifetime is fixed: nothing in
  the programs changes it). Its credential window, `credentials_until`, is the earlier
  of its expiry and seven days after signing (`grant.CredentialWindow`).
  Keys, links and sessions work only within it (§6, "The window"); open
  portals work until the grant expires.
- `deploy/portalgun-push.timer` signs and pushes every grant daily, so a
  machine always holds a grant inside its window (§15).
- When the grant blue holds expires, blue stops serving its names and
  closes their connections at once.

**Decided: what blue accepts.** Blue judges every grant, in this order,
and refuses it with the fixed reason given (`internal/blue/checks.go`,
`grant.AcceptGrant`):

1. it opens under the admin's key, as a grant, within `grant.MaxGrant`
   bytes: "does not open under the admin key";
2. it parses: "does not parse";
3. it names blue's own machine key: "not for this portal";
4. it names blue's own tunnel: "names another tunnel";
5. it is valid for at most 35 days from signing to expiry
   (`grant.MaxLifetime`): "valid for longer than 35 days";
6. it was signed at most two minutes ahead of blue's time
   (`grant.FutureSkew`): "signed more than two minutes in the future";
7. blue's time is before its expiry: "expired";
8. its serial number is at most a day ahead of blue's time
   (`grant.SerialAhead`): "serial number more than a day ahead of the
   clock";
9. its serial number is not below the one blue holds: "serial number
   lower than the one held";
10. a serial number equal to the one held comes with the very same
    payload: "same serial number as the one held, but not the same
    object". The same grant again is accepted, and costs nothing: it is
    what a reconnection delivers.

A machine set up without `--allow-ports` (§6, "Destinations") also
refuses, after rule 4 and before rule 5, a grant any entry of which leads
to a port: "leads to a port, and this machine takes sockets only"
(`grant.CheckSocketsOnly`). The whole grant is refused, never one entry,
as every refusal is: a grant is one signed set. Such a machine also never
puts in force a stored grant that leads to a port.

A refused grant is counted (`counts.grants_refused`), recorded as the
report's `last_refusal`, and raises blue's alarm `refused grant` (§9).
The record of refusals reaches disk and the log at most once in five
seconds (`defaultRefusalWriteEvery`), its count exact.

**Decided (2026-11-14): a grant that passes takes effect even when it
cannot be saved.** Blue writes the grant, then its memory, then puts the
grant in force; if a write fails it puts the grant in force anyway, ends
in memory what the grant ends, and raises the lasting alarm `memory
unsaved` until a later pass records it. A restart before then starts from
what the disk holds. A stored grant or statement that verifies and is
newer than the memory records is taken up at start, so that a write cut
short between the two files loses nothing.

### Blue's time

**Decided: blue's clock is not taken on trust.** Blue's time is the later
of its wall clock and its **time floor**: the newest signing time it has
accepted, plus the time it has measured since (`grant.Floor`). Each grant
or statement accepted raises the floor to the earlier of its signing time
and the wall clock, so a signature dated ahead does not move it. Blue
writes the floor with every write of its memory, every minute
(`defaultFloorEvery`) and when it stops; a restart loses at most the time
blue was down. Every expiry blue judges (grants, statements, keys, links,
sessions, the window) uses blue's time, so a clock set back revives
nothing. A wall clock more than 300 seconds behind the floor
(`clockSlack`) raises `clock-behind`. Certificate renewal goes by the
machine's clock (§5).

### Serial numbers

**Decided.** A serial number only goes up: one more than the last, or
the current time in seconds if that is greater (`grant.NextSerial`). One
push has one signing time and one serial number, shared by the statement
and every grant in it. The admin signs only at a time later than the
newest signing time on record, waiting up to two seconds for its clock to
pass it (`maxSigningWait`), and refuses to sign when its clock is behind
that record: "the clock is earlier than the newest signing time on
record". `portalgun push --reset-clock` resets the record and the serial
to the present after the operator types `reset` (§9).

### The tunnel statement

**Decided.** The gateway's tunnel key is made on the public host by
`gateway add`. For it the admin signs a **tunnel statement**: the tunnel
address, the key, a serial number and the times of signing and expiry,
with the grant's lifetime, in the same push and the same file as the
grants.

- Red sends the statement as the first message of every tunnel, and
  proves in the TLS handshake that it holds the key. Blue checks the
  admin's signature, that the address is its own tunnel's, that the key
  is the one red proved in this handshake ("names another key than the
  one red proved"), and rules 5 to 10 above. Until the statement passes,
  blue accepts nothing else from red. A statement refused in the
  handshake closes the tunnel; one refused later is counted and the
  tunnel stays.
- A gateway set up again gets a new key and a statement with a higher
  serial number; once a machine has seen it the old key is refused, and in
  any case it dies with its statement. No machine pairs again.

### Pairing

**Decided.** A machine makes its own keys; nothing secret is ever carried
between machines.

1. `portalgun gateway show <gateway>` prints the gateway's **invite**: the
   tunnel address and the admin's public key. It is the same for every
   machine of that gateway.
2. On the machine, `portal-blue setup <invite> --agree-tos` makes the
   machine key and the certificate key, opens an account with the
   certificate authority (`--agree-tos` is the consent to its subscriber
   agreement), and prints one **pairing string**: the machine key, the
   certificate key's fingerprint, the authority's CAA name, the
   account's address, and the machine's two choices at setup, whether it
   allows ports (`--allow-ports`) and whether its host confines its
   network (false with `--allow-unconfined`).
3. `portalgun machine add <machine> --gateway <gateway>`, with the
   pairing string on standard input, records the machine and its two
   choices, signs its grant, empty until a portal is opened, and pushes.
   Two machines may not share a machine key, a certificate key or an
   account, their own or their wildcard's.
4. `portal-blue run --dial <address>:443` dials the tunnel at the
   gateway's address. Blue knows it reached the right red by the
   statement; red accepts blue because its key is in a grant.

What is carried must arrive intact, not stay secret: a substituted admin
key would let someone else sign grants, and a substituted pairing string
would enrol someone else's machine. The two choices are the machine's
word and protect nothing on the admin's side: the machine enforces them
itself ("Signed grants" above; §6), and the admin only uses them to
refuse a port early and to show them; a machine that hides
`--allow-ports` loses ports, and one that claims it falsely refuses the
grants it is sent. A machine is paired with one gateway.
There is no re-pairing: `machine add` refuses an existing name ("a
machine of that name exists; re-pairing comes in a later version"); a
machine is paired again by `machine rm` and `machine add`, which ends its
portals and credentials.

### Reports

**Decided: blue signs its reports.** A report is a snapshot of the whole
of a machine's state, signed with its machine key (§10, "The report"):
its time, when its state was created, the serial and hash of the grant
and statement it holds, each certificate's state, its last refusal, each
listed link's uses and live sessions, the serial below which it refuses
links, what it serves and how its destinations answer, running counts of
refusals, displacements and alarms, and, for a machine set up with
`--allow-unconfined` whose start-up self-test found the network not
confined, that its unit does not confine the network (§8, "The confined
machine"). A report without that word is from a blue that found its
network confined when it started.

- Blue sends one when a tunnel comes up, every five minutes
  (`defaultReportEvery`), and within ten seconds of a change, never two
  within ten seconds (`defaultReportSoon`).
- Before each push the admin records what it signed, a statement for the
  gateway and a grant for each machine: serial (at least 1), hash,
  signing time (above zero) and expiry (after the signing time). The
  grant must be for a machine of that gateway, and the gateway must be
  recorded; a record that fails any rule is refused and nothing is
  recorded; the same grant recorded again is one row; a record is kept
  for a day after it expires (`registry.ExpiryMargin`). `check` judges
  the grants machines report against these records.
- Red relays reports and cannot write, alter or replay one: a report
  carries blue's time, the admin keeps the newest, and the counts only
  rise. `status` shows it and `check` fails on what is wrong in it (§9); a
  grant the registry never issued is caught by its hash.

### More than one gateway or machine

- Many machines, one for each private machine, each running one blue
  under an account of its own. None can serve another's names.
- Many gateways, each with its own zone; a zone may not equal, lie under
  or lie above another gateway's. A name lies in one zone and so belongs
  to one gateway.
- A machine reachable through two gateways would need two blues, and is
  not supported.

### The admin host

**Decided.** The registry (one SQLite file), the signing key and the SSH
key sit in the admin directory, `/var/lib/portalgun` by default, which
must be private to its account (§7). `portalgun` is run through `sudo`,
or from an ordinary account with its directory under
`~/.local/state/portalgun` (`deploy/README.md`). One run at a time holds
the directory's lock. It is a command line and two timers, a daily push
and an hourly check (§15); it never listens.

## 5. Portals: names, wildcards and certificates

**Decided.** Portals are opened by the admin, and only by the admin.
Nothing on a gateway or a machine can make a name exist, change where it
leads, or change who may pass.

### Names

A portal's name is one of four kinds:

| Kind | Example | Opened with | DNS records, once | Certificate |
|---|---|---|---|---|
| Named under the zone (a *static* entry) | `notes.example.test` | `open jail <dest> --name notes` | two: its address and its CAA record | its own, by TLS-ALPN through the tunnel |
| Chosen under the wildcard (a *fixed* entry) | `notes.apps.example.test` | `open jail <dest> --name notes.apps` | none | the wildcard's |
| Unlisted (a fixed entry) | `<26 random characters>.apps.example.test` | `open jail <dest>` | none | the wildcard's |
| A wildcard portal (a *wildcard* entry) | `*.sites.example.test` | `open jail <dest> --open --wildcard sites` | three, as a wildcard's | its own `*.sites.example.test`, by DNS-01 through red |

- A name of its own is one label directly under the zone. A name under a
  wildcard is one label directly under the wildcard's label; deeper names
  are not served. A wildcard's label and a name of its own can never be
  the same word, whichever came first, so no name has two sets of CAA
  records bearing on it. `tunnel` is reserved (`names.Reserved`).
- An **unlisted** name's label is 26 characters of `a-z` and `2-7`
  (`names.UnlistedNameLen`), 130 random bits, made by the admin and
  never typed. It needs the machine's wildcard. It keeps out whoever scans
  the internet or reads the public logs of certificates, which never see
  it under the wildcard's certificate. It is not a credential: it travels
  in the clear in every handshake and DNS question, and red, the admin
  and the registry hold it. So an unlisted portal is always restricted
  (§6).
- A machine's wildcard is not "every name goes somewhere". Red routes a
  name under it only if a grant holds exactly that name; anything else
  under the wildcard, and every deeper name, is closed with nothing sent,
  as a name nobody holds is.
- **A wildcard portal is** (proposal 4, P-C; the outline decided by the
  owner 2026-11-16: "I would rather give the account a wildcard domain,
  and have the service behind the account handle the random names and
  routing"): one label of its own under the zone, `*.<label>.<zone>`,
  whose every name exactly one label down leads to its one destination,
  the server name and `Host` passed on so that the service routes by them
  (§6). `<label>.<zone>` itself and every name two or more labels under
  it are nobody's, closed with nothing sent. Its label is one valid label
  in lower case, not reserved, and never the machine wildcard's label,
  another wildcard portal's, or a name of its own's, whichever came first
  ("this wildcard is registered", "a static name has this label", "this
  label is a wildcard's"). It is a label of its own, apart from the
  machine wildcard's, so that red still refuses every unlisted name nobody
  holds under that one. It is open only (keys and links on one are not
  built, §14), has no route, and a machine may hold several, beside its
  one wildcard. It is a portal: `close`, `verify`, `set --to`, `release`
  and `list` treat it as one, by its name `*.<label>.<zone>`.
- A machine holds at most 40 portals, of every kind and state, a wildcard
  portal counting as one (`grant.MaxNames`; "this machine already holds
  the most names a machine may (40)"); the machine's wildcard is not
  counted.
- A chosen name is a deliberate decision, because a name can mislead
  (`login.example.test`).

**Decided: what counts as a name** (`internal/names`). ASCII letters,
digits, hyphens and dots, at most 253 bytes (`names.MaxLen`); labels of 1
to 63 bytes (`names.MaxLabel`) that neither begin nor end with a hyphen;
no empty label, so no leading, doubled or trailing dot; no label with
hyphens in its third and fourth places (the `xn--` form, which a browser
shows as other letters). The name in a TLS hello and a request's host
have ASCII capitals lowered, and only those, and are then held to these
rules; a name typed to a command or carried in a grant must already be
in lower case. A wildcard (`*.<label>.<zone>`) is not a name: `*` is not a
character a name may hold, and `names.Parse` refuses it. A host may carry the port `:443` and no other. A refusal
never repeats the name it refuses.

**Decided: the handshake's name decides.** Blue takes a request's portal
from the server name of its TLS handshake alone. A request whose host
(in HTTP/2, its authority) is not that name gets 421, which tells a
browser to retry on a fresh connection; browsers do reuse one connection
for several names under a wildcard certificate. **The one exception, a
wildcard portal's siblings** (proposal 4, P-C10): on a connection whose
server name a wildcard portal served, a request whose host (lower-cased,
without a port or with `:443`) is exactly one label under that same
portal's name is served, for that host (§6, "The order of checks").

### Pending and active

A portal named under the zone, a wildcard and a wildcard portal are
**pending** when opened and in no grant until `portalgun verify` has
found their DNS records right; then they are **active**. A portal under
a wildcard is active when its wildcard is, and pending with it. Nothing
is looked up
before the operator runs `verify`: a resolver asked too early may go on
answering "no such name" for as long as the zone allows.

**The records** (`portalgun` prints them, and `verify` requires exactly
them):

```
notes.example.test.  A/AAAA  <the addresses of tunnel.example.test>
notes.example.test.  CAA 0 issue "<authority>; accounturi=<account>; validationmethods=tls-alpn-01"

*.apps.example.test.               A/AAAA  <the addresses of tunnel.example.test>
_acme-challenge.apps.example.test. NS      tunnel.example.test.
apps.example.test.                 CAA 0 issue "<authority>; accounturi=<account>; validationmethods=dns-01"
```

A wildcard portal's are a wildcard's three, at its own label
(`*.sites.example.test.`, `_acme-challenge.sites.example.test.`,
`sites.example.test.`), and `verify` checks them the same way.

`verify` asks a public resolver over HTTPS (`--resolver`, Quad9's by
default) and believes an answer only if the resolver vouches for it
(DNSSEC), with one exception below. For a name of its own: at least one
address record, the same addresses as `tunnel.<zone>`, and exactly one
CAA record, flag 0, `issue`, the machine's authority, and exactly the two
parameters shown, in either order. For a wildcard: the probe name
`probe.<label>.<zone>`, which is never provisioned, has the tunnel's
addresses; the challenge name's name servers are exactly
`tunnel.<zone>`; and exactly one CAA record at the label, naming the
account the wildcard is issued under. **Decided by the owner
(2026-11-14):** the challenge name's name servers are taken without the
resolver's vouching, because they are delegated to red by an unsigned
delegation; every other answer must be vouched for.

### The wildcard and its issuer

A machine holds at most one wildcard, `machine wildcard <machine>
--label <label>`. Its certificate covers every name one level under the
label, so a new name there needs no DNS record and no certificate
request, uses none of the authority's weekly allowance, and never
appears in the logs of certificates.

**Decided (2026-11-14): the wildcard's issuer.** The wildcard's
certificate may come from another authority than the machine's other
names. `portal-blue wildcard-issuer (--production | --authority <url>)
--agree-tos` opens a second account, with a key of its own, at another
authority than the first (a second account at the same authority is
refused), and prints one line, `portalgun-account.<…>`. `portalgun
machine issuer-account <machine>` records it, the line given on standard
input, before the wildcard is added. The wildcard's CAA record then names that account, the grant
carries it as `wildcard_issuer`, and **such a wildcard holds unlisted
portals only** ("a wildcard with an issuer of its own holds unlisted
portals only"): the admin refuses a chosen name under it, and so does the
grant's own rule.

**Decided by the owner (2026-11-18): a wildcard portal's certificate
comes from the same second account.** The exception of 2026-11-13 (§14)
is extended to the wildcard portal's label by name: "I want to use the
`<label>` subdomain for the wildcard" (the owner named a label, which this
document does not repeat). So a wildcard portal of a machine that has a
second account has its CAA record name that account, and its grant entry
carries the account as its `issuer`; without a second account, the
machine's first. `issuer-account` is refused while the machine holds a
wildcard portal ("the machine holds a wildcard portal, whose CAA record
names its account: remove it first"), as it is while it holds a
wildcard. The rule that a wildcard with an issuer holds unlisted portals
only is unchanged.

### Certificates

**Decided.**

- A machine has one certificate key, made at `setup`, for every
  certificate it obtains; its fingerprint is in the registry, so the
  admin knows the key a genuine certificate for its names carries.
- A certificate is requested when a name of its own, a wildcard or a
  wildcard portal is in a grant in force, never because a visitor
  arrived. A portal under the wildcard is served with the wildcard's
  certificate; every name under a wildcard portal with that portal's,
  `*.<label>.<zone>`, one for each wildcard portal.
- **A name of its own** is validated by TLS-ALPN: the authority's
  validation handshake (a hello that offers only `acme-tls/1`) reaches
  blue through the tunnel. **A wildcard**, and a wildcard portal, is
  validated by DNS-01 through
  red: blue sends the value up the tunnel (`challenge`), red answers the
  authority's question with it and confirms (`challenge-served`), and
  only then does blue ask the authority to look. Blue waits at most ten
  seconds for the confirmation (`defaultChallengeWait`), sending the value
  again on a tunnel that came back within that wait, and withdraws it
  afterwards (`challenge-withdraw`). Red forgets a value when it is
  withdrawn, when that machine's tunnel ends, or after ten minutes
  (`red.ChallengeLife`), and holds at most four for a machine
  (`red.MaxChallengeValues`); a fifth is not taken. A value carries no
  label and needs none: a DNS-01 value validates only its own order, under
  that machine's account, which only that machine's CAA records allow. Red
  answers a machine's values at each of its challenge names, its
  wildcard's and each wildcard portal's, and at no other; a machine whose
  new grant drops one of those labels loses the values it held. Blue
  presents a value only for a wildcard of the grant in force.
- The first authority's certificates use its short-lived profile
  (`shortlived`, about a week): a certificate is what outlives every
  other ending in this design, and revocation does not reliably reach
  browsers. The second authority uses the profile given to
  `wildcard-issuer --profile`, or the authority's default.
- **Renewal** when the authority's renewal information says so, and in
  any case when half the lifetime remains (`defaultRenewWhenLeft`),
  looked at hourly (`defaultCertCheckEvery`), by the machine's clock.
- **Retry** with the library's delays, from one minute to six hours. At
  most three names are in their first attempt at once
  (`defaultCertsAtOnce`). A failing name with no valid certificate is
  restarted when a tunnel comes up or a grant arrives, at most once in 15
  minutes (`defaultCertRestartEvery`); one with less than 48 hours left
  and still failing is restarted every four hours
  (`defaultCertUrgentEvery`).
- A certificate is served only while it is valid by blue's time; of
  several, the one that expires last. There is no fallback certificate:
  a name without one fails its handshake.
- **The wildcard's issuer.** Blue orders the wildcard's certificate under
  the account the grant names (`wildcard_issuer`), and each wildcard
  portal's under the account its own entry names (`issuer`): none named,
  its first; the second account
  it opened; or, naming an account blue does not hold, none at all, with
  the fixed error "the grant names a certificate account blue does not
  hold" and the certificate alarm at once. When the named account changes,
  the certificate in hand is served until the new one is held, and never
  renewed under the old account.
- **Blue binds no network port.** The certificate library's TLS-ALPN
  solver would listen on a port of its own; blue gives it instead, as
  `ListenHost` `fd/<n>`, an `AF_UNIX` stream socket that it binds to a
  fresh path in its state directory, puts into the listening state and
  unlinks at once, so that nobody can connect to it (it is never listened
  on unbound, which would give it an abstract name anyone could reach).
  The challenge arrives through the tunnel and is answered in blue's own
  handshake. Blue holds the socket for the life of its certificates and
  checks before any issuer is made that it listens (the library
  dereferences a missing listener); if not, `run` does not start: "the
  challenge listener is not a listening socket; nothing was started".
  Blue never binds an `AF_INET` or `AF_INET6` socket. (This Decided text
  said that blue held one loopback port, bound and never listening; the
  owner approved the change on 2026-11-18, proposal 4, "Decided text this
  changes", item 3, and it is built.)
- **The authority through the gateway.** In `run`, every request of the
  certificate library to the authority, renewal information included,
  goes through the gateway's relay on port 80 of the address `--dial`
  names (§10, "The relay request"): the library's proxy is a function of
  blue's that signs, for each request, the authority's host, the minute
  and a nonce of its own with the machine key, and refuses (so the request fails) a
  request that is not `https` to port 443 of a host the grant in force
  lists in `authorities`. No request goes any other way, and no
  environment variable is read (the library's default,
  `HTTPS_PROXY`, is replaced). TLS is end to end with the authority,
  verified by its roots (or `--authority-roots`), so the gateway carries
  ciphertext. A credential is never reused: the library asks for one only
  when it opens a connection, and its kept connection to the authority
  (HTTP/2) carries a burst of orders. (This Decided text said that a
  credential was reused for the same host for at most three minutes,
  `relayReuse`; changed with the stage (iii) review's finding 5, so that
  the gateway takes each credential once. Owner approval to be recorded.)
  A machine whose grant lists no authority (an authority
  outside the build's table of known ones, such as a test authority
  without the test hook) obtains no certificate in `run`. The account is
  opened at `setup`, from the machine's own address, directly.

**Decided: CAA records make issuance the machine's alone.** From the day
a zone is set up, the zone's CAA record `0 issue ";"` forbids every
authority. Each name of its own, each wildcard and each wildcard portal
has a CAA record of its
own naming its machine's account and the one validation method its
certificate uses. An authority uses the CAA records nearest a name, so
only the machine that holds a name can obtain its certificate: not red,
which answers the challenge but has no listed account, and not another
machine. The records sit at the registrar, which red cannot change. Two
machines may not share an account for this reason. Nothing under a
challenge name can be given a certificate: it holds an underscore.

**Decided: the zone must be DNSSEC-signed.** `gateway add` refuses a zone
with no DS record, and records the zone's name servers and DS records;
`check` fails when they change.

### A name taken back

**Held back.** When an active name of its own, an active wildcard or an
active wildcard portal is closed, or its machine removed, the name is
held back: no other machine may be given it, nor, for a wildcard or a
wildcard portal, anything under its label or its label as a name of its
own ("this name was held by another machine and is held back"). Only a
machine with
the same machine key may take it again, until it is released. A name that was only pending leaves nothing
behind, and a portal under a wildcard is not held back.

**Released** (decided by the owner 2026-11-18; `portalgun release`, §9).
A held-back name may still have a valid certificate in the old machine's
hands; given to a new machine, the name could then be served by the old
one, since the gateway decides where each connection goes. So a released
name is free once the admin has seen, by its own lookup, that the CAA
records that govern the name forbid every authority, and the longest
certificate the old holder's authorities could have issued until then has
run out by the admin's clock:

- *The CAA check, never skipped* (`caaForbidsAll`, pure). Through the
  resolver of `verify` and with the same vouching, the admin climbs as an
  authority does (RFC 8659 §3): from the name, or for a wildcard or a
  wildcard portal from `<label>.<zone>`, label by label up to and
  including the zone's apex, and stops at the first name whose CAA
  record set is not empty; that is the relevant set. It must hold at
  least one `issue` record, and every
  `issue` and `issuewild` record in it, in any letter case, must have an
  empty issuer (`;`). Any other shape refuses: an `iodef` or an
  `issuewild` record alone stops an authority's climb without forbidding
  it. When every set up to and including the apex is empty, nothing in the
  zone forbids issuance, and release is refused; so is a name in no
  gateway's zone. A record naming any account is refused, the new
  holder's included: `accounturi` binds only an authority that enforces
  RFC 8657, and a machine may name any authority. An unreadable record
  counts as naming an authority. A record of another tag is not read,
  even marked critical: an authority must refuse on a critical tag it does
  not know, but which tags it knows is its own, so the check does not
  count on it. A failed or unvouched lookup at any step, or an alias,
  refuses.
- *The wait, by authority* (`registry.FreeFrom`, pure). An authority may
  rely on a CAA lookup up to eight hours old (`CAAReuse`). Every holding
  in the name's history counts, each from its start to eight hours after
  the release, not to its own close: its CAA record may have stayed
  published, and only the admin's lookup now shows that none lets an
  authority issue. Each holding is classed by the issuer its record
  named, `<authority>; accounturi=<account>`, both of which the history
  stores with the holding when it opens (`registry.Holding`, schema 14),
  so that a machine removed or added again since leaves them known. A
  wildcard or a wildcard portal also has both pairs of its machine, found
  by its machine key, while that machine exists and was added no later
  than the holding began, and an unknown issuer otherwise, because its
  other account is then no longer known. The issuer is Let's Encrypt
  staging only when the authority
  is exactly `letsencrypt.org` and the account's host is
  `acme-staging-v02.api.letsencrypt.org`, and costs no wait: no other
  authority may issue under that record, and Let's Encrypt production
  enforces `accounturi`, which no production account matches, so only the
  staging directory, which no browser trusts, can issue. It is Let's
  Encrypt production only when the authority is `letsencrypt.org` and the
  host `acme-v02.api.letsencrypt.org` (one row each of a table in the
  build): 90 days and eight hours after the release. Any other issuer,
  another authority with a Let's Encrypt account, a mismatch or an unknown
  authority among them, has the Baseline Requirements' cap on the date of
  issue (398 days before 2026-03-15, 200 days from then, 100 days from
  2027-03-15, 47 days from 2029-03-15) over every moment of the holding's
  span, and 48 hours more, a margin for a `notBefore` set after the
  signing. The name is free from the longest of these waits. Nothing a
  machine reports enters the wait. A release at a time before the start
  or the end of the name's newest holding, as a clock set back would
  give, is refused.
- *The record.* `held_back.released` becomes 1 and `released_at` the time
  from which the name is free; a name is held back from machine key `k` at
  time `t` when a row exists, its key is not `k`, and it is not released
  or `t` is before `released_at`. Closing the name's next holding holds it
  back again.
- *At once, by choice.* With `--accept-old-certificates` the name is free
  at once (§8, accepted exposures).

### Open and restricted

**Decided by the owner (2026-11-18):** "A portal can be configured as
'open' (no auth), or 'restricted' (requires some form of auth). There are
two types of authentication: 'keys' and 'links'… Keys should appear in
the request header, as a bearer token. An application listening to a
blue portal can administer API keys, and the `portalgun` admin can add
those keys to the access list for the portal… If the application is ever
compromised, and issues API keys to an attacker, that attacker still
cannot add the keys to `portalgun` unless they are the portalgun admin."

- `open` makes a restricted portal unless `--open` is given. A restricted
  portal has an **access list** of keys and links; keys and links are
  allowed only on a restricted portal, and one with an empty list serves
  no one.
- **An unlisted portal is never open**: `--open` needs `--name` ("--open
  needs --name: an unlisted name is not a credential"). **A wildcard
  portal is always open** ("a wildcard portal is open: give --open with
  --wildcard <label>").
- **Shared destinations.** On one machine, an open portal and a
  restricted one, wildcard portals included, never lead to one
  destination, whichever came first,
  compared as a port number or a path string ("an open portal and a
  restricted one cannot lead to one destination"): an operator's mistake
  must not open a way round a key. Two of one state may share.
- A portal's access is changed by closing it and opening it again, which
  ends every key and link it had. Its destination and route are changed
  in place by `set` (§9), which keeps its name, keys, links and
  certificate; a wildcard portal's destination only.
- What an open portal faces: everyone. Every request reaches the service
  from blue, so a service that gives local callers extra trust gives it
  to the whole internet. `open` says so.

## 6. Access: keys, links, sessions and destinations

Blue judges every request on the machine, before the service sees
anything. This section says how; §11, "The data path", says what blue
adds to and removes from every request and answer.

### The order of checks

On every portal, first (§11): a host that is not the handshake's name,
421; `CONNECT`, 405; an upgrade that is not a WebSocket's, 400.

**The host on a wildcard portal's connection** (proposal 4, P-C10;
`sameWildcardPortal`, `internal/blue/proxy.go`). Every name under a
wildcard portal's label resolves to red, and one certificate covers them
all, so browsers coalesce HTTP/2 connections across its sites; a 421
would cost each site a wasted request. So on a connection whose server
name a wildcard portal served, a request whose host, lower-cased and
without a port or with `:443`, is exactly one label under that same
portal's name is accepted and forwarded with that host. This is safe
because such a request reaches the very grant entry, the same socket and
the same access (open) that a new connection for that host would reach,
by the one lookup red and blue share (`grant.Lookup`), and red already
counts the whole label as one name (§11). Every other case is unchanged
and is 421: a host under another wildcard portal, the label itself, a
deeper name, a port other than 443, any exact name; and on a connection
made for a static, fixed or unlisted portal, any host but its own.

**An open portal.** Blue forwards every request, `/.portalgun/`
included, judging no credential; `Authorization` and every cookie pass
as they came. A route, if the portal has one, applies (below). A
wildcard portal is an open portal with no route: blue sets no cookie of
its own on any name under it, and `/.portalgun/` there is the service's.

**A restricted portal** (`internal/blue/proxy.go`). In this order, the
first that applies decides:

1. **A path under `/.portalgun/`** (or one that would be, once a service
   tidied it: `/a/../.portalgun/x`) is blue's own and never reaches the
   service, whatever `Authorization` holds. The rule on requests other
   pages cause (below) is applied first; then `/.portalgun/link` and
   `/.portalgun/logout` are the exchange; any other such path is 404.
2. **A valid bearer token** (below): the request is forwarded, through
   the route if there is one. The rule on requests other pages cause does
   not apply to it.
3. **A live session cookie** of one of the portal's links: the rule on
   requests other pages cause, then the route, then forwarded.
4. **Anything else**, whatever its fetch marks, a CORS preflight and
   `OPTIONS *` included: `401`, `X-Portalgun-Answer: session-required`,
   `WWW-Authenticate: Bearer` (never another scheme), the page "A link is
   needed. This page opens only by a link. Ask whoever runs it for one.",
   and `Connection: close`.

A token that is malformed, unlisted or ended is no credential: the
request goes on to step 3 or 4 as if it had none. With both a valid
token and a session, the token wins: blue sets only `X-Portalgun-Key`,
removes its cookie from what is forwarded, and leaves the session
untouched. A restricted portal therefore cannot be called by scripts of
another origin; a service meant to be is open, with credentials of its
own.

**The route** is an optional narrowing on any portal, open or
restricted (**Decided 2026-11-18**: "If additional route restrictions are
already implemented, we can keep them as a feature (they remain
optional)."). `open --route <METHODS>:<path> [--max-body <bytes>]` binds
every request forwarded on the portal, whatever its credential, and is
judged after the credential and after `/.portalgun/`, so that a visitor
without one cannot probe it. A request is on the route when its
request-target as sent (at most 8,192 bytes, `maxRouteTarget`; origin
form only) has, before any `?`, exactly the route's path byte for byte;
its method is one of the route's; and it asks for no upgrade. Otherwise
404. A body of undeclared length is 411, and one longer than the route's
largest 413, both before a byte of it is read. On the route, blue
forwards the path as compared, the query as sent, and removes the
headers by which a service may be told another method or path (§11).
The route's methods are from `DELETE GET HEAD OPTIONS PATCH POST PUT`;
its path is plain (`grant.PlainPath`: at most 256 bytes,
`grant.MaxRoutePath`, of `0x21` to `0x7E` without `%`, `\`, `?` or `#`,
no empty, `.` or `..` segment but one trailing `/`); its largest body is
0 to 16 MiB (`grant.MaxRouteBody`), 1 MiB unless given
(`defaultMaxBody`).

### Keys

**Decided by the owner (2026-11-18):** "I don't want `portalgun` to have
an opinion here. Different applications implement API keys differently.
Keep `portalgun` agnostic."

- **A key** is any 32 to 512 bytes (`key.MinKeyLen`, `key.MaxKeyLen`),
  each from `0x21` to `0x7E`: what can travel as a bearer token.
  portalgun does not interpret it.
- **It travels** in `Authorization: Bearer <key>`, never in a path.
- **Parsing** (`key.Bearer`). Exactly one `Authorization` header line,
  whose value is the scheme `Bearer` in any ASCII letter case, one or more
  spaces (a tab is refused), the token, and nothing after. Anything else
  is no key. The header is never logged.
- **Valid** means: its tagged hash is listed under the portal asked for,
  it has not expired, and blue's time is before the grant's
  `credentials_until`. Another portal's key is no key.
- **What the grant lists**, under the portal's entry: an identifier (16
  random bytes as 32 lower-case hex digits), the tagged hash
  SHA-256(`portalgun/key`, a zero byte, the key's bytes), an expiry (none,
  or seconds since 1970), and `minted` for a key portalgun generated.
  Identifiers and hashes are unique across the grant; the same key is
  never listed twice on one machine. `key add` also refuses a key that a
  portal of another machine lists ("refused: this key is listed on a
  portal of another machine, which sees it in clear; give each machine
  keys of its own"), since a machine sees its portals' keys in clear and
  could use them on the other; the owner kept this refusal on 2026-11-18:
  "Keep." The admin keeps the hash and never the key; blue stores nothing
  of keys.
- **Generated or added.** `portalgun key generate` makes 256 random bits,
  43 characters of base64url, prints them once and keeps them nowhere;
  it lives 90 days unless `--ttl` says otherwise (**Decided
  2026-11-18**: "90 days is fine."). `portalgun key add` lists a key an
  application made, read from a file, standard input or a prompt, never
  the command line (§9); it has no expiry unless `--ttl` is given, its
  life being the application's to manage. `--ttl` is at most ten years
  (`grant.MaxKeyTTL`), or `never`. An expiry is the admin's clock when the
  command runs plus the life given; signings never move it.
- **What the service receives.** For an added key, `Authorization`
  passes untouched, so that the application checks the same token
  itself. For a generated key blue removes it. For both, blue sets
  `X-Portalgun-Key: <identifier>` and no `X-Portalgun-Payload`.
- **WebSockets** are allowed with a bearer token on a portal without a
  route. Requests carried by tokens, WebSockets included, are limited to
  250 in flight for each name (`defaultMaxKeyRequests`); beyond, 503.
- **A key ends** when it leaves the grant (`key revoke`, `revoke --keys`
  or `--all`, `close`), at its expiry, when the grant's window lapses, or
  with its portal. Its requests in flight and WebSockets are cut, with no
  answer, the moment it ends. An application can end a key it made at
  once, by refusing it itself: "I consider this a plus." (2026-11-18). A
  request carried by a link's session passes `Authorization` as it came,
  so ending an added key at portalgun does not stop it riding a session:
  for such a key the application's refusal is the sure end.

### Links

A link lets whoever holds it into one restricted portal for a while, from
a browser. It is a bearer credential: it suits dashboards and read-mostly
pages, and identifies whoever holds the address, not a person.

- `portalgun link generate <portal>` makes a token of 32 random bytes, 43
  characters of base64url, and prints the link
  `https://<name>/.portalgun/link?t=<token>` once.
- **What the grant lists** for each link: its identifier, its tagged hash
  (tag `portalgun/link`, so a link's hash is never a key's), `since` (the
  serial of the grant that first listed it), its expiry, its uses (1 to
  10, `grant.MaxLinkUses`), the life of each session and its idle time (1
  second to seven days, `grant.MaxLinkSession`; idle at most the
  session), and an optional payload of at most 128 bytes of printable
  ASCII not beginning or ending with a space (`grant.MaxPayload`). A
  link's fields never change: a change is a new link.
- Defaults (`internal/link`): life 24 hours, at most seven days; one use;
  sessions of 12 hours; idle two hours, or the session's life if
  shorter. A link's expiry is at most seven days after the signing of the
  grant that lists it (`grant.CredentialWindow`).
- The admin keeps a link listed until its expiry plus a session's life,
  when none of its sessions can be alive; `link revoke` removes it sooner.
  Each signing sets the `since` of a link no grant listed to its serial,
  and lowers one recorded above it (after `push --reset-clock`). A link
  whose expiry lies more than seven days after a signing (as after the
  admin's clock was set back) is left out of that grant and named on
  standard error, not refused; its sessions end with that grant, and it is
  listed again by itself once a signing falls within seven days of its
  expiry.
- A program without a browser cannot use a link: the exchange needs a
  page and a cookie. It sends a bearer token instead.

### The exchange

**Decided (2026-11-12).** On a restricted portal every path under
`/.portalgun/` belongs to blue.

1. **The link's query** must be exactly `t=` and 43 characters of the
   base64url alphabet; blue compares it as text, with no query parser.
   Anything else is no token.
2. **Opening it** (`GET` or `HEAD`) shows a confirmation page: a plain
   form with one button, "Continue", which a browser driven by an agent
   can press. The page uses nothing and changes nothing, so a preview
   that only loads it cannot spend a single-use link. If the browser
   already has a session on the portal the page says "This browser already
   has access by another link. Continuing replaces it."
3. **Confirming** is `POST /.portalgun/link` whose whole body, at most 64
   bytes (`maxConfirmBody`), is `t=` and the token. **Decided
   (2026-11-12): a confirmation counts only if it comes at least one
   second after blue last served that link's page** (`defaultConfirmAfter`);
   one sooner, or for a link whose page blue has not served since it
   started, gets the page again and changes nothing. This stops a page
   elsewhere from turning a double-click into a press of "Continue".
   Blue then counts a use and makes a session, saved together, and answers
   `303` to `/` with the session cookie. The address the visitor lands on
   holds no token.
4. **Signing out** is `POST /.portalgun/logout`. Blue ends the session,
   expires the cookie and answers "Signed out. This browser no longer has
   access. A new link is needed to come back.", session or not.
5. Other methods on `/.portalgun/link` are 405 (`Allow: GET, HEAD,
   POST`), on `/.portalgun/logout` 405 (`Allow: POST`).

**A link that cannot be used** gets one page, `403`, "This link cannot be
used. It may have expired or been used already. Ask whoever sent it for a
new one.", whatever the reason. Blue's log says which, in one word,
checked in this order: `not-a-token`, `unknown` (not listed under this
name), `lost` (`since` below blue's `links_from`, below), `expired`,
`spent`, `ended` (at or after `credentials_until`), `unsaved` (the grant
in force could not be recorded, so no link is confirmed: a restart must
not bring back a link that grant spent), and `full` (the record of spent
uses is full). A link that is good but cannot be used just now (the
portal has 1,024 sessions, the use could not be saved, no random bytes)
gets `503`, "Try again later". Nothing is ended to make room.

**The session cookie** is `__Host-portalgun.session`: `Path=/`,
`Max-Age` the session's life, `Secure`, `HttpOnly`, `SameSite=Lax`, no
`Domain`. A browser lets only the name itself set a cookie of that
prefix, so no sibling can plant one. Blue reads only its own cookie's
exact name, after splitting the request's cookie lines at semicolons; two
cookies of that name are no session. A session is bound to the browser by
the cookie alone, never to an address. A session belongs to the portal
whose link made it: anywhere else it is no session.

### Sessions

- A session lives for its link's session life, from the confirmation,
  and ends sooner when unused for its idle time. An open WebSocket, or an
  answer still in flight, counts as use; the idle time runs from when
  nothing of the session is in flight.
- A portal has at most 1,024 live sessions (`grant.MaxSessionsPerName`).
  At most eight sessions are carried on one connection
  (`maxConnSessions`): a request that brings a ninth is aborted with no
  answer and the connection is closed.
- **Ending a session ends what it had open, wherever it is.** At
  sign-out, replacement, revocation, expiry and idleness, blue closes
  every connection that carried a request of the session and cancels
  every answer of it still in flight, WebSockets and streamed answers
  included. Sign-out, replacement and a grant that ends a session act at
  once; expiry and idleness are found by a pass every fifteen seconds
  (`defaultLinksEvery`), and a request in between is already refused.
- A grant accepted ends every session whose link it no longer lists under
  that name, or whose portal is gone, is no longer restricted, or leads to
  another destination. A change of the route alone ends none. Sessions
  are judged against the stored grant when blue starts, too.
- **A confirmation racing a grant.** A grant is put in force, and the
  sessions it does not keep ended, in one step under the lock that
  confirmations take; a confirmation that finds another grant in force
  once it holds the lock is judged again by it.

### What protects a link and its session

**The exchange**, until the session exists. The token is the only
secret: blue's own answers on a restricted portal carry
`Referrer-Policy: no-referrer` and `Cache-Control: no-store`, its pages
load nothing from elsewhere, and logs record a link's identifier, never
the token. Under that policy browsers send the confirmation with
`Origin: null`, so blue knows it for the page's own only by
`Sec-Fetch-Site`; a browser too old to send it cannot use a link.

**The session**, from then on. Every name in the zone is the same site
to a browser, so it sends the session cookie with requests a page on any
of them makes, `SameSite` notwithstanding. **Decided (2026-11-12): the
rule on requests other pages cause** (`link.Judge`), applied to a
session's requests and to `/.portalgun/`, refuses, in this order:

1. an upgrade whose `Origin` is not the portal's own: one browser puts no
   `Sec-Fetch-Site` on a WebSocket request;
2. a request with `Sec-Fetch-Site` present and neither `same-origin` nor
   `none`, unless it is a navigation by `GET` (`Sec-Fetch-Mode:
   navigate`, `Sec-Fetch-Dest` `document` or `empty`), which is how a
   link on another page or in a mail is followed; `empty` is what one
   browser sends when the portal's service worker forwards the click;
3. with `Sec-Fetch-Site` absent, a method other than `GET`, `HEAD` or
   `OPTIONS` whose `Origin` is not the portal's own.

`Origin` is the portal's own only as exactly one line equal, byte for
byte, to `https://` and the name; `null` never is. A fetch mark counts
only as exactly one line of exactly that value; methods are compared as
received. A refused request gets `403`, "Refused. This request came from
another site, and this page does not take those.", with
`X-Portalgun-Answer: refused` except under `/.portalgun/`, and never
reaches the service, so its answer sets no cookie. To every answer a
session's request receives, blue adds one header line,
`Content-Security-Policy: frame-ancestors 'self'`, beside the service's
own: a browser applies every policy, so the line can only narrow. A
bearer token needs none of this: a browser never attaches one by itself.

**Decided (2026-11-12): service workers are allowed.** A worker must let
every request but `GET` go to the network untouched.

### The window

**The window.** Keys, links and sessions work only while blue's time is
before the `credentials_until` of the grant in force, at most seven days
after its signing; open portals until the grant expires. At the window's
end blue cuts what keys and sessions have open, and answers a session as
if it had none; the session is not ended, and a later grant serves it
again. The daily push keeps the window ahead (§15). `check` finds a
machine with no grant signed for more than 26 hours ("is
portalgun-push.timer running?"), and blue raises `grant-overdue` when the
grant it last accepted was signed more than two days ago
(`overdueAfter`).

**The record of spent uses** is blue's, in its links file: for each link
used, by its hash, the uses counted (which only go up) and the latest
expiry seen; a record is kept until then, whether or not the grant still
lists the link. At most 4,096 records (`link.MaxSpent`); a confirmation
that needs one more is refused (`full`) and raises `links full`.

**`links_from`** is the serial below which blue refuses every link
(`lost`). It only goes up; the links file and the memory file both carry
it, so that losing one alone keeps it. The memory also records how many
uses the links file had counted, before each cookie is sent. At start
(`startLinks`):

| Lost or put back | What blue does |
|---|---|
| Links file missing, unreadable, or of another version | `links_from` raised past the stored grant, or past the first grant accepted if there is none: every link listed before is `lost`. Unreadable raises `links unread` |
| Links file older than the memory (fewer uses than recorded) | the same, with `links unread` |
| Memory file lost, stored grant present | `links_from` raised past that grant; the links file's records stand |
| Memory and stored grant lost | the records and `links_from` of the links file stand; the floor of serials is lost (§8, "Accepted exposures") |
| Stored grant alone lost | the records stand; the gateway sends the grant again |
| Memory and links file put back from the same earlier moment | **not detected**: uses counted since come back, for links still listed and not expired |

The raised `links_from` is written before blue serves; if it cannot be
written, blue does not start. A machine set up again starts with an
empty links file; it is registered again after `machine rm`, which
deletes its portals and their credentials, so pairing again ends all its
links.

### Destinations

A destination is a socket's absolute path or a port on `127.0.0.1`,
never both. Blue makes a new connection to the destination for each
request, and asks the service to close it after the answer (§11).

**Sockets only, unless set up otherwise.** **Decided by the owner
(2026-11-18):** "we should be able to run `portal-blue` in a restricted
mode where it is socket-only, and is heavily restricted from system
resources", and "The restricted mode should be default, with port
binding requiring an explicit flag." A machine set up without
`portal-blue setup --allow-ports` takes sockets only: it refuses, whole,
any grant with an entry that leads to a port (§4), and its forwarder has
no dialer for ports, so a connection to a port is the word `failed` with
no system call; it never connects to `127.0.0.1` for a service, and its
unit, without `allow-ports.conf`, keeps it from that address too (§15). The
choice is in its `config.json` and its pairing string (§10); no flag of
`run` changes it, and changing it is setting the machine up again. The
admin refuses first: `open` and `set --to` with a port, on such a machine,
are refused, "refused: this machine takes sockets only; it was set up
without --allow-ports" (`registry.CheckPortsAllowed`).

**Sockets.** **Decided by the owner (2026-11-16):** a socket is named by
its full path, wherever the service put it: "I would rather the services
we were exposing, be agnostic to `portalgun`".

- **The path** is plain and absolute (`grant.ValidSocketPath`): it begins
  with `/`, has at most 256 bytes, and each component is 1 to 255 bytes
  of `A-Z a-z 0-9 . _ - @ +` and neither `.` nor `..`; so no empty
  component, no `/` at the end, not `/` alone. The admin, the grant and
  the report refuse anything else ("a socket is named by its plain
  absolute path, at most 256 bytes").
- **The walk** (`internal/sockpath`). Blue opens `/`, then each component
  relative to the one before with `O_PATH|O_NOFOLLOW`, looks at each
  descriptor with `fstat`, never resolves the path a second time, and
  connects to the socket it opened through `/proc/self/fd/<n>`, never by
  the path: if the path changes between the walk and the connection, the
  connection reaches the socket that was judged, or fails. The rule, in
  this order, with its fixed word:
  1. the path at or under blue's state directory or `/run/portal-blue`:
     `blue's own directory`;
  2. each component: does not exist, `missing`, or `directory replaced`
     when the directory it was looked for in has a link count of 0 (it
     was removed, and is reached only because a bind mount holds it); may
     not be searched, `not
     reachable`; a symbolic link, `symbolic link`; a component before
     the last that is not a directory, `not a directory`; a directory
     that is blue's own by device and inode, `blue's own directory`; any
     other error, `failed`;
  3. the last component: not a socket, `not a socket`; owned by root,
     `owned by root` (**Decided 2026-11-16**, with no override: "Yes, drop
     it"); owned by blue's own uid, `owned by portal-blue`;
  4. every directory from `/` down: owned by neither root nor the socket's
     owner, `directory owner`; writable by group or others, `directory
     writable` (an ACL's mask shows in the group bits and is refused
     alike);
  5. otherwise `ok`.

  A directory writable by group or others is refused with no exception,
  a sticky directory such as `/tmp` included (`Perm&0o022`). The notify
  program's rule (§9) differs: it allows a directory that is root's with
  the sticky bit.

  Blue's uid is its effective uid and nothing else sets it.
- **When.** Before every connection; and, without connecting, at start,
  at each grant accepted and every minute (`defaultSocketsEvery`). The
  connection adds `nothing listening`, `not reachable` (blue may not write
  the socket) and `timed out` (two seconds, `defaultConnectWait`). A
  refused connection is a 502 to the visitor and a log line `socket
  refused` with the portal and the word, at most once a second for a
  portal; no alarm, and no log line holds the path. Without a usable
  `/proc/self/fd` every connection is `failed`, and blue says once at
  start "/proc/self/fd cannot be used; no socket destination can be
  served". `status` shows the word of the last walk and of the last
  connection (§9).
- **Where a socket may live.** Blue's unit has `ProtectHome=yes`,
  `PrivateTmp=yes` and `ProtectSystem=strict`, so a socket under `/home`,
  `/root`, `/run/user` or `/tmp` is `missing` to blue. Supported places
  are a directory of the service's own such as `/run/<svc>`, every
  directory above it root's or the socket owner's. The unit must not hide
  `/proc/self/fd`.
- **A socket's directory stays the same directory for blue's whole run.**
  A unit that binds a socket directory into blue's view pins that
  directory as it was when blue started; a service whose
  `RuntimeDirectory=` deletes and makes the directory again at each
  restart leaves blue a removed, empty directory, which the walk reports
  as `directory replaced` until blue itself restarts (measured: systemd
  252, the spike S-B). Making only the socket again inside the same
  directory is fine. So the directory is made once: by a `.socket` unit,
  by tmpfiles.d, or by `RuntimeDirectory=` with
  `RuntimeDirectoryPreserve=yes`; `deploy/README.md` has the recipes.
- **Giving blue the socket.** The grant to `portal-blue` covers the
  socket and the search bit of its directory, and nothing else; a group
  holding `portal-blue` is never the service's own group or umask, or the
  service's data would be open to the internet-facing account.
  `deploy/README.md` has the two recipes (socket activation with
  `SocketUser=` and a group whose only member is `portal-blue`; or ACLs set
  after each start) and one for a service that speaks only TCP: its port
  in a private network namespace, `systemd-socket-proxyd` in front on a
  socket.
- A socket's path is not secret: the gateway sees it in the grant, and
  every local account can read `/proc/net/unix`. It must never hold an
  unlisted portal's label.

**Ports.** **Decided by the owner (2026-11-16):** "We shouldn't try to
lock-down shared usage of ports at the expense of a complex codebase. If
users want a more secure option than ports, they can use sockets." Only
a machine set up with `--allow-ports` serves a port. Blue
connects to `127.0.0.1:<port>` and to nothing else, never by the name
`localhost`, and asks nothing about who listens; its unit then needs
`allow-ports.conf`, which lets blue reach every port on `127.0.0.1` (§15).
So on a port, any local
account can reach the service directly without a key or a link, send the
`X-Portalgun-*` headers itself, and take the port while the service is
down, and then receive visitors' requests, their tokens and session
identifiers included. A key or a link on a port stops the internet, and
only that; `open`, `status` and the manual say so.

### What a service behind a portal receives

A service may rely on this (§11 has the full request shape):

- On a restricted portal, only requests with a valid credential reach it,
  and of a session's, only those the rule on requests other pages cause
  lets through.
- **`X-Portalgun-Key: <identifier>`** on a request carried by a key.
- **`X-Portalgun-Link: <identifier>`**, **`X-Portalgun-Session:
  <identifier>`** and **`X-Portalgun-Payload: <payload>`** (always sent,
  empty without a payload) on a request carried by a session. Never both
  kinds. Identifiers are 128 random bits, never used twice, unrelated to
  the token and the cookie: a service may log them and keep state under
  them.
- **Blue sets these and nobody else can:** blue removes every request
  header that claims to be its own (§11), on every portal.
- Blue's session cookie is removed; every other cookie passes.
- `X-Forwarded-For` with the client's address as red gave it, and
  `X-Forwarded-Proto: https`.
- **Behind a wildcard portal** (proposal 4, P-C11): the `Host` asked, as
  the client sent it (the name of the handshake, or a sibling's under the
  rule above), `X-Forwarded-For` and `X-Forwarded-Proto: https`, and
  nothing else of portalgun's: no `X-Forwarded-Host`, no
  `X-Portalgun-*`, and every such header a client sent removed;
  `Authorization`, every cookie and `/.portalgun/` reach it untouched.
  The service routes by `Host`, refuses a host it has no site for, and
  takes the name as chosen by whoever asked, within the label: anyone can
  invent a name there, and the gateway can send any.

What a service must not take from this:

- **A link or a key identifies whoever holds it, not a person.**
- **On a port, the headers prove nothing**: any local account can send
  them (above). They are trustworthy only on a socket.
- **`X-Forwarded-For` is the address red gave it, and a hostile gateway
  can give any address.** A service must not trust it for anything such a
  gateway could exploit: a limit, a ban or a login by address.
- **A GET may have been caused by another site.** A followed link arrives
  with the session. A service changes nothing in answer to a GET.
- **Cookies from siblings.** Every portal in the zone is the same site to
  a browser, and every name under one wildcard shares a parent: a page on
  any of them can set a cookie for the zone or the wildcard that the
  browser then sends here. Blue's own cookie cannot be planted (its
  `__Host-` prefix); a service's can. **Decided (2026-11-12): portalgun
  does not alter a service's traffic unless it has a strong security
  reason**, so blue leaves such cookies alone. A site that must keep a
  secret in a cookie names it `__Host-…`, refuses state-changing requests
  from another origin and WebSockets whose `Origin` is not its own, sends
  `Cross-Origin-Resource-Policy: same-origin` and `Content-Security-Policy:
  frame-ancestors 'self'`. A site that must not trust the others at all
  needs a registered domain of its own (§8). Every site under a wildcard
  portal is the same site as every portal of the zone, and can do all of
  this to them and to each other (§8, "Accepted exposures").

## 7. What each machine holds

| | Admin host | Gateway | Machine |
|---|---|---|---|
| Registry of gateways, machines, portals, credentials | authoritative | the signed grants of its machines | its own signed grant |
| Key that signs grants and statements | yes (file or TPM) | public half only | public half only |
| Machine keys | public keys, certificate keys' fingerprints, account addresses | public keys | its own private keys |
| TLS keys and certificates of portals | none | none | its own portals' |
| Tunnel key | signs red's | its own, with the admin's statement | none |
| Keys and links | identifiers, hashes, expiries, link options; never a key or token | the same, as the grant lists them | the same, as the grant lists them |
| Spent uses of links, sessions | none | counts, in the reports it relays | yes |
| Published traffic in the clear | never | never | yes |
| Record of actions | authoritative | none | none |
| Credential that opens another machine | the SSH key for the locked account | none | none |

**Decided: one state directory for each program**, private to its
account: the directory and every file in it are readable and writable by
their owner only, and a program refuses a directory that others can read
or write, or that is a symbolic link (`internal/state`). A subdirectory
it makes (such as `keys/`) is private in the same way, and a file written
through it lands inside it. Every file is
replaced by writing a new one beside it, flushing it, and renaming it
into place, so that a crash or a full disk cannot damage it.

- **Admin** (`/var/lib/portalgun`): `registry.db`; `lock`; `known_hosts`,
  the recorded SSH keys of gateways; `keys/` with the signing key
  (`grant.pem`, or `grant.tpm` for a key only the TPM can use) and the SSH
  key. This directory is the unit of backup (§15).
- **Gateway** (`/var/lib/portal-red`): its configuration (zone, admin
  key), the tunnel key, `pushed` and `pushed.prev` (the file in force and
  the one before it), and a status record for each machine (when it was
  last connected, its newest report). Challenge values are in memory only.
  Red logs to standard error; it keeps no event log. Pushes arrive through
  the spool `/var/spool/portal-red`, shared with the locked account
  `portal-push`, which cannot read red's state.
- **Machine** (`/var/lib/portal-blue`): `config.json` (the tunnel, the
  admin's key, the authority, and the two choices at setup,
  `allow_ports` and `host_confines`, always written; format 3),
  `account.json` and, after
  `wildcard-issuer`, `wildcard-account.json`; `keys/` (machine key,
  certificate key, account keys), written once; `certificates/`, the
  certificate library's store; `memory.json` (serials and hashes of the
  grant and statement held, the time floor, counts, the last refusal, when
  the state was created, `links_from`); `grant.envelope` and
  `statement.envelope`, as accepted; `links`, the spent uses and sessions,
  never a token or a cookie. Losing the keys means pairing again. The
  challenge listener's socket (§5) has a name there, `challenge-<16 hex
  digits>.sock`, only between its bind and its unlinking at start.

**What blue opens**, and nothing else (found by reading, with their
types, the sources of every package of this module that `portal-blue`
links in, blue, bluecmd, sockpath and tunnel among them: a test,
`internal/blue/dials_test.go`, lists each reference, called or not, to a
dialer, a listener, a socket system call, a name lookup (`net.Lookup…`, a
`net.Resolver`), HTTP's package-level client, transport and requests, a
TLS dial, or a field named `Dial…` or `Listen…`): the tunnel, to the gateway's
address and port given to `--dial`; the relay, at that address on port
80, for the certificate library's requests (§5); the unlinked challenge
listener (§5); the start-up self-test's two UDP sends, from sockets bound
to nothing (§8, "The confined machine"); a service's socket, only through
its walked descriptor (§6); and, only on a machine set up with
`--allow-ports`, `127.0.0.1:<port>` (§6). It binds no `AF_INET` or
`AF_INET6` socket, listens on none, and resolves no name. `setup` and
`wildcard-issuer` reach the authority directly.

What is secret: on the admin host the signing key and the SSH key; on a
machine its private keys, its certificates' keys and its sessions'
cookies, which it keeps only as hashes. A key or link's token is held by
no program after it is printed.

## 8. Security model

The threats this design is built against are, first, **takeover of
administration**: gaining the power to open portals, enrol machines or
make credentials; and second, **the gateway reading or altering
traffic**.

### Standing rules

**Decided by the owner (2026-11-13), as they stand after phase O.**

1. **Nothing is served unless the admin granted it.** No account on a
   machine, and no gateway, can make a name exist, change where it leads,
   or change who may pass.
2. **One portal, one destination, and its access set by the admin.**
3. **The admin can see what a machine does with what it was granted**:
   what it serves and how its destinations answer, its certificates, its
   links' uses and sessions. Reports are signed; the gateway cannot alter
   them.
4. **Red refuses whatever it is able to see is not granted.** It sees a
   name and an address, never a path or a header. **One exception,
   approved by the owner on 2026-11-18** (proposal 4, P-C6): red forwards
   any name exactly one label under a wildcard portal's label, which the
   admin granted as a label and not name by name, and the service answers
   or refuses it. The label itself and deeper names are still refused.
5. **A secret is kept only as its hash, shown once, and never logged.**
6. **When in doubt, refuse.** A check that cannot be made (a path that
   cannot be walked, a state that cannot be saved, an answer a resolver
   did not vouch for) refuses.
7. **Input from another machine is hostile** (`AGENTS.md` rule 2): it has
   a size limit, a fuzz test, and errors that never repeat it.

### What each party sees

What each party can read, and what it can change or cause, by the rules
of §6 to §11.

| Party | Can read | Can change or cause |
|---|---|---|
| **The gateway** (the untrusted public host) | Which names are visited, from where and when, every name under a wildcard portal included; every grant it relays: socket paths, key and link hashes and identifiers, expiries, options, payloads, the authorities' hosts (§8, §10); every report: what each machine serves, socket and connect words, certificate states and errors, each link's identifier, uses and sessions, `links_from`, counts, `network` (§4, §10); a link's confirmation by its size and timing (§8, "A hostile gateway"); for each machine, when and how much it talks to its certificate authority through the relay, and to which listed host (§5). Never a key, a token, a cookie or traffic in the clear, the authority's included (§6, §5) | Refuse or disrupt service; delay or refuse a machine's certificates by refusing its relay or its challenges; withhold a grant, so that an ended credential lives to the window's end and an old destination or route serves on (§6, §8); hand a machine that lost its state an older grant (§4); spend a single-use link by cutting the connection (§6); forge `X-Forwarded-For` (§6); send a wildcard portal's service any name under its label (§6). Not forge or alter a grant, statement or report, nor obtain a certificate (§5) |
| **A visitor** | Only what a portal answers; port 80 says nothing of which names exist (§11); a restricted portal's route cannot be probed without a credential (§6) | Fill connections up to the limits (§11), under a wildcard portal for every name of its label at once; open streams to a wildcard portal's machine under invented names, up to red's limits and the machine's window budget (§11); with a page on a sibling portal, or a site under a wildcard portal, sign another visitor out (§6). Not sign anyone in, nor ride a session |
| **A service behind a portal** | The requests the rules let through, and for each the identifiers and payload in the `X-Portalgun-*` headers and the address red gave (§6); behind a wildcard portal, every name asked under its label | Its own answers and cookies, including cookies for the zone and the wildcard's parent that shadow a sibling portal's; a site under a wildcard portal, the same for every portal of the zone; not blue's session cookie; not blue's headers, which blue removes (§6, §11) |
| **A local account on the private machine that is not root** | The sockets' paths in `/proc/net/unix`; on a port, the service directly and the requests that reach it. Not blue's keys or state (§7) | On a port: forge blue's headers, and take the port while the service is down and receive visitors' requests (§6). On a socket: nothing, if the directory and grant are as §6 says. Nothing in blue: it accepts no connection but the tunnel it dials and has no control socket, and the group `portal-blue` grants nothing (§9) |
| **A compromised machine** | Its own state and keys; the bound socket directories and every socket in them; the host's abstract Unix sockets (§8, "The confined machine") | Serve its own portals with anything (below); through the relay, open connections from the gateway to the authority hosts its grant lists, on port 443, within the relay's limits (§11); try any port of the gateway's address. Not reach loopback (but `127.0.0.1` with `--allow-ports`), the local network or the internet where its unit confines it |
| **The admin host** | Red's status and every machine's report, and a gateway host's answers during `gateway add` and `gateway upgrade`, all as hostile input, shown cleaned and cut (§8, §9) | Everything: it signs every grant and statement, and logs in to gateway hosts with the operator's own login. Protected by not listening; the signing key is in a file or the TPM (§12) |

### Who is trusted with what

- **The admin host** is trusted with everything, and protected by not
  listening. Its exposure is what it reads: red's status and the machines'
  reports, which it parses as hostile input, and, in `gateway add` and
  `gateway upgrade`, the answers of a gateway host it logs in to with the
  operator's own login (no forwarding of an agent or a display; the
  host's key recorded at the first
  login, its fingerprint printed to compare with the console; an answer of at most 4,096
  bytes, 256 for the copy); text from outside (a
  report's error, a refusal reason) is shown with everything but printable
  ASCII removed, cut to 200 characters (a cut value ends in `[cut]`),
  inside brackets after the word `reported`. The notify program is named on a command line only root can
  write, and gets its data on standard input (§9). An agent there should
  be allowed by `sudo` only the subcommands its work needs.
- **`gateway upgrade` is run only against a host not suspected.** The old
  specification's words (`docs/history/SPEC-through-phase-O.md`, lines
  3873 to 3875, among the owner's rules of 2026-11-13): "`gateway upgrade`
  is run only against a host not suspected, under the login rules of
  `gateway add`. A new binary gives a compromised host nothing, and the
  hash it prints proves nothing."
- **The registrar account and the DNS host are a root of trust.** Whoever
  controls them can remove the CAA records and obtain certificates. The
  account needs a registrar lock and two-factor login; `check` compares
  the zone's name servers, DS records and CAA records with what was
  recorded.

### A hostile gateway

It can:

- disrupt service, refuse any connection, and see which names are
  visited, from where and when, and every socket path, key hash, link
  hash, expiry, link option and payload in the grants it relays;
- read every report it relays (a report is signed, not encrypted):
  what each machine serves, the walk and connect words of each socket,
  each certificate's state and last error, each link's identifier, uses
  and live sessions, `links_from`, and the counts; each report goes out
  within ten seconds of a change (§4), so it follows what visitors do;
- tell a link's confirmation from other traffic by its size and timing,
  count them, and match one in time to a link's handing out;
- forge the client address it gives in `X-Forwarded-For`: a service must
  not trust that header (§6);
- withhold a grant: an ended key, link or session lives until the
  `credentials_until` of the grant the machine holds, at most seven days;
  a removed portal, or an open portal's old destination and route after
  `set`, until that grant expires, at most 30 days;
- send a wildcard portal's machine any name under its label, which the
  service sees as an invented `Host`: no more than any visitor can send;
- feed a machine that lost its state an older grant still within its
  life (below);
- spend a single-use link by cutting the connection after blue counted
  the use and before the browser had the cookie;
- guess a weak application-made key offline against its hash (below);
- answer the challenge of a wildcard, which alone gets it nothing;
- see the timing, sizes and authority host of every request a machine
  makes to its certificate authority, which it relays, and delay or refuse
  any of them, so delaying issuance and renewal, which it could already
  do by failing the challenges.

It cannot:

- read or alter traffic: it holds no key that ends TLS for a portal;
- forge or alter a grant, a statement or a report, or replay an older
  statement to a machine that has seen a newer one;
- obtain a certificate for a portal: the CAA records name the machine's
  account, and sit where red cannot change them, in a signed zone;
- read or alter what a machine says to its authority: the relay carries
  TLS that ends at the authority, verified by blue against the
  authority's roots, so red has no key for it and cannot pose as the
  authority;
- learn a key, a token or a cookie.

### A hostile visitor

A visitor reaches red, and through it blue. It cannot reach a
restricted portal's service without a valid credential, nor probe its
route; red's and blue's limits (§11) bound what it can hold. A page on a
sibling portal can sign a visitor out of another (by filling the
browser's cookie store or, in one browser, with `Clear-Site-Data`) but
cannot sign anyone in or ride a session (§6). Blue never sends
`Clear-Site-Data` for cookies: it would clear every name.

**Under a wildcard portal** red cannot tell a real name from an invented
one, so a visitor can open connections to unlimited names there. Red
counts the whole label as one name (§11): 200 connections, 20 from one
source. So ten sources at 20 each fill the label and lock out every site
under it; this is accepted with proposal 4 (2026-11-18) and the limits
are not raised. Each connection is a stream to the machine, whose memory
at red is bounded by the machine's budget (§11). A service that
does expensive work for an unknown host pays for it.

### A local account on the private machine

Blue's unit shows blue an empty `/run` but for the socket directories the
operator bound (§15, "Blue's unit"), and no other process (`ProtectProc=invisible`;
ignored on kernels older than 5.8 and on some container hosts, and the
start-up self-test covers the network only).
What it can do is in the table. It cannot swap a socket's path under blue
(the walk and the connection by descriptor, §6), and what it can do on a
port is accepted below (§6, "Ports").

### A compromised machine

Whoever holds a machine's keys can serve its portals with anything,
ignore their access, and obtain certificates for its names, ordinary
90-day ones included, and for every name under its wildcard portals'
labels. They can make red hold the budget it gives their machine, its
windows and an eighth more, 144.25 MiB, whatever the sizes of their
frames, and no more (§11, "Unread frames"). Under its unit (below, "The
confined machine") a compromised blue reaches the gateway's address on
any port, through the relay the authority hosts its grant lists on port
443 and only those, within the relay's limits, the sockets of its bound
directories and the host's abstract Unix sockets; not loopback (but
`127.0.0.1` with `--allow-ports`), the local network or the internet.
The relay gives it nothing on the gateway's side: red dials only the
listed hosts, which the admin takes from a fixed table, never from the
machine's word, and only at public addresses that are not red's own
(§10, "The relay request"). They cannot serve another machine's portals,
obtain a name of their choosing, make a credential the admin did not
make, or reach the admin host. Recovery: `machine rm`, which prints the
CAA records to remove, and the names stay held back (§5). A copy of a
machine's state directory, such as an image or a backup, is a working
second machine: keys are left out of such copies.

Its reports are its own word. What `status` and `check` show about a
machine is what that machine says (its certificates, the names it serves,
its links, what it holds, its counts, its time and whether its unit
confines the network), except the gateway's
notes of when it was connected, last connected and displaced, and the
admin's own DNS lookups; so `check` cannot find what such a machine hides.
What it says cannot crowd out what others say: one machine gives `check`
at most 20 findings and then one that says how many more were left out,
the notify program is given each machine's fair share of its 1,000 lines
and a last line that says how many were left out, and a name it reports
serving that the registry gives to another machine is marked "not this
machine's" in `status` and is a finding.

What survives `machine rm`: certificates already issued for its names
stay valid until they expire, up to 90 days, and nothing revokes them;
its machine key and account keys can still prove themselves wherever
they are kept, so they must never be used again; and the names it held
are held back (§5), so that only that key could take them again. `machine
rm` says so on standard error.

### The confined machine

**Decided by the owner (2026-11-18):** the machine's restricted mode is
the default, and a host that cannot enforce the network rules runs blue
only when the machine was set up for it (`--allow-unconfined`, §9).
Blue's unit (§15) confines it in two layers, and blue tests one of them
at each start.

- **The network, by address.** The unit denies every address
  (`IPAddressDeny=any`); its drop-ins allow the gateway's address
  (`gateway.conf`, written by `install-blue.sh --gateway-address`) and,
  for a machine set up with `--allow-ports`, `127.0.0.1`
  (`allow-ports.conf`). An allowed address is allowed on every port; a
  connection to blue from any other address is dropped too.
  `SocketBindDeny=any` is in the unit, carried and not relied on: it was
  measured not enforced on systemd 252; blue binds no port of itself
  (§5).
- **The file system, by view**: the system read-only, an empty `/run`
  but for the socket directories bound read-only, no home directory, a
  `/tmp` of its own, no other process, D-Bus and the admin's directories
  hidden by name; writable only its state directory, `/tmp` and
  `/dev/shm`.

**What it leaves in reach** of a compromised blue: the gateway's address
on any port (what listens there is the gateway's business); through the
relay, the listed authority hosts on 443, within its limits (§11); with
`--allow-ports`, every port on `127.0.0.1`; every socket in a bound
directory, whatever its owner or mode (the socket walk's rules are blue's
own policy, not confinement); **every abstract Unix socket of the host**,
which have no path and are not IP, and which `/proc/self/net/unix` lists
(only a network namespace of blue's own, impossible as it dials out, or
Landlock's scope for abstract sockets, Linux 6.12, would stop them; an
open design point, §14, and an accepted exposure, above); every socket
outside `/run` its account may write; its own state directory. Out of
reach: every other address (loopback, the local network, the tailnet, the
internet), and with them every resolver; the other sockets under `/run`;
other processes; devices; a privilege.

**The start-up self-test** (`internal/blue/probe.go`). Before anything
starts, `run` sends one UDP datagram of one byte to `192.0.2.1:9` and one
to `[2001:db8::1]:9`, documentation addresses no unit allows, each from a
new socket bound to nothing. The network is confined when the first send
fails with `EPERM` and the second with `EPERM`, or for want of IPv6
(`ENETUNREACH`, which a host with no IPv6 route answers for every IPv6
address, confined or not, or `EAFNOSUPPORT`). Anything else, a send that
succeeds above all, means the unit does not confine the network. Why UDP:
measured on a real machine (systemd 252, cgroup v2), a TCP connect to a
denied address is not refused but its SYN dropped, so it times out just
as one to an address where nothing answers; a denied UDP send fails at
once with `EPERM`. Then:

- a machine set up without `--allow-unconfined` starts nothing: `run`
  logs "the unit does not confine the network; nothing was started",
  prints "portal-blue: the unit does not confine the network; nothing was
  started; only a machine set up with --allow-unconfined runs on such a
  host", raises the alarm `unconfined` to its alarm program, and exits 3,
  a status of its own that the unit lists in `RestartPreventExitStatus=`
  (§15), so that the refusal is logged and alarmed once and not every
  two seconds;
- a machine set up with `--allow-unconfined` runs, logs once "network
  confinement: not confined; running because the machine was set up with
  --allow-unconfined", and every report says `"network":"unconfined"`.

Whichever way it goes, the test's outcome is the one line of its kind
the log holds, and it comes before "service started", which is logged
only when `run` will serve: on a confined unit, "network confinement:
confined (start-up test)". The exit statuses of `run` are 0 (stopped on
a signal), 1 (refused or failed), 2 (usage) and 3 (this refusal).

What the test proves, and what not: that the unit's address filter
refuses an address it was never told of, at blue's start, for IPv4 and,
where the host has it, IPv6. It does not test the view of the file
system, `/proc` (`ProtectProc=` and `ProcSubset=` are ignored on kernels
older than 5.8 and on some container hosts), or abstract sockets; nor
that the filter stays for the whole run. Those are checked by hand, with
the lines `install-blue.sh` prints (§15). A report without a `network`
word is the machine's word that its network was confined at start.

### A service behind a portal

A service controls its own answers. Blue removes from them only what is
its own: its cookie and `X-Portalgun-Answer` (§11). Blue's session cookie
is safe from a sibling's cookies (§6); the rest is in the table.

### Accepted exposures

Each is a choice the owner made, with the record's words where it has
them.

- **Root on the private machine.** The account that agents log in as on
  the private machine has passwordless root, so every protection portalgun
  gives there (the socket walk, the file permissions on blue's state, the
  access control lists on a service's socket) guards against other
  unprivileged accounts, and not against that account or anything running
  as it. An account with root on the private machine is trusted with the
  machine: "Let's accept it" (2026-11-18).
- **Ports.** Key and link access on a port stops the internet and not
  another local account: "We shouldn't try to lock-down shared usage of
  ports at the expense of a complex codebase. If users want a more secure
  option than ports, they can use sockets" (2026-11-16).
- **A weak application-made key.** The grant lists each key's tagged
  SHA-256 hash and passes through the gateway; an application's key is
  only as strong as its randomness, and anyone who reads a grant can guess
  it offline at the speed of SHA-256. A key needs about 80 random bits;
  the 32-character floor proves nothing. A keyed hash was offered and not
  built: "I am a big boy. I understand the risk here." (2026-11-18). `key
  add` says each time that a key must be random. `key add` refuses a key
  another machine's portal lists (§6, "Keys").
- **Ending a credential needs a grant to reach the machine**, bounded by
  the window: a gateway that withholds the new grant keeps an ended key,
  link or session alive until the `credentials_until` of the grant the
  machine holds. `status` and `check` show that the machine has not taken
  its newest grant. The last resort is stopping blue.
- **A replayed grant after memory and stored grant are lost.** Blue's
  floor of serials is its memory, rebuilt at start from the stored grant
  if that is there; with both gone, a hostile gateway may hand blue an
  older grant, with keys since ended. Likewise a restart while a grant is
  unsaved brings back what that grant ended. Bounded by the window: "That's
  fine. It is not that big of a risk. That is why we have expiration
  dates" (2026-11-16). With the links file lost as well, such a replay
  sets `links_from` too low in the same way; that machine is set up again.
- **Cookies between portals of one zone.** Portalgun protects its own
  sessions and leaves a service's cookies alone (§6; decided 2026-11-12).
  Portals that trust each other less than that need separate zones.
- **Cookies shared with the sites under a wildcard portal** (decided by
  the owner 2026-11-18: "Yes, accept for now."). Every site under the
  label is the same site as every portal of the zone. Blue's own session
  cookie is safe (its `__Host-` prefix, no `Domain`, `SameSite=Lax`, and
  the rule on requests other pages cause). What remains: a service on a
  restricted portal of the zone that sets a cookie of its own without the
  `__Host-` prefix can have it shadowed or fixed by any site under the
  label setting `Domain=<zone>`; any such site can fill the cookie jar and
  so sign visitors out of every portal of the zone; and the sites under
  the label can do the same to each other. The condition: no restricted
  portal in the zone runs a service that sets cookies of its own without
  the `__Host-` prefix.
- **A label locked out by ten sources** (§8, "A hostile visitor"):
  red's per-name limits count a wildcard portal's label as one name, and
  are not raised for it.
- **A gateway that withholds a grant after `set`**: for an open portal
  the old destination and route serve until the grant held expires, at
  most 30 days; for a restricted one credentials stop at its
  `credentials_until`. `status` and `check` show that the machine has not
  taken its newest grant.
- **Abstract Unix sockets on a machine's host** (§8, "The confined
  machine"): a compromised blue can connect to every abstract Unix socket
  of its host's network namespace, which neither the unit's view nor its
  address filter stops. Recommended to the owner: accept it for now, and
  look at it again before blue runs on the admin host. The owner, on
  2026-11-19: "Agreed."
- **A restored snapshot.** Blue's memory and links file put back together
  from one earlier moment bring back the uses spent since, for links still
  listed and not expired; this is not detected (§6).
- **Clients that can use neither a bearer token nor a browser** are not
  served: "I won't be dealing with programs that are unable to
  authenticate with a bearer token or a browser confirmation page."
  (2026-11-18).
- **No rate limiting of requests**: connection limits only (§11). Someone
  with many addresses can fill a portal's connections.
- **The signing key on a running admin host.** Whoever is root there can
  sign, TPM or not. With a TPM, a stolen backup holds nothing that signs;
  grants signed by an intruder are found by `check` through the hashes
  machines report (§12).
- **Releasing a held-back name** (§5) trusts the admin host's clock: a
  clock running ahead frees a name early; one set back before the name's
  last holding is refused. Let's Encrypt's 90 days, and its enforcing
  `accounturi`, on which a staging holding's freedom from the wait rests,
  are its policy, which the admin does not check. A hostile DNS host or registrar
  can serve or certify any name today, released or not. `release
  --accept-old-certificates` frees a name at once: whoever holds the old
  machine's keys, with the gateway or the network path, can serve the
  name with its old certificate, in place of its new machine, until that
  certificate expires; the command says until when.

**Tiny frames** (found in stage (ii); the rules are P-C15a and P-C15b).
The stream library keeps each data frame it receives in a buffer of its
own, of the next power of two, until the application reads it, so frames
of one byte made a byte of window cost about 27 bytes of heap: a machine
that sent them on every stream red gave it took red past its unit's
memory limit, for every machine, again at each restart; a visitor who
trickled one-byte segments made red send such frames to blue. Honest
frames paid too: a TLS record of 16,406 bytes took 32 KiB, so a stalled
download held 1.7 times its window. Now each end limits the frames a
stream may hold unread, gathers small writes into fewer frames, and
writes in pieces whose buffers waste at most an eighth (P-C15a); and each
end counts, in the same budget as the windows, what its streams hold
beyond their windows' bytes, frame by frame as the headers pass, and
resets the streams that hold the most when that passes an eighth of the
windows (P-C15b; §11, "Unread frames"). The budget is the bound, whatever
the frames' sizes (measured within 1.2 per cent for frames of 1 to 65,535
bytes): one machine's tunnel at red at most 144.25 MiB; all of red's at
most 576 MiB and 512 KiB for each tunnel; the tunnel at blue at most
330.25 MiB, in the sum of §11 (`internal/blue/stall.go`, about 885 MB).
Each is under its unit's `MemoryMax=1G`, which is a ceiling, not memory
set aside. A stream reset while its application still held it kept its
buffers, with nothing counting them; it now lets go of them.

**Refused by the owner (2026-11-19):** raising `MemoryMax` to 2 GB for
the worst case: "2GB seems excessive. We shouldn't hog memory from the
system because of the potential for a 'worst case' attack, that is a
silly approach to cyber defense. I think this can be handled in a much
better way." P-C15b, the budget counting what is held, is what was built
instead; it awaits the owner's review.

## 9. Commands

The manual pages (`man/`) carry the same forms and texts, and tests hold
the pages to the programs' usage; where a page differs from this section
the code decides, and the difference is a fault to fix.

### Rules for every program

- **Usage.** `<program> help` prints the commands to standard output and
  exits 0. No command or an unknown command prints the same to standard
  error and exits 2. `help <command>` prints that command's full forms;
  a command's own usage error prints them to standard error, exit 2.
  `portalgun`'s usage ends with a line of the exit statuses, below.
  `portalgun` and `portal-blue` group their commands under `set-up,
  once`, `every day` (`portalgun` only) and `upkeep`. `portal-red` has no
  `help`: any of these prints its usage to standard error, exit 2. Each
  manual page's synopsis is the full forms, and a test compares them.
- **Exit statuses.** 0 done; 1 refused or failed, with one fixed line
  `<program>: <text>` on standard error; 2 a usage error; and for
  `portalgun` only, 3: the change is kept but the push did not go through
  ("the change is kept; `portalgun push` sends it later").
- **Fixed words.** A refusal never repeats an argument, a file's content
  or anything from another machine.
- Flags may stand before or after the arguments.

### portalgun

Run as root through `sudo`, or as the account that owns the admin
directory. Global flags: `--dir <directory>` (default
`/var/lib/portalgun`), `--ssh <program>` (default `ssh`), `--resolver
<https URL>` (default `https://dns.quad9.net/dns-query`),
`--resolver-roots <PEM file>`, `--signer file|tpm`, `--tpm <device>`
(default `/dev/tpmrm0`).

```
set-up, once
  gateway add <gateway> <login> --zone <zone> [--push-host <host>] [--binary <path>]
              [--ssh-config <file>] [--wait <duration>] [--show]
  gateway add <gateway> <ssh-destination> --zone <zone> --by-hand | --prepared <tunnel key>
  gateway upgrade <gateway> <login> (--binary <path> | --show) [--ssh-config <file>]
  gateway show <gateway> | gateway list | gateway rm <gateway>
  machine add <machine> --gateway <gateway>   (the pairing string on standard input)
  machine list | machine rm <machine>
  machine issuer-account <machine>   (the account line on standard input)
  machine wildcard <machine> --label <label>
every day
  open <machine> <socket path | port> [--open | --restricted]
       [--name <label>[.<wildcard label>]] [--route <METHODS>:<path>] [--max-body <bytes>]
  open <machine> <socket path | port> --open --wildcard <label>
  set <portal> [--to <socket path | port>] [--route <METHODS>:<path> | --no-route]
               [--max-body <bytes>]
  close <portal> | list | verify <portal>
  release <name> [--accept-old-certificates] | list --held
  key add <portal> [--file <path>] [--ttl <duration>|<days>d|never]
  key generate <portal> [--ttl <duration>|<days>d|never]
  key list <portal> | key revoke <portal> <id> | key revoke <portal> --all
  link generate <portal> [--ttl <duration>] [--uses <n>] [--session <duration>]
                [--idle <duration>] [--payload <text>]
  link list <portal> | link revoke <portal> <id> | link revoke <portal> --all
  revoke <portal> --keys | --links | --all
upkeep
  status [<gateway>]
  check [--notify <program>]
  push [<gateway>] | push --reset-clock | push --take-over [<gateway>]
  help [<command>]
```

**Before anything.** The admin reads the registry's version read-only,
under the directory's lock, before it creates or changes anything. A
version read and different from its own (`registry.SchemaVersion`, 14) is
refused: "refused: the registry is of another version of portalgun;
nothing was changed". A version that cannot be read, with a non-empty
journal beside the file (a crash in the middle of a commit), goes on to
the ordinary open, which rolls the journal back and then judges the
version; with no journal it is refused. Another run holding the lock:
"another run of portalgun holds the admin directory; try again when it
is done".

**Commands that change the registry sign and push before they return**
(each records one line in the registry's record of actions), except that
`open` of a name that stays pending, and `close` of a pending one, change
nothing a gateway holds and push nothing (`verify` pushes when it
activates a name). A push
waits for the gateway's answer and prints `gateway <g>: accepted`, `…:
machine <m> was left out by the gateway: <reason>`, or `…: pending
(<cause>)`, and exits 3 when pending. Commands that remove a name print
the DNS records to remove and "a new backup of the admin directory is
due".

**Next steps.** A command that leaves something to do ends its standard
output with lines `Next: <command>` that can be pasted: after `gateway
add`, how the invite reaches the machine and `machine add`; after
`machine issuer-account`, `machine wildcard`; after `machine wildcard`
and a pending `open`, `verify` (for a wildcard portal, its name quoted,
`portalgun verify '*.sites.example.test'`); after `open` of a restricted
portal, `key add`, `key generate` and `link generate`.

**`gateway add`, on the host.** Checks its arguments, then that the
zone is signed ("the zone is not signed (it has no DS record); the
gateway is not recorded"), recording its name servers and DS records. It
copies `portal-red` (at most 100 MiB) over the operator's login, prepares
the host (`internal/admin/host/setup.sh`: the accounts `portal-red` and
`portal-push`, the units, the firewall, the locked command), records the
host's SSH key and prints its fingerprint to compare with the console,
records the gateway, pushes, and prints the zone's two records
(`tunnel.<zone>. A <address>`, `<zone>. CAA 0 issue ";"`). It looks every
30 seconds, for `--wait` (ten minutes), until they answer, else exits 3.
It says where red's DNS address goes, and whether the host's `ufw` blocks
port 53. Run again, it makes a new tunnel key and SSH key. `--show`
prints what would run on the host; `--by-hand` prints the `portal-red
init` command to run there, and `--prepared <tunnel key>` then records
the gateway with the key it printed.

**`gateway upgrade`** replaces the `portal-red` binary and, where they
differ from the host's, this version's `portal-red.service`,
`portal-red-firewall.service` and `/etc/portal-red/firewall.nft`, and
changes nothing else (`internal/admin/host/upgrade.sh`). It refuses a
host `gateway add` did not prepare (exit 16). Each file that differs is
written beside its place, and the set as it would be is verified
(`systemd-analyze verify` of the two units, `nft -c` of the rules) before
anything takes its place; a set that does not pass is refused, with
nothing changed (exit 14). The new binary must read the gateway's state
as it is (exit 21, nothing changed). Then the files and the binary take
their places, systemd reloads, the firewall's service restarts if its
files changed, and `portal-red` restarts and must answer through the
locked account's `status` within 30 seconds. If it does not, the old
binary and the old files are put back, the services restart, and the
status is 18 (the old one answers) or 20 (it does not either: the
gateway is down). The script ignores SIGPIPE and SIGHUP (`trap '' PIPE
HUP`) and its message before putting the old files back may fail, so a
session that drops cannot stop it between putting the new files in place
and putting the old ones back. It prints a line for each file replaced
(`replaced with this version's: service`, `firewall-service` or
`firewall-rules`), the old and new binaries' SHA-256, and how long the
restart took (down at most that long); and it refuses, after the new
binary is in place, a gateway state whose tunnel key is not the one
the registry records. The machines reconnect by themselves.

**`gateway show`** prints the invite, alone. **`gateway list`** prints
`<name>\t<zone>\t<destination>\t<current|pending>\t<last push>`.
**`gateway rm`** forgets a gateway with no machines ("refused: the
gateway still has machines"); what is installed on the host stays.

**Pasted lines, from standard input** (proposal 4, D-2a, decided by the
owner 2026-11-18). `machine add` reads the pairing string, and `machine
issuer-account` the account line, from standard input, never from the
command line, so that the shell never runs first on text another machine
wrote; from a terminal each asks for it (`pairing string (paste it, then
Enter): `) and the terminal echoes what is typed, since neither line is a
secret and a bad paste is to be seen (`key add`'s prompt stays hidden). The input is exactly one
line, with at most one line ending, `\n` or `\r\n`; no more than a few
bytes past the string's own bound of 2,048 (`pairing.MaxLength`) are
read, and a longer line is refused by the string's own rules. Refused,
exit 1: "refused: no pairing string was
given: give it on standard input, the one line portal-blue setup
printed"; "refused: the input holds more than the pairing string's one
line; give it alone, with at most one line ending"; "refused: the pairing
string could not be read"; and the same three for "the account line" and
`portal-blue wildcard-issuer`. An argument in its place, or the old
`--pair`, is a usage error.

**`machine add <machine> --gateway <gateway>`** reads the pairing string
("refused: the pairing string
is not in the accepted spelling", "… is in a format this program does
not read", "… a field of the pairing string breaks its rule"), refuses a
key, certificate key or account another machine has, records the
machine with its two choices, pushes, and prints `machine <m> added to
gateway <g>: ` and the choices in words: "its portals lead to sockets
only (set up without --allow-ports)" or "its portals may lead to ports
(set up with --allow-ports)", then "; it was set up to run only where
its unit confines the network (set up without --allow-unconfined)" or "; it
runs where its unit does not confine the network (set up with
--allow-unconfined)": blue tests it at each start (§8). **`machine list`** prints
`<name>\t<gateway>\t<machine key>\t<authority>\t<account>\t` then
`sockets-only` or `ports`, then `\tunconfined` when it was set up with
`--allow-unconfined`, then `\twildcard <authority> <account>` when it has
a second account.
**`machine rm`** removes the machine with its portals, credentials and
reports, prints the records to remove for each active name of its own
and its wildcard, holds those names back, and pushes.

**`machine issuer-account <machine>`**, with the account line on
standard input, records the second account
of §5. It refuses a line of another machine, the machine's own first
account, an account another machine has, a machine that already holds
a wildcard ("remove the wildcard first, then set the wildcard's account,
then add the wildcard"), and one that holds a wildcard portal ("the
machine holds a wildcard portal, whose CAA record names its account:
remove it first"). It says that a wildcard portal of the machine is
issued under this account too.

**`machine wildcard <machine> --label <label>`** adds the wildcard
`*.<label>.<zone>`, pending, and prints its three records (§5).

**`open <machine> <destination>`.** A destination beginning with `/` is a
socket's path ("a socket is named by its plain absolute path, at most 256
bytes"); one of digits is a port from 1 to 65535 with no sign or leading
zero ("a port is a number from 1 to 65535"); anything else, "the
destination is a socket's absolute path or a port number". Usage errors,
exit 2: "--open and --restricted go apart: give --open, or nothing for a
restricted portal"; "--open needs --name: an unlisted name is not a
credential"; "--route is given once"; "--max-body goes with --route";
"--name is one label, or two labels for a portal under the machine's
wildcard, and never holds the zone"; "--route is
<METHOD>[,<METHOD>...]:<path>, with both the methods and the path";
"--max-body is a number of bytes". Then:

- `--name <label>`: a name of its own, pending; prints its two records.
- `--name <label>.<wildcard label>`: a chosen name under that wildcard,
  which must be the given machine's ("refused: a portal under a wildcard
  is opened on the wildcard's machine, and the machine given is
  another"); active at once if the wildcard is.
- no `--name`: an unlisted name under the machine's wildcard, printed
  alone on its first line ("refused: an unlisted portal is a name under
  the machine's wildcard, and this machine has none").
- `--open --wildcard <label>` (proposal 4, P-C1; the spelling decided by
  the owner 2026-11-18, with no shell quoting): the wildcard portal
  `*.<label>.<zone>`, pending. Usage errors, exit 2: "a wildcard portal is
  open: give --open with --wildcard <label>" (no `--open`, or
  `--restricted`); "--route does not go with a wildcard portal" (also for
  `--max-body`); "--wildcard and --name go apart: a wildcard portal is
  named by its label"; "--wildcard is one label, lower case, and never
  holds the zone". Refused, exit 1, as §5 says: a reserved label, a label
  that is registered as a wildcard or a wildcard portal, or as a name of
  its own, a label held back, the 40 names, the shared destination, a
  port on a machine that takes sockets only. It prints "Add these three
  records:" and the three records of §5 with the CAA record naming the
  account of §5 ("The wildcard and its issuer"), says that once it is
  active every name one label under `<label>.<zone>` leads to its
  destination with the name asked passed on, then what `open` says of an
  open portal and its destination, and `Next: portalgun verify
  '*.<label>.<zone>'`.

It then says what the portal's access means (`accessNote`): that an open
portal exposes to the internet a service that trusts local callers; that
a restricted portal's empty list serves no one; for a socket, that
`portal-blue` must be given it and nothing else; for a restricted portal
on a port, that any local account can reach it without a key and take
it while the service is down; for an unlisted portal, that it is not
secret.

**`set <portal> [--to <socket path | port>] [--route <METHODS>:<path> |
--no-route] [--max-body <bytes>]`** (proposal 4, P-B) changes the
destination, the route and the route's largest body of one portal in
place. It keeps the name, the access, the unlisted mark, the keys and
links with their `since`, the state, the history and the certificate;
the access is changed only by closing and opening. Every change is a
flag, and `--to`, `--route` and `--max-body` are read with `open`'s
words. Usage errors, exit 2: "set needs --to, --route, --no-route or
--max-body"; "--route and --no-route go apart"; "--route is given
once"; "--no-route takes no --max-body". The portal is named as `close`
names it. Then:

- `--route` makes the route, with `--max-body` or 1 MiB; `--max-body`
  alone changes the body of the route held ("refused: this portal has no
  route; give --route with --max-body"); `--no-route` removes it.
- A machine's wildcard is refused: "refused: a machine's wildcard has no
  destination; set changes a portal". A wildcard portal takes `--to`
  alone: with `--route`, `--no-route` or `--max-body`, "refused: --route
  does not go with a wildcard portal".
- A port on a machine that takes sockets only is refused (§6).
- A new destination is judged by the rule of shared destinations (§5)
  against every other portal of the machine.
- Values equal to those held: `portal <name> unchanged`, nothing recorded
  or pushed, exit 0.
- A pending portal: `portal <name> changed; it is pending until verify`,
  then what `open` says of its access and destination; nothing pushed.
- An active portal: `portal <name> changed`, its new `list` line, what
  `open` says of its access and destination, then it signs and pushes.
- On a restricted portal whose destination changes, standard error says,
  each line when it applies, "every session of this portal ends when the
  machine takes the new grant; its links stay" and "<N> keys made for the
  old destination are now sent to the new one; remove those the new
  service must not see (key revoke)" (for one key, "1 key made for the old
  destination is now sent to the new one; remove it if the new service
  must not see it (key revoke)"). Keys are the application's (owner,
  2026-11-18): they are kept, and reach the new destination.

When the machine takes the new grant it closes every connection of the
name (§10); a new destination ends the name's sessions (§6), and a route
or body change keeps them. `status` shows the new destination from the
first report made under the new grant.

**`verify <portal>`** checks a pending name or wildcard as §5 says, and
on success prints `portal <name> is active` (for a wildcard, how many
portals are active with it) and pushes. On failure: "portal <name> stays
pending: <why>", with one of the fixed reasons of `internal/admin`
(`commands.go`, `wildcard.go`), such as "the CAA record is not the one
that was printed", and a note that a resolver may go on answering "no
such name" for up to an hour; exit 1, nothing pushed. A portal under a
wildcard is refused: "verify the wildcard".

**`close <portal>`** removes a portal with its keys and links; a pending
one is simply gone; an active one is pushed away, and its records to
remove are printed (a wildcard portal's three) and its name held back
(§5). A wildcard takes every portal under it with it; a wildcard portal
has nothing under it to take. A wildcard portal is verified and closed by
its name `*.<label>.<zone>`, quoted for the shell, or by its destination
as a short name; `release` takes the full name only.

**`release <name> [--accept-old-certificates]`** ends the hold-back on a
name (§5). The name is the full name as `close` printed it,
`notes.example.test` or, quoted, `'*.apps.example.test'`; no short form;
no name, or more than one, is a usage error (exit 2). Refused, exit 1,
nothing changed: "refused: this name is not held back" (none, or
released and free already); "refused: this name is registered; close it
first"; "refused: no gateway's zone holds this name"; "refused: the CAA
records that govern the name, at it or the nearest above it in its zone,
do not forbid every authority to issue for it; make them do so, then
release"; "refused: the name's CAA records could not be looked up, or the
resolver did not vouch for them; nothing was changed"; "refused: this
host's clock is before the name's last holding; nothing was changed";
and, without the flag, for a name released and not yet free,
"refused: this name is released already; it is free from <time>". It
prints `name <name> is released; another machine may have it from
<time>`, or `name <name> is released now` when it is free at once. With
`--accept-old-certificates` (never skipping the CAA check) it prints
`name <name> is released now` and, on standard error, "the old machine
may still hold a certificate for this name, valid until at most <time>;
whoever holds that machine's keys, with the gateway or the network path,
can serve this name in place of its new machine until then". It records
one action, and signs and pushes nothing. Once the name is free, `open
--name` and `machine wildcard` accept it for any machine and print the CAA
record naming the new account, which `verify` requires.

**`list`** prints one line for each portal, by name, of fields separated
by one space, `-` for an empty one: the name; its machine; the
destination (`port:<n>` or the socket's whole path); `open` or
`restricted`; the route as `<METHODS>:<path>`; its largest body in bytes;
`active` or `pending`; `unlisted`; then `keys <k> links <l>`. A wildcard
shows `*.<label>.<zone>`, its machine, `wildcard`, `-` for access, route
and body, its state, and counts of 0. A wildcard portal shows its
`*.<label>.<zone>`, its machine, its destination, `open`, no route or
body, its state and counts of 0: `*.sites.example.test jail
/run/router/http.sock open - - active - keys 0 links 0`. Names and paths
are printed whole.
`list --held` prints instead one line for each held-back name, by name:
`<name> <machine> closed <time> held`, or `… closed <time> free from
<time>` once released; the machine is that of the last holding, `-` once
that machine, with those keys, is gone.

**`key add <portal> [--file <path>] [--ttl …]`** is refused, before the
key is read, for a wildcard, an open portal ("refused: this portal is
open; keys and links are for a restricted portal"), a pending one, and a
machine whose grant holds 2,000 keys (`grant.MaxKeys`). It reads at most
4,096 bytes, never from the command line:

- from `--file`: opened with `O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC`
  and judged by `fstat` of the open descriptor, never the path; refused
  unless a regular file owned by the effective uid with no group or other
  bits ("make it mode 0600 or 0400"); symbolic links, FIFOs and a swap
  between check and read are so refused;
- else from standard input when it is not a terminal;
- else from the prompt `key (not shown): `, with echo and the quit and
  suspend characters turned off.

The input is one line: one line ending, `\n` or `\r\n`, is removed from
its end, and anything after the first line ending is refused. A key
outside the bounds is refused in words that give the bounds and never
the input ("refused: a key is 32 to 512 bytes, each from 0x21 to 0x7E
(visible ASCII, no space), on one line"); a key already listed on the
machine is refused, naming its identifier. The key goes nowhere but into
its hash. Standard output gets the identifier alone; standard error says
when it expires and that a key must be random.

**`key generate <portal> [--ttl …]`**, with the same refusals, prints the
key alone on standard output and, on standard error, its identifier and
expiry, how a program sends it, and that it is shown once and kept
nowhere.

**`link generate <portal> [options]`** prints the link alone on standard
output and, on standard error, its identifier, expiry, uses, session and
idle. Out of bounds (§6): "the link's options are not allowed: ttl and
session up to 7 days, uses 1 to 10, idle up to the session"; "the payload
is at most 128 bytes of printable ASCII, not beginning or ending with a
space". A portal holds at most 16 links (`grant.MaxLinksPerPortal`) and a
machine's grant 300 (`grant.MaxLinks`); keys and links are counted apart.

**Nothing is shown that was not signed and accepted; nothing is kept that
was not shown.** `key add`, `key generate` and `link generate` record the
credential, sign and push (the push's lines going to standard error), and
print the secret only once the gateway has accepted a grant that lists
it. If the push does not go through, or the gateway leaves the machine
out, the record is removed and pushed again without it, and the command
says what is true ("the gateway did not confirm the machine's grant with
it…") and exits 1. If the secret cannot be written to standard output, its
record is removed the same way.

**`key list`** prints, for each key, `<id> made <time> expires <time|never>
<generated|added>`; never a hash. **`link list`** prints `<id> made <time>
expires <time> uses <n> left <n|?> sessions <n|?> listed until <time>
payload <quoted|->`, and then when the machine last reported them.
**`key revoke`**, **`link revoke`** take a *prefix* of an identifier, of
8 to 32 lower-case hex digits, or `--all`: a prefix that matches no
credential or more than one is refused, and one that matches exactly one
revokes it (so 8 digits name a key if no other key begins with them); they say that the credential ends when
the machine receives the grant, and push. **`revoke <portal> --keys |
--links | --all`** ends every key, every link and its sessions, or both,
and pushes; exactly one flag.

**Short portal names.** `<portal>` in `verify`, `revoke`, `key …`, `link
…` and `close` is resolved over every registered portal, in this order:
(1) a name that is exactly the argument; (2) an argument of digits: the
portal on that port; (3) the portal whose socket path is the argument or
ends in `/` and the argument; (4) except for `close`, the portal whose
name begins with the argument. The first step that matches exactly one
portal wins; one that matches more refuses, "refused: more than one
portal matches; give more of the name"; none at all, "refused: no portal
matches". When a short form was used, `portal <full name>` is printed on
standard error before the command acts.

**`status [<gateway>]`** reads back each gateway's status through the
locked account and prints, for each machine, from the gateway's word and
the newest valid report:

```
gateway <g>: read back
machine <m>: the gateway says <connected|not connected>, last connected <time|never>, displaced <n> times (the gateway's word)
machine <m>: newest report made <time>, seen <time>, state created <time>
machine <m>: holds grant serial <n>, <the newest issued | issued, but not the newest (serial <n>) | never issued by the registry …>
machine <m>: holds tunnel statement serial <n>, <…>
machine <m>: refusals <a>, displacements <b>, alarms <c>
machine <m>: last refusal at <time> of a <grant|statement>, serial <n>, reported [<reason>]
machine <m>: certificate <name>[ (wildcard)]: expires <time|never>, last attempt <time|never>, failures <n>[, last error reported [<text>]]
machine <m>: serves <name>: <open|restricted>, socket <path>, path <word>[, last connection <word>]
machine <m>: serves <name>: <open|restricted>, port <n>, reachable by any local account[, last connection <word>]
machine <m>: <its two choices, as machine add prints them>
machine <m>: <its report says its unit does not confine the network | its start-up test found that its unit confines the network>
machine <m>: <portal>: keys <k>, links <l>, sessions <s|?>
machine <m>: links first listed before grant serial <n> are refused: its record of links was lost
```

A wildcard portal is served as `serves *.<label>.<zone>: open, socket
<path>, path <word>`. The line on the network is printed when there is a
report, followed by the finding of `check` (below) when the report and
the registry disagree. A report with no network field is from a blue
that found its unit confining the network at its start (§8, "The
confined machine"); the line printed for it is "its start-up test found
that its unit confines the network". Also printed: a line about ports when a restricted
portal is on one, and lines
when the gateway relayed what is not the machine's report, a report older
than one seen, or one dated ahead. Words come from §6's fixed list;
names and paths are printed whole, other text from a report cleaned. It
exits 1 when a gateway could not be read.

**`check [--notify <program>]`** prints one line for each finding and
exits 1, or prints "nothing needs attention" and exits 0. With
`--notify`, the program is checked first (exit 2 if it cannot be used)
and given the findings on standard input. It finds, for each gateway:
a status that could not be read; a change pending or a push refused or
not delivered; the zone's CAA record not the single one that forbids
issuance, its name servers or DS records not the ones recorded, or a
lookup that failed or was not vouched for. For each machine: a relayed
report that is not its own or is older than one seen; no entry in the
gateway's status though its grant was accepted; no report a day after
pairing, or a newest report more than a day old, or dated more than two
minutes ahead (`registry.MaxReportAhead`); no grant signed for it for
more than 26 hours ("is portalgun-push.timer running?"); a grant or
statement not the newest more than an hour after the newest was signed,
or one the registry never issued; a grant past half its life; counts of
refusals, displacements or alarms risen since the last check; a new
state; the gateway's count of displacements risen; disconnected for more
than three days by the gateway's word; its grant left out of the last
push; a certificate with less than two days left or three failures in a
row; a report that says its unit does not confine the network, worded
by whether it was set up with `--allow-unconfined` ("its report says its
unit does not confine the network, as it was set up to allow
(--allow-unconfined); set it up again, without that flag, on a host that
confines it") or not ("the registry and its report disagree: it was set
up to run only where its unit confines the network, and its report says
its unit does not: a compromised blue there reaches whatever the host's
network reaches"), and one set up with `--allow-unconfined` whose report
says otherwise ("the registry and its report disagree: it was set up
with --allow-unconfined, and its report does not say so; set it up again
without that flag"); and for each active
portal, a wildcard portal included, records that are no longer right,
or no certificate reported for it an hour after it became active.

**The notify program** (and blue's alarm program): an absolute, clean
path with no symbolic link anywhere; a regular executable file owned by
root or the account that runs it, writable by nobody else; every
directory above it owned by root or that account and not writable by
others, or root's with the sticky bit. It is run with no arguments, an
empty environment and `/` as its directory, gets its lines on standard
input (printable ASCII, at most 500 bytes a line, `notify.MaxLine`; at
most 1,000 lines), and is stopped after 30 seconds
(`notify.DefaultTimeout`).

**`push [<gateway>]`** signs every grant and statement and pushes them,
naming the statement it believes the gateway holds (§10). When the
gateway holds a statement this registry signed but not the one expected
(an answer lost on the way back), it pushes once more naming that one.
Otherwise it says the registry and the public host disagree, "as a
registry restored from a backup looks", and stops. **`push --take-over
[<gateway>]`** pushes naming nothing, after showing what that means and
reading the words `take over`. **`push --reset-clock`** shows the newest
signing time on record and the clock's, reads the word `reset`, resets
both the signing time and the serial number to the clock's, and pushes.

### portal-blue

```
set-up, once
  setup <invite> --agree-tos [--state <dir>] [--production | --authority <url>]
        [--authority-roots <file>] [--caa-identity <name>] [--allow-ports]
        [--allow-unconfined]
  wildcard-issuer (--production | --authority <url>) --agree-tos [--state <dir>]
        [--authority-roots <file>] [--caa-identity <name>] [--profile <name>]
upkeep
  run [--state <dir>] --dial <address:port> [--alarm <program>]
  check-state [--state <dir>]
  help [<command>]
```

`--state` defaults to `/var/lib/portal-blue`. The commands belong to the
account the service runs as (`check-state`, which changes nothing, also to
root). Blue has no other command: it listens on
no port and dials nothing but its gateway (§7, "What blue opens"), and
what a machine serves is read with `portalgun status`.

**Every command reads `config.json` first.** Of another format, it exits
1 with "the state directory is of another version of portalgun; nothing
was changed", before it opens, creates or removes any other file. `run`
and `wildcard-issuer` refuse a state directory that was never set up,
before touching it: "the state directory has no configuration; run
setup".

**`check-state`** is that first read alone, and changes nothing: it opens
`config.json` read-only, without following a symbolic link or waiting on a
FIFO, takes only a regular file within its size limit, and reads nothing
else in the directory. It exits 0 for a configuration of this version or
none, and otherwise 1 with the sentence above or "a configuration file in
the state directory cannot be read". `install-blue.sh` runs it as root on
the real state directory before it installs anything; it no longer copies
the file, as a copy of a FIFO the service's account made would wait for
ever (stage (ii) security review).

**`setup`** opens the authority's account: **Decided** (owner,
2026-11-18): the staging authority's, unless `--production` selects the
production authority or `--authority` another (the two cannot be
combined; there is no `--staging`, and giving it is a usage error like
any unknown flag). `wildcard-issuer` takes `--production` or
`--authority` in the same words. `setup` has
`--agree-tos` required ("opening the certificate account means accepting
the authority's subscriber agreement; pass the flag that says so"). It
takes the authority's CAA name from its directory, or `--caa-identity`.
It prints the pairing string alone on standard output. Run again on a
directory with an account it prints the same string and changes nothing;
with another invite or authority, or another choice below, it refuses
("the state directory was set up with another invite or authority;
nothing was changed"). It reuses key files already in `keys/`.

**The two choices at setup** (proposal 4, D-1; decided by the owner
2026-11-18, §6). Without flags the machine takes sockets only and runs
only where its unit confines the network. `--allow-ports` lets its
portals lead to ports as well (§6, "Ports"); its unit then needs
`allow-ports.conf` (§15). `--allow-unconfined` lets it run on a host
whose unit does not confine its network: `run`'s start-up self-test then
lets it start, and every report says `"network":"unconfined"` (§8, "The
confined machine"); without it, `run` refuses to start on such a host.
Both are written to `config.json` and carried in the pairing string; no
flag of `run` changes them.

**`wildcard-issuer`** prints the second authority's terms of service on
standard error, then, with `--agree-tos`, opens the second account and
prints the account line on standard output, and on standard error to give
it to `portalgun machine issuer-account <machine>   (the line on standard
input)` and to restart the service.
`--staging` is refused there. Run again with the same settings it prints
the same line; with others it refuses.

**`run`** is the service. `--dial` is required: the gateway's address
and the tunnel's port, one IP address and a port, `192.0.2.10:443` or
`[2001:db8::10]:443`, at most 64 bytes: no name, no zone, not an
IPv4-mapped IPv6 address, not the unspecified address, not port 0
(`parseDial`). Without it, or with anything else, `run` prints its usage
and exits 2, having read nothing. Blue dials the tunnel there (the name
it expects stays `tunnel.<zone>`) and the relay at the same address on
port 80 (`relayPort`); it resolves no name. Then, before anything else,
the start-up self-test (§8, "The confined machine"): on a host whose unit
does not confine the network, a machine set up without
`--allow-unconfined` prints "portal-blue: the unit does not confine the
network; nothing was started; only a machine set up with
--allow-unconfined runs on such a host" and exits 3 (its own status; the
unit does not start it again, §15). It logs to standard
error and prints nothing to standard output; it stops cleanly on
`SIGINT` or `SIGTERM`. Blue's unit gives `--dial` from `gateway.conf`
(§15).

**Blue's alarm.** Each alarm is a log line and, with `--alarm`, one line
`portal-blue alarm: <kind>[ <detail>]` to the alarm program (as the notify
program above), and one more on the report's count. The program runs
inside blue's unit, confined as blue is, with its network: the gateway's
address and nothing else. So it must be local, writing the line to a
file in the state directory that the host forwards (`deploy/README.md`,
"Blue's alarms"); one that mails or posts fails, and blue logs "the alarm
program did not run to a good end". The kinds:

| Line | Raised when |
|---|---|
| `grant-overdue old` / `grant-overdue none` | the grant last accepted was signed more than two days ago (`overdueAfter`); or none was ever accepted and the state is that old |
| `refused grant` / `refused statement` | a grant or statement is refused |
| `clock-behind` | the wall clock is more than 300 seconds behind the floor |
| `certificate <name>` | a served certificate has less than two days left, or three attempts in a row failed (`*.<label>.<zone>` for the wildcard's) |
| `displaced` | the third displacement with no tunnel lasting ten minutes between |
| `links unread` | the links file could not be read at start, or is older than the memory records |
| `links unsaved` | a change to links or sessions could not be saved |
| `links full` | a confirmation found the record of spent uses full |
| `memory unsaved` | the grant in force or the statement held is not recorded |
| `unconfined` | `run` refused to start: the unit does not confine the network, and the machine was not set up with `--allow-unconfined` (sent from `run` itself, as nothing was started; not on any report) |

A condition is raised when it appears and again each day it lasts; an
event when it happens; neither kind more than once an hour for one key (a
certificate's name, a links detail). Lines wait for the program in a
queue with room for one of each kind, four certificates and three links
lines; one that finds no room is logged and counted, and not passed on.

### portal-red

```
portal-red init --zone <zone> --admin-key <key> [--state <dir>] [--new-key]
portal-red run [--state <dir>] [--spool <dir>] [--listen <addr>] [--listen-http <addr>]
               [--listen-dns <addr>]
portal-red receive [--spool <dir>]
```

None is for daily use: `gateway add` runs them on the host.

- **`init`** makes the tunnel key, records the zone and the admin's key,
  and prints the tunnel key's public half. Run again with the same values
  it prints the same key; with others it refuses ("the state directory was
  initialised with another zone or admin key"). `--new-key` replaces the
  key and forgets the pushed files and status records.
- **`run`** is the service: `--listen` (`:443`), `--listen-http` (`:80`,
  the redirect and the machines' relay to their authorities, §10 "The
  relay request"; empty turns both off, and machines then get no
  certificate), `--listen-dns` (no default: without it red answers
  no DNS, and says once that wildcards cannot get certificates). The DNS
  address must be one IP address and a port, not all addresses, and
  bindable for UDP and TCP when red starts, or `run` exits 1. Defaults:
  `--state /var/lib/portal-red`, `--spool /var/spool/portal-red`.
- **`receive`** is the one command the locked account runs. It reads the
  command SSH recorded (`SSH_ORIGINAL_COMMAND`), which must be exactly
  `status` or `push <what it replaces>` (§10); anything else is "command
  refused" and runs nothing.

## 10. Formats and protocol

### General rules

**Decided.**

- Everything is JSON. **One spelling**: a payload, an envelope, a pushed
  file, an answer or a pairing string is accepted only if it is byte for
  byte what the program itself would write for the same content. So no
  unknown field, no repeated field, no field out of order, no second
  spelling of a number or a string, no spare space; lists with a natural
  order are in it. Times are whole seconds since 1970.
- **Signed envelopes** (`internal/signed`) are exactly
  `{"payload":"<base64url>","signature":"<base64url>"}`, base64url without
  padding and with no stray bits. The signature is over a prefix for the
  kind followed by the payload: `portalgun grant\n`, `portalgun
  statement\n`, `portalgun report\n`, so one kind is never accepted as
  another. The algorithm is the kind's, never a field's: grants and
  statements are ECDSA on P-256 with SHA-256 (what a TPM offers, §12),
  written as 64 bytes, the two numbers at fixed length with the second not
  above half the curve's order; reports are Ed25519. Public keys have one
  form: the admin's the 65-byte uncompressed point, the others Ed25519.
- **The hash** of a grant or statement is the SHA-256 of its payload, in
  base64url (`grant.Hash`).
- **Hostile input.** Every parser of bytes from another machine has a size
  limit, never panics, has a fuzz test, and returns errors that hold no
  part of the input.

### Versions, and another version

| What | Number | Constant |
|---|---|---|
| Grant, statement, report, pushed file | format 5 | `grant.Format` |
| Registry | schema 14 | `registry.SchemaVersion` |
| Blue's `config.json` | format 3 | `configFormat` (`internal/blue`) |
| Blue's links file | version 4 | `stateVersion` (`internal/link`) |
| Pairing string | format 2 | `pairing.PairFormat` |
| Invite, account line | format 1 | `pairing.Format` |
| Red's answer to a push, its status, its status records | format 1 | `push.Format`, `push.StatusFormat` |
| The tunnel | `portalgun-tunnel/1` | `tunnel.Protocol` |

**Decided (2026-11-18): a hard cut, with no upgrade path.** "Finally, I
want this to be a hard-cut change. No legacy code or fallback code." A
program reads one format of each thing and refuses any other by its
number, unread: a payload of another format is `grant.ErrFormat`; a
registry of another schema is refused before anything is touched (§9);
a blue state directory whose `config.json` is of another format is
refused before any other file is opened (§9); a links file of another
version is treated as lost (§6). No payload, string or hello carries a
list of formats, and nothing negotiates one. A change to any stored or
sent form takes a new number (§15). Phase P's stage (ii) is one such cut:
grant format 5 (the wildcard entry, `authorities`, the sockets-only
reason, the report's `served[].wildcard` and `network`), registry schema
14 (the wildcard portal, the machine's two choices, each holding's
authority), `config.json` format 3 and pairing string format 2, all
together; the machines are set up again for it (§15).

### The grant

`{"format","portal","portal_key","tunnel","serial","signed","expires",
"credentials_until","wildcard"?,"wildcard_issuer"?,"authorities"?,
"entries"}`, at most
512,000 bytes (`grant.MaxGrant`). (`portal` and `portal_key` are the
machine's name and key: the field names are older than the word
"machine".)

- `portal`: one label. `portal_key`: an Ed25519 key. `tunnel`:
  `tunnel.<zone>`; the zone is not a field. `serial`, `signed` at least 1;
  `expires` after `signed`; `credentials_until` after `signed`, at most
  `expires` and at most seven days after `signed`.
- `wildcard`: the wildcard's label, one label, not reserved.
  `wildcard_issuer`: an account address, only with a wildcard, and then
  every fixed entry is unlisted.
- `authorities`: the hosts of the machine's account addresses, which
  the admin derives from its first and, if it has one, second account,
  keeping only hosts of the build's table of known authorities (Let's
  Encrypt's production and staging directories,
  `registry.KnownAuthorityHost`): the pairing string that supplies those
  addresses is the machine's word, and must not choose what the relay
  dials (stage (ii) security review, finding 8). At most two
  (`grant.MaxAuthorities`), each a name in canonical form (lower case, no
  port, no trailing dot; an address given as a number is left out),
  strictly ascending; omitted for none, as for a test authority. Red
  relays a machine only to these hosts, and blue asks the relay for no
  other (§10, "The relay request"); red still refuses every address that
  is not public, whatever the list says.
- `entries`: never null, at most 40 (`grant.MaxNames`), static, fixed and
  wildcard entries together, ascending by name, no name twice. Each is
  `{"kind","name","access","port"|"socket","issuer"?,"route"?,
  "unlisted"?,"keys"?,"links"?}`:
  - `kind` `static` (one label under the zone, not reserved, not the
    wildcard's label), `fixed` (one label under `<wildcard>.<zone>`) or
    `wildcard`, a wildcard portal, named `<label>.<zone>`: one label under
    the zone, not reserved, not the grant's `wildcard` label, no static
    entry's name; open; no `route`, `unlisted`, `keys` or `links`; its
    `issuer`, if present, an account address, and no other kind of entry
    has one. Its name is one of the grant's claims, so red's `name-held`
    refuses two grants holding one label. It covers each name exactly one
    label under its name, never the name itself or a deeper one
    (`Grant.Lookup`, `grant.Parent`); a static or fixed entry covers its
    own name exactly;
  - `access` `open` or `restricted`;
  - exactly one of `port` (1 to 65535) and `socket` (a plain path, §6);
  - `route` `{"path","methods","max_body"}` (§6);
  - `unlisted` only on a fixed entry whose label is 26 characters of the
    random alphabet, and whose access is restricted;
  - `keys` `[{"id","hash","expires"?,"minted"?}]` and `links`
    `[{"id","hash","since","expires","uses","session","idle","payload"?}]`,
    only on a restricted entry, each ascending by `id`; at most 16 links
    on an entry; at most 2,000 keys and, apart, 300 links in the grant;
    no identifier and no hash twice in the grant. Their rules are §6's.

### The tunnel statement

`{"format","tunnel","tunnel_key","serial","signed","expires"}`, at most
4,000 bytes (`grant.MaxStatement`).

### The report

`{"format","portal_key","time","state_created","grant"?,"statement"?,
"certificates","last_refusal"?,"links","links_from"?,"counts","served",
"network"?}`,
at most 256,000 bytes (`grant.MaxReport`), signed by the machine. A report
not valid in any part is refused whole.

- `grant`, `statement`: `{"serial","hash"}` of what the machine holds; the
  grant only while it is in force.
- `certificates`: for each certificate served, ascending by name, a
  name's own before its wildcard's: `{"name","wildcard"?,"not_after"?,
  "last_attempt"?,"failures"?,"last_error"?}`; `last_error` at most 200
  bytes of printable ASCII, one of blue's fixed texts.
- `last_refusal`: `{"what":"grant"|"statement","serial"?,"reason","time"}`,
  the reason 1 to 100 bytes, one of §4's fixed reasons.
- `links`: `{"id","used","sessions"}` for each link the grant in force
  lists, at most 300, `used` 0 to 10, `sessions` 0 to 1,024.
- `counts`: `{"grants_refused","displacements","alarms"}` since the state
  was created; `grants_refused` counts statements too.
- `served`: for each portal served, ascending by name, at most 40
  (`grant.MaxServed`): `{"name","wildcard"?,"port"|"socket","path"?,
  "connect"?}`; for a wildcard portal `name` is its `<label>.<zone>` and
  `wildcard` is `true`; `path`, the last walk's
  word, present exactly for a socket; `connect`, the last connection's
  word, if there was one. A word outside §6's fixed list is refused.
- `network`: absent, or `unconfined` (`grant.NetworkUnconfined`) for a
  machine set up with `--allow-unconfined` whose start-up self-test found
  the network not confined (§8, "The confined machine"); any other word
  is refused. Absent means the test found it confined.

Nothing in a report names an account or a uid, or is free text from red,
a browser or the authority.

### The pushed file

`{"format":4,"statement":<envelope>,"grants":[<envelope>,...]}`, at most
16,000,000 bytes (`grant.MaxPushed`); the admin refuses to push one
larger. Red checks it (`grant.OpenPushed`, `internal/red/service.go`), in
this order, and answers with the fixed reason:

1. The push names what it replaces (below); another than red holds:
   `held-differs`.
2. The file's size (`size`), spelling (`spelling`) and format
   (`format`); its statement opens under the admin's key and names red's
   own tunnel key (`statement`).
3. The statement is judged as blue judges one (§4, rules 5 to 10) by red's
   clock: `lifetime`, `future`, `expired`, `older` (a lower serial, or the
   same serial with another statement).
4. Each grant alone: it opens and parses (`signature`, `form`), names the
   statement's tunnel (`tunnel`), is not for a machine key an earlier grant
   took (`portal-key-taken`), holds no name or wildcard an earlier grant
   holds (`name-held`), and was signed at the statement's signing time
   (`other-push`): the admin signs one push at one time, so nobody can put
   an old grant beside a new statement. A grant that fails is left out, and
   the others stand.
5. Red writes the file (`state` if it cannot), keeping the one before as
   `pushed.prev`, and puts it in force in one step.

A refused file changes nothing. A red that holds nothing accepts any
file within its life. When the stored file will not load at start, red
serves nothing until a push, and holds the statement it can read from
the file, or from the one before, so that the rule of what a push
replaces still holds.

**A push says what it replaces.** The locked command is `push <expect>`,
where `<expect>` is the hash of the statement the admin believes red
holds (exactly 43 characters, a SHA-256 in the unpadded URL-safe
spelling; 42 or 44 is refused, and the spool is not created), `none`, or
`any` (from `push --take-over`). Red refuses a push
naming another statement than the one it holds, and says which it holds.

**Red's answer** is one line, at most 64,000 bytes (`push.MaxAnswer`):
`{"format":1,"file","result":"accepted"|"refused","reason","held",
"left_out":[{"index","reason"}]}`, where `file` is the hash of the file
it is about and `held` the hash of the statement red holds afterwards.
The admin believes it only as far as it believes red: what a machine
holds is known from its reports. The locked account serves one request at
a time (a second push is answered `busy`), waits up to 30 seconds for the
service's answer, and gives up with no answer; the change then stays
pending.

**Red's status**, read back with `status`: `{"format":1,"time",
"portals":[{"portal_key","connected","last_connected","displaced",
"report"?}]}`, at most 16,000,000 bytes (`push.MaxStatus`) and 4,096
machines, ascending by key; reports are left out, largest first, until
it fits. Red's words (connected, displaced) can raise a finding and never
quiet one.

### Pairing strings

Each is one line, at most 2,048 bytes (`pairing.MaxLength`): a fixed
word, a full stop, and the base64url of a JSON object in its one
spelling. Space around a paste is dropped; nothing else is forgiven.

- **Invite** `portalgun-invite.`: `{"format":1,"tunnel","admin_key"}`.
- **Pairing string** `portalgun-pair.`: `{"format":2,"portal_key",
  "certificate_key","authority","account","allow_ports",
  "host_confines"}`: the certificate key's
  fingerprint is the SHA-256 of its public half in SubjectPublicKeyInfo
  form; `authority` is the authority's CAA name; `account` an `https`
  address of at most 508 bytes of characters a CAA record takes unquoted;
  `allow_ports` and `host_confines` the machine's two choices (§9), both
  always present. Format 1 is not read.
- **Account line** `portalgun-account.`: the second account, with the
  machine key it belongs to.

### The tunnel

- **Handshake.** Blue connects to `tunnel.<zone>` on 443 with TLS 1.3 and
  the protocol `portalgun-tunnel/1`, which is how red tells a tunnel from
  a browser. Each side presents a self-made certificate whose only purpose
  is to carry an Ed25519 key and prove possession of it; no authority is
  involved and names in them are ignored. Red looks the machine's key up
  in its grants and closes the connection, sending nothing, if it is in
  none. Because each key is proved inside the handshake, nobody between
  can relay one side's proof into a connection of their own.
- **The pace of tunnels** (proposal 4, P-C16; `internal/red/pace.go`).
  Once a machine has proven its key, red accepts its tunnel only within a
  pace for that key: a burst of four, then one every fifteen seconds
  (§11). A tunnel over the pace is closed then, before red sends it
  anything or displaces the machine's live tunnel; such refusals are
  logged at most once a minute in all, with how many went unlogged. A
  refused tunnel is not counted, and a key that leaves the pushed file
  takes its pace with it. Blue's own backoff (below) stays inside it.
- **Streams** (libp2p/go-yamux): red opens every stream; red closes any
  stream blue tries to open. The first is the control stream. Each later
  stream is one client connection: one line with the client's address,
  at most 64 bytes (`tunnel.MaxAddressLine`), then the client's bytes
  untouched. Blue accepts the address only as an address and a port.
- **Control messages**, each at most 720,000 bytes (`tunnel.MaxMessage`),
  `{"type","envelope"?,"value"?}`. Red to blue: `statement` (the first
  message, and again when it changes), `grant` (on connecting and when it
  changes), `displaced`, `challenge-served`. Blue to red: `hello`
  (carrying nothing), `report`, `challenge`, `challenge-withdraw`. A
  challenge value is 43 characters of base64url (`tunnel.ValueLength`).
  A message that does not parse closes the tunnel; so does a challenge
  from a machine whose grant holds neither a wildcard nor a wildcard
  portal.
- **Liveness.** Each side sends a keep-alive after 30 seconds with
  nothing to send, and declares the tunnel dead after 90 seconds with
  nothing at all received; anything received counts. The handshake, the
  first control message and each stream's opening line have 15 seconds.
  When red declares a tunnel dead it closes every stream on it and every
  client connection attached.
- **Flow control** for each stream, so that one slow client or large
  upload cannot stall the others; red never stops reading the tunnel
  because a client is slow. **Red's window budget** (proposal 4, P-C15;
  `internal/tunnel/memory.go`): what red holds for a stream is what the
  machine sent and red has not yet read, bounded by the stream's receive
  window; red counts every window of a tunnel, initial windows included,
  against that tunnel's budget (§11), and what the bytes cost beyond
  their count (§11, "Unread frames"). A stream whose initial window does
  not fit is not opened: nothing is sent to blue, the tunnel and its
  other streams carry on, and red closes the browser's connection. The
  window is given back when the stream ends, however it ends.
- **Displacement.** A second tunnel from the same machine key replaces the
  first: red sends the first `displaced` and closes it within a second.
- **Reconnection.** Blue tries again after a delay starting at one second
  and doubling to sixty (`defaultReconnectMin`, `defaultReconnectMax`),
  each wait random between half the delay and all of it; a tunnel that
  lasted a minute puts the delay back to one second. A displaced blue
  waits the longest delay; three displacements with no tunnel lasting ten
  minutes between them (`defaultDisplacedRun`, `defaultDisplacedCalm`)
  raise `displaced` and keep it at the longest delay until one does. It
  never stops: a hostile red must not be able to switch a blue off.
- **Which machine a name leads to.** Red routes a name to the machine of
  the first grant in the file whose static or fixed entry holds it
  exactly; else, for a name with no route of its own, to the machine of
  the first grant whose wildcard portal is the name with its first label
  removed; else nowhere. That grant's own `Lookup` has the last word, so
  that red and blue agree on what an entry covers.
- **A grant that removes a name** makes red close that name's connections
  and refuse new ones, and makes blue close them too (§6). Dropping a
  wildcard portal closes every connection under its label, and none of
  the machine's other names.
- **A grant that changes a name's entry**, its destination, its access or
  its route (path, methods or largest body), makes blue close every
  connection of that name (proposal 4, P-B9): blue cannot judge a request
  already forwarded, or a WebSocket already upgraded, against a new route.
  For a wildcard portal that is every connection under its label, one
  entry. Red's routes are by name only and do not change.

### The relay request

The request a machine sends to its gateway's port 80 to reach its
certificate authority (proposal 4, D-12; `internal/red/relay.go`, whose
first comment is the wire, and `internal/blue/relayproxy.go`). It passes
between programs upgraded together and is not a versioned format: a
build reads exactly this and refuses anything else.

Blue's HTTP transport, given the proxy address
`http://<key>:<m>.<nonce>.<signature>@<gateway address>:80`, sends on a
new TCP connection:

```
CONNECT <host>:443 HTTP/1.1
Host: <host>:443
Proxy-Authorization: Basic <base64 of "<key>:<m>.<nonce>.<signature>">
```

- `<host>` is a name in canonical form (lower case, no trailing dot, not
  an address), and the target is exactly `<host>:443`.
- `Proxy-Authorization` appears once, `Basic`, one space, standard base64
  with padding, at most 256 bytes. `<key>` is the machine key as the
  pushed file spells it (43 characters); `<m>` the unix minute blue
  signed in, `floor(seconds / 60)`, decimal, one to ten digits, no
  leading zero; `<nonce>` 16 bytes blue draws from `crypto/rand` for this
  credential alone, as base64url without padding (22 characters);
  `<signature>` the Ed25519 signature by that key over the ASCII bytes
  `portalgun-relay|<host>|<m>|<nonce>`, no newline, as base64url without
  padding (86 characters). The minute travels in the credential so that
  red can refuse a stale one before any signature work, and then checks
  exactly one signature.
- Blue makes a new credential each time its transport opens a connection
  to the relay, and never gives one twice (§5). A credential of any other
  form, the one without a nonce among them, is refused.
- Other headers and any body are not read.

Red checks, cheapest first; the first that fails answers with the status
and its one word as the body, `Connection: close` (and, for 407,
`Proxy-Authenticate: Basic realm="portalgun-relay"`), dials nothing and
closes. **Every refusal before the signature of a machine in the pushed
file in force has verified is one answer, `407 credential`**, whatever
failed, so that a stranger cannot tell an unknown machine, an unlisted
host, a stale minute, a bad signature, a credential taken before, a
malformed request or a gateway that relays nothing apart, nor learn which
machines red knows or which hosts their grants list. Red logs the reason
(the word in parentheses below); refusals after the signature keep their
own words (`relayAnswerWord`, a pure function):

| Status | Word answered (reason logged) | When |
|---|---|---|
| 407 | `credential` (`relay`) | no red behind port 80, or no pushed file in force |
| 407 | `credential` (`target`) | the target is not `<host>:443` with `<host>` in canonical form |
| 407 | `credential` (`credential`) | `Proxy-Authorization` missing, repeated, not `Basic`, not its one spelling, too long, or not `<key>:<m>.<nonce>.<signature>` |
| 407 | `credential` (`machine`) | the key is no machine's in the pushed file in force |
| 407 | `credential` (`host`) | `<host>` is not in that machine's grant's `authorities` |
| 407 | `credential` (`minute`) | `<m>` is more than five minutes from red's (`relayMinuteSlack`, the 300 s of blue's clock slack) |
| 407 | `credential` (`signature`) | the signature does not verify |
| 407 | `credential` (`replay`) | red took this machine's credential with this nonce before |
| 429 | `limit` (`open-machine`, `open`, `pace`, `seen-full`) | the machine has 4 relays open, red 64, or the machine has opened its hour's 64, or red keeps as many nonces as it may (§11) |
| 502 | `dial` (`dial-<why>`) | `<host>` did not resolve, every address it resolved to is refused, or the connect took over 10 s |

Red resolves `<host>` with its own resolver and judges, in the dialer's
`Control`, the address it is actually connecting to (so no answer that
changes between lookup and connect gets past): it refuses an address that
is unspecified, loopback, private (RFC 1918, `fc00::/7`), link-local,
CGNAT (`100.64.0.0/10`), multicast, reserved, a documentation or
benchmarking range, IPv4-mapped, NAT64, 6to4, Teredo, an IETF protocol
assignment, IPv6 outside `2000::/3`, and red's own addresses (its
interfaces', the one the request arrived on, and its DNS address); one
pure function, a row per range (`relayRanges`). A port other than 443 is
never dialled. On success red answers exactly `HTTP/1.1 200 OK` and an
empty line, then copies bytes both ways, unread and unlogged, until a
side closes, a limit of §11 is reached, or the machine's grant leaves
the file in force or stops listing `<host>`. A request that is not
`CONNECT` gets port 80's other answers (§11); `CONNECT` is judged before
port 80's rule against credentials in clear.

**Each credential is taken once.** Once a credential's signature verifies,
red keeps its (machine key, nonce), before the limits are judged, and
refuses the same pair again (`replay`), so a credential seen on the path to
port 80 cannot be used again, and one the limits refused cannot be used
later. A pair is forgotten only when its `<m>` is more than five minutes
from red's minute and eleven minutes (`relaySeenKeep`) of red's measured
time have passed since it was taken: then no clock step brings it back.
Red keeps at most 128 pairs for one machine and 4096 in all
(`relaySeenPerMachine`, `relaySeenMax`, §11); with no room it refuses the
new credential (`limit`) rather than forget a pair that could still be
used. A machine leaving the pushed file does not forget its pairs. This
defeats a passive observer, not one on the path who races the machine's
own first use. The set is a pure structure with the caller's clock
(`relaySeen`, `internal/red/relayseen.go`). Refusals are logged at most
once a minute in all (`relayLogEvery`).

## 11. Limits and the data path

### The data path

**Decided.** What blue does to a request and to an answer, on every
portal (`internal/blue/proxy.go`):

- **Removed from a request**, by name lower-cased with each `_` read as
  `-` (some servers hand both spellings to a service as one): `forwarded`,
  `x-real-ip`, and every name beginning `x-forwarded-` or `x-portalgun-`;
  the same from announced trailers. Blue's changes are made after
  hop-by-hop headers are dropped, so a client cannot have one of blue's
  headers removed by naming it in `Connection`.
- **On a route, also removed**: `X-HTTP-Method-Override`,
  `X-HTTP-Method`, `X-Method-Override`, `X-Original-URL`,
  `X-Rewrite-URL`, `X-Original-Method`. The route is what blue checked; a
  service that obeyed such a header would act outside it. Without a route
  they pass.
- **Set on a request**: the host as checked; `X-Forwarded-For` with the
  client's address as red gave it, alone (an IPv4 address mapped into IPv6
  is given as IPv4); `X-Forwarded-Proto: https`; `Connection: close`; and
  the headers of §6 for a credential. **Decided (2026-11-12):** blue makes
  a new connection to the service for each request and asks the service
  to close it after the answer, so that no two requests share one and no
  answer reaches another client. A service behind a portal must honour
  `Connection: close`; every common server does.
- **Nothing added to an answer**: no `Via`, no `Server`, no content type
  guessed. **Removed from every answer**, a `101`, `1xx` answers and
  trailers included: any `Set-Cookie` whose cookie name (or, with no name,
  value), trimmed and in any letter case, begins `__host-portalgun.`; and
  `X-Portalgun-Answer` in any letter case. On a session's answer, the
  framing line of §6.
- **Upgrades.** A WebSocket's upgrade is a `GET` over HTTP/1.1 with one
  `Upgrade` value `websocket` and a `Connection` header naming `upgrade`;
  it is passed to the service. Every other upgrade is refused: after an
  upgrade the service talks to the client directly, past everything blue
  does. HTTP/2 offers no upgrade; extended `CONNECT` is refused with
  `CONNECT`.
- **TLS toward clients** is version 1.2 or later.

**Blue's own answers**, each a short fixed text with nothing of the
request in it, and a log line naming the portal and the rule:

| Status | When |
|---|---|
| 421 | the host is not the handshake's name (beyond a wildcard portal's siblings, §6), or the grant does not serve it |
| 405 | `CONNECT`; a method `/.portalgun/` does not take |
| 400 | an upgrade that is not a WebSocket's |
| 401 | a restricted portal, no credential (§6) |
| 403 | the rule on requests other pages cause; an unusable link (§6) |
| 404 | outside the route; a path under `/.portalgun/` that is not blue's |
| 408 | a request body slower than the limit below |
| 411, 413 | a route's body of undeclared length, or too long |
| 502 | the destination cannot be reached, or a socket is refused |
| 503 | too many requests in flight; the links' "Try again later" |
| 504 | the service has not begun to answer in time |

On a restricted portal they carry `Cache-Control: no-store`,
`Referrer-Policy: no-referrer` and `X-Content-Type-Options: nosniff`, and
blue's pages a content policy that loads nothing, runs nothing and
allows no framing; the 421 comes before the portal is known and carries
none. `X-Portalgun-Answer` marks exactly two answers given in the
service's place: the 401 (`session-required`) and the refusal of §6
(`refused`). An HTTP/1.1 request body that was declared and not sent is
ended by blue's own answer, and the connection closes after it.

### Blue's limits

**Decided**, each a default of `internal/blue/blue.go` unless named:

| Limit | Value | Constant |
|---|---|---|
| TLS handshake, from the stream's opening | 15 s | `defaultHandshakeLimit` |
| A challenge handshake (hello offering only `acme-tls/1`) | 5 s | `defaultChallengeHandshakeLimit` |
| Request headers | 15 s, 64 kB | `defaultHeaderLimit`, `defaultMaxHeaderBytes` |
| An idle connection | 2 min | `defaultIdleLimit` |
| The service begins to answer | 120 s, then 504 | `defaultServiceWait` |
| Connecting to the destination | 2 s, then 502 | `defaultConnectWait` |
| The service's answer headers | 64 kB | `defaultMaxHeaderBytes` (the same value as the request headers') |
| Slowest request body | 30,000 bytes in each 30 s of waiting for the client, then 408 | `defaultBodyRate`, `defaultBodyWindow` |
| Streams on one HTTP/2 connection | 100 | `defaultMaxStreams` |
| An answer that cannot move 4 kB toward the client | 30 s, then ended | `defaultWriteStall`, `writePiece` |
| Blue's own answers taken by the client | 2 s | `ownStall` |
| HTTP/2 sign of life, after the idle limit | 15 s | `defaultPingTimeout` |
| Requests in flight in one blue | 1,000, then 503 | `defaultMaxRequests` |
| Requests and WebSockets carried by keys, for one portal | 250, then 503 | `defaultMaxKeyRequests` |
| Sessions on one connection | 8 | `maxConnSessions` |
| Live sessions of a portal | 1,024 | `grant.MaxSessionsPerName` |
| Records of spent uses | 4,096 | `link.MaxSpent` |
| Browser streams of one tunnel | 1,000 | `tunnel` default `MaxStreams` |
| Unread data frames of one stream | 1,024 and one for each 256 bytes unread; the stream reset past it (red's "Unread frames") | `maxUnreadFrames`, `frameAllowance` (`internal/tunnel`) |
| What the tunnel's streams hold beyond their windows' bytes | 16 MiB; past it the streams holding the most are reset (red's "Unread frames") | `Config.ExcessMemory` (`internal/tunnel`) |
| `socket refused` log lines, for a portal | one a second; every name under a wildcard portal counts as the portal, logged as `*.<label>.<zone>` | `internal/blue/socket.go` |
| Memory of the service | 1 GB | `MemoryMax=1G` in `deploy/portal-blue.service` |

Only time blue spends waiting for the client counts toward the slowest
body: a service that reads slowly is not the client's fault. There is no
limit on a body's size or an answer's duration. A request holds a place
in flight only while it is forwarded, a WebSocket while it is open; blue's
own answers hold none. Refusals for lack of a credential, and the 503s,
are logged at most once a second for a portal (`busyLogEvery`). So is
each of blue's own answers (421, 405, 400, 404, 408, 413, 502, 504 and the
link pages' lines, "request answered by blue"): at most one line a second
for each served entry and rule, a wildcard portal counting as one entry
whatever names visitors invent under it, with `not_logged` counting the
lines left out (stage (ii) review, finding 7).

### Red's limits

**Decided** (`internal/red/limits.go` unless named). A connection at a
limit is closed with nothing sent, as every refusal at red is, so a full
house looks like a name that does not exist. A **source** is an IPv4
address or an IPv6 /64.

| Limit | Value | Constant |
|---|---|---|
| Time to receive the TLS hello; its size | 10 s; 64 kB | `defaultHelloTimeout`; `maxHello` |
| Connections in total | 2,000 | `defaultMaxConns` |
| Of them kept for connections waiting for their hello | 200 | `defaultReserve` |
| Waiting connections from one source | 8; its oldest closed for a new one | `defaultMaxWaitingPerSource` |
| Clients' connections from one source | 100 | `defaultMaxPerSource` |
| Connections to one machine / one name / one name from one source | 1,000 / 200 / 20 | `defaultMaxPerPortal`, `defaultMaxPerName`, `defaultMaxPerNameSource` |
| Challenge handshakes for one name / from one source | 8 / 3; the oldest closed for a new one | `defaultMaxChallengesPerName`, `defaultMaxChallengesPerNameSource` |
| Names under one wildcard portal, in every per-name limit above | one name, the portal's `<label>.<zone>` | `file.lookup` (`state.go`) |
| Tunnel handshakes / from one source | 64 / 4; the oldest closed for a new one | `defaultMaxTunnelHandshakes`, `defaultMaxTunnelHandshakesPerSource` |
| Tunnels accepted for one machine key | a burst of 4, then one every 15 s; logged at most once a minute | `defaultTunnelBurst`, `defaultTunnelEvery`, `paceLogEvery` (`pace.go`) |
| Receive windows of one machine's tunnel, initial ones included | 128 MiB: with no growth, the control stream and 511 browser streams at 256 KiB, so the 512th browser stream is refused; growth at most 64 MiB of it | `defaultWindowMemory`, `initialWindow`, `windowGrowthBudget` (`internal/tunnel`) |
| Unread data frames of one stream, at red and at blue | 1,024 and one for each 256 bytes unread; the stream reset past it; the tunnel ended at twice it, or past it before the application has the stream | `maxUnreadFrames`, `frameAllowance` (`internal/tunnel`) |
| What one machine's streams hold beyond their windows' bytes, at red: each unread frame's buffer rounding, 64 bytes for each of the most frames a stream held unread, and the unread bytes of a stream ended both ways | 16 MiB, an eighth of the windows; past it the streams holding the most are reset, the arriving frame's among them, before the frame is kept; the tunnel ended when there is no room but on a stream the application does not have yet | `Config.ExcessMemory`, `excessShare`, `frameOverhead` (`internal/tunnel`) |
| The same for all of one red process's tunnels | 64 MiB, an eighth of 512 MiB, the process's streams reset as above, each tunnel its own | `NewMemory` (`internal/tunnel`) |
| Frames a stream writes, at red and at blue | pieces whose buffers waste at most an eighth of their bytes, at most 64 KiB less the header; a last piece of 256 bytes or less a small write | `framePiece`, `pieceMin` (`internal/tunnel`) |
| Small writes on a browser stream sent at once, at red and at blue | four in each 2 ms, the rest together at its end; 16 KiB and more at once | `Config.Coalesce`, `coalesceBurst`, `coalesceSize` (`internal/tunnel`) |
| TCP keep-alive toward clients | after 60 s, every 15 s, ended after 4 unanswered | `limits.go` |
| Opening a stream to a machine; sending it a grant | 10 s each | `defaultOpenTimeout`, `defaultSendTimeout` |
| Challenge values for one wildcard; their life | 4; 10 min | `MaxChallengeValues`, `ChallengeLife` |
| Status records written for one machine | once a minute | `defaultStatusEvery` |
| Spool: a request is refused when more than this many wait (so nine can wait); entries read at a look | 8; 64 | `push.maxWaiting`, `push.nextBatch` |
| Reports handled from one machine's tunnel (blue sends at most one in ten seconds) | one a second; one sooner is dropped unread and counted, and the count logged when the tunnel ends | `defaultReportGap` |

**Red's memory for what machines send** (proposal 4, P-C15; decided by
the owner 2026-11-18, with P-C16, for stage (ii)). A wildcard portal lets
anyone open streams to a machine under invented names, so red budgets
receive windows per machine (the table above;
`tunnel.Config.WindowMemory`). `internal/tunnel` also has a budget
shared by every tunnel of one process, 512 MiB
(`tunnel.ProcessWindowMemory`, 2,000 connections at 256 KiB),
and red gives all its tunnels that one budget, made once for the process
(`internal/redcmd/redcmd.go`), so both budgets are in force. A stream
refused for its window (`tunnel.ErrMemory`) closes the browser's
connection and is logged as a busy machine is, "connection refused: limit
reached" with `limit=portal`, through a gate of its own for each machine
(at most once a minute, with `not_logged` counting the lines left out);
it is not counted as the machine's connection limit. Red's stranger line,
"tunnel refused" for a key that is in no grant, is gated the same way: at
most once a minute in all, with `not_logged`. The 512th stream of one
machine is tested at the gateway (`internal/red/memory_test.go`). The
budget counts the windows and what the streams hold beyond them (below),
so it is what they hold on the heap: one machine's tunnel at most
144.25 MiB, the process's at most 576 MiB and 512 KiB for each tunnel
(the control stream's window and one transient one, never refused).

**Unread frames** (proposals P-C15a and P-C15b, both ends, `internal/tunnel`,
`ledger.go`, `stream.go`). Each end reads the frame headers of the
multiplexer as they pass on the tunnel's connection, both ways, a pure
parser that trusts no length beyond the largest window (16 MiB), and
counts for each stream the data frames received that its application has
not yet read. A stream may hold unread at most 1,024 frames, and one more
for each 256 bytes it holds: frames of 256 bytes and more are never
limited, and small frames read as they come never pile up. A stream past
the limit is reset, alone, before another byte reaches the library; the
tunnel and its other streams go on. A stream past the limit before its
application has it, one that reaches twice the limit, and data on a
stream of this side's that it has not opened end the tunnel: no honest
peer does any of them. **What the frames cost** (P-C15b): each end
charges a stream, as each frame header passes and before the library
keeps the frame, its excess: the frame's buffer beyond its bytes (the
next power of two, at least 16 bytes), 64 bytes for each of the most
frames it held unread, and, once a FIN each way has given its window
back, its unread bytes; it gives the excess back as the application
reads. The excess counts against the tunnel's budget, 16 MiB at red and
at blue, and red's process's, 64 MiB. A frame that does not fit resets
the streams that hold the most, largest first and as few as will do, the
arriving one among them and the control stream only for its own frames,
before the frame reaches the library; with no room but on a stream the
application does not have yet, the tunnel ends. A stream reset by either
side, or by the tunnel's end, lets go of the library's stream, so its
buffers are freed even while the application holds the stream; a stream
the application has closed is counted until the library stops receiving
on it. Measured with every window full of frames of 1 to 65,535 bytes
and nothing read, the heap is within 1.2 per cent of the count
(`TestHostileFramesHeldWithinBudgetAtRed`, `AtBlue`). Each end writes in
pieces whose buffers waste at most an eighth: honest TLS records cost
2.5 per cent beyond their bytes, where whole they cost 73
(`TestHonestFramesCost`). Each
end also gathers a browser stream's small writes: a write of less than
16 KiB goes out at once only while fewer than four did in the last 2 ms
(`Config.Coalesce`), and the rest go out together at the end of those
2 ms, so a browser or a service that writes a byte at a time sends at most
five frames of 256 bytes or less each 2 ms, and one more for each 16 KiB
written (10,000 one-byte writes arrive as 9 frames in
`TestCoalescedTinyWrites`).

**Decided (2026-11-12): a full house.** A connection is *waiting* until
its hello is read, then a client's connection, a challenge handshake or
a tunnel in its handshake; a tunnel that is up counts nowhere. The total
counts waiting and clients' connections; clients' may fill it only to
200 short of it, so there is always room to wait in, and when it is full
the connection that has waited longest is closed for the new one. Tunnel
handshakes are counted apart from the total and the source's count, so
that a crowd cannot keep a machine from coming back. Red has no idle
limit of its own: blue's ends a connection at red too.

**Port 80** (`internal/red/redirect.go`): headers within 10 seconds and
at most 8 kB; 200 connections, 10 from one source. A request with an
`Authorization` header, in any letter case (`authorization`,
`AUTHORIZATION`), is answered `403` "a request with
credentials is served only over https" and never redirected: its token
has crossed the network in clear, and the client must fail loudly.
Otherwise a host that is a valid name under the zone, with a path and
query of at most 2,000 bytes, gets a `308` to the same address over
HTTPS, whether or not the name is granted, so that port 80 tells nobody
which names exist; anything else `400`. Each answer closes its
connection. A `CONNECT` request is the relay (§10, "The relay request"),
judged before the rule on credentials.

**The relay** (`internal/red/limits.go`). A relay keeps its port-80
connection's place, in all and for its source, for its whole life;
relays are counted apart from browsers' connections and never touch the
tunnel. So from one source address at most 10 relays are open at once
(port 80's `defaultRedirectMaxPerSource`), as well as the machine's 4,
and 64 in all.

| Limit | Value | Constant |
|---|---|---|
| Relays of one machine open at once; in all | 4; 64 | `relayMaxOpenPerMachine`, `relayMaxOpen` |
| Relays one machine may open | 64 at once, then one each 56.25 s (64 an hour) | `relayBurst`, `relayEvery` |
| Resolving and connecting | 10 s | `relayDialTimeout` |
| A relay with no byte either way | 60 s | `relayIdle` |
| A relay's whole life | 10 min | `relayLife` |
| Bytes each way | 4 MiB | `relayMaxBytes` |
| A credential's minute from red's | 5 | `relayMinuteSlack` |
| Credentials' nonces kept for one machine; in all; how long at least | 128; 4096; 11 min | `relaySeenPerMachine`, `relaySeenMax`, `relaySeenKeep` |
| The request head; its deadline | 8 kB; 10 s (port 80's) | `redirectMaxRead`, `defaultRedirectHeaderTimeout` |

An order through the certificate library is a few dozen HTTPS requests
of a few kB each, on one or two connections the library keeps alive; the
library asks for a credential only when it opens a connection, and its
HTTP/2 connection to the authority carries every request after the first
while it lives, so a new credential is a new relay and no more (§5). A
machine with the most
certificates, 41 due at once, stays under the hour's 64 relays and none
is refused (`TestRelayManyCertificatesEndToEnd` asserts fewer than 64 and
no refusal; it does not assert the number it measures). Measured against the test
authority (`TestRelayBurstWithinLimits`): eight names ordered at once
took one relay connection, one open at a time. There is no per-machine
pace of credential checks, which would let anyone who knows a machine's
key delay its renewals; port 80's per-source and total limits bound what
the checks cost.

**The DNS responder** (`internal/red/dnsserve.go`,
`internal/dnsanswer`). It runs while red serves a pushed file and has a
DNS address, whether or not a wildcard is granted, so that `verify`
reaches it first. With no DNS address red opens nothing and says nothing
of DNS, unless a grant holds a wildcard or a wildcard portal: then it
logs once that wildcards cannot get certificates. Before the first push
is loaded it answers nothing. **Decided** (owner, 2026-11-18): the
responder answers DNS only
once a pushed file is in force (the code's `wantDNS`); this replaces the
wording of 2026-11-14, "The responder runs whenever red has a DNS
address." It is authoritative for
`_acme-challenge.<label>.<zone>`, for any one valid label, and for
nothing else: a TXT question there gets every value held by a connected
machine whose grant holds that label, as its wildcard or as a wildcard
portal, with a lifetime of one second, or an empty answer; NS and
SOA get the delegation's own records (`tunnel.<zone>.`); any other type
an empty answer that carries the SOA in its authority section. Any other name, any name below a challenge name, another
class, a meta type, opcode or shape is refused; a response, an update and
a message under 12 bytes or over 512 are dropped. No answer is longer
than 512 bytes; a refusal or a truncated answer is never longer than its
question. Questions are counted, never logged.

| Limit | Value | Constant (`dnslimits.go`) |
|---|---|---|
| Answers a second to one source, UDP and TCP counted apart | 20 | `defaultDNSRate` |
| Sources remembered, each protocol | 4,096; a forgotten source gets no new share within the second | `defaultDNSRateSources` |
| Source over UDP; over TCP | IPv4 address or IPv6 /64; IPv6 /48 | `tcpSourceBits` |
| Full UDP answers a second, all sources together | 100 | `defaultDNSAnswerBudget` |
| TCP connections / from one source | 256 / 4 | `defaultDNSMaxTCP`, `defaultDNSMaxTCPPerSource` |
| A TCP connection: first question; life | within 1 s; 5 s or 8 questions | `defaultDNSTCPFirst`, `defaultDNSTCPLife`, `defaultDNSTCPQuestions` |
| Opening the listener again | 0.1 s doubling to 10 s | `dnsRetryFirst`, `dnsRetryMost` |

Over a UDP limit a question gets the truncated answer, which sends a
real resolver to TCP and costs a forger nothing; so what red can be made
to send at forged addresses is about 50 kB a second in all. The host's
firewall does not track or limit UDP port 53; it limits new TCP
connections to ports 53, 80 and 443 to 50 a second for a source, and
when its table of 65,536 sources is full it lets new sources through
(a forger must not be able to shut every new visitor out).

### Sizes

| Limit | Value | Constant |
|---|---|---|
| Grant | 512,000 bytes | `grant.MaxGrant` |
| Statement | 4,000 bytes | `grant.MaxStatement` |
| Report | 256,000 bytes | `grant.MaxReport` |
| Pushed file | 16,000,000 bytes | `grant.MaxPushed` |
| Control message | 720,000 bytes | `tunnel.MaxMessage` |
| Red's answer; red's status | 64,000; 16,000,000 bytes | `push.MaxAnswer`, `push.MaxStatus` |
| Pairing strings | 2,048 bytes | `pairing.MaxLength` |
| Names and portals for one machine | 40 | `grant.MaxNames` |
| Keys in one grant (none smaller for a portal) | 2,000 | `grant.MaxKeys` |
| Links in one grant; for one portal | 300; 16 | `grant.MaxLinks`, `grant.MaxLinksPerPortal` |
| A link's payload | 128 bytes | `grant.MaxPayload` |
| A key | 32 to 512 bytes | `key.MinKeyLen`, `key.MaxKeyLen` |
| `key add` input | 4,096 bytes | `maxKeyInput` |
| A key's life | 10 years | `grant.MaxKeyTTL` |
| A route's path; its body | 256 bytes; 16 MiB | `grant.MaxRoutePath`, `grant.MaxRouteBody` |
| A socket's path | 256 bytes | `grant.MaxSocketPath` |
| A wildcard portal's label | one label of 1 to 63 bytes, lower case, not reserved | `names.MaxLabel`, `names.Reserved` |
| Authorities in one grant | 2 | `grant.MaxAuthorities` |
| Portals served in one report, a wildcard portal's entry included | 40 | `grant.MaxServed` |
| A pasted pairing string or account line | one line; 2,048 bytes | `pairing.MaxLength` |
| The links file | 16 MiB | `link.MaxState` |
| Certificates in one report: one for each name of its own or wildcard portal, and one for the wildcard | 41 | `grant.MaxCertificates` |
| `check`'s findings about one machine, then one that says how many more | 20 | `admin.maxMachineFindings` |
| Lines given to the notify program, the last saying how many were left out | 1,000 | `notify.MaxLines` |

**Measured worst cases** (format 5). The largest valid grant (40 unlisted
entries, 2,000 keys and 300 links, two authorities of 253 bytes, every
name, path and payload at its largest) is 456,873 bytes, and
`TestWorstCredentialGrantFits` holds it to 480,000 against `MaxGrant`; a
wildcard portal, with no credential and no route, is smaller than an
unlisted entry. Its envelope fits a control message
(`TestLargestGrantFitsAMessage`). The largest valid report for 40 names is
69,492 bytes, within nine tenths of `MaxReport`
(`TestWorstReportFitsAtMaxNames`); wildcard portals count in the 40, so
the 41 certificates are unchanged. The admin measures each grant and
each file before it signs, and refuses one that would not fit ("the
machine's grant would be larger than
its limit; end some keys or links first").

**Decided by the owner (2026-11-18)** on these numbers: "300 is a very
low number, we can raise that number considerably." Keys and links are
not pooled.

**Clocks.** All three clocks must be right, as TLS and certificates
already require: blue and red allow two minutes of skew on a signing
time, and `check` finds a report more than two minutes ahead.

## 12. Keys

| Key | Made by | Kept | Used for |
|---|---|---|---|
| Signing key (ECDSA P-256) | `portalgun`, at first signing | admin host, in a file or usable only through its TPM | grants and tunnel statements; its public half is in every invite |
| SSH key | `gateway add` | admin host | the locked account on each gateway |
| Tunnel key (Ed25519) | `gateway add`, on the host (`portal-red init`) | public host | proving to machines that this is the gateway the admin set up, with a statement |
| Machine key (Ed25519) | `portal-blue setup` | machine | proving to red which machine this is; signing reports |
| Certificate key (P-256) | `portal-blue setup` | machine | every certificate the machine obtains; its fingerprint is registered at pairing |
| Account keys (P-256) | `setup`, `wildcard-issuer` | machine | the machine's accounts with the certificate authorities |

**Decided: the signing key.**

- Its kind, `file` (`keys/grant.pem`) or `tpm` (`keys/grant.tpm`, a key
  file only this TPM can use), is chosen at the first signing by
  `--signer` or the file present, and recorded in the registry with the
  public key. `portalgun` refuses to sign if either changes, or if the key
  file is missing or is not the recorded key, and never makes a new key
  because the old one failed to load.
- **With a TPM** the key cannot be copied: a stolen backup holds nothing
  that signs. It does not protect against root on the admin host while
  root is there: the daily timer signs unattended, so the TPM signs for
  whoever asks. Grants signed that way are found, because machines report
  the hash of what they hold and `check` fails on any the registry did not
  issue. It cannot be backed up: a replaced board or a reset TPM loses it.
- **In a file**, a copy can sign until every machine is paired again.
- **There is no rollover.** Replacing the signing key, after loss or a
  suspected leak, means a new invite and every machine paired again
  (`machine rm` and `machine add`, and `setup` again on the machine). A
  rollover announced through grants would let a leaked key lock the
  operator out for good.

**Rotation as built.** Running `gateway add` again on a host replaces its
tunnel key and the SSH key; the old tunnel key dies with its statement.
Replacing a machine's keys is pairing again, which also changes its
certificate account and so the CAA record of every name it holds.
`gateway upgrade` replaces the binary and, where they differ, this
version's units and firewall files, and keeps every key.

## 13. Testing

**Decided** (`AGENTS.md`, `Makefile`):

| Gate | Command | What it proves |
|---|---|---|
| Inner | `go build ./... && go vet ./... && go test ./internal/<pkg>/` | the package |
| Slice | `go test -race -count=1 ./internal/<pkg>/`, and each changed fuzz test for 10 s | the package, with the race detector |
| Full | `make check`: the formatter check, `go vet`, `staticcheck`, the manual pages formatting without a warning, and every test with the race detector, which replays every saved fuzz input and runs `test/e2e` | everything that runs on one machine, with no network |
| Slow | `make check-slow`: every fuzz test for `FUZZTIME`, then `govulncheck` | the parsers of hostile input, at length |
| Smoke | `make smoke`: `test/smoke/smoke.sh` | the operator's commands against the built programs on loopback, with stand-ins for SSH, the authority's DNS and a public resolver |
| Browsers | `make browsers` | headless Chromium and Firefox against the system on loopback: links, the cross-site rule, WebSockets, bearer keys |

Also: `make units` (the deploy units verify), `sudo make test-tpm` (the
signing key against the host's real TPM).

- `test/e2e` runs the three programs on loopback against a pinned test
  certificate authority (Pebble, built into `bin/`): the data path, names
  and wildcards, links and their life, keys, unlisted portals, a grant's
  life over weeks of a fake clock, the units.
- **Each test names the rule it proves**, in a comment of the form `//
  Proves SPEC §N (<label>): <rule>` (`AGENTS.md` rule 6). The number is a
  section of this document where the rule is stated, or, in a test
  written before this document, of `docs/history/SPEC-through-phase-O.md`.
  A label in quotes names the phase in which the rule was first written;
  it is kept as it stands and is not a section of this document.
  `docs/history/section-map.md` maps each label, and each old section
  number, to the section that now states the rule; whether to renumber
  the comments instead is the owner's choice, and until then the map
  stays.
- **A manual page is plain ASCII with no line longer than 100
  characters** (`internal/bluecmd/man_test.go`), so that it reads the
  same everywhere, and `make check` formats each without a warning.
- Every parser of input from another machine has a fuzz test, and a fuzz
  input that ever failed is kept under `testdata/fuzz/`.

**Shown only on real machines**, by the scripts in `test/smoke`
(`real.sh`, `real-links.sh`, `real-wild.sh`, `real-keys.sh`,
`real-confined.sh`), against the
real gateway, a confined machine and the authority's staging service:
a real SSH and locked account; DNS records published and found by a
public resolver, with DNSSEC; a certificate obtained through the tunnel
and through red's DNS, and through red's relay; the kernel's and systemd's
confinement of blue around a real socket, and its network, from inside
the unit's rules; links pressed in real browsers over the internet;
and, once by the owner, Safari.

## 14. Not built, and decided

- **Keys or links on a wildcard portal**, routes on one, names deeper than
  one label, a certificate for each name under it, `X-Forwarded-Host`, a
  higher per-name limit for its label, its label on the Public Suffix
  List, and changing a portal's access with `set`: left out on purpose
  (proposal 4). A session belongs to one exact name, so links would not
  fit as built.
- **Abstract Unix sockets kept from blue: an open design point.**
  `IPAddressDeny=` does not stop them (they are not IP), blue's unit must
  allow `AF_UNIX` (its socket destinations), and `PrivateNetwork=` would
  cut blue from its gateway. What could: Landlock's scope for abstract
  sockets (`LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET`, Linux 6.12), applied by
  blue to itself at start, or a seccomp rule refusing `connect` to an
  abstract address, beyond what `SystemCallFilter=` expresses. Which, and
  what blue does where neither is there, is open. Accepted for now by the
  owner (2026-11-19, §8), to be looked at again before blue runs on the
  admin host.
- **A self-test of the view** of the file system: that `/run` is empty
  but for the bound directories, that `/run/dbus` and other processes are
  out of sight (stage (ii) security review, finding 10). The start-up
  self-test covers the network only.
- **`show <portal>`**, a command that shows one portal.
- **Re-pairing** a machine under its name, and replacing the signing key
  short of pairing every machine again.
- **Reading the gateway's state back after a restore** (`reconcile`),
  comparing certificates in the public logs with the registry (`certs`),
  and moving a portal between machines. `push --take-over` is the
  operator's tool meanwhile.
- **Login providers**, for a portal that must know who a person is. A
  link identifies whoever holds it.
- **Before any production certificate**: load tests, the full threat
  model and an independent security review of the whole. **Decided
  (2026-11-13):** one consumer's unlisted portal, alone under a wildcard
  with an issuer of its own, has a production certificate ahead of that
  review; every other name stays on the staging service. Extended by the
  owner on 2026-11-18 to the wildcard portal's label (§5).

## 15. Operating it

**Setting up from nothing**, in this order (`deploy/README.md` has the
commands):

1. On the admin host, build the three programs from a tagged commit,
   without cgo, in a directory no agent can write to, and note each
   binary's SHA-256.
2. `portalgun gateway add <gateway> <login> --zone <zone>`: prepares the
   host, records it, and prints the zone's two records to publish. For
   wildcards, put red's DNS address in `/etc/portal-red/dns.conf`.
3. On the machine: `install-blue.sh <binary> --gateway-address
   <address>` (the account `portal-blue`, the state directory, the binary
   and its manual page, the unit, and its drop-in `gateway.conf` with the
   gateway's address, required on a first install); then, as
   `portal-blue`, `portal-blue setup <invite> --agree-tos` with the invite
   from `gateway show` (it reaches the staging authority; **Decided**
   (owner, 2026-11-18), §9). Add `--allow-ports` only for a machine that
   must serve a port, and `--allow-unconfined` only for a host whose unit
   cannot confine the network; the pairing string carries both.
4. `portalgun machine add <machine> --gateway <gateway> < pair.txt`, the
   pairing string on standard input (or pasted at its prompt). For a
   second account, `portal-blue wildcard-issuer` on the machine and
   `portalgun machine issuer-account <machine> < account.txt`, before any
   wildcard or wildcard portal is added.
5. On the machine: `systemctl enable --now portal-blue`, and check its
   confinement with the lines `install-blue.sh` printed.
6. On the admin host: `install-admin.sh`, the two timers, a notify program
   that reaches the operator, and a `sudoers` line.
7. For each service: `open`, its records and `verify` for a name of its
   own (or a wildcard once, `machine wildcard` and `verify`; or a wildcard
   portal, `open <machine> <socket> --open --wildcard <label>`, its three
   records and `verify '*.<label>.<zone>'`), the socket given to
   `portal-blue`, and keys or links.

**Socket recipes.** A socket's directory must be the same directory for
blue's whole run (§6, "Destinations"): it is made once, by a `.socket`
unit, by tmpfiles.d, or by `RuntimeDirectory=` with
`RuntimeDirectoryPreserve=yes`, never by a `RuntimeDirectory=` that a
restart deletes, or blue reports `directory replaced` after the service's
first restart. `deploy/README.md` has the recipes and the grant of the
socket and its directory's search bit to `portal-blue`.

**Staging and production certificates.**

- The staging authority's certificates are not trusted by any browser; they
  let a set-up be tried without spending the production authority's rate
  limits. A machine's named portals (its names of its own) get their
  certificates from the authority chosen at `setup`, which is the staging
  authority unless `--production` was given (§9). The machine's wildcard
  gets its certificate from the account `portal-blue wildcard-issuer`
  made, when the admin has recorded one (`machine issuer-account`, §5),
  and so do its wildcard portals;
  that command requires exactly one of `--production` or `--authority`,
  refuses `--staging`, and refuses the authority `setup` chose (so on a
  machine set up with the default it opens a production account). With no
  such account the wildcard uses the machine's first account.
- **Decided (2026-11-13):** "one consumer's unlisted portal, alone under a
  wildcard with an issuer of its own, has a production certificate ahead
  of that review; every other name stays on the staging service" (§14),
  extended on 2026-11-18 to the wildcard portal's label (§5).
  Until the whole-system review, every machine is set up with the default.
- **Moving a machine from staging to production** cannot be done in place:
  `setup` run again on the state directory with `--production` refuses
  ("the state directory was set up with another invite or authority;
  nothing was changed"), because the configuration is written once (§9).
  There is no command that changes the authority or the account the
  registry holds for a machine, and no re-pairing (§4). The machine is
  paired again, and its portals, keys and links are made again (`machine
  rm` ends them). In this order:
  1. On the admin host, note what the machine serves (`portalgun list`).
     Run `portalgun machine rm <machine>`. It ends the machine's portals,
     credentials and reports, prints the CAA records to remove, and holds
     each active name of its own back for the machine key that held it
     (§5).
  2. On the machine, stop blue (`systemctl stop portal-blue`) and move its
     state directory aside. Make a new one, owned by `portal-blue` with
     mode 0700. To take the same names again, copy into its `keys/` only
     `portal.pem`, `certificate.pem` and `account.pem` from the old one
     (`setup` uses the keys it finds there). A new state directory
     without them has new keys, and the held-back names then refuse:
     "this name was held by another machine and is held back" until
     `portalgun release` frees them (§5). Do not
     copy `wildcard-account.pem`: a second account's key without its
     record is refused.
  3. As `portal-blue`: `portal-blue setup <invite> --agree-tos
     --production`, with an invite from `portalgun gateway show`. It
     prints a pairing string for the new account at the production
     authority.
  4. On the admin host: `portalgun machine add <machine> --gateway
     <gateway>`, the pairing string on standard input. Then, on the
     machine, `systemctl start portal-blue`.
  5. For each portal: `open` again, with its name, and publish the CAA
     record it prints, which now names the production account, in place of
     the old record that step 1 said to remove; the address records stay.
     Then `verify`. Keys and links are made again.
  6. A wildcard is added again (`machine wildcard`, the three records it
     prints, `verify`). `wildcard-issuer` is now refused on this machine,
     since the first authority is the production one; the wildcard uses
     the machine's account, and holds chosen names as well as unlisted
     ones.
  Run on loopback against the test authority: `setup` again with
  `--production` refused as quoted; after `machine rm`, a machine with
  new keys was refused `open --name` of the old name as quoted and given
  another; with the three key files copied, the old name was accepted. The
  new account being at the production authority, and the CAA record naming
  it, follow from the code (`Setup`, `caaLine`); the test authority is the
  only one on loopback.

**The timers.**

- `portalgun-push.timer`: `portalgun push` daily (`OnCalendar=daily`,
  `RandomizedDelaySec=1h`, `Persistent=true`), for root, or under
  `deploy/user/` for an admin without root (with lingering). It must keep
  running: every key and link stops seven days after the last push.
- `portalgun-check.timer`: `portalgun check --notify
  /usr/local/sbin/portalgun-notify` hourly.
- Blue's unit runs `portal-blue run` with no `--alarm`; an operator who
  wants blue's alarms beyond its log adds one.

**Blue's unit** (`deploy/portal-blue.service`, systemd 252 and later) is
the one unit a machine runs under, and it is the confined one (§8, "The
confined machine"). Its directive groups: the account `portal-blue`,
with `StateDirectory=` mode 0700 and `UMask=0077`; `ExecStart=` with
`--dial ${PORTAL_BLUE_DIAL}`, `AssertPathExists=` on `gateway.conf`,
`Restart=always`, `RestartSec=2` and `RestartPreventExitStatus=2 3` (a usage error, and the refusal of an unconfined host); the
network (`IPAddressDeny=any`, and `SocketBindDeny=any`, carried and not
relied on); resources
(`MemoryMax=1G`, `TasksMax=256`, `LimitNOFILE=8192`); no privilege
(`CapabilityBoundingSet=` and `AmbientCapabilities=` empty,
`NoNewPrivileges`, `RestrictSUIDSGID`, `LockPersonality`,
`MemoryDenyWriteExecute`, `RestrictRealtime`, `RestrictNamespaces`,
`KeyringMode=private`); the system-call filter (`@system-service` less
`@privileged @resources @mount @debug @obsolete @keyring @memlock
@setuid @aio @timer @cpu-emulation`, a refused call failing with `EPERM`,
native architecture only) and `RestrictAddressFamilies=AF_INET AF_INET6
AF_UNIX`; the files (`ProtectSystem=strict`, `ProtectHome=yes`,
`PrivateTmp=yes`, `TemporaryFileSystem=/run:ro` with nothing of its own
bound into it, `InaccessiblePaths=` for D-Bus and the admin's
directories, `ProtectProc=invisible`, `ProcSubset=pid`); devices
and the kernel (`PrivateDevices`, `DevicePolicy=closed`, `PrivateIPC`,
`RemoveIPC`, the `ProtectKernel*`, `ProtectControlGroups`,
`ProtectClock`, `ProtectHostname`). Not set, on purpose: `PrivateUsers=`,
`PrivateNetwork=`, and `IPAddressAllow=`, which only the drop-ins set.
Three drop-ins loosen it, in `/etc/systemd/system/portal-blue.service.d/`:

- `gateway.conf`, written by `install-blue.sh --gateway-address
  <address>`: `IPAddressAllow=` for each address given (an IP address in
  its plain form, at most one of each family; no name, prefix length,
  zone, port, unspecified or IPv4-mapped address) and
  `Environment=PORTAL_BLUE_DIAL=<first>:443` (`[<first>]:443` for IPv6),
  which the service manager puts on `run`'s command line; blue's code
  reads no environment variable. The unit fails closed without it: it
  does not start ("Assertion failed"), and should the variable be unset
  `run` gets an empty `--dial`, exits 2, and is not restarted. A first
  install without `--gateway-address` is refused: "refused: the
  gateway's address is needed: give --gateway-address <address>
  (deploy/README.md, "Order"); nothing was installed". Given again, it
  replaces the file; not given, the file is kept. A drop-in that
  replaces `ExecStart=`, as for `--alarm`, keeps `--dial
  ${PORTAL_BLUE_DIAL}`.
- `sockets.conf`, written by `install-blue.sh --socket-dir <dir>` (one
  flag for each directory blue may reach; `BindReadOnlyPaths=` for each,
  and `After=` for a service that makes one; given, the flags replace the
  file's list).
- `allow-ports.conf`, for a machine set up with `--allow-ports`:
  `IPAddressAllow=127.0.0.1/32`, every port on `127.0.0.1` and nothing
  else (blue dials a port on `127.0.0.1` only).

`install-blue.sh` prints the commands that check the confinement once
blue runs: `systemctl show -p IPAddressDeny -p IPAddressAllow
portal-blue`; the journal, for a line of the self-test (none when it
passes); `ss -ltnup`, for any socket of blue's listening (none); and the
`nsenter` views of `/run` and `/proc`. `test/smoke/real-confined.sh`
checks it on a real host from inside the unit's rules.

**Moving a gateway to a new address.** Blue dials an address, so on each
of its machines, once the record `tunnel.<zone>` is changed, run
`install-blue.sh` with the installed binary and `--gateway-address <new
address>`, then restart blue. Until then the machine cannot reach the
gateway; `check` finds it disconnected after three days. A machine
installed before `gateway.conf` existed is given one the same way.

The gateway's
unit (`portal-red.service`) has `MemoryMax=1G`, `TasksMax=256`,
`LimitNOFILE=8192`, `Restart=always` and `RestartSec=5`.

**What blue's unit does not keep from a compromised blue** (stage (ii)
security review, finding 4) is listed in §8, "The confined machine": the
gateway's address on any port, the listed authorities through the relay,
every socket in a bound directory (so a bound directory should hold only
its one service's socket), the host's abstract Unix sockets, every socket
outside `/run` the account may write, and its own state directory;
`127.0.0.1` too with `--allow-ports`. `deploy/README.md`, "What blue can
reach", says the same to the operator.

**Upgrading. There is no upgrade path between versions** (**Decided
2026-11-18**: "Don't worry about setting up the machines from scratch.
That is fine."). A build whose registry schema, payload format, blue
config format or links-file version differs from the installed one does
not read what the installed one wrote: the admin refuses the registry,
blue refuses its state directory, red does not load the pushed file and
machines refuse grants of another format. Within one version, `gateway
upgrade` replaces red's binary in place, and a machine's binary is
replaced by stopping blue, installing it and starting blue. Across
versions the machines are set up again from nothing, in the order above,
and every portal, key, link and session of the old installation ends with
it. Phase P's stage (ii) is such a cut (§10): every machine is set up
again for it, choosing then whether it allows ports. Stage (iii) changes
no format: each machine is given the new binary and unit by
`install-blue.sh` with `--gateway-address` once, and the gateway its new
`portal-red` by `gateway upgrade`; red and blue are upgraded together, as
the relay request is between programs of one build.

**Backing up the admin directory.** It is the unit of backup: archive it
and encrypt the archive. With the key in the TPM a copy holds nothing
that signs, but still holds the registry and the SSH key. A registry
restored from a backup is refused by the gateway at the next push, since
the statement it names is not the one red holds; the operator settles by
hand what differs (machines and portals made or removed since) and then
runs `push --take-over`. Commands that remove something say that a new
backup is due.

**Undoing.** `install-blue.sh --remove` (the unit, its three drop-ins,
the binary and the manual page; `--purge` also its state and account),
then `machine rm`; `install-admin.sh --remove`; `close` a
portal and delete its records; `gateway rm` forgets a gateway, and what
was installed on the host is removed there by hand.
