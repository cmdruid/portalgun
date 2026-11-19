> **History.** The specification as it stood at the end of phase O (2026-11-18), kept unchanged
> below as the record of what was decided, when and why. It is not the authority: `docs/SPEC.md`
> is. Older test comments cite its sections; `section-map.md` says where each now stands.

# portalgun specification (draft 13)

Status: design draft. **Decided** marks what the owner has settled;
**Proposed** is a recommendation not yet confirmed; **Open** is undecided;
**Spike** rests on something not yet tested; **Tested** records a spike's
result.

Draft 2 (in this repository's history) described the same roles carried by
Caddy and frp, with TLS ending on the public host. This draft replaces that
data path with portalgun's own programs and moves TLS to the private side.
Draft 7 added what a security review of draft 6 found, and the experiments
run against those findings (§4, "Security review"). Draft 8 settles what a
machine may be granted: static names, one wildcard, or both, each with DNS
records of its own. Draft 9 adds what a final audit found: a security
review of the changes since draft 7, and a pass for contradictions left by
earlier edits. Draft 10 changes how sites and visitors are handled. A
protection profile that blue would have applied to every website was
tested, reviewed and withdrawn (§4, §5): portalgun leaves a service's
traffic alone except on `link` names. Magic links are now made by blue on
the private machine, for the local account that owns a name, and no longer
signed on the admin host; an account can ask for a name and the admin
approve it (§6). The exchange, and what a service behind a link receives,
are set out in full, with the findings of a review of them. Draft 11
changes one decided point before magic links are built: a name's account
is always given with its number (§6). Draft 12 holds what building magic
links settled and what its reviews changed, confirmed by the owner (§6,
from "Before phase B is built" on), and with it three changes to decided
text: blue asks a service to close each connection after its answer
(§11), `portal-blue ask` must be told the access, and the admin no
longer refuses blue's own account as a name's account (§6). Draft 13
adds what the owner decided for the first consumer (§6, "Protected
names, keys and sockets"): a second way in for programs, a key; a Unix
socket as a destination; a door name; and one production certificate
ahead of the review of the whole.

Words. *Red* is the program on the public host, which the commands call a
**gateway**; *blue* is the program on a private machine, which the commands
call a **machine**. A **portal** is one public name that leads to one service
on a machine: the commands' word for what this document mostly calls a name.
Until 2026-11-15 this document used "portal" for a red or a blue.

Phase N (2026-11-16 to 18) replaced much of sections 6 and 9. Its text,
§6 "One way to open a portal, and no accounts" and the phase-N parts of
§9, is the authority wherever older text disagrees. Superseded in whole:
§6 "Who makes links", "A name's account", "The admin's side of requests",
"Asking for a name, on the private machine" and "An unlisted portal's own
account, and asking for one". In part: §6's opening, "Making a link",
"Before phase B is built", "A link's life", "The reviews of phase B",
"Protected names, keys and sockets", and §9's listings and rules L-1 to
L-27; and §§4, 5, 7, 8, 10 and 11 wherever they speak of accounts,
requests, the control socket, random names, generations or formats 1 and 2.
Phase O (proposed 2026-11-18, built) supersedes in turn phase N's
parts on keys, the four access words, the route and the cut-over, in §6
"Open or restricted, and keys as bearer tokens" and the phase-O paragraph
of §9.

## 1. Goals

1. **Subdomain provisioning.** Give a service inside a private network a
   public HTTPS name: either a static name, `<name>.<zone>`, set up with
   one visit to the DNS provider, or any number of names under a wildcard,
   `*.<label>.<zone>`, with no DNS or certificate work per name.
2. **Magic links.** Issue a URL that lets a browser, driven by a person or by
   an agent, reach one such service and be authenticated for it, for a
   limited time.

Both must be usable by a local admin agent through a CLI, as well as by hand.

## 2. Constraints

- The private machines accept no inbound connections. They dial out.
- A private machine's only route out may be a commercial VPN: outbound TCP
  to port 443 must be enough. Nothing may depend on UDP or on a stable
  source address.
- The private network's own ingress and coordination host is not modified
  and is not used.
- **Neither end of the tunnel is trusted with administration.** The public
  host is rented and exposed; a private machine may be a confinement for
  untrusted agents. All administration happens on a third machine, the
  admin host, which is the operator's own.
- The admin host accepts no connection from the internet, from the public
  host or from a private machine, and carries none of the published traffic.
- **The public host is not trusted with content.** It routes encrypted
  connections by name and is given no key that can read them. A hostile
  public host can still try to obtain one from a certificate authority;
  §8 says what that takes and how it is noticed or prevented.
- Services may use anything HTTP carries over one connection: long-polls,
  streamed responses and WebSockets.
- Publishing one service must not expose anything else on the private
  machine or its network: a name leads to one local address and port.
- DNS is edited by hand, and rarely: two records when the zone is set up
  (`tunnel.<zone>` to the public host, and a CAA record that forbids
  certificates for the zone), two when a static name is granted and three
  when a wildcard is granted (§5). Pairing a machine needs none.
  Nothing at run time needs DNS access.
- Light: each role is one program and one state directory, with no other
  software to install beside it.
- **Critical parts are not written here.** TLS, HTTP, certificate issuance,
  DNS, signatures, stream multiplexing and storage come from the Go standard
  library or from established, actively maintained libraries. portalgun's
  own code is the decisions and the glue between them.

## 3. Non-goals

- A VPN, mesh or overlay network.
- A general-purpose web server or tunnel. Red and blue do what this document
  describes and nothing else.
- An identity provider. Where real login is wanted, portalgun integrates one
  (§14) rather than becoming one.
- Raw TCP or UDP publishing (first version: HTTP services only).
- Multi-tenant hosting. One operator, a handful of machines.
- Two public hosts serving one zone for redundancy.
- A DNS host. Red answers certificate challenges for names delegated to it
  (§5) and nothing else.

## 4. Architecture

**Decided.** Three programs on three kinds of machine.

```
                         admin host
                    ┌──────────────────┐
                    │    portalgun     │  decides everything; signs what
                    └───┬──────────────┘  it decides; listens to nothing
          pushes signed │        ▲
          grants, pulls │        ┆ a pairing string, carried by the
          events (SSH)  │        ┆ operator once, at pairing
                        ▼        ┆
 browser ══TLS══▶  portal-red ◀══outbound, 443══ portal-blue ──HTTP──▶ service
                  (public host)                  (private machine)
                  reads the server name,         ends TLS, holds the
                  pipes the encrypted bytes      certificates, applies the
                                                 access mode
```

| Program | Runs on | Job |
|---|---|---|
| `portalgun` | admin host | The only place anything is decided: machines, names, their access modes, and the account that owns each. Signs its decisions. Source of truth and audit record |
| `portal-red` | public host | Accepts tunnels from blues it has been told about. For each incoming TLS connection, reads the requested server name and pipes the untouched bytes to the blue granted that name, or drops the connection. Relays grants down and signed reports up. Where a machine holds a wildcard, answers the certificate authority's DNS challenge for it |
| `portal-blue` | each private machine | Dials its red. Ends TLS for its granted names, obtains their certificates, applies each name's access mode, and proxies to a local port |

One Go module, three programs, so that no admin code is installed on a
public host or a private machine. They are built on the Go standard
library's TLS and HTTP implementations and on established libraries for
certificate issuance, DNS, stream multiplexing and storage (§15). Nothing
else is installed beside them.

Connections, and who starts them:

- **Admin → red**, over SSH with a key that exists only on the admin host.
  The key opens a dedicated account on the public host that is locked to one
  command, which accepts a pushed file and returns what the admin reads
  back: the grants red holds, each blue's signed reports with red's own
  note of when it was last connected, and the event log. It cannot be used
  for a shell. Red holds no credential for the admin host and cannot start a
  conversation with it. (Preparing a public host, `gateway add`, uses the
  operator's ordinary login to that host, once.) `gateway add` records the
  host's SSH key; every later push requires that same key, and a rebuild
  replaces it deliberately.
- **Blue → red**, outbound TLS on 443, to red's tunnel name
  (`tunnel.<zone>`). This one connection carries everything for that blue: many browser connections at once, and messages from red. Red
  proves itself with a key the admin has signed; no certificate authority
  vouches for the tunnel.
- **Admin → blue: no connection.** What the admin decides for a blue
  travels as a signed grant (below), pushed to red and handed down the
  tunnel. Blue trusts the signature, not red.
- **Data path:** browser → red → blue → service. Never through the admin
  host.

### Signed grants

**Decided.** For each blue the admin produces one **grant**: the blue's name and public key, the names it may serve with the access mode
and port reservation of each and the local account that owns it, a
serial number, and the times of signing and expiry. The admin signs it with a key that never leaves the admin host.

- Red receives the grants for its own blues and uses them for two
  things only: whom to accept a tunnel from, and which names lead to whom.
- Red hands each blue its grant when the tunnel comes up and when
  the grant changes. Blue checks the signature against the admin's public
  key, which it was given at pairing. It refuses a grant that does not
  name its own key, has expired, is signed more than two minutes in the
  future, is valid for longer than the longest lifetime blue allows (35
  days), has a serial number more than a day ahead of blue's own clock, or
  has a serial number lower than the one it holds. A grant with the same
  serial number is accepted only if it is the very same grant, which is
  what a reconnection delivers.
- So a change made on the admin host (a new name, a different access mode,
  an end to a name's links) reaches a private machine without anyone touching that
  machine. Red can delay a grant by withholding it. It cannot alter or
  invent one.

**Decided: blue's clock is not taken on trust.** Blue keeps a time floor on
disk: the newest signing time it has accepted on a grant or tunnel
statement, plus the time it has measured since. For every expiry it judges
(grants, statements, links, sessions) it uses the later of that floor and
its own clock. A grant refused for a reason of time, and a clock that jumps
backwards, raise blue's alarm (below) and are reported. Otherwise a blue
clock set back, by a fault or through time synchronisation that nobody
authenticates, would make blue refuse every new grant while the old one,
its links and its sessions never expired.

**Decided.** A grant is valid for 30 days from signing, and the admin host
re-signs and pushes every grant weekly, from a timer. Both periods are
settings. No request ever waits on the admin host; it only has to run once
within the lifetime, so it can be down for about three weeks before anything
is affected.

- When its grant expires, a blue stops serving its names.
- Expiry must not arrive unannounced. An hourly timer runs
  `portalgun check` (§9), which fails loudly when a push did not go
  through or a blue holds a grant past half its life. If the admin host
  itself is off, nothing on it can raise the alarm; the three-week margin is
  the protection.
- **Decided.** `portal-blue` raises an alarm of its own when no new grant
  has arrived for eight days, when it refuses a grant, when its clock jumps
  backwards, when it keeps being displaced, or when a certificate is in
  trouble. The alarm is a log entry and, where the operator has configured
  one, a command to run, so a private machine can raise the alarm without
  red's help.
- **Decided: blue signs its reports.** A report is a snapshot of the whole
  of a machine's state, signed with its blue key: its clock; when its
  state was created; the serial number and the hash of the grant and of
  the tunnel statement it holds; each certificate's state; the last grant
  or statement it refused, and why; for each `link` name, how many links
  and sessions are live; the requests its accounts have pending (§6); and
  running counts, since its state was created, of grants and statements
  refused, displacements and alarms raised. Blue
  sends one every few minutes and whenever something in it changes.
  - Red relays reports and cannot write or alter one, and cannot pass off
    an old one as new, because the report carries blue's own time.
  - Because every report is the whole state and the counts only rise, red
    gains nothing by dropping some and relaying others.
  - `check` fails when a machine's newest report is more than a day old,
    when its counts have risen since `check` last looked, or when the
    hashes in it are not those of the grant and statement the admin last
    signed for that machine. A grant the registry never issued is caught
    this way whatever its serial number.

  (In draft 6 red wrote the status record itself, so a hostile red could
  report that all was well while withholding a grant.)
- A hostile red can therefore hold back a name removal or a mode
  change for at most 30 days, and can feed a blue that has lost its
  state only a grant that is still within its lifetime. That bound covers
  the admin's ending of a name's links too (§6); a revocation made on the
  private machine does not pass through red at all.

**Decided: serial numbers.** A grant's serial number only goes up: one more
than the last, or the current time in seconds if that is greater. A wrong
clock cannot make it go backwards, and a registry restored from backup
starts above what it issued before. Expiry is reckoned from the separate
signing and expiry times. Because a serial number never runs ahead of the
time it was made, blue refuses one more than a day ahead of its own clock;
nobody holding a stolen key can jump the number out of the admin's reach.
`portalgun` refuses to sign when its clock is earlier than the newest
signing time it has recorded. If that record is itself wrong, because the
clock once ran ahead, a confirmed override resets it and the serial number
to the present.

**Decided: after a restore.** When the admin directory has been restored
from a backup, `portalgun reconcile <gateway>` must run before any push. It
reads back the grants red holds, keeps only those that carry the admin's own
valid signature, raises its serial numbers above theirs, and lists every
difference in both directions: what those grants contain that the restored
registry lacks (machines and names made after the backup), and
what the registry contains that they lack or state differently (a machine
or name removed after the backup, an access mode tightened, a port
changed). The operator settles each one, and nothing is pushed until all
are settled. Red cannot forge any of this. It can return only grants the
admin once signed, or fewer of them; nothing unsigned is used, and nothing
is changed in the registry without the operator. Because red can return
fewer, and a rebuilt red returns none, `reconcile` also shows the backup's
age and asks the operator to confirm every machine and every `link` name
the registry would bring back. A removal is what a restore undoes most
quietly, so every command that removes a machine or a name, or tightens a
mode, says that a new backup is due. `reconcile` also checks that the
tunnel key red holds is the one the registry expects. Links are not part
of a restore: they exist only on the private machines.

### Red's tunnel key

**Decided.** `gateway add` makes red's tunnel key on the public host, and the
admin signs a **tunnel statement** for it: the tunnel address, the key, a
serial number, and the times of signing and expiry. The statement has the same
lifetime as a grant and is re-signed in the same weekly push, in the same
file, so the two cannot drift apart.

- Red presents the statement when a blue connects, and proves it
  holds the key. Blue checks the admin's signature and that the address is
  the one in its invite, and then applies every rule it applies to a
  grant: expiry, signing time, longest lifetime, and a serial number that
  is neither lower than the highest it has seen nor more than a day ahead
  of its clock; the same serial number must mean the very same statement.
  Statement serial numbers are made by the same rule as grants'. (Draft 8
  checked a statement only for expiry and a lower serial number, so one
  statement signed with a far-off serial number would have bound a blue
  to an impostor's key for good.)
- A rebuilt red gets a new key and a statement with a higher serial
  number.
  Once a blue has seen it, the old key is refused; in any case the
  old key dies with its statement, within 30 days. No blue has to
  pair again, and red needs no certificate from a certificate authority.
- If the admin host stays off past the lifetime, the statement and the
  grants expire together: the same cliff and the same alarm, not a second
  way to fail.
- Someone impersonating red with a stolen, unexpired key gains only what red
  itself has: the power to delay grants and to see names and addresses.
  Never content, and never a grant of their own making. They also need a
  place on the path between a blue and the tunnel address. A shorter
  statement lifetime would shorten this, at the cost of the three-week
  margin for the admin host; blue's own alarm covers it instead.


### Pairing

**Decided.** A blue generates its own key. The private key never
leaves the private machine, and nothing secret is ever carried between
machines.

1. On the admin host, `portalgun gateway show <gateway>` prints that red's
   **invite**: its tunnel address and the admin's public key. Neither is
   secret, and the invite is the same for every blue of that red.
2. On the private machine, `portal-blue setup <invite>` generates the
   blue's key and its certificate key, and opens its account with the
   certificate authority, which means accepting that authority's subscriber
   agreement (an explicit flag). It prints one **pairing string**: the
   blue's public key, the certificate key's fingerprint, the account's
   address and the formats it supports (§10). None of it is secret.
3. On the admin host, `portalgun machine add <machine> --gateway <gateway> --pair
   <string>` records the blue, signs its grant, which is empty until
   a name is granted, and pushes to that red. Pairing needs no DNS
   record; those come with each name or wildcard granted (§5).
4. `portal-blue run` dials the tunnel address. It knows it has reached the
   right red because red presents a key the admin has signed, which
   blue checks with the admin's public key from the invite. Blue proves
   possession of its own key in the same handshake; red accepts it because
   that key is in a grant. Blue then receives its grant and starts
   serving.

What is carried must arrive intact, not stay secret: a substituted admin key
would let someone else sign grants for that blue, and a substituted
pairing string would enrol someone else's machine. The operator carries both
over access they already trust.

A blue is paired with exactly one red. Replacing its key is
pairing again; the old key stops working at the push. Removing a blue
ends its names at the push.

### More than one red or blue

- **Many blues:** the normal case, one for each private machine. A
  machine runs exactly one blue, under an account made for it. None
  can serve another's names.
- **Many reds:** each with its own zone. A name lies in exactly one
  zone, so it belongs to exactly one red, and each red
  receives only its own grants.
- A private machine reachable through two reds would need two blues, and is
  not supported.

### Administration on the admin host

**Decided.** The registry (one SQLite file), the signing keys and the SSH
key for red sit in a directory only root can read, and `portalgun` is run
through `sudo`. An unprivileged account or agent on the admin host can do
nothing. What red receives is one file, replaced whole; red needs no
database. `portalgun` is a CLI plus one weekly timer that re-signs and
pushes. It becomes a long-running daemon only if continuous event collection
or health checks are wanted.

### Tested

**Fourth spike (2026-11-11).** A rough `portal-red` and `portal-blue` of
about 400 lines, with a private machine whose only egress is a commercial
VPN:

- Red routed by server name alone and its certificate store held only its
  own tunnel name. The service names' certificates and keys existed only on
  the private machine. (In the spike red used a certificate from a
  certificate authority for its tunnel name; the design now uses a key
  signed by the admin, which is still to be tested.)
- Blue obtained a certificate per name on first use. The certificate
  authority's challenge arrived through the same tunnel, so blue needed no
  DNS access and nothing listened on port 80. (The design now requests a
  certificate when a name is granted, never on first use.)
- Blue was identified by its public key; an unknown key was refused.
- `Authorization` reached the service unchanged; a 300 kB POST body arrived
  intact; a response taking 55 s to start was delivered; a streamed response
  arrived as it was produced; HTTP/2 was negotiated between browser and
  blue; the service saw the browser's address and `https`.
- The access gate ran inside blue and a refused request did not reach the
  service. A name under a wildcard grant was served. A name with no grant
  had its connection dropped by red.

**Certificate library (2026-11-11).** certmagic 0.25.6 against a local test
certificate authority (Pebble), standing in for a blue:

- It answered TLS-ALPN-01 through a listener the spike owned, and bound
  nothing itself, when its solver was pointed at that listener's address.
- It obtained a wildcard certificate by DNS-01 through a solver of ours that
  only hands the value on, with no propagation check of its own. An issuer
  uses either DNS-01 or the other methods, so a blue with a wildcard needs
  two issuers; both used one account.
- Every certificate carried one fixed key, supplied by the spike, and kept
  it across a forced renewal.
- It fetched and stored the authority's renewal information for each
  certificate, and reported each certificate obtained as an event.
- Its foreground calls may prompt on standard input for an e-mail address;
  the background calls do not, and return when the certificate is in hand.
- The DNS answers in the spike came from miekg/dns 1.1.73.

**Real browsers (2026-11-11).** Headless Chromium 151 and Firefox 159 through
the fourth spike's programs: page load, a 200 kB POST and a streamed response
over HTTP/2, and a WebSocket. The WebSocket failed at first, in both. Cause:
the multiplexer (hashicorp/yamux 0.1.2) reports a missed deadline as a
timeout that is not temporary; Go's TLS treats a non-temporary read error
as fatal to the connection; and Go's HTTP server provokes exactly such a
timeout when it hands a connection over for a WebSocket. With an adapter
that reports the timeout as the standard library's own connections do, both
browsers passed. The multiplexer must be chosen, or wrapped, with this in
mind, and the automated tests must include a WebSocket.

**Certificate logs (2026-11-11).** From the admin host, one query to Cert
Spotter's API returned every certificate issued that day for the spike
names, each with its public key's hash, within about two hours of issuance.
The two certificates for one name issued by different spikes showed
different keys, which is the signal `portalgun certs` relies on. crt.sh
returned nothing for the same names.

**Wildcard path, local run (2026-11-11).** A second rough pair of programs,
against the local test certificate authority, ahead of the run on the real
domain:

- The tunnel used TLS 1.3 with self-made certificates, each side checking
  the other's public key against a fingerprint it had been given. Red held
  no certificate from any authority.
- Blue obtained a wildcard certificate by sending the challenge value up the
  tunnel; red accepted it only for a wildcard that blue held, acknowledged
  it, and answered the authority's DNS queries with it from a responder built
  on miekg/dns. The per-name certificate came by TLS-ALPN-01 through the same
  tunnel. Both certificates carried the blue's one certificate key.
- Chromium 151 and Firefox 159 both sent requests for a second and third
  name under the wildcard down a connection they had opened for the first.
  When blue answered such a request with 421, both retried on a new
  connection opened for the right name, and the page's script saw only the
  successful response. Firefox did not remember the refusal: a later request
  for the same name tried the first connection again.
- A resolver already held port 53 on the public host's loopback addresses,
  so red's responder has to bind the public address, not every address.
- Neither the admin host nor the private machine could send a DNS query
  straight to the public host: their VPNs refuse port 53 to anything but
  their own resolvers. A check of red's responder therefore cannot be a
  direct query from the admin host.

**Real domain (2026-11-11).** The same pair of programs on the real zone,
against the certificate authority's staging service, with six records
entered at the registrar in the layout of that draft: a wildcard address
and a CAA record for the zone, the tunnel's address, and the three records
of a wildcard. The zone is DNSSEC-signed.

- The registrar accepted every record, including the delegation of one
  challenge name and CAA records carrying an account and a validation
  method. Public resolvers followed the delegation to red's responder, which
  answered the authority's validators from eight addresses, all over UDP.
  Nothing outside asked over TCP, so that path is tested only locally.
  Resolvers also asked it for the name-server, authority and DNSSEC key
  records of the challenge name; correct empty answers were enough.
- Both certificates were issued within ten seconds of the tunnel coming up:
  the wildcard through red's responder, with the value sent up the tunnel,
  and a per-name certificate by TLS-ALPN-01 through the tunnel. Both carried
  the blue's one certificate key. Red held nothing but its tunnel key.
- A second account, using the blue's own key, tunnel and names, was
  refused both certificates, each time with the authority's CAA error naming
  the record that stopped it.
- A request on a wildcard connection naming a host from another grant entry
  got 421. An ungranted name under the zone was dropped by red. Red's
  responder refused questions about any other name.
- For about an hour after the records were added, a public resolver now and
  then answered "no such name" for names that did exist. It had been asked
  about them before the records existed and may keep that answer for the
  zone's negative-answer time, an hour at this registrar. The authoritative
  servers were correct throughout.
- A blue stopped in the middle of an order left its challenge value being
  served by red. Red must not rely on the blue to withdraw a value.
- The public host limits how often SSH connections may be opened, and a
  burst of separate connections from the test script was refused. The admin
  program must do each push over one connection.

**Security review (2026-11-11).** Three independent reviewers read draft 6,
each from one attacker's position: a hostile public host; web and local
attackers; and stolen keys, removed machines and recovery. Their findings
are written into this draft where they apply. Those an experiment could
settle were tested:

- *A sibling name against a `link` session.* A stand-in gate with the
  cookie of §6, in Chromium 151 and Firefox 159. With draft 6's rules, a
  page on another name in the zone opened a WebSocket to the protected name
  with the visitor's session and read from it, ran a GET there, and loaded
  the protected page in a frame. With the rules now in §6, all three were
  refused in both browsers, and the name's own pages, their WebSocket and a
  followed link still worked. Chromium put no `Sec-Fetch-Site` on the
  WebSocket request, so the check of `Origin` on upgrades is needed too.
- *A service worker* (the refusal described here was later lifted, §6).
  Script inside the protected service registered a
  worker; on the next visit to a link's confirmation page the worker
  answered in blue's place and passed the token to the attacker, in both
  browsers. With the worker's script request refused, registration failed
  and the confirmation page reached blue.
- *Short-lived certificates.* On the real domain against staging, with the
  CAA records in place, the certificate library obtained a per-name and a
  wildcard certificate valid for 160 hours by naming the authority's
  short-lived profile.
- *CAA records nearest the name govern.* The blue's account, allowed at
  the zone for TLS-ALPN, was refused a per-name certificate under the
  wildcard label, whose own record allows it DNS validation only.
- *Upgrades other than WebSocket.* An attempt to switch a proxied
  connection to unencrypted HTTP/2, and so send later requests past the
  proxy, did not succeed with Go's reverse proxy and Go's HTTP/2 server:
  the proxy drops the header the switch needs. Blue refuses such upgrades
  anyway, so this does not rest on one library's behaviour.
- *Dialling `localhost`.* With the service on one loopback address and a
  second listener on the other, on the same port, a connection to
  `localhost` reached the second listener in one of the two arrangements.
  A connection to `127.0.0.1` reached only what was bound there, and a
  second bind of the same port on every address was refused.
- *Names from the network.* Go's TLS server passed on a server name
  containing a line break, an escape sequence, a space, capitals and
  non-ASCII letters, unchanged. Its HTTP/2 server passed on a host with a
  port, a trailing dot, capitals and non-ASCII letters, and kept a `Host`
  header that disagreed with the request's authority. General lower-casing
  turned the Kelvin sign into the letter k. Hence the rules of §5.

**The admin host's TPM (2026-11-11).** It is a firmware TPM 2.0 in the
processor, with no owner password set. Asked through google/go-tpm 0.9.8, it
offers ECDSA on P-256 and P-384 and no Ed25519. It made a P-256 signing
key that it will not release in 58 ms and signed with it in 96 ms; Go's
standard library verified the signature. The key was kept in working
memory only and discarded.

**Multiplexer bake-off (2026-11-11).** Four candidates through one
harness, over TLS 1.3 on loopback: Go's HTTP/2 library used as a
multiplexer (golang.org/x/net 0.62), libp2p/go-yamux 5.1.0, xtaci/smux
1.5.59, and hashicorp/yamux 0.1.2, which the earlier spikes used.

- *The spikes' library failed three ways.* Under a flood of keep-alive
  messages from its peer it started a goroutine for each, reaching 1.7
  million goroutines and 2 GB of memory. A tunnel busy with a slow transfer
  was declared dead by both ends, because only a keep-alive reply counts as
  proof of life and the reply queued behind the data. And fuzzing its
  reader produced a read that never returned after the session died, four
  times, which could not then be reproduced from the saved inputs. Without
  the adapter of the earlier spike its WebSockets failed again, in both
  browsers and this time in a Go client too.
- *go-yamux* passed every test with no adapter: per-stream flow control
  with 300 stalled streams, a silent peer declared dead on time, a busy
  tunnel kept alive, deadlines reported as the standard library reports
  them, HTTP/2 and WebSockets in Chromium and Firefox, and ten minutes of
  fuzzing in each role. It caps incoming streams at 1000, drops excess
  keep-alive replies, and closes the session on a peer that ignores flow
  control. Its backlog of 256 unaccepted streams refuses a larger burst and
  must be raised. Its last release was in July 2025 and its last change in
  August 2025.
- *HTTP/2 as the multiplexer* passed every test too and handled hostile
  input most strictly, but needed a 246-line adapter of our own, tuned
  window and frame sizes, about 74 kB for each open stream against 2 kB,
  and ran at half the speed. Only one side can open streams.
- *smux* passed the feature tests but accepted 100 000 streams from a
  flooding peer with no cap, and with its default settings 20 stalled
  streams froze the whole tunnel.
- No library times out a stream that is opened and never used; portalgun
  must.

**Final audit (2026-11-11).** Before any code, four independent readers
went through draft 8 and the implementation plan: one for the security of
everything changed since the earlier security review, one for
contradictions left by eight drafts of edits, one for the plan itself, and
one listing what in this document had no place in the plan. What they
found is in this draft. The security findings that changed the design:

- A grant or statement dated in the future was accepted when its day came,
  and a statement was hardly checked at all. Someone with a few minutes of
  root on the admin host could have signed years of them. Statements now
  get every check a grant gets, lifetimes are capped, and blue reports the
  hash of what it holds so that `check` finds anything the registry did
  not issue (§4, §12).
- Records left behind by a removed wildcard would have let its old holder
  obtain a certificate covering names later granted under that label. A
  label is now held back whole, a label and a static name can never
  coincide, and a name is activated only when its CAA records are exactly
  the expected ones (§5).
- A compromised blue can ask the authority for an ordinary 90-day
  certificate, which no DNS record forbids. `certs` now treats any
  certificate valid for more than eight days as an alarm, and the time a
  name is held back runs from its old CAA record being gone, not from a
  removal that red merely acknowledged (§5, §8).
- Red could relay a blue's routine reports and drop the ones that told
  of trouble. A report is now the blue's whole state with running
  counts, so nothing is lost by dropping some (§4).

**Planted cookies (2026-11-11).** A stand-in `link` name whose service
keeps its login in cookies, and a sibling name, in Chromium 151 and
Firefox 159.

- The sibling's page set cookies for the whole zone, one of them with a
  longer path. On the visitor's return both browsers sent the sibling's
  cookies ahead of the service's own, and the service acted on the
  sibling's session and CSRF values.
- Blue's own `__Host-` cookie held. Both browsers refused the sibling's
  attempts to set a cookie of that name for the zone, directly, with an
  empty name, and in lower case. They accepted one whose name began with a
  Unicode space, and sent it; Go's parser did not read it as blue's
  cookie. A proxy that forwarded the browser's `Cookie` text unchanged
  would hand that to a service whose own parser might.
- With blue passing on only cookies whose name and value the service had
  set in that session, the service received exactly its own two cookies
  in both browsers. A cookie the page's own script had set was dropped
  with the sibling's.

**A protection profile for websites (2026-11-11; withdrawn, §5).** An
ordinary site with a cookie
with a cookie login behind a real reverse proxy, and a sibling name taken
over by an attacker, in Chromium 151, Firefox 159 and curl.

- *Without protection*, from the sibling's page: a `fetch` and a form post
  ran as the signed-in visitor; a WebSocket opened as the visitor; a
  script include returned data prepared for the visitor; the site's page
  rendered in a frame; a cookie the site had set for the whole zone was
  readable; and on the visitor's return the site acted on a session cookie
  the sibling had planted.
- *With four rules applied by blue* (cookies passed only with the site's
  own requests and followed links; every cookie renamed with the `__Host-`
  prefix and only such cookies passed back; `Domain` removed; protective
  headers): every one of those requests reached the
  service with no cookies; the script include and the frame were blocked;
  the whole-zone cookie had become host-only and the sibling could not
  read it; and on return the service received exactly the cookies it had
  set. The site's own pages, their WebSocket and a `fetch` from the
  sibling carrying a bearer token all worked.
- *curl*: with a cookie jar, a login and later calls worked. A cookie
  typed by hand under the service's own name was dropped; typed under the
  renamed name it passed. A bearer token passed.
- *Forged names.* Both browsers refused the sibling's attempts to set
  `__Host-sid` for the zone or for the site, with no name, with a leading
  space, and in other letter case. Both **accepted** a zone-wide cookie
  named with a no-break space or U+2000 before `__Host-sid`, and sent it
  to the site. Blue's exact match dropped it. A service that trims such
  characters would have taken it for the real cookie.
- *The page's own script* read the service's cookies under their renamed
  names. A cookie it set with the prefix reached the service; one it set
  without stayed in the browser.

The second rule was first tested with a companion cookie holding a keyed
hash beside each cookie. It worked, and was dropped for the renaming
above: half the cookies, and no key.

**Review of the cookie rules (2026-11-11).** Three independent reviewers
attacked the rules above, each running a copy of the spike in both
browsers. Planting held against everything they tried, from a sibling and
from the network. They found, and confirmed:

- *Signing a visitor in to another account.* A sibling's `fetch`, form or
  image reached the service without cookies, as intended, but the answer's
  `Set-Cookie` was still passed to the browser. A login request made that
  way replaced the visitor's session with the attacker's, and a service
  that issues a token when none arrives replaced the visitor's token.
- *A service worker that forwards requests.* With an ordinary pass-through
  worker on the site, Firefox marked a sibling's form post as
  `same-origin` with the site's own `Origin`, and the post ran with the
  visitor's cookies. Chromium kept the true marks, but marked a followed
  link `navigate` with destination `empty`, which the first rule as then
  written stripped of its cookies.
- *`Clear-Site-Data`.* One answer carrying it for cookies removed every
  name's cookies in Chromium, `__Host-` and `HttpOnly` ones included.
  Firefox kept them.
- *Go's cookie parser* (1.26.8), used to rename and rebuild: it rejected
  whole cookies whose value holds JSON, non-ASCII letters or a backslash,
  or whose name holds brackets; wrote a value with a space back in quotes;
  dropped `Priority` and unknown attributes; and dropped `Expires` in the
  two older date forms, which turned a deletion into a cookie that stays.
- *Checked and sound:* reports of policy violations and the browser's
  cache did not carry cookies or mix answers across the two cases;
  WebSockets, frames, embedded objects, beacons and pings never passed as
  a followed link; a redirect through another origin stayed marked.

With corrections for each of these (no `Set-Cookie` on an answer to a
request whose cookies were withheld, `Clear-Site-Data` removed, the two
headers rewritten as text, the worker's script refused), the spike was
run again in both browsers. The sibling's login, token reset and sign-out
requests no longer had any effect, and cookies of every odd shape passed
unchanged. With the worker allowed, Firefox again passed the sibling's
post with the visitor's cookies.

The profile was withdrawn on 2026-11-12 (§5). It worked, but each
correction needed another rule, and the whole was more than portalgun
should carry or a site's author should have to know. Three of its results
still bear on the design: a `__Host-` cookie cannot be planted, which
blue's own session cookie relies on; a refused request can set no cookie,
which is why §6 refuses and does not merely strip; and the behaviour of
a forwarding service worker, which §6 warns sites about.

**Links made by blue (2026-11-12).** A stand-in for blue on a `link` name:
a control socket, links kept by the hash of a random token, the exchange,
sessions, and the rule on requests that other pages cause. Run without a
browser, and in Chromium 151 and Firefox 159 against a hijacked sibling.
In the browsers a script on the confirmation page pressed its button.

- *The exchange.* Opening a link twice used nothing. Confirming answered
  with the session cookie and an address without the token. A second
  confirmation of a single-use link was refused. A token altered,
  shortened, lengthened, empty or made of odd bytes got one identical
  answer. A query with a second `t` was at first accepted, because a
  query parser returns the first; blue now compares the whole query as
  text.
- *What the service received.* The payload byte for byte, JSON included,
  on every request and on a WebSocket; the service's own cookies and not
  blue's; and blue's headers, whatever headers of those names the client
  had sent. A cookie of blue's name and an `X-Portalgun-Answer` set by
  the service were removed. The page's script saw no cookie.
- *Ending.* Revoking a link closed an open WebSocket at once, and the
  session was gone. With a two-second idle timeout, a session that only
  asked blue about itself ended, and one in use lived. (The address it
  asked at was later left out of the first version: nothing needed it.)
  Signing out ended the session.
- *A hijacked sibling*, with the visitor signed in: its `fetch`, its POST,
  its WebSocket, its frame and a form posted to the site were all refused
  in both browsers, and so was its attempt to confirm a link of its own
  in the visitor's browser. A link followed back to the site worked, and
  the service still saw the visitor's own payload.
- *With a service worker.* A worker that answers only GET changed nothing:
  the sibling's form post was refused in both browsers. A worker that
  forwards everything let that post through in Firefox, as the site's
  own, with the visitor's session. In Chromium a followed link arrived
  marked `navigate` with destination `empty`, so the rule accepts that.
  With a worker, Chromium marks a sibling's frame the same way, so its
  GET reaches the service; the answer is still not shown.
- *The confirmation* arrived in both browsers as `same-origin` with
  `Origin: null`, which the page's referrer policy causes.

**A name's account, and requests (2026-11-12).** The same stand-in on the
public test host under three real accounts made for the test: one running
blue, one owning a service, one a bystander. The admin's part ran on the
admin host, and files were carried between them by hand, in red's place.

- Blue named each caller of its control socket correctly from the kernel,
  including one that claimed to be root.
- A request filed by the owner reached the admin inside a report signed
  by blue. A report altered on the way was refused. A request with a name
  in capitals, or a privileged port, was refused by blue; the bystander's
  fifth request was refused.
- A request carrying terminal escape codes, as a hostile blue might send,
  was shown escaped, marked not valid, and could not be approved.
- The approval was a grant signed by the admin. A grant altered on the
  way, to make the bystander the owner, was refused by blue. The true
  one made the name live and cleared the request.
- Then the owner could make a link, root could, and the bystander could
  not, nor revoke the owner's. The whole exchange above passed, run as
  the owner.

Not shown by these: red relaying the report and the grant; the real
formats; the grant key in the TPM; Safari.

**Review of the link design (2026-11-12).** An independent reviewer
attacked §6 from seven positions, and a second read the whole
specification for contradictions. The exchange and the rule on other
pages' requests held. Found, and now corrected in §6:

- *A session was not tied to its name.* A cookie from one `link` name
  worked on another on the same blue, carrying the first one's link and
  payload. Confirmed in the stand-in, and refused after the correction.
- *Headers spelled with underscores.* `X-Portalgun_Payload` passed a
  strip that looked for `X-Portalgun-`, and a service of the kind that
  reads both spellings alike took it for blue's. Confirmed by the
  reviewer against such a service, and removed after the correction.
- *The admin's cut-off compared times*, so links made by an outgoing
  account while the grant was on its way survived it, as did links of a
  name removed and added again. Blue now ends a name's links whenever
  the name's entry changes, and compares no times.
- *An account known only by name* could pass to whoever next received its
  number. Accounts are now held by name and number.
- *A misleading request:* an account could ask for a name on a port where
  another account's service listens. Blue now refuses a request unless
  the asker is the one listening. Checked: any account can read from the
  kernel which account holds a listening port.
- Identifiers of no stated length, the handling of two session cookies,
  the number of sessions, and what a scanner that presses buttons does
  with a link.

**The advice for an open site with its own login (2026-11-12).** The site
of the earlier test, with blue passing everything untouched, at three
levels of following §5, in both browsers.

- *Following none of it:* the sibling's post ran as the visitor, its
  WebSocket opened as the visitor, a script tag read the visitor's data,
  the site showed in a frame, and a planted cookie was used.
- *A `__Host-` cookie and the two refusals:* the post and the WebSocket
  were refused and the planted cookies ignored, including one named with
  an invisible character before the prefix. The script tag still read the
  visitor's data and the frame still showed.
- *With the two headers as well:* all of it failed.

**The tunnel in real code (2026-11-12).** The tunnel package was written
on the chosen multiplexer and run against the bake-off's hostile peers
again, with each end's frame reader fuzzed.

- *The library's own keep-alive could not be used.* It closes a tunnel
  when one ping's answer is late, even while data is arriving, and on a
  slow path the answer waits behind that data: a busy tunnel was declared
  dead. The tunnel now sends its own keep-alive and declares a tunnel dead
  only when nothing at all has arrived for the time allowed, which is what
  §10 asks. It writes that keep-alive itself between the library's frames,
  which relies on the library writing each frame whole; a change of
  library version must check that again.
- *A peer that sends very small frames makes the other end hold about
  forty times as much memory as the data.* The library keeps each frame in
  a buffer of its own. One stream's window of 256 kB then costs about
  10 MB, and a thousand streams about 10 GB. A hostile red can do this to
  blue. It is not detected. It is contained by running blue under a memory
  limit (§9), so that the worst a hostile red gains is what it already
  has, the power to stop the service.
- A stolen certificate without its key failed the handshake at both ends.
  A huge declared length, a peer ignoring the window, 20,000 streams
  opened at once from either side, 200,000 pings, and keep-alives never
  answered all ended with bounded memory and no hang.

**The first end-to-end run (2026-11-12).** The three packages together on
loopback, against the test authority: a statement and a grant signed with
a key in a file, red loading the pushed file and routing by name, blue
checking both signatures, obtaining a short-lived certificate through the
tunnel and forwarding a request to a service. The request arrived over
HTTP/2 on a certificate carrying the blue's certificate key; a name
nobody holds was refused; a request whose host differed from the
handshake's name got 421. What building blue found about the certificate
library:

- It opens a listener of its own for the challenge if it can bind the
  port it is pointed at. If the bind fails because the port is taken, it
  opens nothing and goes on, whether or not anything answers there. Blue
  at first listened on a loopback port itself while a certificate was
  being obtained, which any local user could connect to. It now keeps a
  loopback port taken with a socket that is bound and never listens, so
  the library cannot bind it and nobody can connect to it (§9).
  **Tested:** a certificate was obtained through the tunnel; a connection
  to the port was refused; a second socket could not bind it, made the
  way Go makes its listeners; nothing was seen listening on it; it was
  free again once blue stopped.
- When its bind fails this way the library writes one warning line to the
  process's standard log, naming the loopback address and nothing else.
- Some of its calls ask for an email address on standard input when none
  is set. Blue uses only those that never do.
- It keeps some state for the whole process whatever it is given: the
  challenges in progress, its renewal jobs, its retry delays. Two blues
  in one process must not serve the same name.
- It keeps a copy of the certificate key beside each certificate.
- It renews when a third of a certificate's life remains, or when the
  authority's renewal information says, and looks every ten minutes. This
  is from its source; the renewal spike of the plan is still to run.

**The first commands (2026-11-12).** The three programs, built, on one
machine's loopback against the test authority, with a stand-in for SSH
that runs the locked account's command on a pipe and a stand-in resolver.
**Tested:** an operator's commands alone, in the order of "Pairing" above,
published a service at a static name on a certificate blue obtained
under the account its pairing string named; the name was refused while
its CAA record was missing and activated once the record `open` had
printed was found; a public host that could not be reached left the
change pending, and `push` sent it later; removing the name ended it at
red. The locked account's command refused every command line but `push`.
What building them found, to be weighed at the reviews (plan step 10):

- Red accepts any pushed file the admin signed, however old. Someone
  holding the SSH key but not the signing key could put back an earlier
  file, and with it a machine or a name removed since, until that file's
  grants expire. Blue's own rule against a lower serial number does not
  cover a machine that was removed. (Settled 2026-11-12: §10, "What red
  accepts".)
- The locked account's command waits without limit for the file on its
  standard input; only its wait for the answer is bounded.
- The certificate library's client keeps each authority's directory in
  memory for the whole process, and looks blue's account up with the
  authority at its first order in each run.
- `portalgun` exits with success when red accepted the file but left a
  grant out; it names the blue and red's reason.

**Reports and `check` (2026-11-12).** The programs as above, with blue
sending signed reports, red keeping the newest for each blue and
handing them back through the locked account, and the admin judging
them. **Tested**, each making `check` fail on a system it had just found
healthy: a grant red withheld (the blue still reporting the older one
eleven minutes after the newer was signed; not at nine); a report with a
byte changed, one signed by another key, and one blue's report handed
over as another's; an older report handed over after a newer one had been
seen; a blue with no report for a day; a blue holding a grant with
the right serial number and a hash the registry never issued; a changed
CAA record at a name and at the zone, changed name servers, a missing DS
record, a lookup that failed; counts that rose, reported once; new state;
a clock ahead; a grant past half its life; a certificate near its end or
failing; a push that did not go through. With the built programs: the
finding for a changed CAA record reached the notify program on its
standard input. Blue's alarm was raised once by each cause, again after a
day, and not twice in an hour under a stream of bad grants. What building
them found:

- A connected blue ignored the statement red sends on after each push,
  and so reported holding an old one for as long as it stayed connected.
  The end-to-end test caught it; blue now judges a statement on the open
  tunnel as it judges the one in the handshake.
- A weekly push that changes nothing leaves nothing pending, so a push
  that fails then was not a finding. `check` now also fails when the last
  push did not go through, whatever was pending.
- The certificate library renews in the background without telling blue;
  the new expiry reaches the admin with the next report by the clock, up
  to five minutes later.
- "Has not taken its newest grant" is judged by the report's own time,
  which is blue's clock. A blue whose clock runs slow by more than the
  ten minutes allowed would be found at fault; its clock is the fault.
- Red's status document lists at most 4096 blues, and nothing yet
  limits how many grants a pushed file may hold.
- Red's note of when a blue was last connected is as old as its last
  write if red is stopped without warning; the note is red's word only.
- What blue remembers of alarms already raised, other than their count,
  is lost when it restarts, so a restart can repeat an alarm within the
  hour.

**The data path's rules (2026-11-12).** Red with its limits and port 80,
blue with its request rules, and headless Chromium 151 and Firefox 159
through both. **Tested:** a request's own headers, `Authorization` and
cookies among them, reached the service unchanged, with the visitor's
address as red saw it and `https` beside them; forwarding headers and
headers claiming to be blue's, in hyphen and underscore spellings, did
not, even when the client named them in `Connection`; a 300 kB POST, a
streamed answer piece by piece, a slow answer and a WebSocket passed, in
Go clients and in both browsers over HTTP/2; an upgrade that was not a
WebSocket's got 400 and `CONNECT` 405, and a service that answered 101
unasked got no tunnel to the client; a request body that stalled or
trickled got 408 while a slow service with a fast client did not; a
service that did not begin to answer got 504 and one not listening 502;
each limit of the table was reached with small values and the connection
over it was closed with nothing sent, while challenge handshakes still
passed for a name whose ordinary connections were full; port 80 gave the
same redirect for a granted and an ungranted name and never a `Location`
outside the name asked for. What building them found:

- **A full house keeps a blue out.** A tunnel counts toward the total
  and its source until it is up, so when the total is full, or a
  blue's own address has its hundred, the blue cannot reconnect. An
  attacker with many addresses can also fill a name's connections or its
  eight challenge places, and nothing limits how fast connections are
  opened, only how many are open. The first version does not stop an
  attacker with many addresses (above); the load spike decides what to
  add.
- **What still changes on the way through**, by the HTTP library and not
  by choice: hop-by-hop headers are dropped and the body's framing redone
  in both directions; a `Date` is added to an answer that has none; of
  several `User-Agent` headers only the first is passed; over HTTP/2 a
  cookie sent in pieces arrives as one header, and `Expect: 100-continue`
  is answered by blue and not passed on.
- **Some refusals are the library's own**, before blue's rules are
  reached: an upgrade over HTTP/2, headers over the size limit, and a
  malformed request get its fixed answers, which hold nothing of the
  request, and are not in blue's log.
- Blue passes a request's query exactly as it came; the library would
  otherwise rewrite one that holds a semicolon or a bad escape.
- Both browsers try to reach their makers' update and settings servers
  when they start. The gate's proxy refuses everything but the test's
  names, which also shows the page reached nothing else.
- Browsers reuse a connection for a second name only when one
  certificate covers both, so the case "connection reuse and 421" needs
  a wildcard certificate and runs with phase C. The rule itself is
  tested with a client that reuses a connection on purpose.

**Life over time (2026-11-12).** The programs as above, through tunnels
that end, weeks that pass, and certificates that run out. **Tested**,
with the real admin, red and blue together: six weekly pushes each
accepted by a running blue, serial numbers only rising; sixteen days
without a push found by `check` as a grant past half its life; at
thirty-one days nothing served, and service back at the next push; a push
with the admin's clock set back refused. Red stopped and started again:
blue kept running, came back, and served on the certificate it already
had. Two copies of one blue displaced each other, each counted it, the
alarm was raised, and red's count rose; a red that said "displaced" every
time cost a blue its longest delay and never stopped it. A name removed
by a grant, and a grant that expired, each closed an open WebSocket at
blue within a second, and red refused the name after. Against the test
authority with a 45-second certificate, blue held a new certificate well
before the old one ran out, served it, and reported it. With a full
house and a full waiting room at red, a real blue connected. What
building them found:

- The library renews a certificate it holds on a schedule of its own
  that blue cannot stop or start again. Blue's way of "starting the
  delays again" is to run a renewal of its own, which the library's
  waits behind; when blue stops that one, the library's may get in first,
  so one more attempt than intended can happen at that moment.
- A first attempt that fails before the library announces it, which only
  a failure to save a certificate would cause, keeps its place among the
  three until the library gives up or succeeds.
- The test authority's renewal window for a 45-second certificate is
  nearly its whole life, so renewal came between 9 and 25 seconds in,
  most often at half-life. The test asserts only that it came well before
  the end. It needs real time, about 25 seconds, and failed twice on a
  machine loaded to six times its processors.
- After red tells a tunnel it is displaced, it waits up to a second for
  blue to close it: a tunnel closed at once would throw the message away
  unread.
- A tunnel handshake that is closed for a newer one has already been
  sent red's side of the TLS handshake, so "nothing sent" does not hold
  for that one case.
- The reserve keeps waiting possible at a full house, but protects no
  one waiting connection: someone with many addresses can keep the
  waiting room turning over so that real visitors are closed before
  their hello is read. That is the attacker §11 says the first version
  does not stop; the firewall's limit on how fast an address may connect
  is the first answer to it.
- Two of blue's own tests waited for a tunnel to be "down", which under
  load could come and go between two looks; they now wait for the count
  of ended attempts.

**The real machines (2026-11-12).** The admin run from an ordinary
account with a file key; a public host (Debian 13) prepared by `gateway add`
over the operator's login; a blue on the confined machine (Debian 12)
under an account of its own; a zone that is really signed; and the
certificate authority's staging service. **Tested:** `gateway add` copied
`portal-red`, made the two accounts, the unit and the firewall table,
recorded the host's SSH key, and its first push went through the locked
account and was accepted; the fingerprint it recorded was the one the
host itself showed. From outside: the locked account answered any other
command with a refusal; port 80 redirected a name in the zone and
answered 400 to a foreign one; a connection for a name nobody holds was
closed with nothing sent. `portal-blue setup` opened an account with the
staging service; the blue was paired, its tunnel came up and it took
its grant. `verify` refused the name until its own address record
existed, then activated it; eight seconds after the grant blue held a
certificate (160 hours, the short-lived profile), and a request over the
internet reached the test service over HTTP/2 with the visitor's address
and `https` beside it. `status` and `check` read the blue's signed
report back through the locked account. The units scored 1.9 and 1.7 on
the service manager's own measure of exposure. The smoke script for real
machines passed. The TPM signer's test, run as root by the owner against
the admin host's own TPM, passed: keys made in it signed in the one
accepted form and nothing was left in it. (The same tests that take under
two seconds against a software TPM took 72 against the real one: each
signature derives the storage key afresh. A push signs once for each
blue, so this costs seconds, not minutes.) What it found:

- **The resolver wanted HTTP/2.** The client that asks the resolver spoke
  HTTP/1.1, which the test's stand-in accepted and the real resolver
  answers with an error. It was the first lookup of a real zone that
  showed it; the stand-in now refuses anything older.
- **A wildcard address record stops covering a name the moment that name
  has a record of its own.** The zone had one left from the spikes, so
  the name resolved until its CAA record was added and then did not. A
  static name needs its own address record, as §5 says; an old wildcard
  only hides the lack of one.
- **A resolver's servers disagree for a while after a change.** For half
  an hour some answered with the record and some with an earlier "none",
  which they had been asked for too early, as §5 warns. `verify`
  passed on a later try; `check` may report a record as wrong, then
  right, until they agree.
- **The public host's own firewall limits new SSH connections**, here to
  six in thirty seconds from one address. A burst of logins was refused
  for a minute, and `status` said the host could not be read back. Each
  admin command opens one connection, which stays well under it; a
  script that asks in a loop must leave time between its questions.
- The public host had no `nft`; the set-up installed it, and its one
  table sits beside the host's own firewall without touching it.

**The reviews of phase A (2026-11-12).** Four independent reviewers, each
given the programs and this specification and nothing of the authors'
account: one reading the code as code, and three as attackers, from the
positions of a hostile public host, of the web and of unprivileged local
users, and of keys and copies in the wrong hands. None found a way to
read or alter a visitor's traffic, to obtain a certificate for another's
name, to make blue serve what the admin had not signed, or to escape the
locked account. What they did find, each shown with a test where it
could be, and each fix begun from a test that failed without it:

- *Blue forgot time and its grant when it restarted.* The time floor
  reached disk only when something was accepted or refused, so a restart
  lost what blue had measured since; with its clock set back and a
  restart each week, one old grant re-sent by red stayed in force 84 days
  after signing. And blue held its grant only in memory, so after a
  restart a red that sent the statement and withheld the grant left it
  serving nothing while its report still named the grant it remembered.
- *A signature dated two minutes ahead moved blue's time two minutes
  ahead*, and a chain of them moved it a month in a minute, after which
  every honest grant was refused: reachable by whoever held the signing
  key, against §4's "nobody holding a stolen key can jump the number out
  of the admin's reach".
- *Red's answer to a push could stop the admin signing.* The admin kept
  the formats red said it supported and refused to sign when they lacked
  its own, before recording anything, so `check` stayed quiet until
  grants were half spent, and rebuilding red did not clear it.
- *A few clients could make blue hold memory without end*, through
  HTTP/2 streams that accept no data: 230 MB from one address inside
  red's limits, and past blue's memory limit from five.
- *One address could take all eight of a name's challenge places* and
  keep its certificate from renewing.
- *A registry restored from a backup pushes like any other*, since
  `reconcile` is not built: removed machines and names come back.
- Smaller ones: pushes signed in the same second could be mixed; serial
  numbers ran ahead of the clock by one for each blue in each push; a
  report dated ahead of the admin's clock froze `check` on that report;
  `check` did not notice a blue that served nothing; two blues could
  be registered with one certificate key or account; the resolver's
  answers were taken without asking whether it had validated them, and a
  truncated answer was taken whole; `gateway add` run again kept the tunnel
  key, against §12; red waited without limit on a blue that stopped
  answering, and forgot which statement it held if its stored file would
  not load; the push credential alone could fill red's spool; a
  connection could escape being closed if its grant changed during its
  handshake; the clock was read twice for one judgement; one shortage of
  file descriptors stopped blue's control socket for good; the notify
  program was checked by one path and run by another.

All of these are fixed, the restored registry by the guard the owner
chose (§10, "A push says what it replaces").

Fixing them broke something, and the gates caught it. Blue set a read
deadline before each read of a request's body and left it set when the
read returned. Over HTTP/2 that deadline is a timer which, when it
fires, ends the stream's body for good whether or not anyone is reading;
so it could fire while blue was writing to a slow service, and a client
that had done nothing wrong got 408. The fault was as old as the rule;
the smaller windows of the HTTP/2 limits brought it out. The new rule for
answers that make no progress had the same fault the other way round: a
service slow to begin its answer had a healthy client's stream ended.
Both now time only the read or the write that is under way. The first
sign was one failed test in the slow gate, which the integrator took for
a loaded machine and answered by loosening the test; run alone with its
first settings it failed every time. The settings are back, with a test
of the exact cause beside them. A failing test is reproduced before it is
explained. What the fixes changed in the rules is below
(§10, "What the reviews changed"). Recorded and not changed, because the
means are not built yet or the limits of this design already admit them:
a hostile red together with a copy of a blue's state cannot be told
from the real blue by anyone but that blue's own operator; replacing
a blue's keys does not hold its names back, and a 90-day certificate
taken with the copied account is found only by `certs`; red can make
blue hold a bounded amount of memory for each tunnel before its
statement is checked; a leaked file signing key has no command for its
recovery yet; the TPM key has no password, so the key file together with
access to the TPM device on the admin host can sign; over IPv6 "many
addresses" are cheap, since a source is one /64.

**Acceptance of phase A (2026-11-12).** The reviewed programs on the
real machines, on the staging service, with the owner watching: the
smoke script passed in full, and the owner's browser showed the test
service's page at its public name, with the request as the service saw
it and its WebSocket answering. One thing it taught on the way: a zone's
own CAA record and a name's are easy to confuse when one is replaced and
another removed; `check` said so plainly each time, and was right each
time.

Not tested, because they follow from the text or need code that does not
exist yet: a blue clock set back; a restore that undoes a removal; reports
forged by red. Each is now a required case of the automated test (§13).

**Earlier spikes** tested the draft 2 design and are recorded there. Two of
their findings carry over: within a minute of a name's first certificate,
unrelated internet clients were requesting it (certificate transparency
logs publish it), so a name is public the moment it has a certificate; and
a blue that connects before the other end is ready must retry, not exit.

**Spike, still to run:** signed grants handed down the tunnel; red proving
itself with an admin-signed key; behaviour when the tunnel drops during a
request; many simultaneous connections, including one slow or stalled
name beside busy ones, and a few clients holding a name's connections
open; whether the authority revokes a certificate at the request of an
account that controls its name but did not obtain it; how the
certificate library paces renewal of week-long certificates; and whether
a run of failed validations makes the authority pause an account.

## 5. Grants, names and access modes

**Decided.** Names are granted by the admin. Nothing on the public host or a
private machine can obtain a name of its choosing.

**Decided: a blue may be granted a list of static names, one
wildcard, or both.** Each static name and each wildcard has DNS records of
its own, added once when it is granted, which point it at the public host
and tell the certificate authority that only this blue's account may
obtain its certificate (§8). So each grant is one visit to the DNS
provider, and no blue can obtain a certificate for what another holds.

| Granted | Example | DNS records, once | Certificate | Leads to |
|---|---|---|---|---|
| Static name | `sheepdog.<zone>` | Two: its address, and a CAA record | Its own, obtained through the tunnel | One port, fixed by the admin |
| Wildcard | `*.hive.<zone>` | Three: the wildcard's address, a CAA record, and a delegation (below) | One wildcard certificate, obtained through red's DNS responder | See the next table |

Every name under a blue's wildcard is covered by its records and its
certificate, so none of these needs a visit to the DNS provider or a
certificate request:

| Under the wildcard | Given | Leads to |
|---|---|---|
| Fixed name, such as `grafana.hive.<zone>` | by the admin | One port, fixed by the admin, with an access mode of its own |
| Random names, in the form `amber-otter-k7m2` | generated by the admin (`--random N --ports RANGE`) | A port inside the block, chosen on the private machine with `portal-blue map` |

**Decided: a name that has not been provisioned is refused.** A wildcard
does not mean "every name goes somewhere". Under it only fixed names and
mapped random names are served. For anything else blue closes the
connection during the handshake, as red does for a name nobody holds.
(Draft 8 let a wildcard send every other name to one port.)

- A machine holds at most one wildcard. A machine without one has no random
  names.
- Several random names may be mapped to one port, so a platform that
  routes by `Host` can sit behind as many of them as it has been given.
- The admin refuses a reservation that overlaps another on the same machine,
  and a name that overlaps one already granted, such as a static name
  inside another machine's wildcard. A machine runs one blue only, so the
  reservations of two blues never meet on one machine; if two blues
  shared a machine, one could map a random name onto the other's protected
  port.
- A static name and a fixed name are served as soon as they are granted,
  on their fixed port. Nobody on the private machine can
  point them elsewhere.
- Random names are mapped on the private machine (`portal-blue map`) by
  whoever its control socket admits, and only to a port inside the block.
  Nobody on the private machine can influence what a random name is.
- A name leads only to the private machine's own loopback address, by plain
  HTTP, and the service sees the public `Host`. Blue dials the address
  `127.0.0.1` itself, never the name `localhost`: that name also means the
  IPv6 loopback, and a spike showed a connection to it reaching whichever
  of the two a second local user had bound (§4). HTTPS upstreams are
  not in the first version. (A Unix socket as a destination, and the
  removal of a key from a path, come with phase K: §6.)
- Every request therefore reaches the service from the loopback address,
  with the visitor's address only in a header. A service that gives local
  callers extra trust (an admin page, a debug console, "no password from
  localhost") gives it to the whole internet once published. `open` and
  `map` say so when they run.
- A chosen name is a deliberate, privileged decision, because a name can
  mislead (`login.<zone>`).
- A static name is one label directly under the zone. A name under a
  wildcard is one label under the wildcard's label; deeper names are not
  served. A wildcard's label and a static name can never be the same word,
  whichever came first, so no name ever has two sets of CAA records
  bearing on it. `tunnel` is reserved.
- **Held back.** A static name or a wildcard taken from a machine, or left
  by a removed one, is not granted again, and for a wildcard nothing under
  its label is granted to anyone else, until both of these hold: `check`
  has seen that its old CAA record is gone from DNS; and after that, every
  certificate `certs` has seen for it has expired, and a full certificate
  lifetime and a day have passed. The removal reaching red does not start
  the count: a hostile red could acknowledge a removal and keep it from
  blue, which would go on renewing for as long as its CAA record stood.
- Moving a static name or a wildcard to another machine on purpose
  (a command to move a portal, not built, which would change both
  machines' grants in one push and print the CAA record to replace) is the exception. The old holder's
  certificate is then a known exposure until it expires (§8).
- **Residual risk: local users.** An access mode stands between the
  internet and the service, not between the service and other users of the
  private machine. Anyone who can open a connection to the loopback port
  reaches the service directly, with no session, and can send whatever
  `X-Portalgun-Link` they like. And a loopback port belongs to whoever
  binds it first: a local user could bind a reserved port while its service
  is down and receive that name's requests. A service that must be
  protected from local users needs a Unix socket that only blue's account
  may open; that is left for later.

Each name carries an **access mode**, set by the admin in the grant and
applied by blue:

| Access mode | Meaning | For |
|---|---|---|
| `open` | Anyone may reach the service. A service that needs protecting authenticates its own callers | Public sites, and machine clients carrying their own credential. The only mode a random name can have |
| `link` | Only a browser holding a session from a magic link | Internal web UIs. Privileged |
| `login` (later) | Only after login through an integrated provider | Internal web UIs for the operator |

`open` sets the bar for the data path in every mode: `Authorization`
passed unchanged; no redirect to a login page; no response buffering; a
single response may take 75 s to start (blue's own limit is 120 s, §11); WebSocket upgrades pass, and no
other kind of upgrade does; no client address allowlist.

**Decided: the handshake's name decides.** Blue takes a connection's access
mode and port from the server name in its TLS handshake alone. A request
whose `Host` does not belong to the same entry of the grant is refused with
the status that tells a browser to retry on a fresh connection (421).
Otherwise a client could connect as an open name and ask for a protected
one; and browsers do reuse one connection for several names under a
wildcard certificate.

**Decided: what counts as a name.** A name is ASCII letters, digits,
hyphens and dots, at most 253 characters. Red drops a handshake whose
server name is missing or is anything else, before logging or using it;
both TLS and HTTP/2 in the standard library hand over whatever bytes the
client sent, including control characters (§4). Red and blue compare names
after lowering ASCII letters only; a general lower-casing would turn some
non-ASCII characters into ASCII letters. For every name,
the request's host must equal the handshake's name. The host may carry `:443` and no
other port. In HTTP/2 the host is the request's authority; a separate
`Host` header that disagrees is discarded, and blue forwards exactly the
value it checked.

**Decided (2026-11-12), where the rule above was silent.** These are the
strict readings, chosen when the name rules were first written as code:

- A label is 1 to 63 characters and does not begin or end with a hyphen.
  A name has no empty label, so no leading dot, no doubled dot and no
  trailing dot.
- A label whose third and fourth characters are both hyphens is refused.
  That is the form in which non-ASCII names are encoded (`xn--…`), which
  a browser shows as the letters they stand for.
- The handshake's name and a request's host have their ASCII capitals
  lowered and are then held to these rules. A name typed to a command, or
  carried in a grant or a request, must already be in lower case.
- A host's port, if it has one, is exactly `:443`.
- A refusal never repeats the name it refuses: an error says which rule
  failed and nothing of what was sent.

**Decided: what an access mode does and does not protect.** It protects a
service from visitors. It is applied on the private machine, so it does not
bind whoever controls that machine: they can already decide what answers on
their names.

**Decided.** `portal-blue` is a service that owns the keys, the certificates
and the sessions, and a control command that talks to it over a local
socket. The service always runs under an account of its own, so other
users of the machine cannot alter it or read its keys; the
socket's permissions decide who may call it. What a caller can do is
bounded by the grant: mapping only inside the port block, and links only
for a name the caller's account owns (§6).

### Names in one zone are one site to a browser

Browsers keep most things apart by name: storage, service workers, the
content of pages, and the reading of another name's answers. Cookies are
the exception. Names in one zone share them: a page on one name can set a
cookie for the whole zone, and the browser sends a name's cookies with
requests that a page on any sibling makes. **Tested** (§4): against an
ordinary site with a cookie login, a page on a hijacked sibling acted as
the signed-in visitor, read data prepared for them, framed the site, and
planted a session cookie that the site then used.

**Decided (2026-11-12). Portalgun does not alter a service's traffic
unless it has a strong security reason.** It has one in `link` mode, where
the session is blue's own and blue protects it (§6). On an `open` name
blue passes requests and answers as they are, with one exception: it
removes request headers that claim to be its own (§6).

A profile of rules for blue to apply to every name was designed, tested
and independently reviewed (§4): cookies passed on only with a site's own
requests, every cookie renamed so that no sibling could plant one, and
protective headers. It worked, and it was withdrawn. Each correction the
review found needed another rule; blue would have had to rewrite cookie
headers with a parser of its own; a site's author would have had a dozen
conventions to follow; and service workers would have had to be refused
by default. What the tests showed is the reason for the advice below.

**What a site behind a name should do.** For whoever writes one, person
or agent:

1. **Do not build a sign-in.** Make the name `link` (later `login`). Blue
   signs the visitor in and tells the service which link they came by
   (§6). A site that keeps nothing secret in a cookie loses nothing to a
   planted or a stolen one.
2. **Change nothing in answer to a GET.**
3. **For calls from programs or from other sites, take a token in
   `Authorization`**, not a cookie.
4. **A site that must keep a secret in a cookie anyway** does four
   things. It names the cookie `__Host-…`, which a browser lets only the
   name itself set, and reads it by that exact name. It refuses
   state-changing requests that come from another origin (Go's standard
   library does this, `http.CrossOriginProtection`), and WebSockets whose
   `Origin` is not its own. It sends `Cross-Origin-Resource-Policy:
   same-origin`, so that other pages cannot load its data as a script.
   And it sends `Content-Security-Policy: frame-ancestors 'self'`.
   **Tested** (§4): with the first two alone, a sibling's page still read
   the visitor's data through a script tag and showed the site in a
   frame; with all four, every attack of the earlier test failed, and
   blue changed nothing.

What portalgun does not protect:

- An `open` site with a cookie login of its own that does not follow the
  fourth point is open to a hijacked sibling in the ways the test showed.
  Every organisation that runs several sites under one domain is in the
  same position.
- A hijacked sibling can sign visitors out of the other names, by filling
  the browser's cookie store or, in one browser, by one answer with
  `Clear-Site-Data`. It cannot sign anyone in.
- Password managers and passkeys may treat the whole registered domain as
  one. Sites should register passkeys for their own name only.
- A site that must not trust the others at all needs a registered domain
  of its own (§8).

**Decided (2026-11-12).** This advice, and what a service behind a `link`
name receives (§6), reach whoever builds a site through the programs
themselves: each of the three has help text and a manual page, and
`portal-blue`'s carry both. Nothing more is needed now that the advice is
this short.

### Certificates

**Decided.**

- A blue has one long-lived certificate key, made at `setup`, used for
  every certificate it obtains. Its fingerprint is registered at pairing, so
  the admin knows which public key a genuine certificate for that blue's
  names must carry (§8).
- A certificate is requested when a static name or a wildcard is granted,
  never because a visitor arrived, and no outsider can cause a request.
  Names under a wildcard are covered by its certificate, so `map` takes
  effect at once.
- Renewal: when the certificate authority's renewal information says so, and
  otherwise when half of the certificate's lifetime remains. Blue checks
  hourly and spreads renewals out at random.
- Failure: blue retries with a delay growing from one minute to six hours,
  or to thirty minutes once the certificate has less than two days left;
  waits as long as the authority asks when it says to; and never makes
  more than a few attempts per name per hour. The delay starts again from the
  beginning when the tunnel reconnects or a new grant arrives.
- After losing its state, blue obtains its certificates again a few at a
  time, not all at once.
- A name whose certificate has expired is not served. There is no fallback
  certificate.
- Each name's certificate state (valid until, last attempt, last error) is
  shown by `portal-blue portals`, reported up the tunnel, shown by `portalgun
  status` and covered by `portalgun check`.

**Renewal spike (2026-11-12).** certmagic 0.25.6 against the test
authority, a six-day certificate, the plan's question: does it renew at
the time the authority's renewal information gives, or by a rule of its
own? **Tested:** both, whichever comes first. It fetched the authority's
suggested window (days three to five of six), chose a random time inside
it, and stored both beside the certificate; and from its source, it also
renews when a set fraction of the lifetime remains, a third unless told
otherwise, without waiting for the chosen time. It looks every ten
minutes unless told otherwise, and reckons all of this by the machine's
clock, which cannot be replaced. After a failure it tries again after 1,
2, 2, 5, 10, 10, 10 and 20 minutes, then every 20 and 30 minutes, then
hourly and more slowly, up to every six hours: eight attempts in the
first hour and at most three an hour after that. The one call that makes
a single attempt asked for an email address on standard input, as found
before, so blue cannot use it and cannot run the retries itself.

**Decided (2026-11-12): renewal and retry, as the library allows.** The
rules above stand where the library can be set to them, and are met as
nearly as it allows where it cannot. Proposed, built and tested, then
confirmed by the owner:

- Blue sets the fraction to a half and the look to hourly, as above.
- "A few at a time" is three: at most three names are in their first
  attempt at once; a name that has failed once goes on retrying without
  holding a place.
- The retry delays are the library's own, listed in the spike: from one
  minute to six hours, eight attempts in the first hour and at most three
  an hour after. That is more than "a few" in the first hour only.
- The delay starts again when the tunnel reconnects or a new grant
  arrives, but for one name not more than once in fifteen minutes, so
  that a tunnel that comes and goes cannot multiply the attempts.
- Once a certificate has less than two days left and is still failing,
  blue starts the delays again every four hours, which keeps them at
  thirty minutes or less.
- Renewal goes by the machine's clock, not by blue's time floor. A clock
  set back delays renewal for as long as it stays back; blue's alarm for
  a clock behind its floor (§4) is what tells the operator.

**Decided (2026-11-12): reconnection and displacement, exactly.**
Proposed, built and tested, then confirmed by the owner.

- Blue's delay before reconnecting starts at one second and doubles to
  sixty; each wait is a random time between half the delay and all of
  it. A tunnel that stayed up a minute puts the delay back to one second.
- When a second tunnel arrives from a blue's key, red sends the first
  one a message saying it is displaced, and closes it. Blue counts the
  displacement and waits the longest delay before it tries again.
- "Several times in a row" is three displacements with no tunnel lasting
  ten minutes between them. Blue then raises its alarm and keeps to the
  longest delay until a tunnel has lasted ten minutes. It never stops
  trying: a red that says "displaced" every time costs a blue a minute
  between attempts and no more.
- When a name stops being served, because a grant removed it or the
  grant expired, blue closes the connections open for it, a WebSocket
  included, within a second.

**Decided: short-lived certificates.** Blue asks the certificate authority
for its short-lived profile: certificates valid for about a week, renewed
every few days.

- Why: a certificate outlives everything else in this design. A removed or
  compromised blue, or a public host that obtained one while a CAA record
  was missing, keeps a certificate that browsers accept until it expires,
  and revocation does not reliably reach browsers. With ordinary
  certificates that is 90 days. With short-lived ones it is a week, and the
  time a removed blue's names are held back shrinks to match.
- Cost: blue must reach the authority every few days. If it cannot for
  about four days (the authority is down, or the tunnel is, since the
  challenge arrives through it), its names go dark until it can. While the
  tunnel is down the names are unreachable anyway, and a certificate takes
  seconds to obtain once it is back. Renewals do not count against the
  weekly allowance.
- **Tested** on the real domain against staging (§4): both a per-name and a
  wildcard certificate were issued with a life of 160 hours, under the CAA
  records, by setting one option in the certificate library.

### Wildcard grants and certificates

The certificate authority allows about 50 new certificates a week for a
whole registered domain, counting every name under it. Renewals do not
count. That is ample for static names, which are few, and far too little
for a platform that makes a name per endpoint.

**Decided.** A wildcard grant is served with one **wildcard certificate**
(`*.<label>.<zone>`), which covers every name one level under the label. A
new name there needs no DNS record and no certificate request, uses none
of the weekly allowance, and never appears in transparency logs. It does
need to be provisioned (above): a fixed name is set by the admin, and a
random name is mapped on the private machine.

A certificate authority issues a wildcard certificate only to someone who
can answer a DNS query for `_acme-challenge.<label>.<zone>`, with a value
that is different for every certificate. **Decided:** red answers it.

- When the grant is made, the operator adds three records at the registrar,
  once:
  - `*.<label>.<zone>` to the public host;
  - a delegation that sends queries for the one challenge name,
    `_acme-challenge.<label>.<zone>`, to the public host;
  - a CAA record on `<label>.<zone>` that allows only the blue's own
    certificate-authority account to issue there.

  `portalgun open` prints all three. `portalgun verify` looks them
  up, asks a public resolver over HTTPS for the challenge name, and does not activate the
  grant until everything answers and the CAA records at the name are
  exactly the ones expected, with no other account beside them. That last question reaches red's
  responder only by following the delegation, so it tests the delegation,
  the firewall and the responder together, and it works from an admin host
  whose network does not let DNS queries out directly. Nothing is looked up
  before the operator runs `verify`: a resolver asked too early
  may keep answering "no such name" for as long as the zone allows, which
  can be an hour. If a lookup fails it says so, says how long that can
  last, and can be run again.
- At each issuance and renewal, blue receives the challenge value from the
  certificate authority and sends it up the tunnel. Red accepts it only
  from the blue that holds that wildcard, confirms it is being
  served, and answers the authority's query with it. Blue asks the
  authority to validate only after that confirmation, and sends the value
  again if the tunnel reconnects while an order is pending. Red stops
  serving a value when blue withdraws it, when that blue's tunnel closes,
  or after ten minutes, whichever comes first. Nobody does
  anything by hand, and no DNS credential exists anywhere.
- The CAA record is what makes this safe, and is therefore required. Red
  answers the challenge, so alone it could ask for a wildcard certificate
  itself; the authority refuses, because red does not have the account the
  record names, and the record sits at the registrar where red cannot
  change it.
- Red's DNS responder runs whenever red is given an address for it
  (**decided by the owner, 2026-11-14**, replacing "only while some blue
  holds a wildcard": `verify` reaches the responder before a
  wildcard is in any grant, as the paragraph above requires, and on the
  real machines it could not; §8, "The responder before a wildcard is
  granted"). It is
  authoritative for the delegated challenge names and nothing else. For those it answers as a small name server must (the
  challenge value, and correct empty and authority answers for other
  questions), over UDP and TCP; anything outside them it refuses. It
  listens on the public address only, since a local resolver often holds
  port 53 on loopback. It is built on an established DNS library.
- If the certificate authority's persistent DNS validation becomes
  available, one permanent record can replace the delegation and the
  responder.

**Tested** on the real domain (§4): the certificate authority validated
through the delegation to red, and refused an account the CAA record does
not name.

**Decided.** Red does not limit how many certificates a blue requests,
and the weekly allowance is not something a blue can use up. A blue with a
wildcard can obtain certificates only for the wildcard and the bare label:
its CAA record allows DNS validation only, and red answers for exactly one
challenge name per wildcard, `_acme-challenge.<label>.<zone>`, never for
names beneath it. A static name's holder can obtain certificates only for
that name. The authority counts repeats of one certificate separately
from new ones. (Draft 4 had red count certificate challenges; review
showed that anonymous clients could exhaust such a count. Drafts 5 to 8
warned that a blue with a wildcard could exhaust the allowance name by name;
the CAA records of draft 8 closed that.)

Nothing under a delegated challenge name can itself be given a
certificate, even by a red that answers for it: every such name contains
an underscore, which certificate authorities must refuse.

## 6. Magic links

*Superseded in part (that blue makes links when a service asks) by "One
way to open a portal, and no accounts" (phase N, 2026-11-18); kept as the
record of what was decided and built before.*

A magic link lets whoever holds it into one `link` name for a while. Blue
does all of it: it makes the link when the service asks, checks it, keeps
the session, and tells the service which link each request came by. A service behind a `link` name
needs no sign-in of its own, and may rely on what this section says it
receives.

A link is a bearer credential: whoever holds the URL gets the service until
it expires. It suits dashboards and read-mostly UIs. It is the wrong control
for anything that grants a shell or administrative power; those need `login`.

### Who makes links

*Superseded in whole by "One way to open a portal, and no accounts"
(phase N, 2026-11-18); kept as the record of what was decided and built
before.*

**Decided (2026-11-12): blue makes the links, for the service that owns
the name.** Earlier drafts had the admin host sign each link with a key of
its own. That is gone, with the link key, the signed token and the lists
of revoked links in grants. A service can now make links for its own
visitors, and blue has no link to parse: a link is a random number that
blue either issued or did not.

What moved with it: the power to let an outsider into a `link` name now
lies on the private machine, with the name's account, and no longer on
the admin host alone. The admin still decides which names exist, which
are `link`, and which account owns each, and can end every link and
session of a name from the admin host (below).

### A name's account

*Superseded in whole by "One way to open a portal, and no accounts"
(phase N, 2026-11-18); kept as the record of what was decided and built
before.*

**Decided (2026-11-12).** A name may have an **account**: a user account
on the private machine that owns the service behind it. The account is
part of the name's entry in the grant, so only the admin sets it. Blue
learns who is calling its control socket from the kernel, not from the
caller, and lets a name's account, and nobody else but root and blue's own
account, make, list and revoke links for that name. A `link` name with no
account can have links made only by those two.

- An account is recorded by its name and its number. Blue goes by the
  number the kernel reports, and only while that number still belongs to
  that name on the machine; if it does not, because the account was
  removed and its number given to another, blue refuses and reports it.
- The admin refuses root and the `nobody` account as a name's account.
  (**Decided 2026-11-12:** it no longer refuses blue's own account, which
  it cannot know. Blue's own account may manage every name's links in any
  case, so naming it gains nothing; and blue refuses a request from it.)
- Accounts are the machine's local ones. Accounts served from a directory
  are not supported in this version.

The admin can set it directly, always with its number, which `id` shows
on the private machine: `portalgun open … --account sheepdog:997`, or
by closing the portal and opening it again with `--account` (changing a portal in place is not built). (**Decided
2026-11-12**, replacing a rule that let the admin give the name alone and
had blue bind the number when it first accepted the entry: see "Before
phase B is built".)

Or the account can ask, and the admin approve:

1. **Asking.** On the private machine, as the account:
   `portal-blue ask --name <label> --to port:<n> --access <public|link>`. Blue records
   who asked, name and number, from the kernel, and holds the request as
   pending. Nothing is served. **Blue refuses the request unless the
   asking account is the one listening on that port**, which the kernel
   also tells it (**Tested**, §4): an account can ask only for a service
   it is running, so it cannot have a name pointed at another account's
   service.
2. **Travelling.** The request is part of blue's signed report (§4), which
   blue sends at once. Red relays it and cannot alter or invent one.
3. **Approving.** On the admin host, `portalgun requests` shows what
   each machine is asking for: the name, the port, the access and the
   account. `portalgun approve <machine>/<id>` does what `open`
   would do with those values, the account included. It refuses a name
   that already exists, and a request that the machine's newest report no
   longer holds. For a static name it prints the DNS records, and the
   name is pending until they are verified (§5); a fixed name under a
   wildcard is active at once.
4. **Arriving.** The approval is the grant itself. When a grant arrives
   that holds the name with that account, blue serves it and drops the
   request.

- A request the admin does not want is left alone, or hidden with
  `portalgun dismiss`. It lapses on blue after seven days; the
  account can withdraw it sooner (`portal-blue ask --cancel <name>`).
- A request's identifier is 128 random bits and is never used twice.
- A request is text from another machine. The admin host checks it as
  strictly as a name typed there, and shows it as it shows all such text
  (§8). Approving one is as deliberate a decision as `open`: a name can
  mislead.
- Blue holds at most four pending requests for an account and sixteen in
  all.
- Later: blue could make the same check of the port's owner each time it
  forwards, which would close the squatting described in §5 ("local
  users").

### Making a link

*Superseded in part (`portal-blue link new` and the control socket, what
blue keeps of a link, the payload of 1024 bytes) by "One way to open a
portal, and no accounts" (phase N, 2026-11-18); kept as the record of
what was decided and built before.*

- `portal-blue link new <name> [--ttl 24h] [--uses 1] [--session 12h]
  [--idle 2h] [--payload <text>]`, run on the private machine by the
  name's account, prints the link. The command talks to the running
  service over its control socket; a program can do the same.
- **The token** is 32 random bytes, written as 43 characters. Blue keeps
  its hash, never the token, with the link's identifier, the name, the
  payload, the times it was made and expires, the uses left, and the
  session's lifetime and idle timeout. Whoever reads blue's state cannot
  use a link from it.
- **The payload** is up to 1024 bytes of printable ASCII, not beginning
  or ending with a space, chosen by whoever makes the link. Blue stores it and hands it back to the service
  with every request of the link's sessions (below). Blue does not
  interpret it: a service puts there whatever tells it who the visitor is
  or what they may do, and reads it with its own software. It is not in
  the link, so the visitor never sees it and cannot change it.
- `portal-blue link list <portal>` shows a portal's links and their sessions;
  `portal-blue link revoke <portal> <id>` ends a link and its sessions at
  once, and `--all` every one of the portal's. An account that asks about a
  link of a name it does not own is told only that it may not.
- A name has at most 256 live links and 1024 live sessions.
- A link's and a session's identifiers are each 128 random bits, never
  used twice, and unrelated to the token and the cookie. A service may
  keep state under them without fear of a later link inheriting it.
- A session lives for its own lifetime, which may run past its link's
  expiry.
- Blue saves a session's last activity at least once a minute, so a
  restart does not make an idle session young again.
- Blue accepts a link only on the hostname it was made for, and only while
  that name is in its grant with the `link` mode.
- A use is counted and saved before the session cookie is sent, one
  confirmation at a time for each link. If blue loses its state, its links
  and sessions are gone with it.

**Decided: defaults.** Each can be set per link, up to the stated limit.

| Setting | Default | Limit | Reason |
|---|---|---|---|
| Link lifetime (`--ttl`) | 24 h | 7 days | Long enough to hand over, short enough that a forgotten link dies |
| Link uses (`--uses`) | 1 | 10 | One link, one browser. More only when deliberately shared |
| Session lifetime (`--session`) | 12 h | 7 days | A working day for a person or an agent run |
| Session idle timeout | 2 h | same as lifetime | An abandoned browser stops being a way in |

- **Decided: a change to the name ends its links.** When blue accepts a
  grant in which a `link` name is gone, or its mode, its account or its
  **generation number** differs from before, blue deletes every link and
  session of that name at once and closes their connections. It compares
  nothing by time, so links made while a grant was on its way do not
  survive it, whatever either clock says. A name that returns starts with
  no links. The generation number is a counter in the name's entry that
  the admin raises with `portalgun revoke <portal> --links`, which so
  ends every link and session of a name at the next push. A hostile red
  can hold that push back for as long as it can hold back any grant (§4).

### The exchange

**Decided (2026-11-12).** On a `link` name every path under
`/.portalgun/` belongs to blue and never reaches the service.

1. **The link** is `https://<name>/.portalgun/link?t=<token>`. The
   whole query must be `t=` and exactly 43 characters of the base64url
   alphabet; blue compares it as text, with no query parser, and looks up
   the token's hash. Anything else, a second `t` included, gets the answer
   for a link that cannot be used. There is no signature to check and no
   structure to decode.
2. **Opening it** (a GET) shows a confirmation page: a plain form with one
   button, which a browser driven by an agent can complete. The GET uses
   nothing and changes nothing, so a link-preview fetcher that only loads
   the page cannot consume a single-use link. A link that cannot be used (unknown,
   expired, spent, revoked, or made for another name) gets one answer, a `403`
   page that does not say which; blue's log does.
3. **Confirming** is `POST /.portalgun/link`, whose whole body is `t=` and
   the token, read the same way. Blue checks the token again, counts the use and saves it, creates the session, and
   answers `303` to `/` with the session cookie. The address the visitor
   lands on has no token in it. If the browser already had a session on
   the name, the confirmation page says so, and the new one replaces it:
   another site can send the tab to a link of its own, but the visitor
   has to press the button.
4. **Every later request** carries the cookie. Blue checks it, and the
   rule below, before the service sees anything. A session belongs to
   the name its link was made for: blue accepts the cookie only on a
   connection whose handshake named that name, and anywhere else it is
   no session. A request with more than one session cookie has no
   session. Confirming always makes a new session, never reuses one.
5. **Signing out** is `POST /.portalgun/logout`. Blue ends the session,
   expires the cookie and answers with a page saying so. A site offers it
   as an ordinary form.

- The token must not outlive the exchange in places that leak: the
  confirmation page sends `Referrer-Policy: no-referrer` and
  `Cache-Control: no-store` and loads nothing from elsewhere, and logs
  record a link's identifier, never the token. Under that policy both
  browsers send the confirmation with `Origin: null` (**Tested**, §4), so
  blue knows it for the page's own only by `Sec-Fetch-Site`. A browser too
  old to send that header cannot use a link.
- The session cookie is `__Host-portalgun.session`: host-only (no
  `Domain`), `Secure`, `HttpOnly`, `SameSite=Lax`. A browser lets only the
  name itself set a cookie of that prefix, so no sibling can plant one
  (**Tested**, §4). Blue removes from the service's answers any
  `Set-Cookie` whose name, trimmed and without regard to case, begins
  `__host-portalgun.`.
- **Binding.** A session is bound to the browser by its cookie alone. Not to
  a client address: clients behind a VPN or mobile network change address
  and would be thrown out. With one use per link, the link is in effect
  bound to the first browser that confirms it.

**What blue answers in the service's place.** When blue answers a request
that was meant for the service, the answer carries the header
`X-Portalgun-Answer`, so a site's script can tell "blue says the session
is gone" from an answer of its own service. Blue removes a header of that
name from a service's answers on a `link` name. Blue's own pages under
`/.portalgun/` do not carry it.

| When | Status | `X-Portalgun-Answer` |
|---|---|---|
| No session, or one that has ended | `401` | `session-required` |
| A request the rule below refuses | `403` | `refused` |

To a page load, the `401` has a short page saying that a link is needed.
It does not redirect, and says nothing about the service.

### What the service receives

**Decided (2026-11-12).** This is what a service behind a `link` name may
rely on.

- **Only requests with a live session reach it**, and only those the rule
  below lets through: made by the name's own pages, by the visitor
  directly, or by a link followed in the whole tab.
- **`X-Portalgun-Link: <link id>`**: the identifier of the
  link the session came from, never the token. All sessions of a link with
  several uses carry the same one.
- **`X-Portalgun-Payload: <payload>`**: the payload given when the link
  was made, byte for byte. Blue always sends the header on a `link` name,
  empty if the link had no payload, so that it never depends on the
  client whether the service finds one.
- **`X-Portalgun-Session: <session id>`**: an identifier of this browser's
  session. It is not the cookie and cannot be turned into it, so a service
  may log it, and may keep a visitor's state under it for as long as the
  session lasts.
- **Blue sets these and nobody else can.** Before anything else, blue
  removes every request header whose name begins `x-portalgun-` once it is
  put in lower case and each `_` in it is read as `-`. It does so in every
  access mode, since services may share a port, and this is the one
  change blue makes to an `open` name's traffic. The underscore matters:
  many services read `X-Portalgun_Payload` and `X-Portalgun-Payload` as
  the same header (**Tested**, §4).
- **The session cookie is removed** before the request is forwarded.
  Every other cookie passes as it came.
- **Ending a session ends its connections.** When a session
  ends, by logout, expiry, idleness or revocation, blue closes the
  connections that were using it, including WebSockets and responses
  still streaming.

What a service must not take from this:

- **A link identifies whoever holds the URL, not a person.** A service
  that needs to know who someone is needs `login` mode.
- **The headers prove nothing about callers on the same machine.** Anyone
  who can connect to the service's loopback port can send them (§5,
  "local users").
- **A GET may have been caused by another site.** A link followed from
  anywhere arrives with the session. A service changes nothing in answer
  to a GET.

What a link itself does not protect against:

- A mail scanner or an agent's browser that runs the page and presses its
  button uses the link, and then holds its session.
- A link's address stays in the browser's history, and in whatever the
  browser shares it with. For a single-use link that is harmless once it
  is used; a link with several uses stays good until they are spent or it
  expires.
- The rule on other pages' requests was tested in Chromium and Firefox.
  Safari is judged from its documentation.

The payload replaces the label of an earlier proposal, which travelled in
a signed link where the visitor could read it. Nothing about a visitor is
taken from the link's address: whatever is there, the visitor can edit.

### What protects a link and its session

Two things need protecting, at different times.

**The exchange**, until the session exists. The token is the only secret,
so it is kept out of referrers, caches and logs; the GET uses nothing; and
confirming is subject to the rule below, so another site cannot sign a
visitor in with a link of its own. These end by themselves when the
session starts.

**The session**, from then on. Its protection cannot be lifted once the
session is established, because the session is what it protects: before
there is one, there is nothing for another page to borrow.

- **Decided: requests that other pages cause.** Other names in the zone
  count as the same site to a browser, so it sends the session cookie with
  requests that a page on any of them makes, and the cookie's `SameSite`
  setting does not stop it. A spike confirmed, in two browsers, that a page
  on a sibling name could open a WebSocket to a `link` name with the
  visitor's session and read it, run a GET there, and show the protected
  page inside a frame (§4). On a `link` name blue therefore refuses:
  - a request that the browser marks as coming from another origin
    (`Sec-Fetch-Site` present and neither `same-origin` nor `none`), unless
    it is a navigation by GET (`Sec-Fetch-Mode: navigate`, with
    `Sec-Fetch-Dest` `document` or `empty`), which is how a link in a mail
    or on another page is followed. `empty` is what one browser sends
    when the name's service worker forwards the click (**Tested**, §4);
  - any upgrade whose `Origin` is not that same host. One of the two
    browsers puts no `Sec-Fetch-Site` on a WebSocket request, so the first
    rule alone misses it;
  - a state-changing request (anything but GET, HEAD or OPTIONS) whose
    `Origin` is missing or is not that same host, for clients that send no
    `Sec-Fetch-Site`. This covers `/.portalgun/` too.

  `Origin` is compared byte for byte with `https://` and the name; `null`
  never matches. A refused request never reaches the service, so its
  answer can set no cookie either. Blue also tells the browser, on every
  response from a `link` name, that only the name's own pages may frame
  it. With these rules the same spike's attacks were all refused, while
  the name's own pages, their WebSocket and a followed link kept working.
  A page elsewhere cannot call a `link` name's API at all; a service meant
  to be called that way is `open` with its own credentials.

- **Decided (2026-11-12): service workers are allowed** on every name,
  `link` names included. This replaces an earlier decision to refuse them
  on `link` names unless a name was granted the permission.

  What the refusal guarded against: script running in the service's own
  pages (planted by another link holder, or uploaded) installs a worker
  that outlives the session and intercepts the confirmation page of the
  next link, token included. A spike confirmed it in two browsers (§4),
  and it remains possible.

  Why it was lifted: the attack needs hostile script already running on
  that very name in the visitor's browser. Such script can already do, as
  the visitor, anything the visitor can do there while the page is open.
  What the worker adds is a session of the attacker's own from the next
  link, which outlasts a revocation of the attacker's own link. That
  follows from a fault in the service, not from portalgun, and refusing
  workers on every `link` name to contain it was a large cost for a narrow
  case.

  One thing a site with a worker must do: **the worker answers GET
  requests only**, and lets every other request go to the network
  untouched. **Tested** (§4): where a worker re-sends a form post that
  another site submitted, one browser marks it as the site's own, and the
  rule above then lets it through with the session.

### Before phase B is built

*Superseded in part (points 1 to 4 on the control socket, accounts and
generations, point 5 on what blue keeps, point 8 on `link new`, point 10
on `ask`) by "One way to open a portal, and no accounts" (phase N,
2026-11-18); kept as the record of what was decided and built before.*

Planning phase B (2026-11-12) found points where this section is silent,
and one where decided text could not be built as written. The owner
decided the first two the same day, and the others on 2026-11-12 once
they were built and reviewed. Where "The reviews of phase B" below says
otherwise, that is the newer.

**Tested (2026-11-12), in the test jail,** by a small program run under
the confinement of blue's own unit. It read the true account number of
each caller of a socket from the kernel, root's included; found that
number's name in the machine's account file; and read from the kernel's
table of sockets which account number listens on a port. One account it
could not name: a service that the service manager runs under an account
made for the moment (`DynamicUser`) has a number with no entry in the
account file.

**Tested (2026-11-12): pressing the button.** A page with one form, one
button, no script and a content policy that runs none, served on
loopback. Headless Chromium 151 and Firefox 159, each driven by the
remote protocol it ships and by real input, pressed the button. In both
the confirmation arrived as `same-origin` with `Origin: null`, marked as
the visitor's own act (`Sec-Fetch-User: ?1`), and the browser then held
the `__Host-` cookie and sent it. The spikes before this one pressed the
button from a script on the page.

1. **Decided (2026-11-12): who the control socket admits.** Root, blue's
   own account, and the members of blue's own group, `portal-blue`. The
   socket's own mode keeps everyone else out, and whoever administers the
   machine decides who is in the group. Each request is then judged by its
   own rule: `portals` and `ask` for any caller admitted, the `link`
   commands for the name's account. Not every local account, as the spike
   ran: `portals` shows every name and port, and from phase C `map` lets a
   caller publish a port. Because the group is blue's own, blue keeps
   everything else it owns closed to it: its state directory and every
   file in it belong to its account alone, so that membership opens the
   socket and nothing more.
2. **Decided (2026-11-12): an account is always given with its number.**
   "A name's account" used to let the admin write `--account sheepdog`
   and had blue bind the number when it first accepted the entry. Now the
   admin always gives both (`--account sheepdog:997`), or approves a
   request, which carries both from the kernel. A grant that named an
   account without its number would leave the number to be chosen on the
   private machine after the admin had signed: whichever account held
   that name at that moment, with nothing in the admin's record of which
   it approved. The entry of §10 already requires the number.
3. **Decided (2026-11-12): accounts blue cannot name.** A caller whose number has no
   entry in the machine's account file (an account served from a
   directory, or one the service manager makes for the moment) may ask for
   `portals` and nothing else. When a name's granted account fails the check
   of "A name's account" (its number is gone, or now carries another
   name), blue refuses the caller as it refuses any other account, writes
   that to its log, and raises its alarm once for that name until a new
   grant arrives. The alarm's count is what its report carries.
4. **Decided (2026-11-12): a generation number is never used twice for a name.** The
   registry remembers the highest generation it ever signed for each name,
   after the name's removal too, and a `link` name added again starts
   above it: at the time of the change, or one above the highest if that
   is larger ("The reviews of phase B"). Without this, a name removed and added again between two
   pushes, or while red holds a push back, arrives at blue unchanged and
   its old links live on: "a name that returns starts with no links" holds
   only if blue saw the name gone. Found by reading the registry, which
   today starts every `link` name at 1; the step that builds this starts
   with the failing test.
5. **Decided (2026-11-12): what blue keeps.** A token and a session cookie's value are
   each 32 random bytes written as 43 characters. Blue keeps the SHA-256
   hash of those characters and never the characters. Identifiers are
   written as 32 lower-case hexadecimal digits, as a request's already is.
   Links and sessions outlive a restart of blue; the connections they held
   do not.
6. **Decided (2026-11-12): expiry reads the later of blue's clock and its time floor**
   (§4), so that a clock set back gives no link or session more life.
7. **Decided (2026-11-12): blue's own answers on a `link` name.** Every one carries
   `Cache-Control: no-store`. Its pages (the confirmation, the page for an
   unusable link, the page after signing out, and the pages of the `401`
   and the `403`) also carry `Referrer-Policy: no-referrer` and a content
   policy that loads nothing, runs nothing and allows no framing. To a
   service's answers blue adds one header line of its own,
   `Content-Security-Policy: frame-ancestors 'self'`, beside whatever the
   service sent: a browser applies every policy it is given, so the line
   can only narrow. `X-Portalgun-Answer` marks an answer given in the
   service's place, and those are the two in the table of "The exchange".
   An address under `/.portalgun/` is never the service's, so nothing
   there carries it, a refusal included; "every answer blue gives by
   itself, with its header" in §13 means those two.
8. **Decided (2026-11-12): at a limit.** `link new` for a name with 256 live links is
   refused and says so. A confirmation on a name with 1024 live sessions
   is answered with a page saying to try later (`503`), and the link's use
   is not counted. Nothing is ended to make room. Links that are spent or
   expired, and sessions that have ended, do not count and are removed. A
   `ask` over either of its limits is refused and says which.
9. **Decided (2026-11-12): when blue cannot save its state.** Nothing that must be
   saved first happens: no link is made, no use is counted and so no
   session begins, no request is recorded. Ending is different: a
   revocation or a sign-out takes effect at once in memory even when it
   cannot be saved. The caller is told it was not saved and blue raises
   its alarm, because after a restart what was ended would be back. A
   grant that ends a name's links (below, step B5) is stricter still: blue
   saves the endings first and accepts the grant only then, so that no
   restart can bring back links the admin ended; if they cannot be saved
   the grant is refused as one that could not be recorded, the old one
   stays, and the alarm is raised.
   **Changed by the owner (2026-11-14),** after phase K's review from the
   private machine: an account that filled the disk under blue's state
   made blue refuse every new grant, so that keys and links the admin had
   ended, and names it had removed, stayed for the old grant's thirty
   days. Now **a grant that passes every check takes effect even when it
   cannot be saved,** and so does the statement in the tunnel's
   handshake, without which no grant would arrive after a reconnection.
   Blue ends in memory what the grant ends, puts the grant in force with
   its serial, logs once that a restart would bring the old one back
   until the public host sends this one again, and raises the lasting
   alarm `memory unsaved`. Its pass tries again until grant and statement
   are recorded, never an older one over a newer, and once more when blue
   stops. A restart before then starts from what the disk holds: the
   window this point already accepts for a revocation. Only a failed
   check refuses a grant or a statement. What must be saved first still
   does not happen unsaved: no link or key is made, no use counted, no
   request or mapping recorded. And at start, a grant or statement file
   that verifies and is newer than what blue's memory records is taken
   up: blue writes such a file only after accepting what it holds, so a
   write cut short between the two no longer leaves blue with no grant
   and every link and key ended.
10. **Decided (2026-11-12): `ask`.** `--access` must be given, `public` or `link`, as
    for `open` (the grant's own words for them are `open` and `link`). The asker passes the check of the port when the
    socket that takes blue's own connection to `127.0.0.1` on that port is
    the asker's ("The reviews of phase B"). **Decided by the owner
    (2026-11-14):** only that socket is judged. The second condition this
    point had, that every socket listening on that port, on any address,
    be the asker's, is dropped (§8, "The review of `map`"): an account
    that wants a stricter binding uses a Unix socket.

### What the first link had to settle

Step B2 of the plan (2026-11-12) built one link from end to end. Where the
text above is silent, it did the following. Proposed, built and tested, then confirmed by the owner (2026-11-12).

- **The session cookie carries `Max-Age`**, the session's lifetime in
  seconds, so that closing the browser does not end a session meant to
  last. Without it a browser drops the cookie when it closes.
- **Reading the session cookie.** A request's cookie lines are split at
  their semicolons, and a cookie's name is what stands before its first
  equals sign. Blue looks only for its own cookie's exact name and judges
  no other cookie's form: a cookie that the service or a sibling name set
  with an odd value cannot cost a visitor the session. Two cookies of
  blue's name are still no session.
- **A number belongs to a name** when the machine's account file
  (`/etc/passwd`, read as a file) has exactly one entry of that name, that
  entry carries the number, and no other entry carries it.
- **Blue's own paths on a `link` name.** A path that is under
  `/.portalgun/`, or that would be once a service tidied it (`/a/../.portalgun/x`),
  never reaches the service. `/.portalgun/link` answers GET, HEAD and
  POST, and any other method with `405`; every other such path answers
  `404`. A confirmation's body is read up to 64 bytes, under the rule for
  slow bodies. On an `open` name these paths are the service's, like any
  other.
- **The pages' words.** The confirmation page names the site and says
  "This link lets this browser into" it, with one button, "Continue". The
  page for an unusable link says "This link cannot be used. It may have
  expired or been used already. Ask whoever sent it for a new one." The
  `401` says "A link is needed. This page opens only by a link. Ask
  whoever runs it for one."
- **The control socket's words.** The request is `link-new` with the name.
  A caller that may not is told "not allowed", whatever the reason. Root
  and blue's own account are told "not a link name in force" when that is
  why. "could not be saved" means no link was made.
- **`portal-blue link new` prints** the link, alone, on standard output,
  and the link's identifier and expiry on standard error, so that a
  program can read the link and a person both.
- **A links file that cannot be read when blue starts** is logged, and
  blue starts with no links: none can be gained that way. Blue raises its
  alarm for it ("A link's life", below).
- **Not in that step's build,** and added by step B4 ("Other pages, and a
  changed entry", below): the rule on requests that other pages cause,
  without which another site could make a visitor's browser confirm a
  link; the removal of blue's cookie before forwarding; the framing
  header.

### A link's life

*Superseded in part (the control socket's link requests, `portal-blue
link new`, `list` and `revoke`, and ending links by raising the name's
generation) by "One way to open a portal, and no accounts" (phase N,
2026-11-18); kept as the record of what was decided and built before.*

Step B3 of the plan (2026-11-12) built the rest of a link's life, and the
admin's side of ending links from step B5. The numbered points of "Before
phase B is built" are built as written. Where the text was still silent it
did the following. Proposed, built and tested, then confirmed by the owner (2026-11-12).

- **Ending a session ends what it had open, wherever it is.** Blue closes
  every connection that carried a request of the session, and cancels
  every answer of the session still in flight, on every connection: an
  open WebSocket, a streamed answer, a request the service has not yet
  answered. A browser puts all its tabs' requests to a name on one
  connection, so signing out in one tab must end the stream in another on
  that same connection, while the sign-out's own answer still arrives.
- **How soon.** Revoking, signing out and a replacing confirmation end
  things at once. Expiry and idleness are found by a pass that runs every
  fifteen seconds: it removes links that are spent or expired and sessions
  that are over, closes what those sessions had open, and saves the links
  file if anything changed, a session's last activity included. So a
  session that has run out may keep an open connection for up to fifteen
  seconds, and a request made in that time is still refused.
- **Signing out** is `POST /.portalgun/logout`; any other method is `405`.
  It always answers with the cookie expired and a page that says "Signed
  out. This browser no longer has access. A new link is needed to come
  back.", whether or not there was a session.
- **A browser that already has a session** is told so on the confirmation
  page: "This browser already has access by another link. Continuing
  replaces it." Confirming makes the new session and ends the old one in
  one saved step. A name that already has its 1024 sessions answers "try
  later" even then: nothing is ended to make room.
- **"Try again later"** is a `503` page, for a link that is good but cannot
  be used just now: the name has its 1024 sessions, the use could not be
  saved, or the machine gave no random bytes. Every link that is not
  usable still gets the one `403` page.
- **At most eight sessions on one connection.** A connection that presents
  a ninth is closed. A browser presents one.
- **A new kind of alarm, `links`,** beside those of §9, in three forms:
  `links unread` (the links file could not be read when blue started),
  `links unsaved` (a change could not be saved: an ending that is in force
  only in memory, a link or session not made, or the fifteen-second save),
  and `links account <name>` (the name's account no longer holds its
  number; raised once for that name until a new grant is accepted, and
  noticed only when that account next asks). Each form keeps the rule of
  §9 by itself, raised when its cause appears and no more than once an
  hour, as a certificate's alarm does for each name.
- **The control socket's requests** are `link-new` with every option,
  `link-list`, `link-revoke` with a link's identifier and
  `link-revoke-all`. A listing leaves payloads out: 256 of them would not
  fit one answer. A revocation's answer says how many sessions ended and
  whether the change was saved. New words of refusal: "options not
  allowed", "too many links", "no such link"; the last is said only to a
  caller who may manage the name, and everyone else is told "not allowed"
  whatever they asked about.
- **`portal-blue link new`** takes a duration as a whole number and one
  unit, `s`, `m`, `h` or `d` (`90m`, `24h`, `7d`). Without `--idle`, the
  idle timeout is two hours, or the session's lifetime if that is shorter.
- **`portal-blue link list <name>`** prints a line for each link and then
  one for each session, the fields separated by tabs:
  `link <id> expires <time> uses-left <n> session <duration> idle <duration>`
  and `session <id> link <link id> made <time> expires <time> last <time>`.
  A session whose link is spent is still listed, under that link's
  identifier, and `link revoke` with that identifier still ends it.
- **`portal-blue link revoke <portal> <id>|--all`** prints `revoked; <n>
  sessions ended`. If the change is in force but could not be saved it
  says so and exits 1, since a restart would bring the link back.
- **`portalgun revoke <portal> --links`** raises the name's generation
  and pushes at once, as `close` does; it refuses a `public` portal. The
  registry's file format changed for the memory of each name's highest
  generation (it is at version 5 by the end of phase B), and an older
  file is brought forward when first opened: a build from before then
  refuses that file.

### Other pages, and a changed entry

Steps B4 and B5 of the plan (2026-11-12). The rule on requests that other
pages cause is built as "What protects a link and its session" states it,
and tested in both browsers against a hijacked sibling name: its `fetch`,
its form post, its WebSocket, its frame, its own link posted for the
visitor and its attempt to sign the visitor out were all refused; a link
followed from the sibling, the name's own page and a service worker that
answers only GET kept working. Where the text was silent the build did
the following. Proposed, built and tested, then confirmed by the owner (2026-11-12).

**Tested (2026-11-12), what the browsers sent,** Chromium 151 and Firefox
159. A sibling's `fetch`, form and frame arrive marked `same-site`. On
its WebSocket Chromium sends no `Sec-Fetch-Site` at all and Firefox sends
`same-site`; both send the sibling's `Origin`. A link followed from the
sibling arrives as `same-site`, `navigate`, `document`. With the name's
service worker forwarding that click, Chromium sends `navigate` with
destination `empty`, and Firefox marks the forwarded request
`same-origin` in both site and mode.

- **A refused request** is answered `403` with a page that says "Refused.
  This request came from another site, and this page does not take
  those." Its connection stays open, unlike the `401`'s.
- **Removing blue's cookie.** A cookie line that holds blue's cookie is
  written again from its other cookies, in order; a line without it
  passes byte for byte.
- **A service's `Set-Cookie`** is removed when its name begins
  `__host-portalgun.` in any letter case, and also when it has no name and
  its value begins so, which some browsers would read as that cookie.
- **A service's `X-Portalgun-Answer`** is removed in any letter case. The
  spelling with an underscore passes: no script asking for the header
  would be given it.
- **The framing line** is added to a WebSocket's answer too.
- **Which grant a new one is compared with:** the one blue last accepted,
  whether or not it has since expired, and after a restart the stored
  one. A name that was not a `link` name there has its links ended when a
  new grant arrives, so a name that returns starts with none.
- **When blue starts,** it ends the links of every name that is not a
  `link` name of the stored grant, and all of them if it has no stored
  grant: a links file and a grant that do not belong together give
  nobody a session.
- **Making a link waits while a grant is being judged,** so that no link
  can be made under the old entry in the moment the new one takes force.

### The admin's side of requests

*Superseded in whole by "One way to open a portal, and no accounts"
(phase N, 2026-11-18); kept as the record of what was decided and built
before.*

Step B6 of the plan (2026-11-12), the admin's half. Proposed, built and tested, then confirmed by the owner (2026-11-12).

- **`portalgun requests [<gateway>]`** takes each machine's newest report
  as `status` does, and prints a line for each pending request that was
  not dismissed, the fields separated by tabs: the machine and the first
  eight hex digits of the request's identifier as `<machine>/<id>`, the name, the port, the access, the account as
  `<name>:<number>`, and `made <time>`. A request that `open` would
  refuse is followed by `not valid:` and the reason, in the registry's own
  fixed words, or `the name exists`. If the public host cannot be reached
  it lists from the newest report it holds, says so on standard error and
  exits 1.
- **Fields from a report in that list** are cleaned as all text from
  outside is (printable ASCII, cut to 200 characters) but stand without
  the word `reported` and its brackets, which would break the columns:
  every column of the list is a report's.
- **`approve <machine>/<id>`** runs the very code of `open` with
  the request's values and prints what it prints. It refuses a machine
  that is not registered, a machine with no valid report, a request the
  newest report does not hold, and a request that is not valid, each in
  fixed words; and, since the reviews, anything but a request it listed,
  from a report read at that moment ("The reviews of phase B"). The
  recorded action says which request was approved.
- **`dismiss <machine>/<id>`** hides a request the newest report
  holds. A request that was listed before it was dismissed can still be
  approved by its identifier. Dismissals are kept in the registry and go
  when the machine is removed.
- **Blue's own account as a name's account.** The admin does not know
  which account a blue runs under, so it cannot refuse it, and no
  longer claims to ("A name's account"). Blue refuses a request from its
  own account.

### Asking for a name, on the private machine

*Superseded in whole by "One way to open a portal, and no accounts"
(phase N, 2026-11-18); kept as the record of what was decided and built
before.*

Step B6 of the plan (2026-11-12), blue's half. Points 3, 8, 9 and 10 of
"Before phase B is built" are built as written. Where the text was silent
the build did the following. Proposed, built and tested, then confirmed by the owner (2026-11-12).

- **Who may ask.** Any caller the socket admits whose number has exactly
  one entry in the account file, under a name that appears there once.
  Root, `nobody`, blue's own account and a caller the file does not name
  are all told the one thing, that this account may not ask.
- **Which names.** One label directly under the zone of the blue's own
  tunnel, not a reserved label, not a name or wildcard label that the
  grant blue last accepted already holds, and not a name with a request
  pending, whoever made it: one request for a name at a time.
- **Which ports.** 1024 to 65535. When the request is made blue connects
  to `127.0.0.1` on the port and reads the kernel's tables of TCP
  sockets for the other end of that connection ("The reviews of phase
  B"; the port's other listeners are no longer read, point 10 above). If it cannot read them, or any
  row of them, or nothing takes the connection, it refuses the request
  and says so in its log.
- **Withdrawing.** An account withdraws its own request; root and blue's
  own account may withdraw any. A bystander who tries is told only that
  it has no pending request for that name.
- **Kept and saved.** Requests are in a file of their own in blue's state
  directory, saved before the asker is answered: a request or a
  withdrawal that could not be saved did not happen. A lapse, or a request
  dropped because its name was granted, takes effect even when it cannot
  be saved, and the save is tried again.
- **Lapsing and arriving.** A request lapses seven days to the second
  after it was made, found by the pass that runs every fifteen seconds.
  When a grant is accepted, blue drops the request for every name the
  grant holds, whichever account the entry names. Each change sends a
  report at once.
- **A new kind of alarm, `requests unread`:** the requests file could not
  be read when blue started, and blue started with none.
- **The control socket's requests** are `register` with the name, the
  port and the mode, and `register-cancel` with the name (the wire words
  stay; the commands that send them are `portal-blue ask` and
  `ask --cancel`). Words of
  refusal: "port not yours", "port not allowed", "name not allowed",
  "name already asked for", "too many requests", "no such request".
- **`portal-blue ask --name <label> --to port:<n> --access <public|link>`**
  prints `requested <name>: <id>` and, on standard error, that the admin
  must approve it and that it lapses in seven days.
  **`portal-blue ask --cancel <label>`** prints `request for <name>
  withdrawn`. When the port is not the asker's, the command says in full
  what the rule is: only the account whose service listens on that port,
  alone, can ask for a name for it.

### The reviews of phase B

*Superseded in part (whatever concerns accounts, the control socket,
requests and generations) by "One way to open a portal, and no accounts"
(phase N, 2026-11-18); kept as the record of what was decided and built
before.*

Step B9 of the plan (2026-11-12): an independent code review, and three
security reviews, from the web, from the private machine, and from a
hostile public host and a hostile blue. Each finding acted on was first
shown by a test that failed, and then fixed. What they changed in the
rules is below. Proposed, built and tested, then confirmed by the owner (2026-11-12). Where a point above says otherwise, this is the newer.

**Found, shown and fixed.**

- *A request smuggled to a service inside another's body.* Blue kept a
  pool of connections to each service and used one for many requests, of
  any name, session or visitor on that port. A service that leaves a
  request's body unread took those bytes for a second request, which blue
  had never seen: it could carry `X-Portalgun-` headers of the sender's
  choosing, and its answer went to the next visitor, whose own answer went
  to the sender. Shown against a simple service: a client with no session,
  on an `open` name sharing the port, read a link visitor's answer. **Now
  blue makes a connection to the service for each request and asks the
  service to close it after the answer** (`Connection: close`, which
  §11's list of what blue adds to a request now includes). No two requests
  share a connection, so no answer can reach another visitor. A service
  that ignores `Connection: close` and also leaves bodies unread would
  still act on such a second request, though its answer reaches nobody.
- *A double-click took the visitor's press.* A page elsewhere asked for a
  double-click: its first click sent the tab to the attacker's link, and
  its second landed on "Continue", which stands at a fixed place. The
  press was the visitor's own, so the rule passed it, and the browser then
  held the attacker's session in place of the visitor's. Shown in both
  browsers with the clicks 80 to 250 milliseconds apart. **Now a
  confirmation counts only if it comes at least one second after blue
  last served that link's confirmation page.** One that comes sooner, or
  for a link whose page blue has not served since it started, is answered
  with the page again and changes nothing. Whoever keeps clicking faster
  than once a second never confirms.
- *An older links file brought ended links back.* Blue's check at start
  asked only whether a name was still a `link` name, so a links file from
  before a grant that ended the name's links, put back beside the newer
  grant (a partial restore), made them usable again. **Now each link and
  session records the entry it was made under**: the generation, and the
  account's name and number. Blue ends those whose record differs from
  the grant it last accepted, at start, when a grant is accepted and in
  the fifteen-second pass, and refuses any it meets before that. A links
  file whose links lack the record is refused whole.
- *A restored registry signed a generation a second time.* The registry
  gave each new generation as one more than the highest it remembered, so
  a registry restored from an older copy gave again a number it had given
  after that copy was made, and `revoke --links` then ended nothing.
  **Now a new generation is the time of the change, in seconds, or one
  more than the highest remembered if that is larger** (replacing "starts
  one above" in point 4 of "Before phase B is built").
- *`approve` acted on any report it held, however old,* and said
  nothing when the public host could not be read: a request withdrawn
  long before could still be approved. And a blue could send a known
  identifier again with another port and account, which `approve` took
  without showing either. **Now `approve` goes on only from the
  machine's newest report, read from the public host at that moment and no
  more than an hour old, for a request made less than seven days ago that
  `requests` has shown.** It prints what it approves first. The
  registry remembers what `requests` showed (its file format is now
  version 5); a request whose identifier was seen before with other
  content is marked not valid and cannot be approved or dismissed. A
  request dismissed without ever being listed can therefore not be
  approved.
- *`ask` could pass for another account's port.* The kernel's table
  of sockets is read in several steps, and a socket closed between two of
  them makes the kernel skip the row after it, which can be the real
  owner's listener; the table then shows only the asker's sockets. Shown
  on the real kernel. **Now blue connects to `127.0.0.1` on the port and
  finds the other end of that very connection in the table: its owner is
  who takes connections there, and it must be the asker.** A row skipped
  only makes the request fail. Every socket listening on the port, on any
  address, must still be the asker's as well. (This replaces the last
  sentence of point 10 of "Before phase B is built", and "Which ports" in
  "Asking for a name, on the private machine": blue no longer judges from
  a listener's address whether it takes connections to `127.0.0.1`.)
- *One account could keep everyone from the control socket,* by holding
  all sixteen places with connections that send nothing. **Now one
  account has at most two connections at once.**
- *Smaller:* every answer blue gives by itself on a `link` name now
  carries `Cache-Control: no-store`, the `502`, `504`, `408`, `400` and
  `405` among them; a service's `1xx` answers and its trailers get the
  same removals as its answer; `requests` marks a name that is held
  back; a grant drops the request for every name it holds, of any kind;
  `link list` and `link revoke` work under the grant blue last accepted
  even when it has expired, while `link new` needs one in force; `link
  new --payload-file <file>` (or `-` for standard input) keeps a payload
  off the command line, where other accounts on the machine can read it
  while the command runs.

**Found and stated, with no change.**

- A hostile public host can spend a single-use link by cutting the
  connection after blue has counted the use and before the browser has
  the cookie. It can tell a confirmation from other traffic by its size
  and timing, count them, and match one in time to a link's handing out.
  It cannot learn a token, a cookie or which link was used. It could
  already keep every visitor from a name.
- A page on any other name of the zone can make one browser drop a
  visitor's session cookie (`Clear-Site-Data`), as §5 says of open sites.
  The session stays on blue; the visitor needs a new link. Blue itself
  must never send that header for cookies: it would clear every name.
- A withheld grant keeps a name's links alive until the grant blue holds
  expires, up to thirty days, and its account can make new ones
  meanwhile. `check` shows it: the blue has not taken its newest grant,
  or its report is old.
- Members of the group that may open the control socket are trusted not
  to squat: four accounts can fill the sixteen pending requests, an
  account can keep a name asked for by withdrawing and asking again, and
  "already asked for" tells a member which names others asked for.
  Whoever administers the machine decides who is in the group, and root
  can withdraw any request.
- A name's account removed and made again with the same name and number
  manages the old name's links. Links made before an account was removed
  work until they end by themselves.
- For the load test of phase E: each confirmation saves the whole links
  file under the lock that every session look-up takes; a few clients
  can hold the blue's thousand requests in flight from an `open` name.

**Decided by the owner (2026-11-12),** on the reviews' open points.

- **Blue does not refuse a body on GET or HEAD.** It would not protect a
  service that ignores `Connection: close`, which is exposed through a
  POST as well, and it would change `open` traffic. A service behind
  portalgun must close a connection when asked to; every common server
  does.
- **An open WebSocket, or an answer still in flight, counts as a
  session's activity.** A page that lives on one WebSocket is not cut off
  by the idle timeout while it is in use. When nothing of the session is
  in flight any more, the idle timeout runs from that moment. The
  session's own lifetime still ends it, with whatever it has open. Built
  in the fifteen-second pass, which marks every session with something in
  flight as active before it judges idleness. So with an idle timeout
  shorter than that pass, a new request between two passes can be told
  there is no session while the session's open WebSocket stays up; the
  next pass makes it live again.
- **Signing out does not clear the name's stored data in the browser.** A
  hostile service worker could keep the sign-out from arriving, and the
  service's own stored data would go too. For the threat model of phase
  E.
- **Members of the group that may open the control socket are trusted
  not to squat on requests,** as stated above.

### Links on the real machines

**Tested (2026-11-13), step B8 of the plan,** on the public host and the
test jail, on the certificate authority's staging service, with the build
the reviews left. The script `test/smoke/real-links.sh` made three real
accounts in the jail, an owner, a bystander and an outsider, and a test
service under the owner.

- *Who reaches the socket.* The outsider, in no group of blue's, could not
  connect. The bystander, a member, was answered.
- *Asking for a name.* The bystander's request for a name on the owner's
  port was refused, by the connection blue made to that port under its
  unit's confinement. An account the service manager makes for the moment
  was refused. The owner's request reached the admin through the real
  public host with the account's name and number from the kernel, was
  listed, approved, and its records verified; blue then served the name
  and dropped the request.
- *Who makes links.* The owner made one; the bystander could neither make,
  list nor revoke; root could list.
- *The exchange, over the internet.* Opening the link twice used nothing.
  A confirmation without a browser's marks was refused. The browser's own
  gave the cookie; the service received the link's identifier and
  payload, no forged header, and not blue's cookie.
- *Ending.* The owner's revocation ended the session and the link.
  `portalgun revoke <portal> --links` on the admin host ended the name's links
  in the jail.
- *An account's number given to another.* The owner's account was removed
  and its number given to an account of another name, which was refused;
  blue raised its alarm, and the admin's `check` showed the count risen.
  The owner, made again, made links again.
- *In Chromium and Firefox,* with the staging roots trusted: each followed
  a link, pressed the button after reading the page, and landed with a
  session; a page on the sibling name then tried a WebSocket, a GET and a
  frame against the link name, and none reached the service, whose count
  of requests did not move; the name's own page kept working.

The public host ran the build of phase A: red's code did not change in
phase B.

**Accepted by the owner (2026-11-13), step B10.** The owner followed a
link made in the jail by the name's account, in Safari 26.4 on a Mac,
over the internet. The confirmation page came, the press gave the
session, and the test service's page showed what it had received: the
link's identifier, the payload byte for byte, a session identifier, the
visitor's address and `https`, `Connection: close`, and no cookie of
blue's. The page's own WebSocket answered. The link was then revoked in
the jail, which reported one session ended, and the owner's reload showed
"A link is needed". This is the first run in Safari: until now §6 judged
that browser from its documentation. It sent `Sec-Fetch-Site:
same-origin` on the page's own requests, as the rule needs. A sibling
name's attacks have still been tried only in Chromium and Firefox.

### Protected names, keys and sockets

*Superseded in part (keys made and kept on the machine, accounts and key
generations, random entries, the directory of sockets with its socket
names, group and alarm, and the kernel's question about who accepted) by
"One way to open a portal, and no accounts" (phase N, 2026-11-18); kept
as the record of what was decided and built before.*

**Decided by the owner (2026-11-13),** in outline, after looking at the
first consumer: a service that programs call at one path, with bearer
tokens of its own, and no pages. A link does not fit it: its callers
cannot press a button or keep a cookie. The details below are
**Proposed** until they are built and confirmed, as phase B's were.

**Two kinds of name.** A name is `open`, and blue checks nothing, or it
is **protected**, and nothing reaches the service without a credential
that blue checks. `link` and `key` are two **ways in** to a protected
name; `login` (§14) will be a third.

| Way in | For | The credential |
|---|---|---|
| `link` | a person's browser | a link, then a session cookie (this section, above) |
| `key` | a program | a key in the path of every request |
| `login` (later) | a named person | an identity provider's sign-in |

- **The admin declares a name's ways in,** in its entry in the grant:
  `--access public`, `--access link`, `--access key`, or `--access link+key`
  (the grant's own words are `open` and `link,key`). One is
  the rule; both is a deliberate choice. An account on the private machine
  cannot add one.
- **One name, one destination:** a port on `127.0.0.1` or a Unix socket,
  never both.
- **A change to a name's ways in or its destination's kind is a change to
  its entry,** and ends its links and its keys.
- **`public` (`open` in the grant) is the dangerous one.** Blue checks nothing there; the service's
  own sign-in faces everyone.

**A key.** The machine counterpart of a link, on the same footing: made,
listed and revoked by the name's account over the control socket
(`portal-blue key new|list|revoke`); 32 random bytes written as 43
characters, shown once, kept by blue only as a hash; a payload; ended by
the admin's generation and by a change to the entry.

- **Where it travels:** the first segment of the path,
  `https://<name>/<key>/…`. A client that can send one fixed header, which
  already carries the service's own token, has nowhere else to put it.
  Blue compares that segment as text, by its hash, removes it, and
  forwards the rest. Blue never logs a path, and red cannot see one.
- **What the service receives:** `X-Portalgun-Key` with the key's
  identifier and `X-Portalgun-Payload`, set by blue alone. Every other
  header passes as it came, `Authorization` among them: blue neither
  reads nor holds the service's own credentials.
- **No session, no cookie, no pages.** A request without a live key gets
  one fixed refusal, whatever was wrong, and the service is not
  contacted. The rule on requests that other pages cause is not needed: a
  browser never adds a path's secret by itself.
- **A narrow route,** set by the admin with the name: the one path a key
  may reach, the methods allowed, and the largest body. Nothing else is
  forwarded.
- **A name with both ways in:** a request whose first segment is a live
  key is a program's and is handled as above; every other request falls
  under the rules for links. The service is told which way each request
  came, by `X-Portalgun-Key` or by `X-Portalgun-Link` and
  `X-Portalgun-Session`, never both.
- **A limit for each name** on requests in flight, beside the blue's
  own.

**Binding the service's own token to the way in.** A service with tokens
of its own records, for each token, the key's identifier it may arrive
under, and refuses it under any other. A stolen token is then of no use
without that key, and a stolen key of no use without a token. This is the
service's to build; blue's header is what makes it possible.

**A Unix socket as a destination,** for every kind of name (this replaces
"deliberately later" in §15). Any account on the private machine can
connect to a port on `127.0.0.1` and so pass by blue altogether, sending
whatever headers it likes (§5, "local users"). A socket that only blue's
account and the service's can open closes that. The admin names the
socket's path in the entry; blue refuses a path it does not own the
right to open, and checks from the kernel that the socket's owner is the
name's account, as it checks a port's.

**A door name.** Red can refuse only what it can see, and it sees a
name, not a path. So the one filter that keeps a stranger's bytes from
the private machine altogether is a name they cannot guess: a fixed name
under a wildcard (§5) whose label the admin makes random. The wildcard's
certificate keeps it out of the public logs of certificates, which a
name with its own certificate is always in. It is not a credential: the
name travels in the clear in each handshake and in DNS. It hides the
door; the key is the lock.

**The first consumer, as it will stand.**

| Layer | Checked by | Stops |
|---|---|---|
| a door name under a wildcard | red | strangers, before anything reaches the private machine |
| a key in the path, on a narrow route | blue | whoever learned the name |
| the service's own token, bound to that key | the service | whoever learned the key |

The public host holds none of the three secrets and can read none of the
traffic. What it can still do is in §8. The client's own stored
configuration holds both the key and the token: the service's policy is
what stands behind that.

**Decided (2026-11-13): one production certificate ahead of the review of
the whole.** §15 keeps every production certificate until phase E's
review. The first consumer's client trusts no staging certificate, so
its name, and no other, gets a production certificate once keys, sockets
and the door name are built and have had their own code and security
reviews.

**Proposed for phase K (2026-11-14),** where the outline above and the
rulings of §8 are silent or need a form. The plan's draft was read by an
independent reviewer first; what is marked *measured* was run, on the
private machine's kernel where it concerns the kernel.

*A name's ways in, in the grant.*

- **`mode` is one of four texts:** `open`, `link`, `key`, `link,key`. No
  other spelling is valid.
- **An entry has a port or a socket, never both.** A random entry has
  ports only.
- **An entry whose mode holds `key` carries a key generation,** apart
  from the generation that ends links, so that ending every link does not
  end a program's key. Each is at least 1 and never used twice.
- **It carries a route:** one path, compared whole; the methods allowed,
  from `DELETE`, `GET`, `HEAD`, `OPTIONS`, `PATCH`, `POST`, `PUT`; and
  the largest body, up to 16 MiB. The path is at most 256 bytes and in
  plainest form. A route that is a beginning of paths, several routes and
  upgrades are later.
- **It may carry the longest life of a key.** `portal-blue key new` without `--ttl`
  then makes a key of that life; with none set, one that lives until
  revoked.
- **An account is required unless the access is `public`** (§8). The admin
  refuses to sign a grant whose registry holds a protected name without
  one, and says which.
- **An open name never shares a destination with a protected name,** and
  two names of different accounts never share one (§8): the admin refuses
  the second. What §8 rules for a random name holds for every name: an
  open name on a protected name's port or socket would let everyone past
  its links and keys. A service that is to have an open name and a
  protected one listens twice.
- **A change of an entry's mode or of its destination's kind ends its
  links and its keys.** A change of a port, a socket's name or a route
  does not.

*A key's request.*

- **The request-target, as the client sent it, is `/`, the key's 43
  characters, then the route's path byte for byte, then an optional
  query** that blue does not read and passes on. Anything else in the
  first place is not a key. *Measured:* the server hands blue the target
  unchanged over HTTP/1 and HTTP/2.
- **A key is looked up by its hash, within the name asked for.** Another
  name's key is no key.
- **The body's length must be declared.** One over the route's largest is
  refused (413); one of unknown length is refused (411); both before a
  byte is read. *Measured:* cutting a body in mid-stream still hands the
  service a complete first piece.
- **What the service gets:** the route's path without the key, the query,
  `X-Portalgun-Key`, `X-Portalgun-Payload`; no `Referer`. The answer
  gains `Referrer-Policy: no-referrer`.
- **Every refusal of a key's request is one fixed answer** but for 411,
  413 and the limit below, which a holder of a live key alone can reach.
- **At most 250 requests at once for one name by key,** counted after the
  key is checked, so that requests without a key take none of them;
  over it, 503. The blue's own limit stands above it. Names without
  `key` are not limited by this.
- **At most 64 live keys for a name;** a payload of at most 1024 bytes.

*A name with both ways in.*

- **A request whose first segment is a live key of the name is a
  program's;** every other is judged by the rules for links.
- **Blue's cookie is removed from a key's request,** and the service's
  answers are cleaned of blue's cookie and headers as on a link name,
  since both ways share one origin.

*After the reading from the internet (2026-11-14),* which found nothing
that passes the key's check, and four faults beside it, each fixed from
a test that failed first.

- **A request holds a place in the blue's limit only while it is being
  forwarded.** An answer blue writes itself holds none, and is given two
  seconds to be taken, not thirty. A client that would not read blue's
  refusals held every place, and every name answered 503, with no key.
  This holds for every kind of name.
- **A key's request loses the headers by which a service may be told
  another method or path:** `X-HTTP-Method-Override`, `X-HTTP-Method`,
  `X-Method-Override`, `X-Original-URL`, `X-Rewrite-URL`,
  `X-Original-Method`, and every `X-Forwarded-` header as before. The
  route is what blue checked; a service that obeyed such a header would
  act outside it. Open and link requests keep them. The query passes as
  it came: a service behind a key must not take a method from it.
- **On a name with both ways in, a request that a browser marks as
  cross-site, or as for a frame, is not a program's,** whatever key it
  carries: `Sec-Fetch-Site` present and neither `none` nor `same-origin`,
  or `Sec-Fetch-Dest` one of `iframe`, `frame`, `embed`, `object`. It is
  judged by the rules for links.
- **Every answer to a key's request on such a name carries
  `Content-Security-Policy: sandbox; frame-ancestors 'none'`** beside
  the service's own, and `X-Content-Type-Options: nosniff`: shown in a
  browser, it has no origin and no frame. Both ways share one origin, and
  a key's holder could otherwise have a key's answer run in the origin of
  another person's session. A plain `key` name gets neither rule.
- **On a name with both ways in, a live key outside its route is no key:**
  the request is judged by the rules for links, as one with an ended key
  is, so that an answer the service never sees does not tell the two
  apart. This replaces "one fixed refusal" for such names; a plain `key`
  name keeps its one fixed 404. 411, 413 and the name's 503 are reached
  only with a live key on its route.
- **Refusals without a live key are logged once a second for a name,**
  with a count of the rest.

*After the reading of the code (2026-11-14),* which found the alarm for
the directory of sockets blind to a fixed name's socket, and a keys file
that lapsed keys could make too large to be read again; both fixed from
tests that failed first. Where it found the text above behind the code,
the code stands, and the text is this:

- **What is refused before the key is looked at** is refused as for any
  name, whatever key the request carries: `CONNECT` (405), an upgrade
  that is not a WebSocket's (400), a `Host` that is not the handshake's
  name (421). The one fixed 404 is for what the key's rules refuse.
- **The directory's group is judged at every look,** not only at start.
- **The alarm for the directory** is raised while a granted socket's file
  is another account's, while more than sixteen files are no granted
  name's socket, or while the directory holds more than blue will list
  (4096). A few stray files alone raise nothing.
- **The kernel's question has what is left of the connection's second,
  and never less than a tenth of a second,** so that a question asked as
  the second ends is still a fair one.
- **Port 80 answers a name that takes keys with 403** and a fixed text.
- **A name never holds more than 64 keys in blue's state,** lapsed ones
  included: making a key first removes the name's lapsed keys.
- **A payload neither begins nor ends with a space:** the stores refuse
  it, with the reason for options that are not allowed; the control
  socket passes it to them.

*A socket as a destination.*

- **The admin names a socket, not a path:** one label of lower-case
  letters, digits and hyphens, at most 63 bytes. It stands for the file
  of that name with `.sock` in blue's directory of sockets on the private
  machine.
- **The directory of sockets** is made when blue is installed, apart from
  blue's own runtime directory: owned by blue's account, its group a
  group whose only member is blue's account, with the set-group and
  sticky bits, and open to every account to make a file in but not to
  list. A socket made in it takes the directory's group. *Measured:* a
  socket made there by an account outside the group, with mode 0660, was
  opened by the group's member and refused to a third account, which
  could neither list the directory nor remove the file.
- **This replaces, for sockets, "a directory above it that others can
  write" in §8's ruling,** which the directory would break as written:
  others can make files in it, and cannot remove or replace another
  account's. What the ruling protects stands: no account but root, blue's
  and the owner's can open the socket.
- **Blue checks at every connection** that the file is a socket, that it
  belongs to the name's account, that its group is the directory's, and
  that it has no permission for others; and at start, that the group has
  no member but blue's account. Then it connects and asks the kernel
  about its own connection, before sending a byte.
- **The owner is the account whose process accepted,** as for a port.
  *Measured:* the kernel's table of Unix sockets, asked for one socket by
  its number, shows blue's connection with no peer until the service
  accepts, and then the accepting socket with its owner: the accepter's
  when root made the listener, and the accepter's when another account
  made it. Each question took about 20 millionths of a second, asked
  from blue's unit as deployed. So a service started by socket
  activation is served, and a listener handed to another account is not.
- **An account that makes the file first denies the name** and gets none
  of its traffic, as with a port; root removes the file.
- **After the reading from the private machine (2026-11-14),** which
  found no way to another account's traffic, headers or keys, and these
  ways to deny:
  - *The directory is a small mount of its own* (1 MB, 1024 files), not a
    directory of the machine's `/run`, which an account could otherwise
    fill through it. An account can fill only this mount; new sockets
    then cannot be made until root clears it. *Measured:* the mount keeps
    the rules above, and filling it leaves `/run` untouched.
  - *Blue looks at what the directory holds,* with its look at the
    account files, removes nothing, and raises an alarm when a granted
    socket's file is another account's or the directory holds files that
    are no granted name's socket. It never logs such a file's name.
  - *The kernel's question about a socket is slower the more Unix sockets
    the machine holds:* it walks them all. An account holding about a
    million made every question miss its tenth of a second, and every
    socket name was refused. The question now has what is left of the
    connection's one second; a question that still runs out refuses and
    raises an alarm of its own, not `owner unknown`. An account with
    memory for ten times as many can still deny socket names, as it can
    exhaust the machine; a limit on each account's memory is the
    machine's to set.
  - *A socket's name is public on the private machine* (the kernel lists
    bound sockets to every account): it must not be a door's label.
  - *Socket activation is served only when the service itself accepts*
    (`Accept=no`); the socket's group must be a local group.

*An unlisted portal (once called a door name).*

- **`open` with no `--name`** makes a fixed name under the blue's wildcard
  whose label is 26 random characters, and prints it once more than the
  listing does. The entry is marked as unlisted, and blue shows it in
  `portals` only to its account and to root.

*The consumer's certificate.* **Decided by the owner (2026-11-14):** the
wildcard's certificate may come from another authority than the blue's
other names, so that the consumer's unlisted portal, alone under a wildcard of its
own account, has a production certificate while every other name stays
on staging.

**Proposed, as built (2026-11-14),** from a design made first:

- **A second account, opened on the private machine.** `portal-blue
  wildcard-issuer --production --agree-tos` opens an account at a
  second authority with a key of its own, written once beside the first,
  and prints one line for the admin. `--agree-tos` there is the consent
  to that authority's subscriber agreement. Nothing of the first
  authority changes: its account, its key, its certificates, the pairing.
  A second account at the first authority is refused.
- **The admin decides.** `portalgun machine issuer-account <machine>
  <line>` records the account, before the wildcard is added;
  the line must carry that blue's key, and the account must be no
  blue's already. The wildcard's CAA record then names the second
  authority and account, and `verify` requires it; a static name's
  record names the first, as before. The grant carries the account the
  wildcard is issued under.
- **Blue obeys the grant.** It asks the second authority for the
  wildcard's certificate only when the grant names the account it opened
  there; with none named, the first, as before. A grant that names an
  account blue does not hold gets no order at all, a fixed error on the
  wildcard's certificate, and the certificate alarm at once. A change of
  the account named starts a new certificate under it; the old one is
  served until the new one is held and never renewed.
- **Decided by the owner (2026-11-14): such a wildcard holds door names
  only.** The admin refuses random names, a typed fixed name and an
  approved request under it; the grant's own rule refuses them too. So
  "its name, and no other" holds by construction.
- *What binds issuance* is still the CAA record in the signed zone: the
  public host answers the challenge but holds neither account's key.

### An unlisted portal's own account, and asking for one

*Superseded in whole by "One way to open a portal, and no accounts"
(phase N, 2026-11-18); kept as the record of what was decided and built
before.*

**Proposed for phase M (2026-11-15), built, then confirmed by the owner
(2026-11-16).** The owner approved the two changes in outline with
`docs/proposals/cli.md` ("Both", 2026-11-15), decided the rule for a
socket's name ("Yes", 2026-11-15), and confirmed the rest of this
section, which is what the build had to settle, once it was built and
installed. "Unlisted portal" is what the older text of this
document calls a door name.

**Why.** Until now every name under a wildcard belonged to the wildcard's
account, and a machine holds one wildcard: one account on a machine
could have unlisted portals. A new service had to be added by hand on the
admin host. Now each unlisted portal has an account of its own, and a
service asks for its portal itself; the admin host still makes the one
decision, and signs.

**Formats.**

- A grant and a report have a format, 1 or 2. Every program reads both.
  A grant is written in the lowest format that carries it, so a grant
  with nothing new in it is byte for byte what it was. The tunnel
  statement and the pushed file stay format 1. Blue's report is format 2.
- Format 2 of a grant adds: an account on an unlisted entry (required
  there, refused on a chosen name under the wildcard); a wildcard without
  an account, allowed only under an issuer of its own; the identifier of
  the request an unlisted portal came from. An unlisted entry may not
  have public access. A format-1 grant holding any of these is refused,
  so the same bytes are never read under the other format's rule of
  ownership.
- An older program refuses a format-2 grant or report whole and keeps
  what it holds. It never misreads one.
- **The admin never sends what is not read.** It takes what a machine
  reads from that machine's newest signed report (before any report, from
  its pairing string), and what the gateway reads from the gateway's own
  answer; when a grant needs format 2 and the gateway is not known to
  read it, the admin asks the gateway once, with bytes that are not a
  pushed file and that every gateway refuses while stating its formats.
  A gateway that lies gains only refusals, or a grant it then leaves
  out, which it could always do. When a needed format is not read, `open`,
  `approve` and `machine wildcard` refuse before anything is recorded, and
  `push` refuses whole and signs nothing: a machine is never dropped from
  a gateway's file for its format, since the gateway would close its
  tunnel at once.
- **Order of upgrading: admin, then gateway, then machine.** After a
  machine is upgraded the admin learns it at the next `status`, `check`,
  `requests` or `approve`. `gateway upgrade` warns when a machine on that
  gateway holds a format-2 grant, which an older `portal-red` cannot
  read.

**Whose an unlisted portal is.**

- A name's owner is: for a name directly under the zone, its account;
  for an unlisted portal, its own account; for a chosen name under the
  wildcard and for a random name, the wildcard's account.
- Everything that was the owner's stays the owner's: making, listing and
  ending keys and links; the socket's file and the process that accepts
  on it or on the port; the count of stray sockets.
- On the machine an unlisted portal is shown to its owner, to root and to
  blue's own account, and to no one else: the wildcard's account does not
  see another account's unlisted portal, and what it is told about one is
  what it is told about a name that does not exist.
- A grant that names the same owner for an entry, by name and number,
  keeps that portal's keys, links and sessions, whichever format it is
  written in. A change of owner ends them.
- The wildcard's account remains the one that maps random names and that
  may ask for chosen names under the wildcard. A wildcard under an issuer
  of its own, which holds unlisted portals only, needs no account.
- `portalgun open` for an unlisted portal takes `--account`; without it
  the wildcard's account, and it is refused when the wildcard has none.
- **Names under one wildcard share a parent name.** A service of one
  account can set a cookie for the whole wildcard, and a browser then
  sends it to another account's portal under it. Blue's own session
  cookie cannot be set that way (its `__Host-` prefix). A service behind
  a portal must not trust a cookie it did not set with that prefix. Blue
  does not remove such cookies: that would change ordinary traffic.

**Asking for a portal** (`portal-blue ask`).

- A local account may ask for: a name, as before, or no name, which asks
  for an unlisted portal; a port, or a socket in the directory of
  sockets; any access; with key access, a route (a path of at most 256
  bytes, its methods, the largest body). An unlisted portal with public
  access cannot be asked for.
- **A socket asked for is named after the asking account**: the
  account's name, or that name followed by `-` and more; and not after a
  longer account's name on the machine as well (`www` may not ask for
  `www-data` while an account `www-data` exists). Blue refuses before it
  makes any connection. The report's rules and the admin's judging of a
  request apply the first half again, since a machine signs its own
  reports; only the machine knows its accounts.
- **Blue proves the asker serves the socket** by the very check it makes
  before it forwards: the directory passes; the file is a socket, the
  asker's, with the directory's group and open to it and to no others;
  blue connects, sends nothing, and the kernel says the process that
  accepted is the asker's and not root's. Every failure is told to the
  asker as one thing. This is a filter. The guard remains the same check
  on every connection that is served: an account that takes a socket's
  name after a portal was approved gets refusals, never traffic.
- **The directory of sockets passes only where the kernel protects
  symlinks in sticky directories** (`fs.protected_symlinks` is 1).
  Without it an account could swap a link into the place of its own
  socket between blue's look at the file and blue's connection.
- A name with the shape of an unlisted portal's (26 characters of its
  alphabet) cannot be asked for as a chosen name, and the answer is the
  same whether or not such a portal exists.
- An account has at most one pending request for a destination. The
  limits stand: four pending requests for an account, sixteen for a
  machine, seven days. Four accounts can fill a machine's sixteen; root
  can withdraw any request.
- A request has an identifier of 32 hex digits. It is withdrawn by its
  identifier, by its account, root or blue's own account; anyone else is
  told what is told of an identifier that does not exist. An account sees
  its own pending requests only.

**Approving** (`portalgun requests`, `approve`, `dismiss`).

- `requests` shows each request's machine and identifier, name or
  `unlisted`, destination, access, route, account and time. A route's
  path and a name are shown whole; any other value from a report is cut
  at 200 characters with the mark `[cut]`, which no valid value can hold,
  so that two different requests never look the same.
- `approve` shows every field it will sign, the longest life of the
  portal's keys among them, and asks. The longest life is the admin's
  alone (`--key-max-ttl`; without it keys do not expire); a request
  cannot set it.
- What is signed is what was listed: the admin remembers a digest of
  every field of each request it has listed, and refuses a request whose
  content changed under the same identifier.
- An identifier may be given by its first digits, eight or more, when
  they name one request among those in the report and all the admin
  remembers having listed for that machine; `requests` prints more
  digits where eight would not. A request that was dismissed is approved
  only by its whole identifier.
- A request is approved once, for good: not again after its portal was
  closed.
- For an unlisted request the admin makes the random name, gives the
  portal the request's account, and writes the request's identifier on
  the grant's entry. Blue drops a request when the grant holds its name,
  or holds its identifier on an entry of the asker's own account, and
  shows that identifier, beside the portal, to the portal's owner, root
  and blue's own account. A named portal's entry carries no identifier.

**Sizes.** The largest report in format 2, forty names and sixteen
largest requests, is 239,526 bytes: under the limit of 256,000 and over
the nine tenths of it that the report of format 1 is still held to.

**Rolling back.** In the reverse order, after closing every portal that
needs format 2 and pushing. Going back to the admin's earlier registry
needs `push --take-over`, and portals opened since are lost with their
keys.

**Not done, and known.** A key asked for with a life longer than the
admin's limit is refused in general words that do not name the limit.
Two real accounts under the real kernel are shown only by
`test/smoke/real-ask.sh` on real machines.

### One way to open a portal, and no accounts

*Its parts on keys, the four access words and the route, and its parts on
`upgrade-registry`, old bytes at the cut and the order of the cut-over,
are superseded by "Open or restricted, and keys as bearer tokens" (phase
O), which is not yet built; the rest stands.*

**Proposed for phase N (2026-11-16), built; not yet confirmed by the
owner in this wording.** It builds `docs/proposals/cli-2.md` as the
owner directed on 2026-11-16, and the rules that the build settled (kept
for the implementing agents in `spike/phase-n-digest.md`). Where this
section and older text in this document disagree, this section holds.
Tests of these rules carry `// Proves SPEC §6 ("Proposed for phase N"):`.

**What a portal is.** A portal is a public name, a destination on one
machine, and an access. Nothing else: no grant, report, registry row or
file on the machine names a local account. The **name** is unlisted (26
random characters under the machine's wildcard label) unless the admin
chooses one with `--name`. The **destination** is a socket's absolute
path or a port on `127.0.0.1`. The **access** is `public`, `link`, `key`
or `link+key` (`open`, `link`, `key`, `link,key` inside formats). A
**credential** is a key or a link. The admin opens every portal and makes
every credential; the machine takes no commands.

**Removed outright, and why.**

- **Requests** (`ask`, `requests`, `approve`, `dismiss`, requests in
  reports, the admin's memory of them): the owner kept only the direct
  way, "make it a hard cut. If we have to plan for a refactor of the
  codebase to clear out the technical debt, then do it" (2026-11-16).
- **Accounts** (in grants, the registry and `--account`; the wildcard's
  account; blue's reading of `/etc/passwd`; who may see or manage a
  portal): "I don't really want services to interact with `portal-blue`
  anyway, so I don't see why we would need access control" (2026-11-16).
- **The kernel questions** (who listens on a port, who accepted on a
  socket), held ports, the stray-socket alarm and the shared socket
  directory: the walk of a socket's path below makes the question about
  sockets redundant, and for ports, "We shouldn't try to lock-down shared
  usage of ports at the expense of a complex codebase. If users want a
  more secure option than ports, they can use sockets" (2026-11-16).
- **Random names, `map`, `unmap`, `--random`, `--ports`**: "I would
  rather give the account a wildcard domain, and have the service behind
  the account handle the random names and routing" (2026-11-16). The
  wildcard portal that replaces them is not built (below).
- **Blue's control socket and its commands** (`portals`, `key`, `link`,
  `--control`): "I'd rather the user interact with `portalgun`, and
  `portal-blue` refers to `portalgun` for policy" (2026-11-16). Blue
  listens on nothing but the tunnel it dials; membership of the group
  `portal-blue` grants nothing.
- **Grant formats 1 and 2 side by side**, with the admin's negotiation of
  formats: one format, 3 (below).

**Sockets.** A socket is named by its full path, wherever the service put
it: "I would rather the services we were exposing, be agnostic to
`portalgun`" (2026-11-16).

- **The path** is plain and absolute: it begins with `/`, is at most 256
  bytes, and each component is 1 to 255 bytes of `A-Z a-z 0-9 . _ - @ +`
  and is neither `.` nor `..`; so no empty component, no `/` at the end,
  and not `/` alone. Anything else is refused by the admin, by the grant
  ("a socket is a plain absolute path of at most 256 bytes") and by the
  report.
- **The walk.** Blue opens `/`, then each component relative to the one
  before with `O_PATH|O_NOFOLLOW`, and looks at each descriptor with
  `fstat`; it never resolves the path a second time. It then connects to
  the socket it opened, through `/proc/self/fd/<n>`, and never by the
  path: if the path changes between the walk and the connection, the
  connection reaches the socket that was judged, or fails. Without a
  usable `/proc/self/fd` every connection is `failed` and blue says so
  once at start. The rule, checked in this order, with its fixed word:
  1. the path at or under blue's state directory or `/run/portal-blue`:
     `blue's own directory`;
  2. each component: does not exist, `missing`; may not be searched, `not
     reachable`; is a symbolic link, `symbolic link`; a component before
     the last that is not a directory, `not a directory`; a directory that
     is blue's own by its device and inode (another name or a bind mount
     of it), `blue's own directory`; any other error, `failed`;
  3. the last component: not a socket, `not a socket`; owned by root,
     `owned by root`; owned by blue's own account, `owned by portal-blue`;
  4. every directory from `/` down: owned by neither root nor the
     socket's owner, `directory owner`; writable by group or others,
     `directory writable` (an ACL's mask shows in the group bits and is
     refused alike);
  5. otherwise `ok`.

  A root-owned socket is refused with no override ("Yes, drop it",
  2026-11-16). Blue's own uid is `os.Geteuid()`, set by the command and by
  nothing else: no flag, environment variable or file changes it.
- **When.** Before every connection, and without connecting once a
  minute and at each grant accepted. The connection adds the words
  `nothing listening`, `not reachable` (blue may not write the socket) and
  `timed out`. A refused connection is a 502 to the visitor and a log line
  `socket refused` with the portal and the word, at most once every few
  seconds for a portal; no alarm, and no log line holds the path.
  `status` shows the word of the last minutely walk (`path`) and of the
  last connection since blue started (§9, N-40). The fixed words,
  exactly: `ok`, `blue's own directory`, `missing`, `not reachable`,
  `symbolic link`, `not a directory`, `failed`, `not a socket`, `owned by
  root`, `owned by portal-blue`, `directory owner`, `directory writable`,
  `nothing listening`, `timed out`; a report with any other is refused.
- **Where a socket may live.** Blue's unit keeps `ProtectHome=yes`,
  `PrivateTmp=yes` and `ProtectSystem=strict`, so a socket under `/home`,
  `/root`, `/run/user` or `/tmp` is `missing` to blue (and `/tmp` is
  writable by all). Supported places are a directory of the service's own
  such as `/run/<svc>`, `/srv/…` or `/var/lib/<svc>`, every directory
  above it root's or the socket owner's. The unit must not hide
  `/proc/self/fd` (no `ProtectProc=`, no `ProcSubset=`).
- **Giving blue the socket.** The grant to `portal-blue` covers the
  socket and the search bit of its directory, and nothing else; a group
  holding `portal-blue` is never the service's own group or umask, or the
  service's data would be open to the internet-facing account. Two
  recipes, in `deploy/README.md` ("A service behind a socket"): systemd
  socket activation with `SocketUser=<svc>`, `SocketGroup=<svc>-sock` (a
  group whose only member is `portal-blue`) and `SocketMode=0660`, in a
  directory systemd makes root's and 0755; or, for a program that binds
  its own socket, `ExecStartPost=+setfacl` entries giving `portal-blue`
  `x` on the directory and `rw` on the socket after each start. Blue has
  a new group only after its restart.

**Ports.** Blue connects to `127.0.0.1:<port>` and asks nothing about who
listens. So any local account can reach the service directly without a
key or link, forge the `X-Portalgun-*` headers blue sets, and take the
port while the service is down and then receive visitors' requests (with
a key's identifier and payload, or a session's). Key and link access on a
port stop the internet, and only that; `open`, `status` and the manual
say so. A service that speaks only TCP gets a socket by the recipe in
`deploy/README.md` ("A service that speaks only TCP"): its port inside a
private network namespace, `systemd-socket-proxyd` in front on a socket.

**Keys.** Made on the admin host by `portalgun key new <portal>`.

- The grant lists, under the portal's entry, each key's identifier (16
  random bytes as 32 lower-case hex digits), its hash, its expiry (none,
  or seconds since 1970) and its payload (at most 128 bytes of printable
  ASCII, not beginning or ending with a space). The hash is SHA-256 of
  `portalgun/key`, a zero byte and the key's 43 characters. Identifiers
  and hashes are unique across the grant. The admin keeps the hash and
  never the key.
- `key new` refuses before anything is kept when the portal is pending,
  has no key access, holds 16 keys, the machine's grant holds 300
  credentials, `--ttl` exceeds the portal's longest key life, or the grant
  would not fit. It then records the key, signs and pushes, and only once
  the gateway has accepted that grant prints the address
  `https://<name>/<key><route path>`, alone on standard output, and the
  identifier and expiry on standard error. If the push does not go
  through the record is removed and nothing is shown: nothing is shown
  that is not in a signed grant the gateway took, and nothing is kept
  that was not shown. The key works once the machine takes the grant.
- Blue hashes the candidate from the request-target and looks it up under
  the name asked for. It is a key only if that name lists it, its expiry
  is none or after blue's time, and blue's time is before the grant's
  `credentials_until`. The request is then judged and forwarded as §6
  "Protected names, keys and sockets" says (route, methods, declared
  length, `X-Portalgun-Key` and `-Payload`). Blue stores nothing of keys.
- A key ends when it leaves the grant (`key revoke`, `revoke --keys` or
  `--all`, `close`), at its expiry, when the grant's window lapses, or
  with its portal: a portal closed, or re-opened with another destination
  or access, loses every credential. Its requests in flight are cut, with
  no answer, the moment it ends.

**Links.** Made on the admin host by `portalgun link new <portal>`, which
refuses, records, pushes and prints as `key new` does.

- The grant lists each link's identifier, hash (SHA-256 under the tag
  `portalgun/link`), `since` (the serial of the grant that first listed
  it, at most this grant's), expiry (at most seven days after the grant's
  signing), uses (1 to 10), session and idle (1 second to seven days,
  idle at most session) and payload. A link's fields never change: a
  change is a new link. The admin keeps a link listed until its expiry
  plus a session's life, when none of its sessions can be alive; `link
  revoke` removes it sooner. Each signing sets `since` of a link no grant
  listed to its serial, and lowers one above it (after `push
  --reset-clock`).
- **The record of spent uses** is blue's, in its links file: for each
  link that was used, by its hash, the uses counted (which only go up)
  and the latest expiry seen for that hash; a record is kept until then,
  whether or not the grant still lists the link. At most 4,096 records;
  a confirmation that needs one more is refused (`full`) and raises the
  links alarm. **`links_from`** is the serial below which blue refuses
  every link (`lost`); it only goes up, and both the links file and the
  memory file carry it, so that losing either alone keeps it. The memory
  also records how many uses the links file had counted, before each
  cookie is sent. A machine set up again starts with an empty links file
  and is registered again after `machine rm`, which deletes its portals
  and their credentials: pairing again ends all its links.
- **Files lost or put back,** as `internal/blue/links.go` (`startLinks`)
  decides at start:

  | Lost or put back | What blue does |
  |---|---|
  | Links file missing, of another version, or unreadable | `links_from` raised past the grant it holds, or past the first grant it accepts if it holds none: every link listed before is `lost`. Unreadable also raises the links alarm |
  | Links file from an earlier moment (fewer uses counted than the memory records) | the same, with the links alarm |
  | Memory file alone, while a stored grant is taken up | `links_from` raised past that grant; the links file's records stand |
  | Memory and stored grant | the links file's records and `links_from` stand; the floor of serials is lost (accepted, below) |
  | Memory and links file | as a lost links file, by the stored grant, or by the first grant accepted |
  | Stored grant alone | the records stand; the gateway sends the grant again |
  | Memory and links file both put back from the same earlier moment | **not detected**: uses counted since come back, for links still listed and not expired |

- **Confirming** counts one use and makes a session, saved together, and
  records the count in the memory, before the cookie is sent: a use that
  cannot be saved does not happen, and one whose count cannot be recorded
  stays counted and sends no cookie. A link is usable for a name when the grant in
  force lists it under that name, its `since` is not below `links_from`,
  blue's time is before its expiry and the window, and uses are left. The
  log's words: `not-a-token`, `unknown`, `lost`, `expired`, `spent`,
  `ended`, `unsaved`, `full`; the visitor sees one page for all. While
  the grant in force could not be saved in blue's memory, no link is
  confirmed and no confirmation page served (`unsaved`), so that a restart
  cannot bring back a spent link that grant first listed.
- **Sessions** end, and what they have open is closed at once, at
  sign-out, expiry and idle; when a grant accepted no longer lists their
  link under their name; when the name is gone, its mode has no link, or
  its mode or destination differs from the session's. They are judged
  against the stored grant at start as well. At or after the window's end
  a session is answered byte for byte as no session is, and its
  WebSockets and streamed answers are cut; it is not ended, and a later
  grant serves it again.
- **A confirmation racing a grant.** A grant is put in force, and the
  sessions it does not keep ended, in one step under the lock that
  confirmations take; a confirmation that finds another grant in force
  once it holds the lock is judged again by it. So a session made while
  a grant dropping its link is written is ended in the step that puts the
  grant in force, and its cookie serves nothing.
- The exchange, the cookie, the confirmation page and what the service
  receives are as §6 specifies from "The exchange" on.

**The window.** Every grant carries `credentials_until`, the earlier of
its expiry and seven days after its signing. Keys, links and sessions
work only while blue's time is before the `credentials_until` of the
grant in force; public portals only until the grant expires (30 days by
default). The admin must therefore sign and push more often than weekly:
`deploy/portalgun-push.timer` runs `portalgun push` daily
(`RandomizedDelaySec=1h`, `Persistent=true`), with user units under
`deploy/user/` for an admin without root. `check` finds a machine that
has not taken the newest grant an hour after its signing, and one for
which no grant was signed for more than 26 hours ("is
portalgun-push.timer running?"); blue raises its grant-overdue alarm
when the grant it holds was signed more than two days ago. What lapses
comes back by itself with the next grant: keys and links still listed
and not expired, sessions still alive. **Blue's time** is the later of
its clock and its floor, which each grant accepted raises to its signing
time; every comparison above uses it, so a clock set back revives
nothing. **A link left out.** A link whose expiry lies more than seven
days after a signing (as after the admin's clock was set back) is left
out of that grant and named on standard error by the command that
signed, not refused; it stays in the registry with its `since`, its
sessions on the machine end with the grant that leaves it out, and it is
listed again by itself once a signing falls within seven days of its
expiry.

**Limits.** 16 keys and 16 links for a portal; 300 credentials in a
machine's grant; payloads of 128 bytes; 40 portals; at most 1,024 live
sessions of a name. Measured (`internal/grant`): the largest valid grant,
40 unlisted portals with every name, path, route and number at its
largest and 300 links with payloads that escape to 256 bytes, is 177,825
bytes, and a test holds it to 200,000 against the limit of 256,000; a
key is smaller than a link. The largest report is 68,189 bytes, within
nine tenths of its limit. The admin still measures each grant before it
signs and refuses one that would not fit.

**What the gateway sees now.** In each grant it relays: every key's and
link's identifier, hash, expiry and payload, a link's options and
`since`, and so how many there are and when each is made and ended; and
every socket path. In reports: each listed link's uses and live
sessions, and `links_from`. A hash is of 256 random bits under a tag:
nothing is learned from it, and the gateway never sees inside TLS. A
payload and a socket path must hold nothing private; a path is also
readable by every local account in `/proc/net/unix`, and must never hold
an unlisted portal's label.

**What is lost, and accepted.**

- **Ending a credential needs a grant to reach the machine.** Before, a
  key could be ended on the machine at once. A gateway that withholds the
  new grant keeps an ended key, link or session alive until the
  `credentials_until` of the grant blue holds, at most seven days after
  its signing. `status` and `check` show that the machine does not hold
  the newest grant. The last resort is stopping blue.
- **A replayed grant after blue's memory is lost.** Blue's floor of
  serials is its memory, rebuilt at start from the stored grant if that
  is still there; with both gone, a hostile gateway may hand blue an
  older grant, with keys since ended. Likewise a restart while a grant is
  unsaved brings back keys that grant ended. Bounded by the window:
  "That's fine. It is not that big of a risk. That is why we have
  expiration dates" (2026-11-16). No defence is built. With the links
  file lost as well, such a replay sets `links_from` too low in the same
  way; that machine is set up again.
- **Protection of one local account from another on ports**, above.

**Format 3, and the cut.**

- Format 3 is the only format of every payload: grant, tunnel statement,
  report, pushed file; pairing strings and hellos carry `[3]`. Anything
  else is refused. The grant's fields are `format`, `portal`,
  `portal_key`, `tunnel`, `serial`, `signed`, `expires`,
  `credentials_until`, `wildcard`, `wildcard_issuer`, `entries`; an
  entry's `kind` (`static` or `fixed`), `name`, `mode`, `port` or
  `socket`, `route`, `unlisted`, `keys`, `links`. The longest key life is
  the registry's, not the grant's. A report's `served` rows are `{name,
  port|socket, path, connect}`, with `links` and `links_from`.
- **The registry's schema is 12.** Every command but `upgrade-registry`
  refuses a registry of schema 10 or 11 ("refused: the registry is of the
  previous version; run portalgun upgrade-registry first") and one of 1 to
  9 as too old. `upgrade-registry [--socket <old socket name>=<path>]...
  [--yes]` asks that a copy was made, then in one transaction keeps the
  signing key and serial counters, gateways, machines (with both
  certificate-authority account addresses byte for byte, so blue orders
  no new certificate), history, held-back names, issued grants and every
  named and unlisted portal with its label, state, access, destination,
  route and longest key life; and drops the account columns, generations,
  port blocks, request identifiers, the tables of requests and
  generations, random names, the formats columns and every stored report
  (machines report again within minutes). Each socket portal recorded by
  its old name in the shared directory gets the path `--socket` maps it
  to, on every machine. It refuses, changing nothing, a socket with no
  mapping (naming the old names), a path that is not plain, a mapping no
  socket uses or given twice, and a result that breaks the rule of
  shared destinations. Every key and link ends at the cut.
- **Old bytes at the cut.** Blue ignores a stored grant or statement of
  another format ("stored grant ignored"; the memory's serial still
  orders what comes next), reads and drops `oldest_format` from its
  memory, removes a links file of an older version (raising
  `links_from`), and removes the files of keys, mappings and requests,
  one log line each, no alarm. The gateway keeps its stored old pushed
  file on disk and does not load it: it holds no statement and serves
  nothing, says so once, and waits for a take-over push.
- **The order of the cut-over.** First the service's socket moves to a
  directory of its own and blue is given access (blue restarted for its
  group); copies of the registry, blue's state, binaries and unit; then
  `upgrade-registry` (no push to the old gateway after it: the old
  gateway refuses it); `gateway upgrade`, and at once `portalgun push
  --take-over <gateway>`, since a plain push is refused by a gateway that
  holds no statement; then the machine: blue stopped, the new binary,
  unit and installer, blue started. Every portal on the machine is down
  from the gateway's restart until the new blue takes the take-over
  grant. A link portal needs a new link; a key portal a new key, bound
  again by its service. Before `upgrade-registry`, the live registry's
  schema is compared with `internal/registry/testdata/schema10.sql`.

**Kept: shared destinations.** A public portal never shares a
destination with a protected one on the same machine, destinations
compared as a port number or a path string ("an open name and a name
that is not open cannot lead to one destination"): it keeps an
operator's mistake from opening a way round a key. Two protected
portals, or two public ones, may share.

**Not built.**

- **The wildcard portal**, decided in outline (2026-11-16): `open
  <machine> <destination> (--public | --key …) --name '*.<label>'` makes
  every name directly under `<label>.<zone>` lead to one destination,
  and the service routes by the `Host` it is sent. The gateway pipes
  exactly one label under it and counts the label as one name in its
  limits; a key is good for every name under it. Open: that it has a
  label of its own apart from the unlisted label (so that guessed names
  there are still refused at the gateway), with its own DNS records and
  certificate; whether it may use an issuer of its own (the rule would
  become "unlisted portals only, or exactly one wildcard portal"); and
  link access, left out at first since a session is tied to one name.
- `show <portal>`; changing a portal in place (close it and open it
  again, which ends its credentials).

### Open or restricted, and keys as bearer tokens

**Proposed for phase O (2026-11-18), built, then confirmed by the owner (2026-11-18).** It builds
`docs/proposals/auth.md` as the owner decided it on 2026-11-18, in three
rounds of answers, after one independent review whose rules are numbered
O-1 to O-16 there and cited here in brackets. The owner's last answers
(**Decided**, 2026-11-18) settle the 90-day life of a generated key,
`link generate`, and that there is no upgrade path; a second independent
reading of this text (2026-11-18) is taken in. Where this section and
"One way to open a portal, and no accounts" disagree, this section holds
once it is built. Tests of these rules carry `// Proves SPEC §6
("Proposed for phase O"): <the rule>.`

The owner's design (2026-11-18): "A portal can be configured as 'open'
(no auth), or 'restricted' (requires some form of auth). There are two
types of authentication: 'keys' and 'links'… Keys should appear in the
request header, as a bearer token. An application listening to a blue
portal can administer API keys, and the `portalgun` admin can add those
keys to the access list for the portal… If the application is ever
compromised, and issues API keys to an attacker, that attacker still
cannot add the keys to `portalgun` unless they are the portalgun admin."

**Two states and a list** [O-9].

- A portal is **open** or **restricted**. The two words replace `public`,
  `link`, `key` and `link+key` everywhere: the grant, the registry, the
  commands, `list` and `status`. A restricted portal has an **access
  list** of keys and links; keys and links are allowed only on a
  restricted portal.
- **An open portal:** blue forwards every request, `/.portalgun/`
  included, as it forwarded a `public` portal's; it judges no credential
  and passes `Authorization` as it came.
- **A restricted portal:** blue forwards a request only if it carries a
  listed key as a bearer token, or a live session of one of the portal's
  links. Anything else gets blue's refusal and never reaches the service.
  A restricted portal with an empty list serves no one; `open` says so.
  `/.portalgun/` is blue's own on every restricted portal from the start,
  whatever its list holds.
- **An unlisted portal is never open:** an unlisted name is not a
  credential. `--open` needs `--name`.
- **Shared destinations:** an open portal never shares a destination with
  a restricted one on the same machine; two of one state may.
- **The port warning** is printed for a restricted portal on a port: a
  key or a link stops the internet, not another local account (phase N,
  "Ports").

**A key** is listed by portalgun, not understood by it: "I don't want
`portalgun` to have an opinion here. Different applications implement API
keys differently. Keep `portalgun` agnostic." (2026-11-18).

- **Its form:** any 32 to 512 bytes, each from 0x21 to 0x7E (visible
  ASCII, no space): what can travel as a bearer token. portalgun does not
  interpret it. "32 character limit is fine."
- **How it travels:** in the header `Authorization: Bearer <key>`, never
  in the path. "I want to drop path keys."
- **Parsing** [O-3]. Exactly one `Authorization` header line; its value is
  the scheme `Bearer` in any letter case, one or more spaces, the token,
  and nothing after. Anything else (another scheme, two lines, a token out
  of bounds) is no key. Only `Bearer` ever counts. The header is never
  logged.
- **The order on a restricted portal** [O-2, O-4]. A token is *valid*
  when it is listed under the name asked for, not expired, and blue's time
  is before the grant's `credentials_until`. Blue judges in this order:
  1. A path under `/.portalgun/`: the rule on requests other pages cause
     (`link.Judge`, as built), then blue's own answer, whatever
     `Authorization` holds.
  2. A valid bearer token: forwarded. The rule on requests other pages
     cause does not apply to it.
  3. A live session cookie: `link.Judge` as built, then forwarded.
  4. Anything else: the refusal below, whatever its fetch marks;
     preflights included.

  A token that is malformed, unlisted or ended is no credential: the
  request goes on to step 3 or 4 as if it had none. A request forwarded
  by a live session passes its `Authorization` to the service as it came.
  With both a valid token and a session the token wins: blue sets only
  `X-Portalgun-Key`, sets no `X-Portalgun-Link`, `-Session` or `-Payload`,
  removes its cookie from what is forwarded, and leaves the session
  untouched.
- **The refusal** [O-4]. `401`, `X-Portalgun-Answer: session-required`
  and the page blue gives today for no session, with `WWW-Authenticate:
  Bearer` added and never any other scheme. A program's request with a
  wrong or ended token, of any method, gets exactly this. A CORS
  preflight carries no credential and gets it too: a restricted portal
  cannot be called by scripts of another origin; a service meant to be is
  open, with credentials of its own.
- **The grant lists, for each key,** under its portal's entry: an
  identifier portalgun makes (16 random bytes as 32 lower-case hex
  digits); the tagged hash, SHA-256 of `portalgun/key`, a zero byte and
  the key's bytes; an expiry (none, or seconds since 1970); and whether
  portalgun generated it. No payload: an application that issues its own
  keys knows whose they are. Identifiers and hashes are unique across the
  grant, and the same key is never listed twice on one machine.
- **What the service receives** [O-6]. For a key the application made
  (`key add`) `Authorization` passes untouched, so that the application
  checks the same token itself. For a key portalgun generated (`key
  generate`) blue removes it: the service has no use for it, and on a port
  another local account could collect it. For both, blue sets
  `X-Portalgun-Key: <identifier>`, for a service with no check of its own,
  and no `X-Portalgun-Payload`. A service that checks `Authorization`
  itself sees none on a generated key's request, and must accept
  `X-Portalgun-Key` instead. `X-Portalgun-Key` is trustworthy only on a
  socket: on a port another local account can send it directly (phase N,
  "Ports").
- **Requests in flight.** `MaxKeyRequests` (K-38, 250) stays, for each
  name, and counts every request carried by a bearer token and every
  WebSocket opened with one.
- **WebSockets** [O-8] are allowed with a bearer token on a portal without
  a route. Each holds one of the name's places for requests in flight
  while it is open; the manual says so.
- **A key's expiry** is the admin's clock when the command runs plus the
  life given. Signings never move it, and it is independent of the
  seven-day window: a key works only while both hold. `--ttl` is at most
  ten years (`MaxKeyTTL`, as today).
- **A key ends** when it leaves the grant (`key revoke`, `revoke --keys`
  or `--all`, `close`), at its expiry, when the grant's window lapses, or
  with its portal (closed, or opened again with another destination or
  state). Its requests in flight and WebSockets are cut, with no answer,
  the moment it ends. An application can end a key it made at once, by
  refusing the token itself: "I consider this a plus." Ending a key at
  portalgun does not stop the token on requests a link session carries,
  which pass `Authorization` as it came (above): for a key the
  application made, the application ending it is the sure end. **Decided
  by the main session (2026-11-18), for the owner to overrule:** this is
  kept, since stripping the header would break a same-origin page that
  holds its own token.

**Adding and generating keys.** Each is the admin's act on the admin host,
and a push. It is refused before anything is kept when the portal is
pending or open, the machine's grant holds the most keys, or the grant
would not fit; then the key is recorded, signed and pushed, and only once
the gateway has accepted the grant is anything printed. If the push does
not go through the record is removed: nothing is shown that was not
signed and accepted, and nothing kept that was not shown.

- **`key add <portal> [--file <path>] [--ttl …]`** [O-12] lists a key the
  application made. It reads at most 4 KiB, never from the command line:
  - from `--file` ("however we should also have an option to read it from
    a file"): opened with `O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC`, then
    judged by `fstat` of the open descriptor, never the path; refused
    unless a regular file owned by the effective uid with no group or
    other bits (`mode & 0o077 == 0`); at most 4,097 bytes read from that
    descriptor. Symbolic links, `/dev/stdin`, FIFOs and a swap between
    the check and the read are so refused;
  - else from standard input when that is not a terminal;
  - else from a prompt with echo turned off.

  The input is one line: exactly one line ending, `\n` or `\r\n`, is
  removed from its end, and anything after the first line ending is
  refused. A byte outside 0x21 to 0x7E, or a length under 32 or over 512,
  is refused in words that give the bounds and never the input; a key
  already listed on the machine is refused, naming the identifier it has.
  The key goes nowhere but into its hash: not the registry, the recorded
  actions, any output or error. It prints the identifier alone on
  standard output, and says on standard error each time that a key must
  be random.
- **`key generate <portal> [--ttl …]`** [O-13] makes 256 random bits (43
  characters of base64url, as built), prints the token alone on standard
  output and the identifier, expiry and warnings on standard error; it is
  shown once and kept nowhere. "`portalgun` should still be able to mint
  keys."
- **`--ttl`** stays: "We can still retain `--ttl` as an option for keys
  (and make it default for generated keys)." **Decided (2026-11-18):** a
  generated key lives 90 days unless `--ttl` is given: "90 days is fine."
  Taken with it, and the owner may still change them: `--ttl never` makes
  a key with no expiry, and a key given with `key add` has no expiry
  unless `--ttl` is given, its life being the application's to manage.
  `--key-max-ttl` on a portal goes.
- **`key list <portal>`** prints, for each key, its identifier, its expiry
  and `generated` or `added`; `key revoke <portal> <id>` and `key revoke
  <portal> --all` are as built.
- **`open`** with both `--open` and `--restricted` is a usage error.
  `list` and `status` print the words `open` and `restricted`. A portal's
  state is changed by `close` and `open` again, which ends every key and
  link it had.

**The risk the owner accepted.** The grant passes through the gateway,
which is not trusted, and lists each key's tagged hash. A generated key
holds 256 random bits and its hash tells nothing. A key an application
made is only as strong as its randomness: the gateway, or anyone who
reads a grant it relays, can guess it offline against the hash at the
speed of SHA-256, without making a request. Against that a key needs
about 80 bits of real randomness. The 32-character floor proves nothing:
32 characters of a timestamp or a few words hold far less. The review
offered a keyed hash [O-1], a secret for each machine sealed to blue in
the grant so that listed values are useless to the gateway even for weak
keys, at about 200 lines, a change to pairing and a secret in the
registry. It is not built: "I am a big boy. I understand the risk here."
The grant lists the plain tagged SHA-256; the manual says a key must be
random.

**What the gateway sees now**, beyond phase N's list: each key's hash,
expiry and generated mark, and so how many keys each portal has and when
each is added and ended. The same application key listed on two machines
has the same hash in both grants, so the gateway can tell it is one key.

**Links** are unchanged but for their command: listed under a restricted
portal, made on the admin host, exchanged in a browser into a session,
with their payload and `X-Portalgun-Payload`. **Decided (2026-11-18):**
`link new` becomes `link generate`, its options as built. A link is for a
person with a browser; a program without one cannot use it, since the
exchange needs a page and a cookie, and sends a bearer token instead.
Nothing else is built: "I won't be dealing with programs that are unable
to authenticate with a bearer token or a browser confirmation page."

**The route** [O-10] is an optional narrowing on any portal, open or
restricted, no longer tied to keys: "If additional route restrictions are
already implemented, we can keep them as a feature (they remain
optional)." `--route <METHODS>:<path>`, with `--max-body <bytes>` only
beside it, binds every request forwarded on the portal, whatever its
credential, links' visitors included. It is judged after the credential
and after `/.portalgun/`, so a visitor without a credential cannot probe
it. On a routed portal the rules stay as built: the path compared byte
for byte and forwarded as compared, a declared length required, the
largest body, no upgrades, the headers that override a method or path
removed. Without a route blue forwards any method and path within §11's
request shape (`CONNECT` 405, an upgrade other than a WebSocket's 400;
`OPTIONS *` goes through the order of checks like any request: a
restricted portal with no credential answers it `401`, with a credential
and no route it is forwarded, and a route refuses it; an absolute-form
target judged by `Host` against the server name), and the override
headers pass.

**The gateway's port 80** [O-7]. A request there that carries an
`Authorization` header is answered `403`, whatever the name, and never
redirected: its token has crossed the network in clear, and the client
must fail loudly. The rule about names that take keys goes; every other
request is redirected as built.

**What goes** [O-14, O-5].

- The key as the first segment of the request-target, its splitting out,
  the rewriting of the path, and addresses of the form
  `https://<name>/<key><route path>`.
- A key's payload, `--payload` on keys and `X-Portalgun-Payload` for keys;
  links keep theirs.
- `--key-max-ttl`; `--key`, `--link` and `--public` on `open`; `key new`
  and `link new`; the words `public`, `link`, `key`, `link+key`, and
  inside formats `link`, `key` and `link,key`.
- On a portal with both ways in, the rule that a browser's cross-site or
  framed request is not a program's (`browserCrossSite`), and the headers
  `Content-Security-Policy: sandbox; frame-ancestors 'none'` and
  `X-Content-Type-Options: nosniff` on answers to key requests
  (`keyAnswerHeaders`), both in `internal/blue/keypath.go`. They kept
  link sessions from the holder of a key carried in a URL. A browser never
  attaches a bearer header by itself, so both go, resting on three rules
  that stay [O-5]: only `Bearer` counts; every forwarded answer, on an
  open portal too, is cleaned of blue's cookie and of blue's own answer
  headers, and only the `frame-ancestors` line stays, on session answers;
  blue's session cookie is still removed from forwarded requests. `link.Judge` stays: with the
  cookie at `SameSite=Lax` it is what stops a sibling portal's page from
  opening a WebSocket or a no-cors request that rides a session.
- K-30: `Referrer-Policy: no-referrer` on answers to key requests, and the
  removal of `Referer` from key requests. Both protected a key carried in
  the URL, and only key requests had them; blue's own pages on a portal
  with links keep their `Referrer-Policy: no-referrer`.
- The declared body length required of key requests, kept only where a
  route sets a largest body.

**Limits** [O-11]. "300 is a very low number, we can raise that number
considerably." Keys and links are not pooled: a machine's grant holds at
most 2,000 keys, with no smaller number for one portal, and separately
300 links, 16 for one portal; 40 portals, as built. The review measured a
key in the grant at 95 to about 125 bytes. `MaxGrant` becomes 512,000
bytes and the tunnel's largest message 720,000; what follows `MaxGrant`
follows by itself. `MaxPushed` stays 16,000,000: at about 690 KB for the
largest grant's envelope, a gateway's pushed file holds about 23 largest
grants (about 46 before), and the admin refuses a push over `MaxPushed`.
Each `key add` signs and sends the whole grant again. These are the
review's sizes: the build measures the worst case again in a test (40
unlisted portals at their largest, 300 links, 2,000 keys, and a pushed
file of such grants) and holds it below the limits.

**Versions** [O-15, as changed by the owner]. Every stored or sent form
that changes takes a new number, so that what another build wrote is
told apart: **registry schema 13**; **format 4** for grants, statements,
reports and pushed files; **links-file version 4**; **blue's config
format 2**. The registry holds the state for the access, keys without
payloads and with the mark of who made them, and no longest key life.
`upgrade-registry` is deleted, not changed. At start, and in every
`portal-blue` command, blue reads its `config.json` first; on any other
format it exits non-zero with the one sentence, before it opens, creates
or removes any other file: no links file, no certificate cache, no
certificate authority. Red's config and tunnel key keep their form; a
pushed file of another format is not loaded (the general rule), so red's
state is never of another version.

**Sessions** [O-16]. A link's session records the portal's state and
destination, and ends when either differs.

**A hard cut, with no upgrade path.** "Finally, I want this to be a
hard-cut change. No legacy code or fallback code." And of the installed
machines: "Don't worry about setting up the machines from scratch. That
is fine." (both 2026-11-18, **Decided**).

- No code reads the path-key form: a path that used to carry a key is a
  path, refused on a restricted portal without a credential and forwarded
  on an open one.
- No alias for a removed word, command or flag; no reading of a removed
  field; no fallback for a program of another build.
- No legacy code at all: `upgrade-registry` and its fixtures, and blue's
  handling of an older build's state files at start (its removal of old
  files, the links file's old version, the memory's `oldest_format`), are
  deleted. A registry of another schema, or a blue state directory whose
  config is of another format, is refused in one fixed sentence and never
  read (above). `push --take-over` and `gateway upgrade` are not
  cut-over code and stay.
- The admin reads the registry's version read-only before anything else.
  A version read and different is refused and nothing is changed. A
  version that cannot be read, with a journal that is not empty beside the
  file (a crash in the middle of a commit), goes on to the ordinary open,
  which rolls the journal back and judges the version; with no journal it
  is refused and nothing is changed.
- The pairing string, the tunnel hello and the push answer carry no list of
  formats. A payload of another format is refused by its own format number.
- Blue's own answers end an HTTP/1.1 request body that was declared and
  not sent, and the connection closes after such an answer.
- `portal-blue run` and `wildcard-issuer` refuse a state directory that was
  never set up, before touching it. `setup` reuses the key files already
  in `keys/`.
- The installed machines are set up again from nothing (`docs/PLAN.md`,
  phase O, step O6): every key, link and session of the installed build
  ends with it.

**What the first consumer needs now.** Its own bearer token becomes the
portal's key: the owner adds it with `key add`, and the application goes
on checking it. It needs no binding of tokens to identifiers, no mode
without a token, and no check of who connects on its socket. What is
left for it is to move its socket to a directory of its own (phase N,
"Sockets"), and a new unlisted name, since its machine is set up again.

## 7. What each machine holds

| | Admin host | Red | Blue |
|---|---|---|---|
| Registry of blues, names and grants | authoritative | signed grants for its own blues | its own signed grant |
| Key that signs grants | yes | public halves only | public halves only |
| Blue keys | public keys, each certificate key's fingerprint, and each certificate account's address | public keys | its own private keys |
| TLS keys and certificates for service names | none | none | its own names' |
| Tunnel key | signs red's | its own, with the admin's signature | none |
| Sessions, link use counts, name-to-port map | none | none | yes |
| Published traffic in the clear | never | never | yes |
| Record of admin actions | authoritative | none | none |
| Record of connections and refusals | pulled from red, marked as red's account | written here | its own decisions, reported up the tunnel |
| Credential that opens another machine | the SSH key for red | none | none |

**Decided: one state directory per role**, written so that a crash or a full
disk cannot damage it: every file is replaced by writing a new one and
renaming it, and keys are kept apart from state that changes.
(**Decided, 2026-11-12:** a state directory and every file in it are
readable and writable by their own account only, and a program refuses to
use a state directory that others can read or write.)

- **Admin:** the registry; the grant key and SSH key; red's
  recorded SSH host key. This directory is the unit of backup.
- **Red:** the pushed file and the last good one before it; the tunnel key;
  a small status record per blue (when it was last connected, and
  its latest signed report);
  an event log with a size cap, rotated. Challenge values are held in memory
  only. A rebuild loses the event log and the status records, which refill
  as blues reconnect.
- **Blue:** its keys (blue key, certificate key, certificate account),
  written once; its certificates; and its changing state (port map,
  links, sessions, pending requests, the time that state was created,
  the time floor, and the grant and tunnel statement it last accepted). Losing the keys means pairing
  again. When the disk is full, blue refuses new sessions rather than risk
  its state.

## 8. Security model

### Standing rules

**Decided by the owner (2026-11-13).** These hold everywhere. Where older
text in this specification says otherwise or is silent, these decide, and
the older text is to be brought into line.

1. **Nothing is served unless the admin granted it.** No account on a
   private machine, and no public host, can make a name exist, change
   where it leads, or change who may pass.
2. **A destination has one owner, and only its owner can publish it.** A
   destination is a port on `127.0.0.1` or a Unix socket. Its owner is the
   account whose service takes connections there, which blue learns from
   the kernel and never from the caller. Whatever attaches a name to a
   destination (`ask`, `map`, a link, a key) is refused to any other
   account. Several names may lead to one destination only when they have
   the same owner.
3. **One name, one destination, and its ways in declared by the admin.**
4. **The admin can see everything a blue does with what it was
   granted:** which names it serves and from where, which are mapped, how
   many links, keys and sessions are live, and what its accounts are
   asking for. What a blue reports is signed, so the public host cannot
   alter it.
5. **Red refuses whatever it is able to see is not granted.** It sees a
   name and an address, never a path or a header.
6. **A secret is kept only as its hash, shown once, and never logged.**
7. **When in doubt, refuse.** A check that cannot be made (a table that
   cannot be read, an account that cannot be named, a state that cannot
   be saved) refuses the request.

**Decided (2026-11-13), for wildcards, by these rules.**

- **`map` and `unmap` are the port's owner's.** Only the account whose
  service takes connections on a port in the block can map a random name
  to it, checked as `ask` checks a port (§6). Root and blue's own
  account may unmap anything.
- **The admin sees mappings:** blue's report carries them.
- **An account may ask (`ask`) for a fixed name under its blue's
  wildcard.** Once approved it is served at once, with no DNS work.
- **An unlisted portal's secret is its first label,** under an ordinary
  wildcard: `<random>.<label>.<zone>`. The wildcard's own label is public.

**What an audit of the unbuilt parts found (2026-11-13).** An independent
reader went through everything not yet built against the rules above and
against what phase B's reviews found. Where the rules decide, the answer
is written here and overrides the older text it names; the builders of
phases C and K follow these.

*Older text that the rules overrule.*

- §5 and §9 say `map` and `unmap` work "for anyone the socket admits".
  They are the port's owner's (rule 2).
- An `open` random name must never be mapped onto the destination of a
  protected name, nor a port block granted that holds one: that would
  change who may pass (rule 1). Blue refuses the mapping and the admin
  the block.
- §5 has blue close names never provisioned under a wildcard "as red
  does". Red holds the grant and sees the name, so red refuses them
  itself, and deeper names too (rule 5).
- An unlisted portal is not a secret in the sense of rule 6: red matches it, the
  grant and the registry hold it, and red's log may show it. It is an
  **unlisted name**. `portal-blue portals` shows it only to its account and
  to root.
- The report (§10) gains each served name's destination and its owner's
  number, the mappings with their owners, and how many keys are live for
  each name (rule 4). This is a change to a signed structure, made before
  the first release.

*Silences that the rules answer.*

- **The owner is checked at every connection to a destination, not only
  when a name is attached** (rule 2): for a port, by finding blue's own
  connection in the kernel's table as `ask` does; for a socket, by
  asking the kernel who is at the other end. A service that is down
  cannot have its traffic taken by whoever binds its port. This brings
  forward what §6 left as "later".
- **Keys follow links in everything that keeps a revocation true:** a
  generation for each protected entry, never used twice; each key records
  the entry it was made under; a keys file whose keys lack the record is
  refused whole; `portalgun revoke <portal> --keys` beside the one for
  links; `portal-blue key new --payload-file`.
- **A narrow route compares the path as text.** A path that is not
  already in its plainest form (a `.` or `..` segment, `//`, an escaped
  `/`, `.` or `%`, a backslash, an absolute form, `*`) is refused, and
  what is forwarded is exactly what was compared. An upgrade is refused
  on a key's request unless the route allows it.
- **A key in an address must not travel on.** Blue removes `Referer` from
  a key's request and adds `Referrer-Policy: no-referrer` to its answer.
  The help text tells clients to keep the address out of their logs.
- **A socket in the abstract namespace is refused:** it has no
  permissions to check. So is one whose owner cannot be named (rule 7).
- **A mapping records its owner by name and number** and is dropped when
  either changes or when the block moves away from its port. The admin
  refuses two entries with different accounts on one destination.
- **Random names lead to ports in their block only,** not to sockets.
- **The admin makes a door name's label itself:** it is never typed.
- **Restoring (`reconcile`, §4) confirms every protected name, fixed
  name and list of random names,** not only `link` names.
- **A hostile public host can hold back a grant that ends keys,** for as
  long as it can for links.
- **`gateway upgrade` is run only against a host not suspected,** under the
  login rules of `gateway add`. A new binary gives a compromised host
  nothing, and the hash it prints proves nothing.

*Decided by the owner (2026-11-13), where the rules did not.*

- **A wildcard has one account, and every name under it is that
  account's.** The admin names the account when it adds the wildcard.
  Only that account maps its random names, and only that account may ask
  for a fixed name under it; a fixed name under a wildcard takes no
  account of its own. No two accounts ever share the names under one
  certificate. (A blue holds at most one wildcard, §5: so on a machine
  with several services' accounts, one has the wildcard and the others
  have names of their own.)
- **A key may expire:** `portal-blue key new --ttl`, up to a longest lifetime the
  admin sets for the name. Without `--ttl` it lives until revoked.
- **An account is required** for a protected name and for a wildcard. A
  plain `open` name of its own may still have none.
- **Port 80 does not redirect a name that takes keys:** it gets a fixed
  refusal, so that a client sent to `http://` by mistake is not carried on
  after showing its key in the clear.
- **A Unix socket that any account but root, blue's and the owner's can
  open is refused,** whether by its own mode, its group, or a directory
  above it that others can write.
- **The public host may be brought to the current build** with `red
  upgrade`, which keeps its keys.

*Proposed for the first wildcard (plan step C2), where §10 names no
message.* Confirmed by the owner (2026-11-14).

- **Three messages on the tunnel's control stream,** beside those of §10.
  Blue to red, `challenge`: one value, 43 characters of the base64url
  alphabet, for the blue's one wildcard; blue names no label, since red
  takes it from the grant. Red to blue, `challenge-served`: the same
  value, once the responder answers with it. Blue to red,
  `challenge-withdraw`: the same value.
- **Red accepts a value only from a blue whose grant in force holds a
  wildcard,** and holds at most four for a wildcard at once, so that a
  renewal and an order under way can overlap; a fifth is refused. A value
  not in that form closes the tunnel, as any message that does not parse.
- **Blue asks the authority to look only after `challenge-served`** for
  that value, and gives up the attempt if it does not come in ten
  seconds.
- **The responder's answers.** For `_acme-challenge.<label>.<zone>`, a TXT
  question gets every value now held, with a lifetime of one second, or
  an empty answer if there is none; any other kind of question there gets
  an empty answer. Every other name, and every name below a challenge
  name, is refused. An empty answer and a refusal carry what makes a
  resolver stop asking and nothing more.

*Proposed for names under a wildcard (plan steps C3 to C5).* Confirmed by the owner (2026-11-14).

- **The grant gains the wildcard's account,** by name and number, beside
  its label; a grant with a wildcard and no account is not valid. **The
  report gains,** for each name served, its destination and its owner's
  number, and each mapping with its random name, its port and its owner.
  Both are changes to signed structures, made before the first release.
- **A random name's label is sixteen characters** of lower-case letters
  and the digits 2 to 7, eighty random bits, made by the admin (replacing
  the form of two words and four characters: no list of words is needed,
  and one generator serves random names and door names, whose label is
  twenty-six such characters). At most 256 random names for a wildcard.
- **A port block** is a range within 1024 to 65535 of at most 1024 ports,
  holding no port that another entry of the same blue leads to.
- **A wildcard's CAA record** is the static name's with the other
  challenge: `<label>.<zone>. CAA 0 issue "<authority>;
  accounturi=<account>; validationmethods=dns-01"`. With no `issuewild`
  record beside it, it governs the wildcard and every name under the
  label. **Its delegation** is `_acme-challenge.<label>.<zone>. NS
  tunnel.<zone>.`, and `verify` requires exactly that name server and
  no other.
- **A fixed name is active when its wildcard is,** and pending with it.
- **A fixed name under a wildcard may be `open` or `link`** in this
  phase; `key` comes with phase K.
- **`close` takes a random name in full,** and a wildcard as
  `'*.<label>.<zone>'`, which removes everything under it and holds the
  label back.
- **The responder's limits:** twenty answers a second for each source
  address, counted in a table of at most 4096 sources, the oldest
  forgotten first; over the limit a UDP question gets a truncated answer,
  which sends a real resolver to TCP and costs a forger nothing to
  receive; at most 64 TCP connections at once and four from one source,
  each closed after five seconds or eight questions; no answer longer
  than 512 bytes.

- **How often a port's owner is checked, for now.** The audit asked for
  the owner to be checked at every connection. For a port that means
  reading the kernel's table of sockets on each request, which a busy
  name cannot afford. In phase C blue checks a port's owner when a name
  is attached to it and again in the pass that runs every fifteen
  seconds, and stops serving a name whose port has passed to another
  account. The check at every connection comes in phase K with Unix
  sockets, where the kernel answers it at no cost, and with a spike on
  asking the kernel about one connection directly.

*Proposed: what building steps C3 to C5 settled (2026-11-14),* where the
points above are silent. Confirmed by the owner (2026-11-14).

- **The pass over owners.** Every fifteen seconds blue reads the kernel's
  tables of sockets once and checks every port that a name with an owner
  leads to, sixteen at a time, the whole pass within five seconds. A name
  whose port another account now holds stops being served, its
  connections are closed, and a mapping to it is dropped; it raises
  `owner taken <name>`. A name whose owner cannot be known (a table that
  cannot be read, a check that does not finish in the pass) is held: not
  served until a pass can tell, and never ended, since an ending cannot
  be undone. Ports that were slow in one pass are checked last in the
  next, so that they cannot keep the others from being judged. A table
  that cannot be read raises `owner unknown` when it first holds a name.
  A port nothing listens on changes nothing: a service that is down
  keeps its name.
- **Nothing with an owner is served before it is judged.** When blue
  starts, and when a grant brings a name with an owner, the check runs
  first. A mapping restored from blue's state whose port another account
  holds is never served.
- **The tables are read as a stream,** keeping only the rows a check
  needs, up to 256 MiB. A table larger than that is one that cannot be
  read. The bound stands well above what an account can make the kernel
  hold in sockets it has left behind.
- **Mappings are kept in a file of blue's state** beside the links,
  written before `map` answers. One that cannot be written refuses the
  `map`; one that cannot be read at start serves no random name and
  raises `mappings unread`.
- **`ask` under a wildcard.** The wildcard's account, and no other,
  may ask for one label directly under the wildcard's label, not reserved
  and not held. Every other rule of `ask` is unchanged.
- **A wildcard's probe.** `verify` asks for
  `probe.<label>.<zone>`, a name that is never provisioned, so that a
  wildcard address record cannot stand in for the delegation.
- **Where the responder listens.** `portal-red run --listen-dns
  <address>:53`, with no default: without it red opens no DNS listener
  and says once that wildcards cannot get certificates. On the public
  host the unit reads the address from `/etc/portal-red/dns.conf`. The
  host's firewall admits port 53 at fifty new questions a second.
- **The responder's own records.** At a challenge name, a question for
  the name servers or the start of authority gets the delegation's own
  record, so that a validator that checks the delegation is satisfied;
  such an answer is never longer than its question by more than the one
  record. A refusal is never longer than its question.
- **`gateway upgrade` refuses a host whose units or firewall rules are not
  those this version needs.** A host prepared before the responder
  existed is prepared again with `gateway add`.

*Proposed: a wildcard's life over time (plan step C6, 2026-11-14).* Confirmed by the owner (2026-11-14).

- **A value is sent again when the tunnel comes back.** If the tunnel
  ends after blue offered a value and before red confirmed it, blue waits
  for the next tunnel, offers the value on it and waits for red again,
  all within the one wait of ten seconds, which a reconnection does not
  lengthen. If no tunnel returns in that time the attempt fails and is
  retried as any other. As first built, blue gave the attempt up the
  moment the tunnel ended. A value red confirmed just before the tunnel
  dropped is not offered again: the validation fails, and the next
  attempt offers a new one.
- **A wildcard's certificate is retried, restarted and alarmed exactly as
  a static name's:** the same delays, the same restart when a tunnel or a
  grant arrives (at most once in fifteen minutes), the same alarm after
  three failures in a row or with less than two days left.
- **`check` and the alarm name a wildcard's certificate as it is issued,**
  `*.<label>.<zone>`, so that it is not taken for a static name.
- **`status` shows what the report carries:** a line for each name served
  with its destination and its owner's number, and a line for each
  mapping with its port and its owner by name and number (standing
  rule 4).

*The responder before a wildcard is granted.* **Decided by the owner
(2026-11-14),** after the real machines showed that a wildcard could never
be verified: `verify` asks a public resolver for the challenge
name's name servers, a question only red can answer, and red answered
only for wildcards already in a grant.

- **The responder runs whenever red has a DNS address.** With none it
  opens nothing, as before.
- **For every name `_acme-challenge.<label>.<zone>`, with one valid label,
  red answers the delegation's own records:** its name server, its start
  of authority, and an empty answer for anything else. This says only
  that red is the server a delegation would lead to. A resolver asks it
  only where the registrar's zone delegates the name, which the owner
  alone can do.
- **Challenge values are as before:** served only for a wildcard that a
  connected blue holds, by that blue's offering. Every other name is
  refused, and every limit stands; no answer is larger than its question
  by more than the one record, whatever the label.
- **Proposed, then confirmed by the owner (2026-11-14): the challenge
  name's name servers are taken without the resolver's vouching.** Found on the real machines next: `verify`
  required every answer to be validated, and this one cannot be. The
  name is delegated to red by an unsigned delegation, so its answer is in
  no signed zone. Every other lookup (the address, the CAA record, the
  zone's own records) must still be vouched for. A forged answer here can
  make a wildcard active whose certificate then cannot be obtained, which
  the alarm reports, and nothing more: what binds issuance is the CAA
  record in the signed zone.
- *What it costs.* Port 53 answers on a host that has an address and no
  wildcard yet. *What it gains beside verification.* An asker can no
  longer tell which labels are wildcards by which questions are refused.

*Proposed: whose a connection is, before it is accepted (2026-11-14).* Confirmed by the owner (2026-11-14).
Found on the real machines: `map` was refused about one time in five.

- **Until a service accepts a connection, the kernel does not say whose
  it is.** The socket at the other end of blue's connection shows no
  owner (the number 0) while it waits to be accepted, and the service's
  account only after. The text of phase B, and the code, took it to show
  the owner at once, and so read a service that had not yet accepted as
  root's, which is "another account's".
- **No owner means not known yet, never another account.** Blue reads the
  tables again after a pause of 50 ms, at most twenty times and within
  the port's wait, with its connection held open. If no owner shows,
  `ask` and `map` are refused; in the pass the name is held, and a
  mapping is not ended. Only a row of another account, not root, ends a
  mapping or marks a name taken. Root is never an asker and never a
  name's account, so a service of root's is refused or held for good.
- **A port that does not accept is checked last in the next pass,** as a
  slow one is, and cannot hold the others back.
- Rows of connections already closed are not read: blue's connection is
  open, so its other end is never one of them.

*Proposed: the responder's limits after its review (2026-11-14),*
replacing "The responder's limits" above. Confirmed by the owner (2026-11-14). The review from the internet
showed that someone who forges a validator's address could stop a
certificate from being issued: the forged questions used up the
address's share, the validator was told to come back by TCP, and its TCP
question was counted against the same share and closed; the host's
firewall dropped its UDP besides. With 100 forged questions a second, 9
of a validator's 60 were answered; after the changes, all 60, at 1000 a
second too.

- **UDP and TCP are counted apart.** Each has twenty answers a second for
  a source, in a table of 4096 sources of its own. A TCP source cannot be
  forged, so forged UDP takes nothing from it. A source is an IPv4
  address; for IPv6, a /64 over UDP and a /48 over TCP.
- **No question over UDP goes unanswered because of a limit:** over a
  limit it gets the truncated answer, never longer than the question.
- **A source the table has forgotten gets no new share within the
  second,** when the table is full of sources heard in that second: so
  that going round more than 4096 forged addresses does not lift the
  limit for each.
- **One hundred full answers a second over UDP for all sources
  together,** counted only for answers at a challenge name; refusals are
  not counted. Over it, the truncated answer. So what red can be made to
  send at forged addresses is at most about 50 kB a second in all.
- **TCP:** 256 connections at once and four from a source; a
  connection's first question must arrive whole within one second; a
  connection lives five seconds or eight questions.
- **A name that is refused reads nothing of red's state:** the question's
  shape decides first.
- **If the listener cannot be opened, red tries again** while it serves,
  from a tenth of a second, doubling to ten seconds.
- **The host's firewall no longer limits UDP port 53 and does not track
  it:** red's own limit and the truncated answer are the limit, and
  forged questions cannot fill the kernel's table of connections. New TCP
  connections to ports 53, 80 and 443 stay limited to fifty a second for
  a source. When the firewall's table of sources is full (65,536) it lets
  new sources through unlimited: by choice, since refusing them would let
  a forger shut every new visitor out.
- *What remains.* Some sixty-four real addresses that each reconnect four
  times a second can hold every TCP connection; a forger spending the
  hundred answers sends every asker to TCP, which the validators in use
  follow. Either delays a certificate; neither gets one.

*Proposed: the owner is checked at every connection (2026-11-14),*
replacing "How often a port's owner is checked, for now" and the pass
over owners above, after the reviews of phase C. Confirmed by the owner (2026-11-14).

An independent reader went through this design before it was built and
changed it: the sign of "not accepted yet" is the inode, not an owner of
0; the wait backs off; the connection's opening has a limit of its own;
and the set-ups it refuses are named.

*What the review found.* An account with no rights at all could take a
name's traffic whenever its service was down: it binds the port first
when the service restarts, and receives the name's requests, after blue's
TLS, under the name's certificate. The pass every fifteen seconds did not
catch it: the account closes its listener while the pass looks, or keeps
the port and lets blue's check wait in a full queue, and either reads as
"nothing listens", which keeps a name. The report went on showing the
name as its owner's. So the standing rule's reading in the audit, "the
owner is checked at every connection", is built now and not in phase K.

- **Blue asks the kernel about each connection it opens to a port that
  has an owner, before it sends anything on it.** It asks for the one
  socket at the other end of its own connection, by that connection's
  two addresses and two ports, which no other connection has. The
  kernel answers in about a millionth of a second, whatever the number
  of sockets on the machine; a spike showed it on both kernels in use,
  without privileges, for sockets of other accounts. Blue no longer
  reads the tables of all sockets, for anything.
- **The owner is the account whose process accepted blue's connection.**
  The kernel's answer passes only if all of this holds: it is an
  established connection; its addresses and ports are the ones asked for
  (when no connection matches, the kernel answers with the listening
  socket instead, which must not pass); it has been accepted, which the
  kernel shows by giving it an inode; and its owner's number is the
  destination's owner's. Then the request goes on, on that connection.
  Who created the listening socket does not matter: on the kernel in use
  a listener made by one account and accepted by another showed the
  account that accepted.
- **Until the service accepts, blue waits and sends nothing.** It asks
  again after one thousandth of a second, doubling to a twentieth, for
  at most one second by blue's clock, about twenty-five questions. The
  connection itself is given two seconds to open.
- **Anything else refuses the request,** with a fixed answer (502), and
  closes the connection, at once: an accepted connection of another
  account, root included; a connection the service has already closed;
  a question the kernel did not answer, or an answer that is not the
  kernel's, is cut short or does not parse. Not accepted within the
  second refuses too.
- **What is refused that some set-ups do.** A service that accepts as
  root and only then gives up its privileges; a service behind a local
  proxy that another account runs (a published container port among
  them); a service that asks the kernel not to hand it a connection
  until data arrives, since blue sends none before it knows. The account
  to name for a destination is the one whose process accepts.
- **A stream already open was checked when it opened,** and is closed
  when a grant changes its name's account, as it is when the port or the
  mode changes.
- **While the account file cannot be read, mapped names are refused,**
  and nothing is ended (rule 7); `owner unknown` is raised. The file is
  read once before blue serves, and then every fifteen seconds.
- **Nothing is ended or held by what the kernel shows.** A name whose
  port another account holds is refused connection by connection, and
  raises `owner taken <name>` when it is first seen; when its owner's
  service takes connections again, it is served again. An account can
  no longer end another's mapping by holding its port for a moment. A
  mapping still ends when its account's name or number changes in the
  account file, or the grant takes its port away.
- **`ask` and `map` ask the same question** of a connection opened
  for the purpose, and refuse as before.
- **The pass over owners goes,** with its deadline, its workers, its
  order of slow ports, the reading of tables as a stream and the bound on
  their size. What stays of it is the look at the account file for
  mappings, every fifteen seconds.
- **A name with no account is not checked,** as before: a plain `open`
  name of its own may have none (above).
- **Blue's unit allows the kernel's question** (the netlink address
  family), and needs no capability for it. The socket for it is handled
  by an established library (`github.com/mdlayher/netlink`, chosen by
  the owner); blue's own part is the one question and its answer, parsed
  by a pure function with a fuzz test. If blue cannot ask, every
  request to a port with an owner is refused, and `owner unknown` is
  raised.
- *What it does not stop.* An account that holds the port of a service
  that is down denies that name, as it could by other means; it gets
  none of its traffic. The admin sees the alarm, not the account's
  number in the report.

*The most names a machine holds.* **Decided by the owner (2026-11-14),**
after the review of phase C found that a grant as large as a grant may be
made a report five times larger than a report may be, so that blue sent
none.

- **A grant holds at most 40 static and fixed names.** Random names are
  not counted: they keep their own limit of 256. A grant with more is not
  valid, for the admin, red and blue alike; the admin refuses `open`
  and `approve` for a machine that already holds 40, before
  anything is saved or signed.
- *Why 40.* The number is measured, by a test that builds the largest
  report a valid grant allows: every name 253 bytes, every field at its
  largest, 256 random names all mapped. The random names take 178 kB of a
  report's 256 kB; each other name takes up to 1,178 bytes, since the
  report gives it three times (served, links, certificate) with a last
  error of 200 bytes. Forty leaves a tenth of the limit free. The limits
  on a grant's and a report's size are unchanged.
- The number is measured again when a phase adds to the report.

*The review of `map` from the private machine (2026-11-14).* An
independent reader with three accounts on the private machine, none of
them the wildcard's, tried to end, take or blind another account's names.

- *Found and fixed, each from a test that failed first.* A pass could be
  stretched to minutes by ports that accept and never answer, so that a
  taken port stayed served: the pass is now bounded as above. A flood of
  sockets made the table larger than blue would read, which ended every
  name: the table is now read as a stream. After a restart a restored
  mapping was served for up to one pass before it was judged: the check
  now runs first.
- *Decided by the owner (2026-11-14).* `ask` and `map` required
  that every socket listening on the port, on any address, be the
  asker's. Blue connects to `127.0.0.1` only, so a listener on another
  address never receives a name's traffic; but any account could bind one
  and so end another account's mapping, or hold its request back. The
  condition is dropped: only the socket that takes blue's own connection
  is judged, at `ask`, at `map` and in the pass. The kernel does not
  let another account take that connection while the owner's listener
  stands: it refuses a second bind of the address, and shares a port only
  between sockets of one account. An account that wants a stricter
  binding uses a Unix socket (phase K).
- *Recorded, not prevented.* The wildcard's account can run a service on
  its own port that relays to another account's port on loopback, as any
  account on the machine can connect to any loopback port. Portalgun does
  not make a neighbour's service reachable that was not already
  reachable to that account; what the account publishes under its names
  is its own doing, and the admin sees the mapping.

*What a door name is worth.* It keeps out whoever scans the internet or
reads the logs of certificates, and nobody else. Someone on the network
path reads it in each handshake; every resolver the client asks keeps
it. Red, the admin and the name's account know it. So the claim is
narrower than "strangers' bytes never reach the private machine": they
do not reach **this service**. The key is what stops everyone else.
What keeps the public host from obtaining a wildcard's certificate
itself, now that it answers the challenge, is one thing: the CAA record
on the label naming the blue's account, which red cannot change, under
a signed zone.

The threat this design is built against is **takeover of administration**:
an attacker gaining the power to create names, enrol machines or decide
who owns a name. The second is **the public host reading or altering traffic**.

**If the public host is compromised**, the attacker can disrupt service,
delay a grant for up to its lifetime, and see which names are visited, from
where and when. They
hold no key that reads traffic, no credential that works anywhere, and
cannot forge a grant or a link. One avenue remains: DNS points the zone at
that host, so they can ask a certificate authority for a certificate of
their own for one of the names and then stand between browser and blue.
**Decided:** this is prevented by default, and detected in any case.

- *Prevention.* From the day the zone is set up, a CAA record at the zone
  forbids every certificate authority, and it stays for good. Each static
  name and each wildcard then has a CAA record of its own, added when it is
  granted, that allows only its blue's certificate-authority account to
  issue, and only by the one challenge method that grant uses: TLS-ALPN
  for a static name, DNS for a wildcard. (No wildcard certificate can be
  had under a static name's record, since those need DNS validation.)
  `portalgun open` prints the
  records and does not activate the grant until they are published and
  are the only CAA records at that name.
  Nothing can be skipped: without its record a name is covered by the
  zone's, and no certificate is issued for it at all.
- The certificate authority uses the CAA records nearest a name and ignores
  those above. So only the blue that holds a name can obtain its
  certificate. A compromised red cannot: it has no listed account, and the
  records sit at the registrar where it cannot change them. Another blue
  cannot either, with or without red's help: its account is listed for its
  own names only. (In draft 6 every blue's account was listed at the
  zone, so red together with any one compromised blue could have obtained
  a certificate for any name.) **Tested** (§4): an account was refused a
  certificate under a wildcard whose record did not name it, and an
  account allowed at the zone was refused a per-name certificate under a
  wildcard whose own record allowed it another method only.
- Every command that changes who holds a name (pairing a machine again,
  removing one, moving a name or a wildcard) prints the record to add,
  replace or remove, and `check` compares what is published with the
  registry, so a removed machine's account left in DNS is an alarm.
- *Detection.* Every certificate is published in transparency logs with its
  public key. `portalgun certs`, run hourly, fetches those issued for
  anything in the zone and raises the alarm for any whose public key is not
  the registered certificate key of the blue that held that name at the
  time, including names nobody holds and the tunnel name. The registry
  keeps the history of who held each name for this. Red has no part in the
  comparison and cannot forge a match. `certs` also raises the alarm for
  any certificate in the zone valid for more than eight days, whatever its
  key: the authority lets an account choose an ordinary 90-day certificate,
  the CAA records cannot forbid that, and a compromised blue that took
  one would keep it long after being removed. A log service that answers with an
  error, or with nothing for a zone known to have certificates, counts as a
  failure, not as "nothing found". Detection is after the fact: a
  certificate is in the logs within hours of issue and usable from the
  first minute.

Recovery: rebuild the public host from the registry, on a fresh
installation or a new host, never on the system that was compromised.
`gateway add` records the new host's SSH key, which the operator checks
against the provider's console, and logs in with a key used for nothing
else and no agent forwarding. The tunnel key is replaced by the rebuild
and the old one expires with its statement. If `certs` has found a
certificate it cannot account for, the blue that holds the name asks
the authority to revoke it (**Spike:** that the authority accepts this
from an account that controls the name but did not obtain the
certificate), and the name is treated as readable by the attacker until
that certificate expires.

**Decided: the zone must be DNSSEC-signed.** The CAA records bind only if
the certificate authority sees the true answers; without signing, a
network attacker between the authority and the DNS host could hide them.
`gateway add` refuses an unsigned zone unless told to proceed knowingly, and
`check` fails if the signing later disappears.

**The registrar account and the DNS host are a root of trust.** Whoever
controls them can remove the CAA records, point the zone elsewhere and
obtain certificates from any authority. Nothing in portalgun prevents
that. The account needs a registrar lock and two-factor login; `check`
compares the zone's name servers, DNSSEC key record and CAA records with
what was recorded at setup; and `certs` would show the certificates.

**If a private machine is compromised**, the attacker has that blue's key and its names' certificates. They can serve those names with
anything, ignore those names' access modes, and request certificates for
its names, including ordinary 90-day ones (see *Detection* above). They
cannot serve another blue's names, obtain a
name of their choosing, make a link for another blue's names, or reach
the admin host. Recovery: remove the machine on the admin host and take its account
out of DNS; its names are held back while its certificates can still be
valid (§5). A copy of a blue's state directory, such as a machine
image or a backup, is a working second blue: keys are left out of such
copies, and a blue that keeps being displaced is paired again.

**Links are made on the private machine** (§6), by the account that the
grant says owns the name. A process running as that account can let an
outsider into that name, for at most a link's longest lifetime and its
session's, or until a grant that ends the name's links reaches blue. It cannot do so for a
name owned by another account, cannot make a name, and cannot change a
name's mode. Any local process can already reach a service's own port
directly (§5, "local users"); what an account gains with links is a way
in for someone outside. A request for a name gives nothing until the
admin approves it.

**The admin host** is protected by not listening. It holds the signing
keys, so its compromise is total. Its exposure is what it reads: red's event log
is written by an untrusted machine and is parsed as hostile input (bounded
size, a fixed line format, never executed or used to change the registry),
and the SSH connection to the public host allows no forwarding of any kind.
Text that came from red or from the internet (names, error messages,
reports) is shown with control characters removed and its length capped,
and is marked as such, because the reader may be a terminal or an agent.
The commands that the notify and alarm settings name live in configuration
only root can write, and receive their data on standard input, never as
part of a command line. An agent on the admin host should be allowed, by
`sudo` rules, only the subcommands its work needs; `gateway add`, `machine add`,
`reconcile` and the clock override are for the operator.
With the signing keys in the admin host's TPM (§12), a copy of the admin
directory holds nothing that signs. It still holds the registry and the
SSH key for red, so backups are encrypted, and a copy that may have leaked
means running `gateway add` again. Where the keys are in files, a copy is as
powerful as the admin host for as long as those keys are in use.

**portalgun's code faces the internet.** Red parses one handshake message
per connection and the tunnel's own handshake, both with the standard
library, and answers DNS challenge queries through an established DNS
library. Blue ends TLS and speaks HTTP with the standard library, behind
red. Both apply handshake timeouts, connection limits and header size
limits. An independent review of both precedes any real use (§15).

Further rules:

- Blue sees request headers, including `Authorization` and cookies meant
  for the service, and must neither log nor store them.
- A name's access mode is in force before its certificate is requested,
  because the name becomes public at that moment. An obscure name is no
  protection.
- Refusals are uniform: for a name with no grant, a name whose blue is
  offline and a name that does not exist, red closes the connection the
  same way.
- Port 80 on the public host answers only with a redirect to HTTPS. Port 53
  answers only certificate challenges for delegated names. Nothing else on
  the public host listens to the internet except 443 and SSH.
- Blue treats what red tells it as untrusted too: the browser's address at
  the start of each stream is accepted only as an address and a port.
- Names are sibling subdomains of one zone, so browsers treat them as the
  same site. A hostile service on one name can set cookies for the whole
  zone and make same-site requests to the others. Host-only `__Host-`
  session cookies and the rules of §6 cover portalgun's own sessions. A
  service's own cookies are its own to protect (§5). A hostile sibling can
  still fill the browser's cookie store for the zone until a visitor's
  session is pushed out or their requests grow too large, or in one
  browser clear it with a single header, which locks that visitor out.
  Services that trust each other less than
  that need separate zones, or a zone on the Public Suffix List; a platform
  whose tenants are strangers belongs on a registered domain of its own.
- **Random names put content at names the admin did not choose the
  content of.** A page at one can set cookies for the whole zone, and so
  plant or shadow a protected service's own cookies, for instance to sign
  a visitor in to the attacker's account there. Blue's own session cookie
  is safe from this; the services' cookies are not. **Tested** (§4): in
  two browsers a sibling's cookies reached the service ahead of its own.
  - Browsers offer no way for a domain to declare its own subdomains
    separate sites. The only thing they consult is the **Public Suffix
    List**, which ships inside the browser; an effort to let DNS say it
    instead was never finished. Hosting and tunnel services put the domain
    they hand names out of on that list (a check on 2026-11-11 found
    `github.io`, `herokuapp.com`, `vercel.app`, `netlify.app`, `pages.dev`
    and `fly.dev` there, and of the tunnel services ngrok's domains,
    `trycloudflare.com` and `ts.net`). Listing is public, and takes
    months to reach browsers.
  - What portalgun does instead: it protects its own sessions (§6), and
    advises sites to keep no sign-in of their own (§5). A site that must
    not trust the others at all goes on a registered domain of its own.

**Decided.** No request rate limiting in the first version; connection
limits only.

**Open.** A full threat model, written before the independent review (§15).

## 9. Commands (sketch)

**Changes proposed for phase O (2026-11-18), built** (§6, "Open
or restricted, and keys as bearer tokens"). The listings below stay as
phase N left them until it is built. The new forms:

```
portalgun open <machine> <socket path | port> [--open | --restricted]
        [--name <label>[.<wildcard label>]] [--route <METHODS>:<path>] [--max-body <bytes>]
portalgun key add <portal> [--file <path>] [--ttl <duration>|<days>d|never]
portalgun key generate <portal> [--ttl <duration>|<days>d|never]
portalgun key list <portal> | key revoke <portal> <id> | key revoke <portal> --all
portalgun link generate|list|revoke …                    options as built
```

`open` makes a restricted portal unless `--open` is given, and `--open`
needs `--name`; `--max-body` needs `--route`. Removed, with no aliases:
`--key`, `--link`, `--public` and `--key-max-ttl` on `open`, `--payload`
on keys, `key new`, `link new` and `upgrade-registry`.

**Proposed for phase L (2026-11-15), built.** The commands below are the
operator's surface as the owner approved it on 2026-11-15 (part A of
`docs/proposals/cli.md`). They change what the operator types and reads
and nothing the programs decide, except one new refusal (L-14). The old
command words are gone, with no aliases. The words are: a **gateway** (what
was called a red) and a **machine** (a blue) are what `portalgun`
registers; a **portal** is any published name; an **unlisted portal** is
what was called a door; a **named portal** is a static name; the
**access** of a portal (what was its mode) is `public`, `link`, `key` or
`link+key`. In grants, the registry and control messages the values stay
`open` and `link,key`: only parsing and printing translate. "Account"
alone is always a local Unix account.

**Changed in phase N (2026-11-16), built.** The listings below are the
commands as phase N left them (§6, "One way to open a portal, and no
accounts"): the admin opens every portal by its machine and destination,
given in that order as plain arguments, and makes every key and link;
`requests`, `approve`, `dismiss`, `open --on/--to/--access/--route/
--account`, `machine wildcard --account/--random/--ports` and every
`portal-blue` command but `setup`, `wildcard-issuer` and `run` are gone,
with no aliases. Rules of phase L that no longer hold are marked below;
the rules of phase N follow them.

On the admin host, through `sudo`:

```
portalgun gateway add <gateway> <login> --zone <zone> [--push-host <host>] [--binary <path>] [--ssh-config <file>] [--wait <duration>] [--show]
                                                     prepare or rebuild a public host; prints the zone's two DNS records
portalgun gateway add <gateway> <ssh-destination> --zone <zone> --by-hand | --prepared <tunnel key>
portalgun gateway upgrade <gateway> <login> (--binary <path> | --show) [--ssh-config <file>]
                                                     install a newer portal-red
portalgun gateway show <gateway>                     print its invite
portalgun gateway list | gateway rm <gateway>
portalgun machine add <machine> --gateway <gateway> --pair <string>
portalgun machine list | machine rm <machine>
portalgun machine issuer-account <machine> <line>    record the second account for a wildcard certificate
portalgun machine wildcard <machine> --label <label>
                                                     a wildcard: prints its three DNS records; pending
portalgun upgrade-registry [--socket <old socket name>=<path>]... [--yes]
                                                     once, at the cut of phase N: the registry to schema 12
portalgun open <machine> <socket path | port> (--key <METHODS>:<path> | --link | --public | --key <METHODS>:<path> --link)
        [--name <label>[.<wildcard label>]] [--max-body <bytes>] [--key-max-ttl <duration>|<days>d]
                                                     publish a portal; a named portal prints its two DNS records and is pending
portalgun verify <portal>                            look up a pending portal's records; activate it if they are right
portalgun close <portal>                             remove it with its keys and links
portalgun list
portalgun key new <portal> [--ttl <duration>|<days>d] [--payload <text>]
                                                     make a key, push, and print its address once
portalgun key list <portal>
portalgun key revoke <portal> <id> | key revoke <portal> --all
portalgun link new <portal> [--ttl <duration>] [--uses <n>] [--session <duration>] [--idle <duration>] [--payload <text>]
                                                     make a link, push, and print it once
portalgun link list <portal>
portalgun link revoke <portal> <id> | link revoke <portal> --all
portalgun revoke <portal> --keys | --links | --all   end every key, every link and session, or both
portalgun push [<gateway>]                           sign and send grants and tunnel statements
portalgun push --reset-clock                         after the clock ran ahead: confirm, then reset the signing time and serial number
portalgun push --take-over [<gateway>]
portalgun check [--notify <program>]                 fail loudly if anything needs attention
portalgun status [<gateway>]                         what each machine last reported, and when the gateway last saw it
portalgun help [<command>]
```

Still a sketch, not built: `portalgun events [<gateway>]` (pull and show the
gateway's account), `portalgun certs [<gateway>]` (compare issued
certificates with the registry) and `portalgun reconcile <gateway>` (after a
restore, read back what the gateway holds).

`gateway add` prints the zone's two records (the tunnel's address and the CAA
record that forbids all issuance), checks that the zone is signed, and
waits until the records answer. A static name or a wildcard is recorded as
pending when it is added, and is in no grant until `verify` has found
its records right. (Random names, and `--random` to add more, are gone
since phase N.)

Commands that change the registry sign and push before they return. A push
waits for red's verdict on the file and reports it. If the public host
cannot be reached or refuses the file, the change is kept, the command says
it is pending, and `portalgun push` sends it later. With several reds, a push reports each one's result separately.

Two timers. A daily one (weekly before phase N, whose keys and links are
good for seven days after a grant's signing) runs `portalgun push`, which
re-signs everything.
An hourly one runs `portalgun check` and `portalgun certs`. `check` exits with
an error, and runs a command the operator has configured for the purpose,
when: a push is pending or was refused; a blue holds a grant past half its
life, or refused one; a blue's newest signed report is more than a day
old; a blue has been disconnected for more than three
days, keeps being displaced by a second copy of itself, has lost its state,
or has a clock that is off; a certificate has less than two days left or
keeps failing to renew; the published CAA records, name servers or DNSSEC
key record differ from the registry; or `certs` finds a certificate it cannot account for or cannot
get an answer. The notification is whatever that configured command does.
`check` reads the signed reports that red relays for each blue, not the
event log.

On a private machine:

```
portal-blue setup <invite> --agree-tos [--state <dir>] [--authority <url> | --staging] [--authority-roots <file>] [--caa-identity <name>]
                                                     make the keys and a certificate account; print the pairing string
portal-blue wildcard-issuer (--production | --authority <url>) --agree-tos [...]
                                                     open the second account for a wildcard certificate
portal-blue run [--state <dir>] [--dial <host:port>] [--alarm <program>]
                                                     the service: dial the gateway and serve
portal-blue help [<command>]
```

`setup`, `wildcard-issuer` and `run` belong to the account the service
runs as. Since phase N there are no others: blue has no control socket,
listens on nothing but the tunnel it dials, and `--control` is an unknown
flag. Its usage has two groups, `set-up, once` (`setup`,
`wildcard-issuer`) and `upkeep` (`run`). What a machine serves is read
with `portalgun status`.

**The rules of phase L (2026-11-15), as built.** Each is proved by a test
that carries its rule as `// Proves SPEC §9 ("Proposed for phase L"): ...`.

- **L-1, usage.** With no command, an unknown command, or `help`, the
  usage shows the commands in three groups headed `set-up, once`, `every
  day` and `upkeep`, one line each, without flags. `help <command>`, and a
  command's own usage error, shows that command's full forms. The man
  page's synopsis lists the full forms, and a test compares the two.
- **L-2, wildcards and the issuer account.** `machine wildcard` builds the
  name `*.<label>.<zone>` from the zone of the machine's gateway and adds
  the wildcard as adding a wildcard always did. (*Changed in phase N:*
  `--random`, `--ports` and the wildcard's account are gone.)
  `machine issuer-account` records the machine's second account, the line
  being a plain argument.
- **L-3, naming a portal.** `open` without `--name` makes an unlisted
  portal. `--name <label>` makes `<label>.<zone>`; `--name <label>.<wildcard
  label>` makes `<label>.<wildcard label>.<zone>` under the machine's
  wildcard. The zone is the zone of the machine's gateway. A name with more
  than two labels, or one that holds the zone, is refused in fixed words.
  A wildcard label that is not the machine's wildcard gets the refusal for
  a name under no wildcard. (*Changed in phase N:* `--account` is gone.)
- **L-4, the machine.** *Changed in phase N:* the machine is `open`'s
  first argument (N-33). For a name under a wildcard it must be the
  wildcard's machine, else a fixed refusal.
- **L-5, the destination.** *Replaced in phase N by N-33:* `--to` is
  gone.
- **L-6, the route.** *Replaced in phase N by N-33:* `--route` is gone;
  `--key <METHODS>:<path>` carries the route.
- **L-7, the access words.** *Changed in phase N:* `--access` is gone;
  the access is chosen by `--key`, `--link` and `--public` (N-33). Every
  listing prints `public`, `link`, `key` and `link+key`.
- **L-8, naming a portal afterwards.** *Replaced in phase N by N-34.*
- **L-9, ending credentials.** `revoke <portal> --keys` ends every key,
  `--links` every link and session, `--all` both, in that order. Exactly one
  of the three flags is given.
- **L-10, the requests list.** *Removed in phase N (2026-11-16): there are
  no requests.*
- **L-11, naming a request.** *Removed in phase N (2026-11-16).*
- **L-12, approving.** *Removed in phase N (2026-11-16).*
- **L-13, next steps.** After a command that leaves something to do, the
  last lines of standard output say what, as a command that can be pasted
  (`Next: ...`): after `machine issuer-account`, `machine wildcard`; after
  `machine wildcard`, `verify '*.<label>.<zone>'`; after `open --name` of a
  portal that needs DNS, the records and `verify <name>`; after `open` of
  a portal with key or link access, `portalgun key new <name>` or
  `portalgun link new <name>`; after `gateway add`, three lines (the invite
  is shown by `gateway show`; `portal-blue setup <invite> --agree-tos` on
  the private machine prints a pairing string; then `machine add`); after
  `open` of a portal under a wildcard that is not yet active, `verify` of
  the wildcard. (*Changed in phase N:* nothing is to be done on the
  private machine, so no line names it or an account.)
- **L-14, the one new refusal.** An unlisted portal with public access is
  refused in fixed words: an unlisted name is not a credential. (Since
  phase N: `--public` without `--name`, "--public needs --name: an
  unlisted name is not a credential".)
- **L-15, nothing else changes.** What each command does, checks, refuses
  and records is as before; `--max-body` keeps its default.
- **L-16, listing and help.** `list` prints the word `unlisted` where it
  printed `door`. `help` and `help <command>` print to standard output and
  exit 0; a usage error prints to standard error and exits 2.
- **L-20, the control socket.** *Removed in phase N (2026-11-16): blue has
  no control socket.*
- **L-21, asking.** *Removed in phase N (2026-11-16): there is no `ask`.*
- **L-22, naming a portal on the machine.** *Removed in phase N
  (2026-11-16): keys and links are made by `portalgun`, which names
  portals by N-34.*
- **L-23, `portals`.** *Removed in phase N (2026-11-16): there is no
  `portal-blue portals`; `portalgun status` shows what a machine serves.*
- **L-24, the caller's requests.** *Removed in phase N (2026-11-16).*
- **L-25, the key's address.** *Changed in phase N:* `portalgun key new`
  prints, alone on standard output, the whole address
  `https://<name>/<key><route path>`, and only once the gateway has
  accepted the grant that lists the key; standard error has the
  identifier and expiry line and the warning that the address is the
  credential. `portalgun link new` prints the whole link the same way.
- **L-26, nothing else changes** in blue. *Removed in phase N
  (2026-11-16): blue lost every command but `setup`, `wildcard-issuer` and
  `run`.*
- **L-27, the zone and unlisted marks.** *Removed in phase N (2026-11-16),
  with `portals`.*

**The rules of phase N (2026-11-16), as built.** Numbered as in
`spike/phase-n-digest.md`; each is proved by a test that carries
`// Proves SPEC §6 ("Proposed for phase N"): ...`.

- **N-33, opening.** `open <machine> <destination>` and exactly one way
  in: `--key <METHODS>:<path>`, `--link`, `--public`, or `--key` with
  `--link`. Flags may stand anywhere. A destination that begins with `/`
  is a socket's plain absolute path ("a socket is named by its plain
  absolute path, at most 256 bytes"); one of digits is a port from 1 to
  65535 with no sign or leading zero ("a port is a number from 1 to
  65535"); anything else, "the destination is a socket's absolute path or
  a port number". Usage errors, exit 2: "one of --key, --link and
  --public is required", "--public goes alone", "--key is given once",
  "--key is <METHOD>[,<METHOD>...]:<path>, with both the methods and the
  path", "--max-body and --key-max-ttl go with --key", "--public needs
  --name: an unlisted name is not a credential". After the portal is
  opened, `open` says how its keys and links are made, and for a socket
  that `portal-blue` must be given that socket and nothing else, or for a
  port that is not public that any local account can reach it directly
  and take it while the service is down (deploy/README.md shows how to
  give a TCP-only service a socket).
- **N-34, naming a portal.** `<portal>` in `verify`, `revoke`, `key …`,
  `link …` and `close` is resolved over every registered portal, in this
  order: (1) a name that is exactly the argument; (2) an argument of
  digits: the portal that leads to that port; (3) the portal whose socket
  path is the argument or ends in `/` and the argument; (4) except for
  `close`, the portal whose name begins with the argument. The first step
  that matches exactly one portal wins; a step that matches more than one
  refuses, "refused: more than one portal matches; give more of the
  name"; none at all, "refused: no portal matches". Neither repeats the
  input. When a short form was used, the full name is printed on standard
  error before the command acts.
- **N-39, `list`.** One line for each portal, by name, of fixed fields
  separated by one space, `-` for an empty one: the name; its machine;
  the destination as one token (`port:8080` or the socket's whole path);
  the access; the route as `<METHODS>:<path>`; its largest body in bytes;
  the state (`active` or `pending`); `unlisted`; then `keys <k> links
  <l>`, the registry's counts. A wildcard shows `*.<label>.<zone>`, its
  machine, `wildcard`, `-` for access, route and body, its state, and
  counts of 0. Names and paths are printed whole.
- **N-40, `status`'s served lines.** For each name a machine's newest
  report says it serves, one line: `machine <m>: serves <name>: socket
  <path>, path <word>[, last connection <word>]`, or `machine <m>: serves
  <name>: port <n>, reachable by any local account[, last connection
  <word>]`, the words from the fixed list of §6, name and path whole,
  everything from the report cleaned. When a served port portal is not
  public, one more line for the machine says what any local account can
  do with it. For each portal with keys or links: `machine <m>: <name>:
  keys <k>, links <l>, sessions <s>` (`?` with no report). While a link
  the registry holds was first listed before the report's `links_from`:
  `machine <m>: links first listed before grant serial <n> are refused:
  its record of links was lost`.

Left out of phase N: a command that shows one portal (`show <portal>`),
changing a portal in place (to change one, close it and open it again,
which ends its keys and links), and the wildcard portal (§6).

On a public host, `portal-red` runs as a service and has no commands an
operator needs: everything it knows arrives by push.

**What the first commands had to settle (2026-11-12).** Found while the
registry and the first commands were designed (plan step 5); each fills a
place where the text above is silent. **Decided:** the owner confirmed
five of them on 2026-11-12, marked below, and the rest the same day once
the programs built on them had been shown working.

- **The invite and the pairing string** are each one line of text: a
  fixed word, a full stop, and the base64url of a JSON object in its one
  accepted spelling (§10). The invite is `portalgun-invite.` and then the
  format, the tunnel address and the admin's public key. The pairing
  string is `portalgun-pair.` and then the format, the blue's public
  key, the certificate key's fingerprint, the certificate authority's own
  name for itself in CAA records, the account's address, and the formats
  the blue supports. Each is at most 2 kB, and a program that reads one
  refuses any other spelling. Blue takes the authority's name from the
  authority's directory, or from `--caa-identity` where the directory
  gives none.
- **Decided: a static name's two records.** Its address records are those of
  `tunnel.<zone>`. Its CAA record is `0 issue "<authority>;
  accounturi=<account>; validationmethods=tls-alpn-01"`. `verify`
  asks the resolver for the address records of the name and of
  `tunnel.<zone>`, and for the name's CAA records. The name is activated
  only if it has at least one address record, has exactly the tunnel's,
  and has exactly one CAA record, which is that one.
- **Decided: the resolver** is a public one asked over HTTPS, as for a wildcard.
  Which one is a setting, `--resolver <address>`, with Quad9's as the
  default.
- **`portal-blue setup`** takes the authority's directory address
  (`--authority`, production by default, `--staging` for the staging
  service) and keeps it, with the invite, in its state, written once.
  Run again on a directory that already has keys, it prints the same
  pairing string and changes nothing; given a different invite it
  refuses.
- **`portal-red` has three commands of its own**, none of them for daily
  use: `init`, which makes the tunnel key, records the zone and the
  admin's public key, and prints the tunnel key's public half; `run`, the
  service; and `receive`, the one command the locked account is locked
  to.
- **Decided: until `gateway add` prepares a host itself (plan step 9)**,
  the host is prepared by hand. `portalgun gateway add <gateway>
  <ssh-destination> --zone <zone>` records nothing and prints the
  `portal-red init` command to run on the host, with the admin's public
  key in it; the same command again with `--prepared <tunnel key>`, the
  key that `portal-red init` printed, records the host and pushes.
- **The locked account's command.** `portal-red receive` reads the
  command the admin asked for, as SSH records it, and accepts exactly one
  word: `push`. More words come with the commands that read back.
  Anything else is refused with one fixed line, and nothing is run. For
  `push` it reads the file from standard input, at most 16 MB, puts it in
  the spool directory, waits up to 30 seconds for the service's answer,
  and writes that answer to standard output. (Since 2026-11-12 the word
  `status` reads back, and `push` is followed by what it replaces: the
  hash of a statement, `none` or `any`; §10, "A push says what it
  replaces". The bare word is refused.)
- **The spool.** The service looks in the spool directory several times a
  second. A file it accepts is written to its own state before it takes
  effect, with the one before it kept, and is loaded again when the
  service starts.
- **Red's answer to a push** is one JSON object in its one accepted
  spelling, at most 64 kB: the format; the formats red supports; the
  SHA-256 of the file it is about; `accepted` or `refused`; for a refused
  file, a reason from a fixed list; for an accepted one, each grant left
  out, by its place in the file, with a reason from a fixed list; and
  the hash of the statement red holds once it has dealt with the push.
  No answer in time counts as no answer, and the change stays pending. The
  admin believes the answer only as far as it believes red: what a blue
  really holds is known from its signed reports (§4).
- **Decided: confirming `push --reset-clock`.** It shows the newest signing time on
  record and the clock's time, and goes on only when the word `reset` is
  typed on standard input.
- **Decided: `portal-blue portals` before phase B.** The control socket
  carries this one request, and is open to blue's own account only until
  phase B decides who else may call. An answer on the control socket may
  be up to 256 kB; a request stays at 4 KiB (§10).
- **Places.** The admin's directory is `/var/lib/portalgun`, red's state
  `/var/lib/portal-red` with its spool at `/var/spool/portal-red`, blue's
  state `/var/lib/portal-blue` and its socket
  `/run/portal-blue/control.sock`. Each can be given on the command line.
  `portalgun` runs the system's `ssh` with the options fixed; another
  program can be named in its place (`--ssh`), which is how the tests and
  the loopback smoke script reach the receiver without SSH.

**Decided (2026-11-12): what reports and `check` had to settle.** Found
while plan step 6 was designed; each fills a place where §4 and the list
above are silent. Proposed, built and tested, then confirmed by the
owner.

- **Reading back.** The locked account's second word is `status`. It
  returns one JSON object in its one accepted spelling, at most 16 MB:
  red's clock, and for each blue in red's file its key, whether it is
  connected, when it was last connected, how many times a second tunnel
  has displaced it since red started, and its newest report as blue
  signed it.
- **Red's status record** is written when a blue's tunnel comes up,
  when it ends, and when a report arrives, but for reports at most once a
  minute for each blue. The record of a machine no longer in red's file
  is removed.
- **When blue reports.** Every five minutes, and within ten seconds of a
  change in what a report holds, never more often than once in ten
  seconds.
- **What the admin believes.** A report counts only if it carries the
  signature of the key the registry holds for that blue and names that
  key. The admin keeps the newest report it has seen for each blue, by
  the report's own time. Red's own words (connected, last connected,
  displaced) can raise an alarm and can never quiet one.
- **What `check` fails on**, beyond a push that is pending or was
  refused. For each blue:
  - red relayed something as its report that is not its report, or a
    report older than one the admin has already seen;
  - it has no report and was paired more than a day ago, or its newest
    report is more than a day old, or is dated more than two minutes
    ahead of the admin's clock;
  - the grant or the statement it holds is not one the registry issued
    for it; or it is one the registry issued but not the newest, and the
    report was made more than ten minutes after the newest was signed
    (a report made sooner is not held against it, since a blue needs a
    moment to take a new grant);
  - the grant it holds is past half its life;
  - its counts of refusals, displacements or alarms, or red's count of
    its displacements, have risen since `check` last looked;
  - its state's creation time is not the one the admin saw before;
  - red says it has been disconnected for more than three days;
  - a certificate has less than two days left, or three attempts in a
    row have failed.

  And from DNS, through the resolver: an active name's address or CAA
  records are not the ones `open` printed; a zone's CAA records are
  not the single record that forbids all issuance; a zone's name servers
  or DS records are not the ones recorded; or any of these could not be
  looked up. `check` prints one line for each finding, gives them to the
  notify command on standard input, and exits with status 1; with
  nothing to say it exits with 0.
- **What is recorded for DNS.** A zone's name servers and DS records are
  recorded when its public host is recorded (`gateway add … --prepared`),
  and a host is not recorded while its zone has no DS record: a zone that
  is not signed is refused. (This moves the check that the zone is signed
  from plan step 9 to here.)
- **The registry remembers every grant and statement it signed** until
  it has expired, recorded before the push is sent, so that a grant red
  took but did not acknowledge is still known as issued.
- **The notify command and blue's alarm command** are named on the
  command line: `portalgun check --notify <program>` and `portal-blue run
  --alarm <program>`, which on a real machine is the command line in a
  timer's or a service's unit, which only root can write. The program
  must be a file owned by root or by the account that runs it, writable
  by nobody else. It is run with no arguments and an empty environment,
  gets its lines on standard input, and is stopped after 30 seconds.
- **Blue's alarm, exactly.** Raised when: the grant in force was signed
  more than eight days ago (or, with no grant, the state is that old); a
  grant or statement is refused; the clock is behind the time floor; a
  served name's certificate has less than two days left or three
  attempts in a row have failed. (Displacement joins these in plan step
  8.) Each kind of alarm is raised when its cause appears and again each
  day it lasts, and no kind more than once an hour, so that a red that
  sends bad grants in a stream cannot make a stream of alarms. Each
  raising is a log entry, one line to the alarm command, and one more on
  the count in the report.
- **Text from outside** (a report's error text or refusal reason, a
  reason from red) is shown cut to 200 characters, with everything but
  printable ASCII removed, inside square brackets after the word
  `reported`.

**Decided: accounts and confinement.**

- **Decided (2026-11-12):** `portal-blue` listens on no network port at
  any time. Browsers and the certificate authority reach it only through
  the tunnel it dials. So that the certificate library opens no listener
  either, blue keeps one loopback port taken while it runs, with a socket
  that is bound and never listens: nothing can connect to it and nothing
  else can bind it (§4, "The first end-to-end run"). If blue cannot take
  such a port it asks for no certificates.
- **Decided (2026-11-12):** `portal-blue`'s service runs under a memory
  limit set by the service manager, 1 GB to start with. A hostile red can
  make blue hold far more memory than the data it sends (§4, "The tunnel
  in real code"); the limit keeps that from reaching anything else on the
  private machine.
- `portal-red` runs as an account of its own, never as root. The service
  manager gives it the right to bind ports 53, 80 and 443, a private state
  directory and a read-only view of the rest of the system.
- The locked SSH account that receives pushes is a different account. It
  hands the pushed file to `portal-red` through a spool directory and
  cannot read red's tunnel key.
- `portal-blue` runs as an account of its own, with the same confinement.
- `portalgun` runs as root through `sudo`, which it needs for its directory
  and for the TPM.

**Decided: building and installing.**

- One static binary for each role, built without cgo from a tagged commit,
  with pinned and checksummed dependencies.
- The binaries are built on the admin host, by an account and in a
  directory that no agent can write to, and `portalgun` is installed at a
  root-owned path that the `sudo` rule names. A `portalgun` that an agent
  could alter would run as root with the TPM's keys.
- The binaries are copied from there. `portalgun gateway add`, and later
  `gateway upgrade`, copies `portal-red` over the operator's own login. The
  operator carries `portal-blue` to a private machine together with the
  invite. `portalgun` prints each binary's hash and each program prints its
  own, so the two can be compared.
- No program updates itself, and nothing is ever downloaded from red.
- On each machine the binary belongs to root, and the service account
  cannot write it.
- Upgrades go one program at a time, which the format rule of §10 allows.

## 10. Formats and protocol

**Decided.**

- Everything is JSON. A signed object travels as an envelope holding the
  exact payload bytes and a signature over a fixed prefix followed by
  those bytes. What the admin signs is signed with ECDSA on the P-256 curve
  with SHA-256, the algorithm a TPM offers (§12); a blue signs its
  reports with Ed25519. The prefix differs for a grant, a tunnel statement
  and a blue's report, so one can never be accepted as another.
- **Format versions.** Every payload carries a format version, and the
  tunnel carries its own in the protocol name. ("Version" in this document
  means a format; the number that orders grants is the serial number.) Each
  program accepts the current format and the one before it. A blue
  states the formats it supports in its pairing string and again whenever
  it connects; red states its own when it answers a push. `portalgun` signs
  each grant in a format that both red and that blue accept. The three
  programs can therefore be upgraded one at a time, in any order, one step
  at a time. Each grant also names the oldest format its blue may accept,
  so red cannot push a blue back to a format the admin has retired.
- **Grant:** format version; the blue's name and public key; red's
  tunnel address; serial number; times of signing and expiry; entries
  (a static name, a fixed name under the wildcard, or the list of random
  names with their port block; each with its access mode and port, the name and number of the account
  that owns it if it has one, and for a `link` entry its generation
  number); the oldest format the
  blue may accept. A grant has a maximum size (§11).
- **Tunnel statement:** format version; tunnel address; red's tunnel public
  key; serial number; times of signing and expiry.
- **Link:** not a format. A link's token is 32 random bytes in base64url;
  everything about the link is in blue's state (§6).
- **Strictness.** A signature has more than one valid spelling unless that
  is forbidden, and so does base64url. Verifiers accept only the canonical
  form of each, and take the signature algorithm from the kind of object,
  never from a field inside it.
- **Decided (2026-11-12), where the lists above were silent.** Settled
  when the formats were first written as code:
  - A grant also carries its blue's wildcard label, if it has one. The
    zone is not a field: the tunnel address is `tunnel.<zone>`, and every
    name in a grant must lie under that zone in the way its kind requires.
    A list of random names carries a port block and no port for each name;
    they are always `open`.
  - Red's tunnel key and a blue's key are Ed25519. Public keys are
    written in one form only: for the admin's key the uncompressed point.
  - An ECDSA signature is written as its two numbers at fixed length, with
    the second in the lower half of its range, which is its one canonical
    spelling. The prefixes are `portalgun grant`, `portalgun statement` and
    `portalgun report`, each followed by a line feed.
  - A payload, and the envelope around it, is accepted only if it is byte
    for byte what the program itself would write for the same content. So
    there is no unknown field, no repeated field, no second spelling of a
    number or a string, and no spare space; and a format a program does
    not support is refused.
  - Times are whole seconds since 1970. The hash of a grant or a statement
    is the SHA-256 of its payload.
  - A certificate's state in a report is its name, when it expires, when it
    was last attempted, how many attempts in a row have failed, and the
    last error as a short text.
  - A report that is not valid in any part is refused whole.
  - Red's check of each grant in a pushed file is the admin's signature
    and the grant's form, and that it holds no name or wildcard that an
    earlier grant in the file holds.
  - Sizes: a tunnel statement at most 4 kB, a report 256 kB, a pushed file
    16 MB.
- **Decided (2026-11-12): what red accepts.** Red at first checked a
  pushed file's signatures and form and nothing about time or order, so
  inside a grant's thirty days someone holding the SSH key, without the
  signing key, could put back an earlier file, and with it a blue the
  admin had removed, which still held its last grant (§4, "The first
  commands"). The owner chose that red apply to a file what blue applies
  to a grant:
  - a file whose statement has expired by red's clock is refused;
  - so is one whose statement was signed more than two minutes ahead of
    red's clock, which also stops an admin clock that has run ahead at
    its first push;
  - so is one whose statement has a lower serial number than the one red
    holds; the same number is accepted only for the same statement;
  - and because the file itself is not signed, only the statement and
    each grant in it, a grant whose signing time is not the statement's
    is left out: the admin signs everything in one push at one time, so
    nobody can put an old grant beside a new statement.

  What remains: a red that has been rebuilt holds nothing to compare
  with, and accepts any file still within its thirty days. A grant can
  still be dropped from a file, which cuts that blue off and which
  `check` reports; closing that needs the statement to list its grants,
  a change of format left for the review of phase E. After `push
  --reset-clock` the admin may wait up to two minutes before red accepts
  a file again, as with blue. These rules are applied to what arrives
  through the locked account; red's clock now has to be right, as §11
  already says of all three.
  **Tested (2026-11-12):** a first push held machines A and B and a second
  removed B; the second push's statement beside the first push's grants
  was accepted with B's grant left out, and B's tunnel was refused; the
  first push sent again whole was refused as older, and still was after
  red had been stopped and started. An expired file, and one signed three
  minutes ahead, were refused; the second was accepted once red's clock
  had passed its signing time. After `push --reset-clock` with the
  admin's clock ninety seconds back, red refused the file as older and
  accepted the next one two minutes later.
- **Decided (2026-11-12): a push says what it replaces.** Until
  `reconcile` exists (§4, "after a restore"), nothing kept a registry
  restored from a backup, or a new one pointed at a red already in use,
  from pushing: the serial numbers still rise, so red and every blue
  would take it, and what had been removed since the backup would come
  back. The owner chose this guard:
  - With each push the admin names the statement it believes red holds:
    the one red last accepted from it, or none.
  - Red refuses a push that names another statement than the one it
    holds, and its answer says which it holds. Its other rules stand.
  - If the one red holds is a statement this registry signed (a push
    whose answer was lost on the way back), the admin sends the push
    again naming that one. If it is not, the admin stops and says that
    the registry and the public host disagree, as after a restore.
  - `portalgun push --take-over [<gateway>]` pushes without naming anything,
    after showing what it means and being answered with the words `take
    over` typed in. It is for the operator who has settled by hand what
    `reconcile` will later settle with them.
  - A red that was set up again holds nothing, and the admin, which
    recorded the new host, names nothing: no confirmation is needed
    there.

  A hostile red can lie about what it holds, and gains nothing by it but
  a refused push, which it could always cause.
- **Decided (2026-11-12), from the reviews.** The owner confirmed blue's
  new limits (below); that IPv6 sources stay as they are until the load
  spike of phase E decides whether a wider prefix needs limits of its
  own; that a command to replace the admin's signing key, and the other
  controls for rotating keys, are built with `reconcile` in phase D; and
  that whether the TPM key gets a password is decided when the admin is
  installed for real.
- **Decided (2026-11-12): what the reviews changed.** Each is how the
  programs now work; each replaces or sharpens the text named. Proposed,
  built and tested, then confirmed by the owner.
  - *Blue's time floor* (§4) is written to disk with every change to
    blue's memory and once a minute besides, so a restart loses at most
    the time blue was down. It is raised to an accepted signing time only
    as far as blue's own time: a signature dated ahead, within the two
    minutes allowed, is accepted and does not move the floor.
  - *Blue keeps the grant and the statement it accepted* (§7 said so; now
    it is so): each is written before it takes effect, checked again when
    blue starts, and served from at once. A report's grant is the one in
    force, and none when none is.
  - *Overdue* (§9, "Blue's alarm, exactly") is judged from the signing
    time of the last grant blue accepted, or from the state's creation if
    it has accepted none; no longer from whether a grant is in force at
    the moment blue starts. The same grant sent again changes nothing and
    writes nothing; refusals reach disk and the log at most once in five
    seconds, with their count exact. Alarms of each kind have room of
    their own, and a certificate alarm that had to wait says how many
    names are in trouble.
  - *One push, one signing time, one serial number* (§4). The admin signs
    a push only at a time later than the last, waiting a second if it
    must, and gives the statement and every grant of the push the same
    serial number. No two pushes share a signing time, which red's rule
    for grants signed with the statement relies on.
  - *Red's stated formats are advice* (§10): they never stop the admin
    signing. A file red cannot read is a refused push like any other.
  - *`check`* (§9) also fails for an active name whose blue reports no
    certificate for it an hour after it became active; and a report dated
    more than two minutes ahead is reported and not kept.
  - *Two blues may not share a certificate key or an account* (§4,
    "Pairing").
  - *The resolver must vouch for what it answers* (§9): the admin asks it
    to validate and refuses an answer it did not validate, or a truncated
    one.
  - *`gateway add` again makes a new tunnel key* (§12 said so), and red then
    forgets the file it held, which was for the old key.
  - *Red* (§10, §11): an open of a stream to a blue, and a send of a
    grant to it, each have ten seconds; a blue that does not take them
    loses that connection or its tunnel. If red's stored file will not
    load when it starts, red still holds the statement it can read from
    it, or from the one before. The locked account serves one request at
    a time; at most eight wait in the spool, and red reads at most 64
    entries of it at a look. One source may hold three of a name's eight
    challenge places, and when either is full the oldest is closed for
    the new one. (Three, not two: the test authority validates from three
    places at one address.) Red's status record is written under one
    budget of once a minute for each blue, whatever the reason: a
    blue that comes and goes cannot make red write faster.
  - *Blue's limits* (§11), new: 100 streams on one HTTP/2 connection; an
    answer that cannot move 4 kB toward the visitor in 30 seconds is
    ended, which is not a limit on how long an answer may take; a silent
    HTTP/2 connection is asked for a sign of life after the idle limit
    and closed if none comes in 15 seconds; 1000 requests in flight in
    one blue, and a fixed 503 beyond; a challenge handshake has five
    seconds, not fifteen. With these, the most blue can be made to hold
    is reckoned at 870 MB, under its 1 GB limit.
  - *A name blue does not serve is closed with nothing sent* (§8), as red
    closes it, where before blue's TLS answered with an alert.
  - *The notify and alarm programs* (§9): the path may hold no symbolic
    link, and every directory above the program must be one nobody else
    can write.
- **Report:** format version; the blue's public key; the fields of §4.
  A pending request in it holds an identifier, the name asked for, the
  port, the mode, the account's name and number, and the time it was
  made.
- **Blue's control socket:** a Unix socket. One request and one answer
  for each connection, each a single JSON object: a request of at most
  4 KiB, an answer of at most 256 kB (2026-11-12; one limit of 4 KiB for
  both would not hold the names of a machine with many). A
  caller that has not finished in five seconds is dropped, and at most
  sixteen are served at once. Blue takes the caller's account from the
  kernel and nothing about identity from the message.
- **File pushed to red:** the tunnel statement and the grants of its blues. Red checks the file's form, the statement's signature and that
  the statement names red's own key, and refuses the whole file otherwise,
  carrying on with what it had. It also refuses a file that is expired,
  dated ahead, or older than the one it holds, and leaves out a grant
  that was not signed with the file's statement ("What red accepts",
  below). A single grant that fails its check is left
  out and reported, without affecting the others. An accepted file replaces
  the one in use in one step, and the previous good file is kept. Red's
  answer to the push says which of these happened.
- **Tunnel handshake.** Blue connects on 443 with the tunnel's server name
  and protocol name, which is how red tells a tunnel from a browser. Both
  sides present a self-made certificate whose only purpose is to carry a
  key and prove possession of it in the TLS 1.3 handshake: red's carries its
  tunnel key, blue's carries its blue key. No certificate authority is
  involved and names in these certificates are ignored.
  - Red looks up blue's key in the grants and closes the connection if it
    is not there.
  - The first thing red sends is its tunnel statement. Blue checks the
    admin's signature and the statement's contents (§4), and that the key
    in it is the very key red proved in this handshake. Until that check
    passes, blue accepts nothing else from red.

  Because each key is proved inside the handshake itself, nobody between
  the two can relay one side's proof into a connection of their own.
- **Inside the tunnel,** multiplexed streams. One control stream: red sends
  the grant and statement on connect and whenever they change; blue sends
  the formats it supports and its signed reports (the whole-state
  snapshot of §4), which red relays and cannot alter. A blue holding a
  wildcard grant also sends the current challenge value for its label; red
  confirms when it is being served, and forgets it when told to or after
  ten minutes. Each browser connection is one stream that starts with one
  line giving the browser's address, followed by the untouched bytes.
- **Requirements on the multiplexer:** flow control per stream, so one slow
  browser or one large upload cannot stall other streams; red never stops
  reading the tunnel because a browser is slow to accept data; any frame
  received counts as proof the tunnel is alive; and a missed deadline is
  reported the way the standard library's own connections report one,
  because TLS and HTTP above it depend on that (§4, "Real browsers").
- **A dead tunnel is cleaned up at once:** when red declares a tunnel dead
  it closes every stream on it and every browser connection attached, and
  refuses new connections for those names until the blue is back.
- Blue removes the forwarding headers the browser sent (`Forwarded`,
  `X-Forwarded-*`, `X-Real-IP`) before setting its own, and does its header
  changes in the proxy library's hook that runs after hop-by-hop headers
  are dropped, so a client cannot have one of blue's headers removed by
  naming it in `Connection`.
- Only the stream red opens for a browser connection, and the one control
  stream, exist. Red closes any other stream blue tries to open. A stream
  on which nothing arrives is ended by blue's handshake time limit (§11).
- Blue passes a WebSocket upgrade to the service and refuses every other
  kind. After an upgrade the service talks to the client directly, so an
  upgrade to another protocol would carry requests past everything blue
  does to a request.
- Blue reconnects with a delay growing from 1 s to 60 s, randomised. A
  second tunnel from the same key replaces the first; red records it, and
  the displaced blue waits the longest delay before retrying. A blue
  displaced several times in a row keeps to the longest delay and raises
  its alarm. It never stops for good: only red tells it that it was
  displaced, and a hostile red must not be able to switch a blue off. When a grant removes a name, red
  refuses new connections for it and closes existing ones.

## 11. Limits

**Decided: starting values**, each configurable, to be tuned by the load
spike.

| Limit | Value |
|---|---|
| Red: time to receive the TLS hello | 10 s |
| Red: connections in total / per source | 2000 / 100 |
| Red: open connections per blue / per name / per name from one source | 1000 / 200 / 20 |
| Blue: TLS handshake / request headers | 15 s / 15 s |
| Blue: request header size | 64 kB |
| Blue: idle keep-alive connection | 2 min |
| Blue: wait for the service to start responding | 120 s |
| Blue: body size, response duration | no limit |
| Blue: slowest request body accepted | 1 kB a second, averaged over 30 s |
| Tunnel: keep-alive interval / declared dead after | 30 s / 90 s |
| Grant size | 256 kB |
| Red: DNS answers per source address | 20 a second |
| Red: event log | 50 MB, then rotated |

Handshakes that ask for the certificate-challenge protocol are counted
apart from a name's other connections, a few at a time, so that a crowd
holding a name's connections cannot keep its certificate from renewing.

**Decided (2026-11-12): what the data path's rules had to settle.** Found
while plan step 7 was designed; each fills a place where the table and
§10 give a rule without saying what happens when it is broken, or name a
thing without spelling it. Proposed, built and tested, then confirmed by
the owner.

- **A limit reached at red** closes a connection with nothing sent, as
  every refusal at red does, so that a full house looks like a name that
  does not exist. Which connection is closed, and what counts where, is
  in "A full house" below, which replaced this bullet's first form the
  day it was written.
- **Challenge handshakes** are those whose hello offers the challenge
  protocol alone. Eight at a time are passed for each name, and they do
  not count toward the name's, the name-and-source's or the blue's
  limit; the total and the source's count still hold.
- **Red's connections to browsers** use TCP keep-alive: probes after a
  minute of silence, every fifteen seconds, and the connection is ended
  after four go unanswered. A TLS hello is at most 64 kB.
- **Port 80.** Red answers a request there whose host is a valid name
  under its zone with a permanent redirect (308) to the same host and
  path over HTTPS, whether or not the name is granted, so that port 80
  tells nobody which names exist. Any other request gets a fixed 400.
  Each answer closes its connection. The request's headers must arrive
  within ten seconds and be at most 8 kB; at most 200 connections are
  open there at once, ten from one source.
- **What blue sets on a request.** `X-Forwarded-For` with the visitor's
  address, alone, and `X-Forwarded-Proto: https`. The address is the one
  red gave at the start of the stream: it is red's word. And `Connection:
  close`: blue makes a connection to the service for each request and
  asks the service to close it after the answer, so that no two requests
  ever share one (**Decided 2026-11-12**, after a review showed one
  visitor receiving another's answer: §6, "The reviews of phase B").
  Nothing else is added, and the host is passed as it came.
- **What blue removes from a request**, by the name lower-cased with `_`
  read as `-`: `forwarded`, `x-real-ip`, and every name beginning
  `x-forwarded-` or `x-portalgun-`. The underscore spelling is covered
  for all of them because some servers hand both spellings to a service
  as one.
- **What blue does not add to an answer.** Nothing: no `Via`, no `Server`,
  and no content type guessed for an answer the service sent without one.
- **Blue's own answers**, each a short fixed text with nothing of the
  request in it: 421 when the host is not the handshake's name; 400 for
  an upgrade that is not a WebSocket's; 405 for `CONNECT`; 408, and the
  connection closed, for a request body slower than the limit; 502 when
  the service cannot be reached; 504 when it has not begun to answer in
  time. Each is a log entry naming the name and the rule, and nothing of
  the request.
- **The slowest request body.** Only time blue spends waiting for the
  client counts: a service that reads slowly is not the client's fault.
  When thirty seconds of such waiting have brought fewer than 30 kB, the
  request is ended.
- **A WebSocket upgrade** is a `GET` over HTTP/1.1 whose `Upgrade` header
  is the one word `websocket` and whose `Connection` header names
  `upgrade`. HTTP/2 offers no upgrade and no extended `CONNECT`; a
  browser opens a WebSocket on a connection of its own.
- **TLS toward browsers** is version 1.2 or later.

**Decided (2026-11-12): a full house.** As first built, a blue's
own tunnel counted toward red's total and its source's count until it was
up, so a full house, or a hundred connections from the blue's own
address, kept a blue that had lost its tunnel from coming back (§4,
"The data path's rules"). The owner chose this instead:

- A connection is **waiting** until its hello has been read. It then
  becomes a browser's connection, a challenge handshake, or a blue's
  tunnel in its handshake; a tunnel that is up counts nowhere.
- The **total** (2000) counts waiting connections and browsers'
  connections together. Browsers' connections may fill it only up to a
  reserve of 200 short, so there is always room to wait in. When the
  total is full, red closes the connection that has waited longest for
  its hello and admits the new one. One source may have eight waiting;
  beyond that its own longest-waiting connection is closed for the new
  one.
- A source's hundred counts its browsers' connections, from when the
  hello is read, not its waiting ones. A blue that shares an address
  with a hundred visitors can still be heard.
- **Tunnel handshakes** have a count of their own, outside the total and
  the source's hundred: 64 at once, four from one source. When either is
  full, the one longest in its handshake is closed for the new one: a real
  blue is through in a moment, and one that stalls is the oldest.
- What remains: someone with many addresses who sends tunnel hellos
  fast enough can push a real blue out of the 64 before it finishes;
  the blue keeps trying. And nothing here limits how fast one address
  may open connections, which is left to the public host's firewall
  (`gateway add`, plan step 9).


A source is one IPv4 address or one IPv6 /64. On a `link` name, blue closes
a connection after answering a request that had no session. These limits
make it costlier for a few clients to fill a name's connections; they do
not stop an attacker with many addresses, and nothing in the first version
does.

Red has no idle timeout of its own; blue closing an idle connection ends it
at red too, and red's connections to browsers use TCP keep-alive so that
dead ones are noticed. When a service does not start responding in time,
blue answers with a gateway-timeout error and reports it. All three clocks
must be right, as TLS and certificates already require: blue allows two
minutes of skew on a grant's signing time.

## 12. Keys

| Key | Made by | Kept | Used for |
|---|---|---|---|
| Grant key | `portalgun`, at first use | admin host, usable only through its TPM | Signing grants and tunnel statements. Its public half is in every invite |
| SSH key for red | `gateway add` | admin host | Pushing to and pulling from the locked account |
| Tunnel key | `gateway add` | public host | Proving to blues that this is the red the admin set up. Valid only with an unexpired tunnel statement |
| Blue key | `portal-blue setup` | private machine | Proving to red which blue this is |
| Certificate key | `portal-blue setup` | private machine | Every certificate the blue obtains. Its fingerprint is registered at pairing |
| Certificate account key | `portal-blue setup` | private machine | The blue's account with the certificate authority |

- The admin directory is the unit of backup: archive it and encrypt the
  archive.
- **The SSH key and the tunnel key** are replaced by running `gateway add`
  again.
- **The grant key** has no rollover. Replacing it, after loss or a suspected
  leak, means a new invite and pairing every blue again. (Draft 5
  had a rollover announced through grants. Review showed that it could not
  work as described, and that it would let anyone holding a leaked key
  announce a key of their own and lock the operator out for good.)
- Replacing a blue's keys is pairing again, which also changes its
  certificate account and therefore the CAA record of each name and
  wildcard it holds (§8).
- Where the grant key is in a file, anyone holding a copy of it can sign
  grants until every blue has been paired again, and nothing
  shortens that. The recovery for a suspected leak is exactly that: a new
  key and every blue paired again.

**Decided: the grant key is made by the admin host's TPM** where it has
one, and can be used only through it.

- The key is kept as a file that only this TPM can use, not in the TPM's
  own storage, so nothing in the TPM has to be managed. The file is
  useless anywhere else.
- What it gives: the key cannot be copied. A stolen backup holds nothing
  that signs, and someone who breaks in can sign only while they are on
  the machine.
- What it does not give: protection from root on the admin host while root
  is there. The weekly timer signs unattended, so the TPM signs for
  whoever can ask it. In a few minutes an intruder could have it sign
  grants and statements dated far into the future, to be fed to red one at
  a time later, each outranking the admin's own. The TPM cannot prevent
  that. What it changes is that such grants are found: blue reports the
  hash of what it holds, and `check` fails on any the registry did not
  issue (§4). The recovery is then the one for a leaked key: a new key and
  every blue paired again.
- `portalgun` records in the registry which kind of key it signs with, and
  refuses to sign if that changes. It never makes a new key because the
  old one failed to load.
- It cannot be backed up. A replaced processor or mainboard, or a firmware
  update that resets the TPM, loses it, and the recovery is the one already
  defined for a lost key: a new invite, and every blue paired again.
  A backup of the admin directory then restores the registry but not the
  power to sign.
- TPMs sign with ECDSA on the P-256 curve and generally not with Ed25519.
  Everything the admin signs (grants and tunnel statements) therefore
  uses ECDSA P-256, whether the key is in a TPM or, on a machine
  without one and in the automated tests, in a file. Blues' own
  keys and reports stay Ed25519.
- **Tested** (§4): the admin host's TPM made a P-256 key and signed with it
  in about a tenth of a second, and ordinary software verified the
  signature.

## 13. Testing

**Decided.**

- The certificate authority's address is configurable in `portal-blue`. It
  defaults to the production authority; trials by hand use its staging
  service.
- The automated end-to-end test runs all three programs on one machine's
  loopback against a local test certificate authority (Pebble). Its cases
  are the spikes' checks: header pass-through, POST body, long-poll,
  streamed response, WebSocket, a refused request, an ungranted name, an
  unknown key, a `Host` that differs from the handshake's name, an expired
  grant, a grant with a lower serial number, a grant and a statement dated
  in the future or valid too long, a link's whole life. For wildcards: a
  fixed name, a mapped and an unmapped random name, a name never
  provisioned, a deeper name, and a request for one of them on another's
  connection. And
  the
  security review's cases: a blue clock set back by days; a handshake and a
  request whose names carry control characters, capitals, a port, a
  trailing dot and non-ASCII letters; an upgrade that is not a WebSocket;
  a forged `X-Portalgun-Link` and forwarding headers; a report altered or
  replayed by red; a restore that would bring back a removed machine. And for
  `link` names: each case of the rule on requests that other pages cause,
  with `Origin: null` and an `Origin` carrying a port; every answer blue
  gives by itself, with its header; `X-Portalgun-` headers sent by a
  client, spelled with hyphens and with underscores, and
  `X-Portalgun-Answer` sent by a service; a service trying to set blue's
  cookie; a session presented to another name; two session cookies; a
  query with a second `t`; a grant that changes a name's account, mode or
  generation, or drops and restores the name, while it has links and
  sessions; a caller of the control socket that is not the name's
  account, and one whose number no longer belongs to the name; a request
  for a port the caller is not listening on; a request that is not valid,
  shown and refused on the admin host.
- One command (`make check`) runs the formatter check, `go vet`,
  `staticcheck`, the unit tests with the race detector, which replay every
  saved fuzz input, and the end-to-end test. It needs no network. A slower
  gate runs every fuzz test for longer, and `govulncheck`.
- The multiplexer's hostile-peer tests from the bake-off run in `make
  check`; its long fuzzing runs in the slower gate.
- There is a fuzz test for everything that parses bytes from another
  machine or another account: names; signed envelopes; grants, statements
  and reports, with the requests in them; the messages of blue's control
  socket; a link's token as it arrives in an address; the tunnel's control
  messages; the pushed file; the DNS
  responder; the event log.
- Each deliverable ends with an independent code review and a security
  review before it is called done.
- A smoke script run by hand against the real public host, from a confined
  machine, precedes each release. It drives real browser engines, including
  a WebSocket: a spike showed a fault that command-line clients do not see.
  For `link` names it replays the review's browser attacks: a page on a
  sibling name trying a WebSocket, a GET and a frame.

## 14. Login providers (later)

Candidates for the `login` mode: tinyauth (small forward-auth gate), Pocket
ID (passkey OIDC provider). To be evaluated against: passkeys, no database
server, maintenance status, and how they fit an access gate that now runs
in `portal-blue`.

## 15. Deliverables and order

1. Spikes for the data path, the certificate library, real browsers and
   certificate logs. Done.
2. The thinnest working whole, for one static name on one fixed port:
   - `portalgun`: the registry; a minimal `gateway add` (the locked account,
     the tunnel key, the recorded host key); `gateway show`; `machine add`; `open`
     for a named portal; signing with serial numbers and expiry;
     `push`; `status`; `check`, reading blue's signed reports.
   - `portal-red`: routing by name; the tunnel handshake; pushed grants and
     tunnel statement; the status record.
   - `portal-blue`: `setup`, `run` and `portals`; certificates for static
     names and their renewal; the `open` mode; the rules for names and that
     the handshake's name decides; the time floor, signed reports and its
     own alarm.
   - The formats of §10 with their version rule, and the automated
     end-to-end test of §13.

   This step is also the spike for signed grants and the tunnel statement
   in real code. It ends with an independent code review and security
   review. Acceptance: a test service on the confined machine is reachable
   at a public name, with a certificate from the authority's staging
   service, and meets the `open` bar. No real service is published yet.
3. Magic links (`link` mode): blue's control socket, a name's account,
   requests and their approval, links made by blue, the exchange,
   sessions.
4. Wildcards: the wildcard certificate and red's DNS responder; fixed
   names and random names with their port block; `map` over the control
   socket. The spike on the real domain is done (§4).
5. `gateway add` on a fresh Debian host and rebuild from the registry;
   `certs`; `reconcile`; moving a portal and changing one in place.
6. Tests of a tunnel dropping during a request and of many simultaneous
   connections; the full threat model; then an independent security review
   of the whole. **Decided:** nothing is published on a certificate from
   the production authority before that review is closed. **Decided
   (2026-11-12),** as the one thing real before it: the first consumer (a
   service with its own bearer tokens on a confined machine) goes behind
   a `link` name when magic links are built, on a certificate from the
   authority's staging service, which no browser trusts. It moves to a
   production certificate after the review.
7. `login` mode.

Unix-socket upstreams, for services that must be protected from local
users, were deliberately later than the first version; the owner brought
them forward on 2026-11-13 (§6, "Protected names, keys and sockets").

**Decided.** The zone is a real domain that the owner has provided. The
earlier spikes used shared address-based names, which share certificate
rate limits with every other user of those services.

**Decided: libraries.** Each must be widely used, actively maintained with
recent releases, and able to do what this document asks of it. Versions are
pinned and checksummed.

| Use | Library |
|---|---|
| TLS, HTTP, reverse proxy, signatures | the Go standard library |
| Certificates | certmagic |
| DNS responder | miekg/dns |
| TPM | google/go-tpm |
| Registry | modernc.org/sqlite, which needs no cgo |
| SSH to red | the system's `ssh` program |
| Multiplexer | libp2p/go-yamux |

**Decided: the multiplexer is libp2p/go-yamux**, on the bake-off's result
(§4). It met every requirement of §10 without code of ours between it and
the standard library, and had the soundest limits against a hostile peer
of the three dedicated libraries.

- Its own last release was in July 2025. Its main user, go-libp2p, released
  in October 2026, depends on the version tested here, and faces hostile
  peers with it.
- The fallback is Go's own HTTP/2 library, which the Go team maintains. It
  needs an adapter of about 250 lines that turns a request into a
  connection, with its own buffering and deadlines. That is the kind of
  code this project should not write, and where the earlier WebSocket fault
  came from. The bake-off's adapter is kept in case the choice has to
  change; only the tunnel package would be affected.
- What limits the exposure either way: only a peer that has already proved
  an admin-signed key (red) or a granted key (blue) reaches the
  multiplexer at all, and the programs are memory-safe, so a fault in it
  means disruption by an already compromised peer, not a way in.
- The bake-off's hostile-peer tests of the library run in `make check`,
  and its fuzz test in the slower gate, so an upgrade that weakens it is
  noticed.
