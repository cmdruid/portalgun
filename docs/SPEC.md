# portalgun specification (draft 6)

Status: design draft. **Decided** marks what the owner has settled;
**Proposed** is a recommendation not yet confirmed; **Open** is undecided;
**Spike** rests on something not yet tested; **Tested** records a spike's
result.

Draft 2 (in this repository's history) described the same roles carried by
Caddy and frp, with TLS ending on the public host. This draft replaces that
data path with portalgun's own programs and moves TLS to the private side.

## 1. Goals

1. **Subdomain provisioning.** Give a service inside a private network a
   public HTTPS name of the form `<name>.<zone>`, without new DNS records or
   certificate work per name.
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
  (`*.<zone>` and `tunnel.<zone>`, both to the public host), one when a
  blue portal is paired (§8), and three when a wildcard is granted (§5).
  Nothing at run time needs DNS access.
- Light: each role is one program and one state directory, with no other
  software to install beside it.
- **Critical parts are not written here.** TLS, HTTP, certificate issuance,
  DNS, signatures, stream multiplexing and storage come from the Go standard
  library or from established, actively maintained libraries. portalgun's
  own code is the decisions and the glue between them.

## 3. Non-goals

- A VPN, mesh or overlay network.
- A general-purpose web server or tunnel. The portals do what this document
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
| `portalgun` | admin host | The only place anything is decided: portals, names, access modes, links. Signs its decisions. Source of truth and audit record |
| `portal-red` | public host | Accepts tunnels from blue portals it has been told about. For each incoming TLS connection, reads the requested server name and pipes the untouched bytes to the blue portal granted that name, or drops the connection |
| `portal-blue` | each private machine | Dials its red portal. Ends TLS for its granted names, obtains their certificates, applies each name's access mode, and proxies to a local port |

One Go module, three programs, so that no admin code is installed on a
public host or a private machine. They are built on the Go standard
library's TLS and HTTP implementations and on established libraries for
certificate issuance, DNS, stream multiplexing and storage (§15). Nothing
else is installed beside them.

Connections, and who starts them:

- **Admin → red**, over SSH with a key that exists only on the admin host.
  The key opens a dedicated account on the public host that is locked to one
  command: accept a table, return the event log. It cannot be used for a
  shell. Red holds no credential for the admin host and cannot start a
  conversation with it. (Preparing a public host, `red init`, uses the
  operator's ordinary login to that host, once.) `red init` records the
  host's SSH key; every later push requires that same key, and a rebuild
  replaces it deliberately.
- **Blue → red**, outbound TLS on 443, to red's tunnel name
  (`tunnel.<zone>`). This one connection carries everything for that blue
  portal: many browser connections at once, and messages from red. Red
  proves itself with a key the admin has signed; no certificate authority
  vouches for the tunnel.
- **Admin → blue: no connection.** What the admin decides for a blue portal
  travels as a signed grant (below), pushed to red and handed down the
  tunnel. Blue trusts the signature, not red.
- **Data path:** browser → red → blue → service. Never through the admin
  host.

### Signed grants

**Decided.** For each blue portal the admin produces one **grant**: the blue
portal's name and public key, the names it may serve with the access mode
and port reservation of each, the key that verifies
its links, revoked links, a serial number, and the times of signing and
expiry. The admin signs it with a key that never leaves the admin host.

- Red receives the grants for its own blue portals and uses them for two
  things only: whom to accept a tunnel from, and which names lead to whom.
- Red hands each blue portal its grant when the tunnel comes up and when
  the grant changes. Blue checks the signature against the admin's public
  key, which it was given at pairing. It refuses a grant that does not
  name its own key, has expired, is signed more than two minutes in the
  future, does not have a higher serial number than the one it holds, or
  has one more than a day ahead of blue's own clock.
- So a change made on the admin host (a new name, a different access mode,
  a revoked link) reaches a private machine without anyone touching that
  machine. Red can delay a grant by withholding it. It cannot alter or
  invent one.

**Decided.** A grant is valid for 30 days from signing, and the admin host
re-signs and pushes every grant weekly, from a timer. Both periods are
settings. No request ever waits on the admin host; it only has to run once
within the lifetime, so it can be down for about three weeks before anything
is affected.

- When its grant expires, a blue portal stops serving its names.
- Expiry must not arrive unannounced. After each push the timer runs
  `portalgun check` (§9), which fails loudly when a push did not go
  through or a portal holds a grant past half its life. If the admin host
  itself is off, nothing on it can raise the alarm; the three-week margin is
  the protection.
- **Decided.** `portal-blue` can also be given a command to run when its
  own grant passes half its life or a certificate is in trouble, so a
  private machine can raise the alarm independently.
- A hostile red portal can therefore hold back a name removal or a mode
  change for at most 30 days, and can feed a blue portal that has lost its
  state only a grant that is still within its lifetime. A withheld link
  revocation is bounded sooner: by the link's expiry plus the lifetime of
  the sessions it created (§6).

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
from a backup, `portalgun reconcile <red>` must run before any push. It
reads back the grants red holds, keeps only those that carry the admin's own
valid signature, raises its serial numbers above theirs, and lists what
they contain that the restored registry lacks: portals, names and
revocations made after the backup. The operator re-applies or discards each.
Red cannot forge any of this. It can return only grants the admin once
signed, or fewer of them; nothing unsigned is used, and nothing is changed
in the registry without the operator. `reconcile` also checks that the
tunnel key red holds is the one the registry expects, and replaces the link
key, because links issued after the backup are unknown to the restored
registry and could not otherwise be revoked.

### Red's tunnel key

**Decided.** `red init` makes red's tunnel key on the public host, and the
admin signs a **tunnel statement** for it: the tunnel address, the key, a
serial number, and the times of signing and expiry. The statement has the same
lifetime as a grant and is re-signed in the same weekly push, in the same
file, so the two cannot drift apart.

- Red presents the statement when a blue portal connects, and proves it
  holds the key. Blue checks the admin's signature, that the address is the
  one in its invite, that the statement has not expired, and that its
  serial number is not lower than the highest it has seen.
- A rebuilt red portal gets a new key and a statement with a higher serial
  number.
  Once a blue portal has seen it, the old key is refused; in any case the
  old key dies with its statement, within 30 days. No blue portal has to
  pair again, and red needs no certificate from a certificate authority.
- If the admin host stays off past the lifetime, the statement and the
  grants expire together: the same cliff and the same alarm, not a second
  way to fail.
- Someone impersonating red with a stolen, unexpired key gains only what red
  itself has: the power to delay grants and to see names and addresses.
  Never content, and never a grant of their own making.


### Pairing

**Decided.** A blue portal generates its own key. The private key never
leaves the private machine, and nothing secret is ever carried between
machines.

1. On the admin host, `portalgun red show <red>` prints that red portal's
   **invite**: its tunnel address and the admin's public key. Neither is
   secret, and the invite is the same for every blue portal of that red.
2. On the private machine, `portal-blue init <invite>` generates the
   portal's key and its certificate key, and opens its account with the
   certificate authority, which means accepting that authority's subscriber
   agreement (an explicit flag). It prints one **pairing string**: the
   portal's public key, the certificate key's fingerprint and the account's
   address. None of it is secret.
3. On the admin host, `portalgun blue add <blue> --red <red> --pair
   <string>` records the blue portal, generates its random names, signs
   its grant and pushes to that red portal. It prints the one DNS record
   that restricts certificate issuance for the zone to this portal's
   account (§8), and waits until that record is published unless told not
   to (`--no-caa`).
4. `portal-blue run` dials the tunnel address. It knows it has reached the
   right red portal because red presents a key the admin has signed, which
   blue checks with the admin's public key from the invite. Blue proves
   possession of its own key in the same handshake; red accepts it because
   that key is in a grant. Blue then receives its grant and starts
   serving.

What is carried must arrive intact, not stay secret: a substituted admin key
would let someone else sign grants for that blue portal, and a substituted
pairing string would enrol someone else's portal. The operator carries both
over access they already trust.

A blue portal is paired with exactly one red portal. Replacing its key is
pairing again; the old key stops working at the push. Removing a blue portal
ends its names at the push.

### More than one portal

- **Many blue portals:** the normal case. One per private machine, or one
  per service where services should not share a key. None can serve
  another's names.
- **Many red portals:** each with its own zone. A name lies in exactly one
  zone, so it belongs to exactly one red portal, and each red portal
  receives only its own grants.
- **A private machine reachable through two red portals** runs two blue
  portals.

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
  DNS access and nothing listened on port 80.
- Blue was identified by its public key; an unknown key was refused.
- `Authorization` reached the service unchanged; a 300 kB POST body arrived
  intact; a response taking 55 s to start was delivered; a streamed response
  arrived as it was produced; HTTP/2 was negotiated between browser and
  blue; the service saw the browser's address and `https`.
- The access gate ran inside blue and a refused request did not reach the
  service. A name under a wildcard grant was served. A name with no grant
  had its connection dropped by red.

**Certificate library (2026-11-11).** certmagic 0.25.6 against a local test
certificate authority (Pebble), standing in for a blue portal:

- It answered TLS-ALPN-01 through a listener the spike owned, and bound
  nothing itself, when its solver was pointed at that listener's address.
- It obtained a wildcard certificate by DNS-01 through a solver of ours that
  only hands the value on, with no propagation check of its own. An issuer
  uses either DNS-01 or the other methods, so a portal with a wildcard needs
  two issuers; both used one account.
- Every certificate carried one fixed key, supplied by the spike, and kept
  it across a forced renewal.
- It fetched and stored the authority's renewal information for each
  certificate, and reported each certificate obtained as an event.
- Its foreground calls may prompt on standard input for an e-mail address;
  the background calls do not, and return when the certificate is in hand.
- The DNS answers in the spike came from miekg/dns 1.1.73.

**Real browsers (2026-11-11).** Headless Chromium 151 and Firefox 159 through
the fourth spike's portals: page load, a 200 kB POST and a streamed response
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

**Wildcard path, local run (2026-11-11).** A second rough pair of portals,
against the local test certificate authority, ahead of the run on the real
domain:

- The tunnel used TLS 1.3 with self-made certificates, each side checking
  the other's public key against a fingerprint it had been given. Red held
  no certificate from any authority.
- Blue obtained a wildcard certificate by sending the challenge value up the
  tunnel; red accepted it only for a wildcard that portal held, acknowledged
  it, and answered the authority's DNS queries with it from a responder built
  on miekg/dns. The per-name certificate came by TLS-ALPN-01 through the same
  tunnel. Both certificates carried the portal's one certificate key.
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

**Real domain (2026-11-11).** The same pair of portals on the real zone,
against the certificate authority's staging service, with the six records
of §5 entered at the registrar. The zone is DNSSEC-signed.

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
  the portal's one certificate key. Red held nothing but its tunnel key.
- A second account, using the portal's own key, tunnel and names, was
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
- A portal stopped in the middle of an order left its challenge value being
  served by red. Red must not rely on the portal to withdraw a value.
- The public host limits how often SSH connections may be opened, and a
  burst of separate connections from the test script was refused. The admin
  program must do each push over one connection.

**Earlier spikes** tested the draft 2 design and are recorded there. Two of
their findings carry over: within a minute of a name's first certificate,
unrelated internet clients were requesting it (certificate transparency
logs publish it), so a name is public the moment it has a certificate; and
a portal that connects before the other end is ready must retry, not exit.

**Spike, still to run:** signed grants handed down the tunnel; red proving
itself with an admin-signed key; behaviour when the tunnel drops during a
request; and many simultaneous connections, including one slow or stalled
name beside busy ones.

## 5. Grants, names and access modes

**Decided.** Names are granted by the admin. Nothing on the public host or a
private machine can obtain a name of its choosing.

A blue portal's grant has up to three kinds of entry. Each has a port
reservation, and the admin keeps track of all of them:

| Kind | Given | Lets the blue portal serve | Ports |
|---|---|---|---|
| Random names | at pairing, with a port block (`--random N --ports RANGE`) | Names portalgun generated, in the form `amber-otter-k7m2` | One block shared by the portal's random names, set by the admin |
| Specific name | by a privileged request | Exactly that name | One port, fixed by the admin |
| Wildcard | by a privileged request | Any name under `*.<label>.<zone>` | One port, fixed by the admin. Every name under the wildcard goes to it |

- The admin refuses a reservation that overlaps another on the same portal,
  and a name that overlaps one already granted, such as a specific name
  inside another portal's wildcard.
- A specific name and a wildcard are served as soon as they are granted, on
  their fixed port. Nobody on the private machine can point them elsewhere.
  A platform behind a wildcard does its own routing by `Host`.
- Random names are mapped on the private machine (`portal-blue map`) by
  whoever its control socket admits, and only to a port inside the portal's
  block. A portal paired without a block has no random names. Nobody on the
  private machine can influence what a random name is.
- A name leads only to the private machine's own loopback address, by plain
  HTTP, and the service sees the public `Host`. HTTPS upstreams, Unix
  sockets and path rewriting are not in the first version.
- A chosen name is a deliberate, privileged decision, because a name can
  mislead (`login.<zone>`).
- `tunnel.<zone>` is reserved.
- The names of a removed portal are not granted again for 90 days, because
  its certificates remain valid that long. Moving a name on purpose
  (`portalgun name move`, which changes both portals' grants in one push)
  is the exception.
- **Later:** a wildcard with a block of ports and a mapping per name, for a
  platform that wants a port per endpoint.
- **Residual risk.** A loopback port belongs to whoever binds it first. On a
  machine with untrusted local users, one of them could bind a reserved
  port while its service is down and receive that name's requests. Checking
  which user owns the listening socket would close this; it is left for
  later.

Each name carries an **access mode**, set by the admin in the grant and
applied by blue:

| Access mode | Meaning | For |
|---|---|---|
| `open` | Anyone may reach the service. A service that needs protecting authenticates its own callers | Public sites, and machine clients carrying their own credential. The only mode a random name can have |
| `link` | Only a browser holding a session from a magic link | Internal web UIs. Privileged |
| `login` (later) | Only after login through an integrated provider | Internal web UIs for the operator |

`open` sets the bar for the data path in every mode: `Authorization`
passed unchanged; no redirect to a login page; no response buffering; a
single response may take 75 s to start; WebSocket upgrades pass; no client
address allowlist.

**Decided: the handshake's name decides.** Blue takes a connection's access
mode and port from the server name in its TLS handshake alone. A request
whose `Host` does not belong to the same entry of the grant is refused with
the status that tells a browser to retry on a fresh connection (421).
Otherwise a client could connect as an open name and ask for a protected
one; and browsers do reuse one connection for several names under a
wildcard certificate. Red and blue compare names the
same way: lower case, no trailing dot. Red drops a handshake that carries no
server name.

**Decided: what an access mode does and does not protect.** It protects a
service from visitors. It is applied on the private machine, so it does not
bind whoever controls that machine: they can already decide what answers on
their names.

**Decided.** `portal-blue` is a service that owns the keys, the certificates
and the sessions, and a control command that talks to it over a local
socket. Where a private machine has untrusted users, the service runs under
an account of its own, so those users cannot alter it or read its keys; the
socket's permissions decide who may map names. What they can map, and to
which ports, is bounded by the grant.

### Certificates

**Decided.**

- A blue portal has one long-lived certificate key, made at `init`, used for
  every certificate it obtains. Its fingerprint is registered at pairing, so
  the admin knows which public key a genuine certificate for that portal's
  names must carry (§8).
- A certificate is requested when a specific name is granted or another name
  is mapped, never because a visitor arrived. No outsider can cause a
  request: blue refuses any name that is not granted and, where mapping
  applies, mapped. `map` returns when the certificate is in hand, or says
  why it is not.
- Renewal: when the certificate authority's renewal information says so, and
  otherwise when a third of the certificate's lifetime remains. Blue checks
  daily and spreads renewals out at random.
- Failure: blue retries with a delay growing from one minute to six hours,
  waits as long as the authority asks when it says to, and never makes more
  than a few attempts per name per hour. The delay starts again from the
  beginning when the tunnel reconnects or a new grant arrives.
- After losing its state, blue obtains its certificates again a few at a
  time, not all at once.
- A name whose certificate has expired is not served. There is no fallback
  certificate.
- Each name's certificate state (valid until, last attempt, last error) is
  shown by `portal-blue names`, reported up the tunnel, shown by `portalgun
  status` and covered by `portalgun check`.

### Wildcard grants and certificates

The certificate authority allows about 50 new certificates a week for a
whole registered domain, counting every name under it. Renewals do not
count. That is ample for random and specific names, which are few, and far
too little for a platform that makes a name per endpoint.

**Decided.** A wildcard grant is served with one **wildcard certificate**
(`*.<label>.<zone>`), which covers every name under the label. A new name
under the wildcard then needs nothing from portalgun at all: no mapping and
no certificate request. It uses none of the weekly allowance, and the
individual names never appear in transparency logs.

A certificate authority issues a wildcard certificate only to someone who
can answer a DNS query for `_acme-challenge.<label>.<zone>`, with a value
that is different for every certificate. **Decided:** red answers it.

- When the grant is made, the operator adds three records at the registrar,
  once:
  - `*.<label>.<zone>` to the public host. The zone's own wildcard stops
    covering names under a label as soon as that label has records of its
    own, which the next two give it;
  - a delegation that sends queries for the one challenge name,
    `_acme-challenge.<label>.<zone>`, to the public host;
  - a CAA record on `<label>.<zone>` that allows only the blue portal's own
    certificate-authority account to issue there.

  `portalgun name add` prints all three, looks them up, asks a public
  resolver over HTTPS for the challenge name, and does not activate the
  grant until everything answers. That last question reaches red's
  responder only by following the delegation, so it tests the delegation,
  the firewall and the responder together, and it works from an admin host
  whose network does not let DNS queries out directly. It looks nothing up
  until the operator says the records are in: a resolver asked too early
  may keep answering "no such name" for as long as the zone allows, which
  can be an hour. If a lookup fails it says so, says how long that can
  last, and can be run again.
- At each issuance and renewal, blue receives the challenge value from the
  certificate authority and sends it up the tunnel. Red accepts it only
  from the blue portal that holds that wildcard, confirms it is being
  served, and answers the authority's query with it. Blue asks the
  authority to validate only after that confirmation, and sends the value
  again if the tunnel reconnects while an order is pending. Red stops
  serving a value when blue withdraws it, when that portal's tunnel closes,
  or after ten minutes, whichever comes first. Nobody does
  anything by hand, and no DNS credential exists anywhere.
- The CAA record is what makes this safe, and is therefore required. Red
  answers the challenge, so alone it could ask for a wildcard certificate
  itself; the authority refuses, because red does not have the account the
  record names, and the record sits at the registrar where red cannot
  change it.
- Red's DNS responder is authoritative for the delegated challenge names
  and nothing else. For those it answers as a small name server must (the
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

**Decided.** Red does not limit how many certificates a portal requests. A
compromised wildcard portal can still request certificates name by name and
so use up the weekly allowance; new names anywhere in the zone then fail
for up to a week, while existing certificates and renewals are unaffected.
Where that matters, the platform's wildcard goes under a registered domain
of its own, with its own red portal. (Draft 4 had red count certificate
challenges. Review showed that anonymous clients could exhaust such a count
and a compromised portal could bypass it.)

## 6. Magic links

- `portalgun link new <name> [--ttl 24h] [--uses 1] [--note …]`, run on the
  admin host, prints a URL under the name's own hostname.
- **Decided.** The link carries a token signed by the admin: the link's
  identifier, the name, its expiry, its number of uses and the session
  lifetime. Blue verifies the signature with the link key carried in its
  grant, so issuing a link needs no push and nothing has to be stored for
  the link to work. Blue counts uses and keeps sessions. (Draft 2 stored a hash of a
  random token on the public host; with TLS ending at blue there is no
  reason for the public host to be involved.)
- Opening the link shows a confirmation page; confirming (a POST) exchanges
  the link for a session cookie scoped to that one hostname, then redirects
  to the service. The extra step keeps link-preview fetchers and scanners
  from consuming a single-use link. The page is a plain form, so a browser
  driven by an agent can complete it.
- Links and sessions have separate lifetimes. Links are listed and revoked
  on the admin host; a revocation travels in the blue portal's grant and
  ends the link's sessions. Sessions themselves exist only on blue.
- Blue accepts a link only on the hostname it names, and only if that name
  is in its grant with the `link` mode.
- Blue keeps use counts and sessions on disk, and records when that state
  was created. It refuses any link issued before that time, so a link
  cannot be used again after the state is lost.
- On a `link` name, blue refuses a state-changing request (anything but
  GET, HEAD or OPTIONS) whose `Origin` is missing or is not that same host.
  This covers `/.portalgun/` too, so another site cannot sign a visitor in
  with a link of its own. Other names in the zone count as the same site to
  a browser, so the cookie's `SameSite` setting alone does not stop them.
- The token must not outlive the exchange in places that leak: the
  confirmation page sends `Referrer-Policy: no-referrer` and loads nothing
  from elsewhere, the redirect after confirming goes to a URL without the
  token, and logs record a link's identifier, never the token.
- The session cookie is host-only (no `Domain`), `Secure`, `HttpOnly`,
  `SameSite=Lax`, with the `__Host-` prefix.
- The confirmation page refuses to be shown inside another site's frame.
- When a name moves to another portal, links issued before the move stop
  working, since their use counts do not move with it.

A link is a bearer credential: whoever holds the URL gets the service until
it expires. It suits dashboards and read-mostly UIs. It is the wrong control
for anything that grants a shell or administrative power; those need `login`.

**Decided: defaults.** Each can be set per link, up to the stated limit.

| Setting | Default | Limit | Reason |
|---|---|---|---|
| Link lifetime (`--ttl`) | 24 h | 7 days | Long enough to hand over, short enough that a forgotten link dies |
| Link uses (`--uses`) | 1 | 10 | One link, one browser. More only when deliberately shared |
| Session lifetime (`--session`) | 12 h | 7 days | A working day for a person or an agent run |
| Session idle timeout | 2 h | same as lifetime | An abandoned browser stops being a way in |

- **Binding.** A session is bound to the browser by its cookie alone. Not to
  a client address: clients behind a VPN or mobile network change address
  and would be thrown out. With one use per link, the link is in effect
  bound to the first browser that confirms it.
- **Cookie stripping.** The session cookie is removed from the request
  before it is forwarded to the service.
- **Identity.** The service receives `X-Portalgun-Link: <link id>` (the
  identifier, never the token), and any header of that name sent by the
  client is removed first. A service may ignore it.
- **Reserved path.** On a `link` name, `/.portalgun/` belongs to blue: the
  confirmation page, and `/.portalgun/logout`, which ends the session.
- **Revocation.** Revoking a link also ends the sessions it created, when
  the grant carrying the revocation reaches blue. A grant keeps a revocation
  until the link's expiry plus its session lifetime, which is the longest
  any of its sessions can live. Until a revocation arrives, a revoked link
  and its sessions stay usable for at most that long: 36 hours with the
  defaults, 14 days at the limits. Blue keeps every revocation it has seen
  for that long plus its clock allowance, whatever later grants say, so a
  later grant that lacks one cannot bring a link back.

## 7. What each machine holds

| | Admin host | Red portal | Blue portal |
|---|---|---|---|
| Registry of portals, grants, links | authoritative | signed grants for its own blue portals | its own signed grant |
| Keys that sign grants and links | yes | public halves only | public halves only |
| Blue portal keys | public keys, and each certificate key's fingerprint | public keys | its own private keys |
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

- **Admin:** the registry; the grant key, link key and SSH key; red's
  recorded SSH host key. This directory is the unit of backup.
- **Red:** the pushed file and the last good one before it; the tunnel key;
  a small status record per blue portal (grant and statement serial numbers
  it accepted, when it was last connected, its latest certificate report);
  an event log with a size cap, rotated. Challenge values are held in memory
  only. A rebuild loses the event log and the status records, which refill
  as portals reconnect.
- **Blue:** its keys (portal key, certificate key, certificate account),
  written once; its certificates; and its changing state (port map,
  sessions, use counts, revocations seen, the time that state was created,
  the grant and the tunnel statement serial number it last accepted). Losing the keys means pairing
  again. When the disk is full, blue refuses new sessions rather than risk
  its state.

## 8. Security model

The threat this design is built against is **takeover of administration**:
an attacker gaining the power to create names, enrol portals or issue
links. The second is **the public host reading or altering traffic**.

**If the public host is compromised**, the attacker can disrupt service,
delay a grant for up to its lifetime, and see which names are visited, from
where and when. They
hold no key that reads traffic, no credential that works anywhere, and
cannot forge a grant or a link. One avenue remains: DNS points the zone at
that host, so they can ask a certificate authority for a certificate of
their own for one of the names and then stand between browser and blue.
**Decided:** this is prevented by default, and detected in any case.

- *Prevention.* When a blue portal is paired, the operator adds one DNS
  record (CAA) at the zone that allows that portal's certificate-authority
  account to issue, and only by the challenge method the portals use
  (TLS-ALPN). `portalgun blue add` prints the record and waits for it;
  `--no-caa` skips it, knowingly. With the records in place a compromised
  red cannot obtain a certificate at all: it has no listed account, and the
  records sit at the registrar where it cannot change them. Every command
  that changes a portal's account (pairing again, removing a portal,
  moving a wildcard) prints the record to add or remove, and `check`
  compares what is published with the registry. Residual risk: any listed
  account is allowed for any name in the zone, so red together with one
  compromised blue portal could still obtain one. (A wildcard grant's
  label has its own, required, record; §5.)
- *Detection.* Every certificate is published in transparency logs with its
  public key. `portalgun certs`, run daily, fetches those issued for
  anything in the zone and raises the alarm for any whose public key is not
  the registered certificate key of the portal that held that name at the
  time, including names nobody holds and the tunnel name. The registry
  keeps the history of who held each name for this. Red has no part in the
  comparison and cannot forge a match.

Recovery: rebuild the public host from the registry. Its tunnel key is
replaced by the rebuild and the old one expires with its statement. Nothing
else needs rotating unless a certificate was mis-issued.

**If a private machine is compromised**, the attacker has that blue
portal's key and its names' certificates. They can serve those names with
anything, ignore those names' access modes, and request certificates for
its names, which for a wildcard portal can use up the zone's weekly
allowance (§5). They cannot serve another portal's names, obtain a
name of their choosing, forge a link for another portal, or reach the admin
host. Recovery: remove the portal on the admin host; its names are held
back for 90 days.

**The admin host** is protected by not listening. It holds the signing
keys, so its compromise is total. Its exposure is what it reads: red's event log
is written by an untrusted machine and is parsed as hostile input (bounded
size, a fixed line format, never executed or used to change the registry),
and the SSH connection to the public host allows no forwarding of any kind.
A copy of the admin directory is as powerful as the admin host for as long
as its keys are in use, so backups are encrypted, and a copy that may have
leaked means replacing the keys (§12).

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
- Refusals are uniform: for a name with no grant, a name whose portal is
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
  session cookies cover portalgun's own sessions; services that trust each
  other less than that need separate zones, or a zone on the Public Suffix
  List.

**Decided.** No request rate limiting in the first version; connection
limits only.

**Open.** A full threat model, written before the independent review (§15).

## 9. Commands (sketch)

On the admin host, through `sudo`:

```
portalgun red init <red> <ssh-destination> --zone <zone>   prepare or rebuild a public host
portalgun red show <red>                                   print its invite
portalgun red list|rm
portalgun blue add <blue> --red <red> --pair <string> [--random N --ports RANGE] [--no-caa]
portalgun blue set <blue> [--random N] [--ports RANGE]
portalgun blue rm|list
portalgun name add <name> --blue <blue> --mode <mode> --port <port>
portalgun name add '*.<label>' --blue <blue> --mode <mode> --port <port>     prints three DNS records; waits for them
portalgun name set <name> [--mode <mode>] [--port <port>]
portalgun name move <name> --to <blue>
portalgun name rm|list
portalgun link new|list|revoke
portalgun link rekey                                       replace the link key; outstanding links stop working
portalgun push [<red>]                                     sign and send grants and tunnel statements
portalgun check                                            fail loudly if anything needs attention
portalgun status                                           what red says: portals connected, grants held, certificates
portalgun events [<red>]                                   pull and show red's account
portalgun certs <red>                                      compare issued certificates with the registry
portalgun reconcile <red>                                  after a restore: read back what red holds
```

Commands that change the registry sign and push before they return. A push
waits for red's verdict on the file and reports it. If the public host
cannot be reached or refuses the file, the change is kept, the command says
it is pending, and `portalgun push` sends it later. With several red
portals, a push reports each one's result separately.

Two timers. A weekly one runs `portalgun push`, which re-signs everything. A
daily one runs `portalgun check` and `portalgun certs`. `check` exits with
an error, and runs a command the operator has configured for the purpose,
when: a push is pending or was refused; a portal holds a grant past half its
life, or refused one; a portal has been disconnected for more than three
days, keeps being displaced by a second copy of itself, has lost its state,
or has a clock that is off; a certificate has less than ten days left or
keeps failing to renew; the published CAA records differ from the
registry; or `certs` finds a certificate it cannot account for. The
notification is whatever that configured command does. `check` reads the
status record red keeps for each portal, not the event log.

On a private machine:

```
portal-blue init <invite> --agree-tos                      make the keys and a certificate account; print the pairing string
portal-blue run                                            the service: dial red and serve
portal-blue names                                          tunnel state, names, ports, certificate state
portal-blue map <random-name> <port>                       serve a random name from a port in the portal's block
portal-blue unmap <random-name>                            stop serving it
```

`init` and `run` belong to the account the service runs as. The other three
talk to the running service over its control socket and work for anyone
that socket admits.

On a public host, `portal-red` runs as a service and has no commands an
operator needs: everything it knows arrives by push.

## 10. Formats and protocol

**Decided.**

- Everything is JSON. A signed object travels as an envelope holding the
  exact payload bytes and an Ed25519 signature over a fixed prefix followed
  by those bytes. The prefix differs for a grant, a tunnel statement and a
  link token, so one can never be accepted as another.
- **Format versions.** Every payload carries a format version, and the
  tunnel carries its own in the protocol name. ("Version" in this document
  means a format; the number that orders grants is the serial number.) Each
  program accepts the current format and the one before it. A blue portal
  states the formats it supports in its pairing string and again whenever
  it connects; red states its own when it answers a push. `portalgun` signs
  each grant in a format that both red and that portal accept. The three
  programs can therefore be upgraded one at a time, in any order, one step
  at a time.
- **Grant:** format version; the blue portal's name and public key; red's
  tunnel address; serial number; times of signing and expiry; entries
  (name or pattern, access mode, port or port block); the public key that
  verifies links; revoked link identifiers, each with the time until which
  it must be kept. A grant has a maximum size (§11).
- **Tunnel statement:** format version; tunnel address; red's tunnel public
  key; serial number; times of signing and expiry.
- **Link token:** the payload and its signature, each base64url, joined by a
  dot. Payload: link identifier, hostname, time issued, expiry, uses,
  session lifetime, idle timeout.
- **File pushed to red:** the tunnel statement and the grants of its blue
  portals. Red checks the file's form, the statement's signature and that
  the statement names red's own key, and refuses the whole file otherwise,
  carrying on with what it had. A single grant that fails its check is left
  out and reported, without affecting the others. An accepted file replaces
  the one in use in one step, and the previous good file is kept. Red's
  answer to the push says which of these happened.
- **Tunnel handshake.** Blue connects on 443 with the tunnel's server name
  and protocol name, which is how red tells a tunnel from a browser. Both
  sides present a self-made certificate whose only purpose is to carry a
  key and prove possession of it in the TLS 1.3 handshake: red's carries its
  tunnel key, blue's carries its portal key. No certificate authority is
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
  the formats it supports, its clock, and reports (grant accepted or
  refused, name mapped, certificate state, link used, request refused,
  state reset), which are relayed unsigned. A blue portal holding a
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
  refuses new connections for those names until the portal is back.
- Blue removes any forwarding headers the browser sent before setting its
  own.
- Blue reconnects with a delay growing from 1 s to 60 s, randomised. A
  second tunnel from the same key replaces the first; red records it, and
  the displaced portal waits the longest delay before retrying. A portal
  displaced several times in a row stops and reports, so two copies of one
  portal do not chase each other for ever. When a grant removes a name, red
  refuses new connections for it and closes existing ones.

## 11. Limits

**Decided: starting values**, each configurable, to be tuned by the load
spike.

| Limit | Value |
|---|---|
| Red: time to receive the TLS hello | 10 s |
| Red: connections in total / per source address | 2000 / 100 |
| Red: open connections per blue portal / per name | 1000 / 200 |
| Blue: TLS handshake / request headers | 15 s / 15 s |
| Blue: request header size | 64 kB |
| Blue: idle keep-alive connection | 2 min |
| Blue: wait for the service to start responding | 120 s |
| Blue: body size, response duration | no limit |
| Tunnel: keep-alive interval / declared dead after | 30 s / 90 s |
| Grant size | 256 kB |
| Red: DNS answers per source address | 20 a second |
| Red: event log | 50 MB, then rotated |

Red has no idle timeout of its own; blue closing an idle connection ends it
at red too, and red's connections to browsers use TCP keep-alive so that
dead ones are noticed. When a service does not start responding in time,
blue answers with a gateway-timeout error and reports it. All three clocks
must be right, as TLS and certificates already require: blue allows two
minutes of skew on a link's expiry and on a grant's signing time.

## 12. Keys

| Key | Made by | Kept | Used for |
|---|---|---|---|
| Grant key | `portalgun`, at first use | admin host | Signing grants and tunnel statements. Its public half is in every invite |
| Link key | `portalgun` | admin host | Signing link tokens. Its public half travels in each grant |
| SSH key for red | `red init` | admin host | Pushing to and pulling from the locked account |
| Tunnel key | `red init` | public host | Proving to blue portals that this is the red portal the admin set up. Valid only with an unexpired tunnel statement |
| Blue portal key | `portal-blue init` | private machine | Proving to red which blue portal this is |
| Certificate key | `portal-blue init` | private machine | Every certificate the portal obtains. Its fingerprint is registered at pairing |
| Certificate account key | `portal-blue init` | private machine | The portal's account with the certificate authority |

- The admin directory is the unit of backup: archive it and encrypt the
  archive.
- **The link key** is replaced by `portalgun link rekey`, and by
  `reconcile` after a restore. Outstanding links stop working.
- **The SSH key and the tunnel key** are replaced by running `red init`
  again.
- **The grant key** has no rollover. Replacing it, after loss or a suspected
  leak, means a new invite and pairing every blue portal again. (Draft 5
  had a rollover announced through grants. Review showed that it could not
  work as described, and that it would let anyone holding a leaked key
  announce a key of their own and lock the operator out for good.)
- Replacing a blue portal's keys is pairing again, which also changes its
  certificate account and therefore its CAA record (§8).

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
  grant, a grant with a lower version, a link's whole life.
- One command (`make check`) runs static checks and every test.
- A smoke script run by hand against the real public host, from a confined
  machine, precedes each release. It drives real browser engines, including
  a WebSocket: a spike showed a fault that command-line clients do not see.

## 14. Login providers (later)

Candidates for the `login` mode: tinyauth (small forward-auth gate), Pocket
ID (passkey OIDC provider). To be evaluated against: passkeys, no database
server, maintenance status, and how they fit an access gate that now runs
in `portal-blue`.

## 15. Deliverables and order

1. Spikes for the data path, the certificate library, real browsers and
   certificate logs. Done.
2. The thinnest working whole, for one specific name on one fixed port:
   - `portalgun`: the registry; a minimal `red init` (the locked account,
     the tunnel key, the recorded host key); `red show`; `blue add`; `name
     add` for a specific name; signing with serial numbers and expiry;
     `push`; `status`; `check`.
   - `portal-red`: routing by name; the tunnel handshake; pushed grants and
     tunnel statement; the status record.
   - `portal-blue`: `init`, `run` and `names`; certificates for specific
     names and their renewal; the `open` mode; the rule that the
     handshake's name decides.
   - The formats of §10 with their version rule, and the automated
     end-to-end test of §13.

   This step is also the spike for signed grants, the tunnel statement and
   the choice of multiplexer. Acceptance: the first consumer (a service
   with its own bearer tokens on a confined machine) is reachable at a
   public name and meets the `open` bar.
3. Random names with their port block, the control socket, `map`; magic
   links (`link` mode).
4. Wildcard grants: one port, a wildcard certificate, red's DNS responder.
   The spike on the real domain is done (§4).
5. `red init` on a fresh Debian host and rebuild from the registry;
   `certs`; `reconcile`; `name move`, `name set`, `blue set`, `link rekey`.
6. Tests of a tunnel dropping during a request and of many simultaneous
   connections; the full threat model; then an independent security review
   before anything real is published.
7. `login` mode.

Deliberately later than the first version: a wildcard with a port block and
a mapping per name; checking which user owns a listening port; signed
reports from blue.

**Decided.** The zone will be a real domain with a wildcard record pointing
at the public host; the owner has provided it. The earlier spikes used shared address-based names, which share
certificate rate limits with every other user of those services.

**Open.** Which libraries. For certificate issuance and DNS the spikes used
certmagic and miekg/dns, and both did what is asked of them. The multiplexer
and SQLite are still to choose. Each must be widely used, actively
maintained with recent releases, and able to do what this document asks of
it; the multiplexer the spikes used needed an adapter and has not had a
release since 2024, so alternatives are weighed first. Versions are pinned
and checksummed. Chosen when step 2 starts, by checking the candidates'
state at that time.
