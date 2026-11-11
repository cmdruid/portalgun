# portalgun specification (draft 2)

Status: design draft. **Decided** marks what the owner has settled;
**Proposed** is a recommendation not yet confirmed; **Open** is undecided;
**Spike** rests on something not yet tested; **Tested** records a spike's
result.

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
- Publishing one service must not expose anything else on the private
  machine or its network: a route names one local address and port.
- One wildcard DNS record (`*.<zone>` to the public host) is set up once, by
  hand. Nothing after that needs DNS access.
- Off-the-shelf components carry the traffic. portalgun's own code makes
  decisions and keeps records.

## 3. Non-goals

- A VPN, mesh or overlay network.
- A tunnel implementation or a TLS/HTTP server of our own.
- An identity provider. Where real login is wanted, portalgun integrates one
  (§10) rather than becoming one.
- Raw TCP or UDP publishing (first version: HTTP services only).
- Multi-tenant hosting. One operator, a handful of machines.
- Hiding published traffic from the public host (§8, "sealed routes").

## 4. Architecture

**Decided.** Three roles on three kinds of machine.

```
                         admin host
                    ┌──────────────────┐
                    │ portalgun (admin)│  registry, enrolment, routes,
                    └───┬──────────┬───┘  magic links, audit
           pushes tables│          │issues a bundle, delivered
           pulls events │          │by the operator, once
                        ▼          ▼
 browser ──HTTPS──▶ red portal ◀──outbound, 443── blue portal ──▶ service
                    (public host)                 (private machine)
```

| Role | Program | Runs on | Beside it | Job |
|---|---|---|---|---|
| Admin | `portalgun` | admin host | its registry | The only place anything is decided: portals, grants, routes, links. Source of truth and audit record |
| Red portal | `portal-red` | public host | Caddy, frp server | Terminates TLS, carries traffic, enforces the tables it was given. Has no admin interface |
| Blue portal | `portal-blue` | each private machine | frp client | Dials its red portal and serves the names it was granted from local ports |

Three programs from one Go module, so that no admin code is installed on a
public host or a private machine. Caddy and frp stay separate programs,
installed at pinned versions and checksums.

Connections, and who starts them:

- **Admin → red**, over SSH with a key that exists only on the admin host.
  The key opens a dedicated account on the public host that is locked to one
  command: accept a table, return the event log. It cannot be used for a
  shell. Red holds no credential for the admin host and cannot start a
  conversation with it. (Preparing a public host, `red init`, uses the
  operator's ordinary login to that host, once.)
- **Blue → red**, outbound HTTPS on 443. This one connection is the tunnel.
- **Admin → blue: none.** Enrolling a blue produces a bundle (client name,
  secret, granted names, red's address). The operator delivers it by
  whatever access they already have to that machine. A blue never talks to
  the admin.
- **Data path:** browser → red → blue → service. Never through the admin
  host.

The admin starts as a CLI. It becomes a long-running daemon only if
continuous event collection or health checks are wanted. The registry is one
SQLite file on the admin host; what red receives is one compiled JSON file,
replaced whole. Red needs no database.

**Decided.** Administration is privileged on the admin host itself: the
registry and the SSH key for red sit in a directory only root can read, and
`portalgun` is run through `sudo`. An unprivileged account or agent on the
admin host can do nothing.

### Pairing

A blue portal is paired with exactly one red portal, and the pairing is made
entirely on the admin host:

1. `portalgun blue add <blue> --red <red>` generates the blue portal's
   secret and its random names, records the secret's hash and the grant in
   the registry, and pushes the updated table to that red portal.
2. The same command writes a **bundle**: the red portal's tunnel address
   (`tunnel.<zone>`), the blue portal's name, its secret, and its granted
   names. The secret appears nowhere else and is not kept by the admin.
3. The operator carries the bundle to the private machine.
4. `portal-blue` dials the tunnel address on 443. It knows it has reached
   the right red portal because the public certificate for that name
   verifies. It presents its name and secret; `portal-red` checks the secret
   against the hash it was pushed, then accepts only names in that blue
   portal's grant.

So red authenticates to blue by its public certificate, blue authenticates
to red by its secret, and the admin vouches for each to the other in advance
without taking part at run time. A red portal sees a blue portal's secret
at login, which is why a secret is valid at one red portal only.

Replacing a secret is re-enrolment: a new bundle is issued and delivered,
and the old secret stops working at the push. Removing a blue portal ends
its names at the push.

### More than one portal

- **Many blue portals:** yes, that is the normal case. One per private
  machine, or one per service where services should not share a credential.
  Each has its own secret and grant; none can serve another's names.
- **Many red portals:** yes, each with its own zone. A name lies in exactly
  one zone, so it belongs to exactly one red portal, and each red portal
  receives only its own table. A compromised red portal learns nothing
  about another's routes, secrets or links.
- **A private machine reachable through two red portals** runs two blue
  portals, one bundle each.
- **Not supported:** two red portals serving the same zone (for redundancy).
  That needs shared certificates and DNS failover, and is out of scope.

### Tested

Two spikes (2026-11-11), with Caddy 2.6.2 and frp 0.72.0, a private machine
whose only egress is a commercial VPN, and stand-ins for portalgun's gate.

- Routing by name through frp behind Caddy with certificates issued on first
  use works. `Authorization` reaches the service unchanged; a 300 kB POST
  body arrives intact; a response that takes 55 s to start is delivered; a
  streamed response arrives as it is produced.
- A name the gate does not know gets no certificate. A request the access
  gate refuses never reaches the private service.
- The tunnel runs over frp's WebSocket transport through Caddy on 443. The
  frp server listens on loopback only, no tunnel port is opened, and the
  client verifies the same public certificate as any browser.
- An frp server plugin (an HTTP call from the frp server to the gate) can
  refuse a client at login by a per-client secret, and refuse any name not
  granted to that client. frp must not be given a subdomain zone of its own:
  names are declared in full, which lets the plugin compare them to grants.
- One client can be handed a whole wildcard; any name under it reaches that
  client's one service with the public `Host`.
- The access gate is shown the original method, host, path and headers
  (including `Authorization`), and no body.
- The service sees `X-Forwarded-Proto: http` unless the client's proxy
  definition sets it to `https`; the blue portal must always set it.
- A client that connects before the tunnel name has its certificate fails.
  The blue portal must retry, not exit.
- Within a minute of a name's first certificate, unrelated internet clients
  were requesting it (certificate transparency logs publish it). A name is
  public the moment it has a certificate.

Not exercised: an existing site on the same Caddy carrying on undisturbed.

### Proposed: native portals, TLS at blue

**Tested (2026-11-11), fourth spike.** A rough `portal-red` and `portal-blue`
in Go (about 400 lines, on the standard library's TLS and HTTP, the
`autocert` certificate client and a stream multiplexer), with no Caddy and
no frp, passed every check the earlier spikes made, from the same private
machine:

- Red reads only the server name of each TLS handshake. For its own tunnel
  name it terminates TLS; for any other it pipes the untouched bytes down
  the tunnel of the blue portal granted that name, or drops the connection.
- Blue terminates TLS and obtains a certificate per name on first use. The
  certificate authority's challenge arrives through the same tunnel, so
  blue needs no DNS access and nothing listens on port 80.
- Red's certificate store held only its tunnel name; the service names'
  certificates and keys existed only on the private machine.
- Blue is identified to red by a public key (the client certificate it
  presents); red's table holds a fingerprint, and red never sees anything
  it could replay. An unknown key was refused.
- The access gate ran inside blue; a refused request did not reach the
  service. The service saw the browser's address and `https` without any
  header workaround. HTTP/2 was negotiated between browser and blue.
- `Authorization` unchanged, 300 kB POST intact, 55 s long-poll, unbuffered
  streaming, a name under a wildcard grant, an ungranted name refused.

This would replace the Caddy and frp design above. What changes if adopted:

- Red sees no plaintext, holds no service keys and makes no access
  decisions. A compromised red can disrupt service; to read traffic it
  would have to obtain a certificate of its own for a name, which DNS
  pointing at it allows unless issuance is bound to the operator's
  certificate-authority account by a DNS record (CAA).
- Access modes, sessions and link checks move to blue, next to the service.
  Magic links can be tokens signed by the admin and verified by blue with a
  public key from its bundle, so issuing a link needs no push.
- portalgun's own code carries the traffic. §2's "off-the-shelf components
  carry the traffic" and §3's "no tunnel of our own" no longer hold, and
  the independent review covers the data path.
- Each portal is one binary and one file. No Caddy configuration, frp
  plugin, WebSocket transport or reload bookkeeping.

Not yet tested in this form: live names and caps under a wildcard grant;
behaviour when the tunnel drops mid-request; many simultaneous connections.

## 5. Clients, grants and routes

**Decided.** Names are granted by the admin. Nothing on the public host or a
private machine can create a route, pick a name or choose an access mode.

A **client** is one blue portal: a name and a secret, created on the admin
host and paired with one red portal (§4). Creating one is always a
privileged act. It carries a grant with up to three parts:

| Grant part | Given | Lets the client serve |
|---|---|---|
| Random names | by default at enrolment: 5, changeable per client | Names portalgun generated, in the form `amber-otter-k7m2`. The client maps each to a local port itself |
| Specific names | by a privileged request | Exactly those names |
| Wildcard with a cap | by a privileged request | Names under `*.<label>.<zone>`, up to N live at once and M new per day |

- Random names are generated at enrolment and travel in the bundle, so
  using one needs no further request to anyone. Whoever controls the blue
  portal decides which local port each one leads to. They cannot influence
  what the name is.
- A chosen name is a deliberate, privileged decision, because a name can
  mislead (`login.<zone>`).
- A wildcard grant suits a platform that generates its own names and routes
  them itself by `Host`.
- Revoking a client, or removing a name from its grant, takes effect on red
  at the next push and needs nothing from the private machine.

A **route** is a name (or wildcard), the one client that may serve it, and
an access mode:

| Access mode | Meaning | For |
|---|---|---|
| `passthrough` | Anyone may reach the service; the service authenticates its own callers | Machine clients carrying their own credential. The only mode a random name can have |
| `public` | Anyone may pass, and the service is meant to be open | Public sites. Privileged |
| `link` | Only a browser holding a session from a magic link | Internal web UIs. Privileged |
| `login` (later) | Only after login through an integrated provider | Internal web UIs for the operator |

`passthrough` sets the bar for the data path in every mode: `Authorization`
passed unchanged; no redirect to a login page; no response buffering; a
single response may take 75 s to start; no client address allowlist.

A name with no route gets no certificate and no response beyond a generic
refusal.

**Proposed.** A name under a wildcard grant is live while its client
declares it to red, and only live names get certificates. The platform adds
and removes declarations as it publishes and retires endpoints; red counts
them against the cap. No separate registration interface is needed.

**Tested (2026-11-11), third spike.** A running frp client reloaded with a
name added and a name removed: the new name was served and got its
certificate on first use; the removed name stopped being served; red's gate
was told of the removal; a 55 s request in flight on another name survived
both reloads. With a cap of two live names, the third declaration was
refused and got no certificate. A refused declaration is retried by the
client indefinitely, so red must answer refusals cheaply. Red's count of
live names lives in the gate's memory and must be rebuilt (or the frp
server restarted with it) when the gate restarts.

**Proposed.** TLS ends at red for wildcard grants too; a platform behind one
receives HTTP through the tunnel and holds no certificate. The alternative,
if a platform must terminate TLS itself, is a sealed route (§8).

## 6. Magic links

- `portalgun link new <name> [--ttl 24h] [--uses 1] [--note …]`, run on the
  admin host, prints a URL under the route's own hostname. The token is
  generated there; only its hash is pushed to red.
- Opening it shows a confirmation page; confirming (a POST) exchanges the
  link for a session cookie scoped to that one hostname, then redirects to
  the service. The extra step keeps link-preview fetchers and scanners from
  consuming a single-use link. The page is a plain form, so a browser driven
  by an agent can complete it.
- Links and sessions have separate lifetimes. Both can be listed and revoked
  from the admin host.
- The token is random, long and shown once.
- The token must not outlive the exchange in places that leak: the
  confirmation page sends `Referrer-Policy: no-referrer` and loads nothing
  from elsewhere, the redirect after confirming goes to a URL without the
  token, and logs record a token's identifier, never the token.
- The session cookie is host-only (no `Domain`), `Secure`, `HttpOnly`,
  `SameSite=Lax`, with the `__Host-` prefix.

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
| Token | 32 random bytes, base64url; SHA-256 stored | fixed | Unguessable, so no lockout logic is needed |

- **Binding.** A session is bound to the browser by its cookie alone. Not to
  a client address: clients behind a VPN or mobile network change address
  and would be thrown out. With one use per link, the link is in effect
  bound to the first browser that confirms it.
- **Cookie stripping.** The session cookie is removed from the request
  before it is forwarded, so a published service never sees a credential
  that would let it act as the visitor toward portalgun.
- **Identity.** The service receives `X-Portalgun-Link: <link id>` (the
  identifier, never the token), and any header of that name sent by the
  client is removed first. A service may ignore it.
- **Reserved path.** On a `link` route, `/.portalgun/` belongs to the gate:
  the confirmation page, and `/.portalgun/logout`, which ends the session.
- **Revocation.** Revoking a link also ends the sessions it created, at the
  next push.

## 7. What each machine holds

| | Admin host | Red portal | Blue portal |
|---|---|---|---|
| Registry of clients, grants, routes | authoritative | a compiled copy, replaced whole at each push | only its own grant |
| Client secrets | generated here; kept only as hashes after the bundle is issued | hashes | its own |
| Link tokens | generated here, printed once | hashes | none |
| Sessions, use counts, live wildcard names | none | yes (runtime state) | none |
| TLS private keys and certificates | none | yes | none |
| Record of admin actions | authoritative | none | none |
| Record of traffic decisions | pulled from red, marked as red's account | written here | none |
| Credential that opens another machine | the SSH key for red | none | none |

Red's gate answers three local questions and serves the link confirmation
page: may this name have a certificate (Caddy); may this request pass
(Caddy); may this client log in and declare this name (frp server). It
listens on loopback only and is never in the path of a request body.

## 8. Security model

The threat this design is built against is **takeover of administration**:
an attacker gaining the power to create routes, enrol clients, issue links
or learn credentials that work elsewhere.

**If the public host is compromised**, the attacker has what red has: every
published service's traffic in the clear, including credentials sent to
those services, and the ability to send requests to any published service
and to ignore access modes. They can also obtain certificates for any name
in the zone. They cannot change the registry, enrol a client that survives
a rebuild, learn a client secret or link token (red holds hashes), reach a
port a blue portal does not publish, or reach the admin host. Recovery:
rebuild the public host from the registry, re-enrol the blue portals, and
rotate whatever credentials the published services accept.

**If a private machine is compromised**, the attacker has that blue portal's
secret. They can serve that client's granted names with content of their
choosing and point its random names at other local ports. They cannot serve
another client's names, obtain a name of their choosing, change an access
mode, or reach the admin host. Recovery: revoke the client on the admin
host.

**The admin host** is protected by not listening. Its exposure is what it
reads: red's event log is written by an untrusted machine and is parsed as
hostile input (bounded size, a fixed line format, never executed or used to
change the registry).

Further rules:

- The gate sees request headers, including `Authorization` and cookies meant
  for the service, and must neither log nor store them.
- Certificates are issued only for names with a route (for wildcards, live
  names within the cap). Without that, anyone could make the host request
  certificates for invented names and exhaust the certificate authority's
  rate limit for the zone.
- A route's access mode is in force before its first certificate is issued,
  because the name becomes public at that moment. An obscure name is no
  protection.
- Refusals are uniform: an unknown name, an unrouted name and a failed access
  check are indistinguishable to the caller.
- Routes are sibling subdomains of one zone, so browsers treat them as the
  same site. A hostile service on one route can set cookies for the whole
  zone and make same-site requests to the others. Host-only `__Host-`
  session cookies cover portalgun's own sessions; services that trust each
  other less than that need separate zones, or a zone on the Public Suffix
  List.

**Possible later: sealed routes.** For a route whose traffic must be hidden
from the public host, red would route by TLS server name only and TLS would
end at the blue portal. frp supports this. It costs certificate handling on
each such blue portal and moves the access gate there too. Not planned for
the first version; the owner's stated priority is takeover of
administration, not confidentiality from the public host.

**Decided.** No request rate limiting in the first version. The certificate
gate and the caps bound certificate requests, which is the risk portalgun
itself creates. Protecting a published service from request floods needs a
Caddy build with a plugin and is left for later.

**Open.** Which Caddy and frp versions are required and how portalgun checks
them; a full threat model.

## 9. Commands (sketch)

On the admin host, through `sudo`:

```
portalgun red init <red> <ssh-destination> --zone <zone>   prepare or rebuild a public host
portalgun red list|rm
portalgun blue add <blue> --red <red> [--random N]         pair; writes a bundle, shown once
portalgun blue rm|list
portalgun route add <name|*.label> --blue <blue> --mode <mode> [--cap …]
portalgun route rm|list
portalgun link new|list|revoke
portalgun push [<red>]                                     compile and send the tables
portalgun events [<red>]                                   pull and show red's account
```

Commands that change the registry push before they return, so a printed
link or a new route works by the time the command exits.

On a private machine, unprivileged:

```
portal-blue map <granted-name> <port>                      choose where a granted name leads
portal-blue run                                            dial red and serve
```

On a public host, `portal-red` runs as a service and has no commands an
operator needs: everything it knows arrives by push.

## 10. Login providers (later)

Candidates for the `login` mode: tinyauth (small forward-auth gate), Pocket
ID (passkey OIDC provider). To be evaluated against: passkeys, no database
server, forward-auth with Caddy, maintenance status.

## 11. Deliverables and order

1. Spikes for §4. Done.
2. `portalgun` registry, compile and push; `portal-red` with the certificate
   gate, the frp plugin and `passthrough`/`public`; `portal-blue` with
   random and specific names. Acceptance: the first consumer (a service with its own
   bearer tokens on a confined machine) is reachable at a public name and
   meets the `passthrough` bar.
3. Magic links (`link` mode).
4. Wildcard grants with live names and caps.
5. `red init` on a fresh Debian host; rebuild from the registry.
6. Independent security review before anything real is published.
7. `login` mode.

**Decided.** The zone will be a real domain with a wildcard record pointing
at the public host; the owner will provide it. The spikes used shared
address-based names, which share certificate rate limits with every other
user of those services, so nothing real is published until the zone exists.
The tunnel's own name (`tunnel.<zone>`) is reserved and cannot be granted.
