# portalgun specification (draft 0)

Status: design draft. Sections marked **Open** are undecided; sections marked
**Spike** rest on something not yet tested.

## 1. Goals

1. **Subdomain provisioning.** Give a service inside a private network a
   public HTTPS name of the form `<name>.<zone>`, with one command, without
   new DNS records or certificate work per name.
2. **Magic links.** Issue a URL that lets a browser reach one such service
   and be authenticated for it, for a limited time.

Both must be usable by a local admin agent through a CLI, as well as by hand.

## 2. Constraints

- The private machines accept no inbound connections. They dial out.
- A private machine's only route out may be a commercial VPN: outbound TCP
  must be enough. Nothing may depend on UDP or on a stable source address.
- The private network's own ingress and coordination host is not modified
  and is not used. portalgun runs on a separate public host that holds
  nothing else of value.
- Publishing one service must not expose anything else on the private
  machine or its network: a route names one local address and port.
- Off-the-shelf components carry the traffic. portalgun's own code makes
  decisions and keeps records.

## 3. Non-goals

- A VPN, mesh or overlay network.
- A tunnel implementation or a TLS/HTTP server of our own.
- An identity provider. Where real login is wanted, portalgun integrates one
  (see §8) rather than becoming one.
- Raw TCP or UDP publishing (first version: HTTP services only).
- Multi-tenant hosting. One operator, a handful of machines.

## 4. Components

| Component | Runs | Job |
|---|---|---|
| Caddy | public host, ports 80/443 | TLS for `*.<zone>`, issued per name on first use (on-demand TLS, gated by portalgun); forwards requests to the frp server; asks portalgun about each request |
| frp server (`frps`) | public host, loopback + one tunnel port | Accepts tunnel clients; routes HTTP by subdomain to the right client |
| frp client (`frpc`) | each private machine | Dials out; maps `<name>` to one local address and port |
| `portalgund` | public host, loopback only | Route registry; certificate gate; access gate; magic links; audit log; admin socket |
| `portalgun` | public host (CLI) | `route add/list/rm`, `link new/list/revoke`, `status` |

**Spike.** That frp's subdomain routing works behind Caddy with on-demand
certificates, and that long-polls (about 60 s) and streamed responses pass
through the chain unbuffered, from a machine whose egress is a VPN.

## 5. Routes

A route is `name → access mode`, plus notes. The upstream is whichever frp
client currently serves that subdomain.

| Access mode | Meaning | For |
|---|---|---|
| `public` | Anyone may pass | Public sites |
| `passthrough` | Anyone may reach the service; the service authenticates its own clients | Machine clients carrying their own credential (for example an MCP server with bearer tokens) |
| `link` | Only a browser holding a session from a magic link | Internal web UIs shared with a person |
| `login` (later) | Only after login through an integrated provider | Internal web UIs for the operator |

A name with no route gets no certificate and no response beyond a generic
refusal.

**Open.** Who may claim a name. With frp alone, any tunnel client holding the
tunnel credential can declare any subdomain. Options: accept that for a
single operator; bind each name to one client identity in portalgun's
registry and enforce it through frp's server plugin interface; or one tunnel
credential per machine.

**Open.** Whether `route add` on the public host and the client stanza on the
private machine stay two steps, or one command drives both.

## 6. Magic links

- `portalgun link new <name> [--ttl 24h] [--uses 1] [--note …]` prints a URL
  under the route's own hostname.
- Opening it shows a confirmation page; confirming (a POST) exchanges the
  link for a session cookie scoped to that one hostname, then redirects to
  the service. The extra step keeps link-preview fetchers and scanners from
  consuming a single-use link.
- Links and sessions have separate lifetimes. Both can be listed and revoked.
- The token is random, long, shown once, and stored only as a hash.
- Every issue, use, refusal and revocation is logged.

A link is a bearer credential: whoever holds the URL gets the service until
it expires. It suits dashboards and read-mostly UIs. It is the wrong control
for anything that grants a shell or administrative power; those need `login`.

**Open.** Session lifetime defaults; whether a link can be bound to the first
browser that uses it; whether to strip the session cookie before forwarding;
how a service learns who the visitor is, if at all.

## 7. Security model

- The public host is assumed to be attackable and holds nothing but
  portalgun, Caddy and the frp server. Compromise of it exposes the published
  services (and any traffic to them), not the private network.
- A private machine exposes exactly the local ports its tunnel client names.
- portalgun's code is reached only by Caddy (two local HTTP questions) and by
  the local admin socket. It never sees a proxied request body.
- Refusals are uniform: an unknown name, an unrouted name and a failed access
  check are indistinguishable to the caller.

**Open.** Threat model in full; rate limiting (Caddy has none built in);
what Caddy and frp versions and configuration are required and how portalgun
checks them.

## 8. Login providers (later)

Candidates for the `login` mode: tinyauth (small forward-auth gate), Pocket
ID (passkey OIDC provider). To be evaluated against: passkeys, no database
server, forward-auth with Caddy, maintenance status.

## 9. Deliverables and order

1. Spike (§4).
2. This spec, completed from the spike's results.
3. `portalgund` + CLI: registry, certificate gate, `public` and `passthrough`.
4. Magic links (`link` mode).
5. Install recipe for a fresh Debian host; migration of the first consumer.
6. Independent security review before anything real is published.
7. `login` mode.
