# portalgun

**Publish a service that lives inside a private network at its own public
subdomain, and hand someone a link that lets their browser in.**

portalgun is three small programs. `portalgun` runs on a machine you trust
and decides which portals exist, where they lead and who may pass.
`portal-red` runs on a rented public host and routes encrypted connections
by name, without being able to read them. `portal-blue` runs beside each private
service, dials out, and answers for the portals it was granted.

> **Status: two phases built, not yet for production.** What works today,
> tested end to end on loopback and on real machines against a certificate
> authority's staging service:
>
> - a name of its own, such as `notes.example.org`, published from a private
>   machine through a public host that cannot read the traffic, with its
>   certificate obtained and renewed on the private machine;
> - magic links on such a name: the account that owns a service makes, lists
>   and revokes links, a browser confirms one and gets a session, and the
>   service is told which link each request came by;
> - an account on the private machine asking for a portal (`portal-blue ask`), and the admin
>   approving it;
> - portals under a wildcard: random names, chosen names, and unlisted
>   portals, with keys and Unix sockets.
>
> Not built yet: the commands for rebuilding a host
> and rotating keys, the load tests, and the review of the whole that comes
> before any production certificate. The design and every decision are in
> [docs/SPEC.md](docs/SPEC.md); the order of work and where it stands are in
> [docs/PLAN.md](docs/PLAN.md). Each program has a manual page under `man/`.

## The two needs

1. **Provision a subdomain and route it to a private service.** A name of
   its own, such as `notes.example.org`, takes one command and one visit to
   the DNS provider. Under a wildcard, such as `*.apps.example.org`, one
   command (or one agent) makes a new name reach a service on a machine
   that accepts no inbound connections. The private network's own entry point
   is not touched and nothing in the private network listens publicly.
2. **Magic links.** Generate a link a browser can open to connect to, and be
   authenticated for, one such service: time-limited, revocable, logged.

## Shape

```
                     portalgun (your own machine)
                  decides and signs; listens to nothing
                    │ pushes signed grants
                    ▼
browser ══TLS══▶ portal-red ◀══outbound, 443══ portal-blue ──▶ service
                 (public host)                 (private machine)
```

| Piece | Where | Job |
|---|---|---|
| `portalgun` | a machine you trust | Gateways, machines, portals, their access (`public`, `link`, `key`, `link+key`), who owns each portal, the audit record |
| `portal-red` | a rented public host | Reads the name a connection asks for and pipes the encrypted bytes to the right private machine |
| `portal-blue` | each private machine | Dials out, ends TLS, holds the certificates, applies the access, makes magic links for the services that own a portal, forwards to a local port |

Neither end of the tunnel can administer anything: a compromised public host
or private machine cannot create portals or enrol machines, and the admin machine
never accepts a connection from either. The public host never sees traffic
in the clear and holds no key that could read it.

## Licence

MIT.
