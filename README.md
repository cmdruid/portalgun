# portalgun

**Publish a service that lives inside a private network at its own public
subdomain, and hand someone a link that lets their browser in.**

portalgun is three small programs. `portalgun` runs on a machine you trust
and decides which names exist, where they lead and who may pass.
`portal-red` runs on a rented public host and routes encrypted connections
by name, without being able to read them. `portal-blue` runs beside each private
service, dials out, and answers for the names it was granted.

> **Status: design.** Nothing is built yet. The architecture is tested by
> spikes and written up in [docs/SPEC.md](docs/SPEC.md).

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
| `portalgun` | a machine you trust | Portals, names, access modes, who owns each name, the audit record |
| `portal-red` | a rented public host | Reads the name a connection asks for and pipes the encrypted bytes to the right private machine |
| `portal-blue` | each private machine | Dials out, ends TLS, holds the certificates, applies the access mode, makes magic links for the services that own a name, forwards to a local port |

Neither end of the tunnel can administer anything: a compromised public host
or private machine cannot create names or enrol portals, and the admin machine
never accepts a connection from either. The public host never sees traffic
in the clear and holds no key that could read it.

## Licence

MIT.
