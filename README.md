# portalgun

**Publish a service that lives inside a private network at its own public
subdomain, and hand someone a link that lets their browser in.**

portalgun is a thin layer over tools that already do the hard parts:
[Caddy](https://caddyserver.com) for TLS and HTTP, and
[frp](https://github.com/fatedier/frp) for the tunnel. portalgun itself only
decides: which names exist, where they lead, and who may pass.

> **Status: design.** Nothing is built yet. The architecture is tested by two
> spikes and written up in [docs/SPEC.md](docs/SPEC.md).

## The two needs

1. **Provision a subdomain and route it to a private service.** One command
   (or one agent) makes `notes.apps.example.org` reach a service on a machine
   that accepts no inbound connections. The private network's own entry point
   is not touched and nothing in the private network listens publicly.
2. **Magic links.** Generate a link a browser can open to connect to, and be
   authenticated for, one such service: time-limited, revocable, logged.

## Shape

```
                     admin (your own machine)
                  decides everything; listens to nothing
                    │ pushes tables        │ issues a bundle
                    ▼                      ▼
browser ──HTTPS──▶ red portal ◀──outbound, 443── blue portal ──▶ service
                   (public host)                 (private machine)
```

| Piece | Where | Job |
|---|---|---|
| `portalgun` (admin) | a machine you trust | Clients, names, access modes, magic links, the audit record |
| `portal-red` | a rented public host | Caddy for certificates and HTTP, the frp server, and a gate that enforces what the admin pushed |
| `portal-blue` | each private machine | The frp client, dialling out, serving the names it was granted |

Neither end of the tunnel can administer anything. A compromised public host
or private machine cannot create routes, choose names or issue links, and
the admin machine never accepts a connection from either. portalgun's own
code stays out of the data path: it does not terminate TLS or carry bytes.

## Licence

MIT.
