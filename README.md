# portalgun

**Publish a service that lives inside a private network at its own public
subdomain, and hand someone a link that lets their browser in.**

portalgun is a thin layer over tools that already do the hard parts:
[Caddy](https://caddyserver.com) for TLS and HTTP, and
[frp](https://github.com/fatedier/frp) for the tunnel. portalgun itself only
decides: which names exist, where they lead, and who may pass.

> **Status: design.** Nothing is built yet. Scope and architecture are being
> worked out in [docs/SPEC.md](docs/SPEC.md).

## The two needs

1. **Provision a subdomain and route it to a private service.** One command
   (or one agent) makes `notes.apps.example.org` reach a service on a machine
   that accepts no inbound connections. The private network's own entry point
   is not touched and nothing in the private network listens publicly.
2. **Magic links.** Generate a link a browser can open to connect to, and be
   authenticated for, one such service: time-limited, revocable, logged.

## Shape

```
browser / client ──HTTPS──▶ Caddy ──▶ frp server ◀──outbound TCP── frp client ──▶ service
                              │        (public host, loopback)      (private machine)
                              └─ asks ─▶ portalgun   (is this name ours? may this request pass?)
```

| Piece | Source | Job |
|---|---|---|
| Caddy | off the shelf | Certificates per subdomain, HTTP, forwarding |
| frp | off the shelf | Outbound tunnel from the private machine; routing by subdomain |
| portalgun | this repository | Route registry, access decisions, magic links, a CLI |

portalgun stays out of the data path: it answers questions from Caddy. It
does not terminate TLS, parse proxied traffic or carry bytes.

## Licence

MIT.
