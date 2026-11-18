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
> - magic links on such a name: the admin makes, lists and revokes links, a
>   browser confirms one and gets a session, and the service is told which
>   link each request came by;
> - portals under a wildcard: chosen names and unlisted portals, with Unix
>   sockets;
> - open and restricted portals: a restricted portal lets in only a request
>   with a key of its list, sent as `Authorization: Bearer <key>`, or a
>   session of one of its links.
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

## A new service in three commands

With a machine already added (`portalgun machine add`) and a wildcard on it,
a service that listens on a socket, `/run/example/example.sock`, is published
and opened to a program like this:

```
portalgun open <machine> /run/example/example.sock        # a restricted portal; prints an unlisted name
# on the private machine: give portal-blue access to the socket (see deploy/README.md)
portalgun key add <the name, or example.sock> --file <key file>   # the application's own key
```

A restricted portal serves no one until its list holds a key or a link. A
program sends its key as a bearer token:

```
curl -H "Authorization: Bearer $KEY" https://<the name>/api/
```

`key add` lists a key the application made, which reaches the application
unchanged so that it checks it too; it reads the key from `--file` (a file of
mode 0600), from standard input, or from a prompt that does not echo, never
from the command line. A key must be random: the grant lists its hash and
passes through the public host, which could test guesses against it.
`portalgun key generate` makes a key of 256 random bits instead, for a
service with no keys of its own. `portalgun link generate` makes a magic link
for a person with a browser. `--open --name <label>` makes a portal that
anyone may reach, and `--route <METHODS>:<path>` narrows any portal to one
route. A service that speaks only TCP is given a socket in
[deploy/README.md](deploy/README.md). `portalgun help` lists the commands.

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
| `portalgun` | a machine you trust | Gateways, machines, portals (`open` or `restricted`), the keys and links of each restricted portal, the audit record |
| `portal-red` | a rented public host | Reads the name a connection asks for and pipes the encrypted bytes to the right private machine |
| `portal-blue` | each private machine | Dials out, ends TLS, holds the certificates, applies the access, forwards to a local port or socket |

Neither end of the tunnel can administer anything: a compromised public host
or private machine cannot create portals or enrol machines, and the admin machine
never accepts a connection from either. The public host never sees traffic
in the clear and holds no key that could read it.

## Licence

MIT.
