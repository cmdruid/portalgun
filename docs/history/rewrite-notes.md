# Notes on the rewrite of the specification (2026-11-18)

`docs/SPEC.md` was rewritten from the top to state the system as built at the end of phase O. The
old text is `SPEC-through-phase-O.md`. Every rule was taken from the code and its tests; the old
text decided what to cover and why. Below: what the rewrite found. Nothing in code, tests, scripts
or manual pages was changed.

## Outline (lines)

| Section | Lines |
|---|---|
| Header and words | 24 |
| 1 Goals | 15 |
| 2 Constraints | 29 |
| 3 Non-goals | 16 |
| 4 Architecture (grants and what blue accepts, blue's time, serials, statement, pairing, reports, admin host) | 223 |
| 5 Portals: names, pending and active, the wildcard and its issuer, certificates, CAA, held back, open and restricted | 216 |
| 6 Access: order of checks, route, keys, links, exchange, sessions, protection, the window and lost files, destinations, what a service receives | 424 |
| 7 What each machine holds | 48 |
| 8 Security model (standing rules, who is trusted, hostile gateway/visitor/local account/machine/service, accepted exposures) | 159 |
| 9 Commands (rules, portalgun, portal-blue with its alarm, portal-red) | 413 |
| 10 Formats and protocol (rules, versions, grant, statement, report, pushed file, answer, status, pairing strings, tunnel) | 227 |
| 11 Limits and the data path (request and answer shape, blue's own answers, blue's, red's and DNS limits, sizes, measured cases) | 215 |
| 12 Keys | 38 |
| 13 Testing | 36 |
| 14 Not built, and decided | 34 |
| 15 Operating it | 60 |
| **Total** | **2,177** |

It is above the 1,800-line target: §6 and §9 carry every fixed refusal and output format the code
has, and §11 every limit with its constant. They can be cut if the owner prefers the manual pages to
hold the command details.

## Where the old text and the code disagreed (the code is described)

1. **Held-back names are never released.** Old §5 "Held back" (and `man/portalgun.1` around lines
   454-457): held until `check` sees the CAA record gone and every certificate has expired plus a
   lifetime and a day. Code: `Registry.Release` exists only in `internal/registry/helpers_test.go:29`;
   production never sets `held_back.released`. A held name is refused for every other machine for good;
   only a machine with the same machine key may take it again (`internal/registry/name.go:464-476`).
   New text: §5 "A name taken back", §14.
2. **Blue's overdue alarm.** Old §4 and §9 "Blue's alarm, exactly": no new grant for eight days. Code:
   two days, `overdueAfter` (`internal/blue/alarm.go:74`). (Old phase-N text already said two days.)
3. **Red's event log.** Old §7 and §11: an event log of 50 MB, rotated, pulled by the admin. Code: none;
   red logs to standard error (`internal/redcmd/redcmd.go:188`), DNS questions are counted, not logged.
4. **The grant's lifetime is not a setting.** Old §4: "Both periods are settings." Code: fixed
   `DefaultGrantLifetime` (`internal/registry/signing.go:167`); a getter, no setter.
5. **An unsigned zone.** Old §8: `gateway add` refuses an unsigned zone "unless told to proceed
   knowingly". Code: refused, with no override (`internal/admin/hostinit.go:572`).
6. **`certs`, `events`, `reconcile`, moving a portal.** Old §8, §9, §15 describe `certs` run hourly,
   `events`, `reconcile` after a restore, and a command to move a portal. None exists; the check timer
   runs `check` only (`deploy/portalgun-check.service`). `push --take-over` says `reconcile` "does not
   exist yet".
7. **Format negotiation.** Old §10 "Format versions": each program accepts the current format and the
   one before, and blues state formats at pairing and on connecting. Code: one format of each thing;
   pairing strings carry none (`internal/pairing`, format 1; `grant.Format` 4).
8. **Pairing string format.** Old phase-N text: "pairing strings and hellos carry [3]". Code:
   `pairing.Format = 1`; the tunnel hello carries nothing.
9. **The spool.** Old §10: "at most eight wait in the spool". Code: `Submit` refuses only when more than
   eight entries are waiting (`internal/push/spool.go:368-372`), so nine can be present.
10. **Red's DNS listener.** Old §5 (owner, 2026-11-14) and `man/portal-red.8:74-75`: runs whenever red
    has a DNS address. Code: only while red serves a loaded pushed file
    (`internal/red/dnsserve.go:604`); before any push, none.
11. **Blue's socket-refused log.** Old phase-N text: "at most once every few seconds". Code: once a
    second (`busyLogEvery`, `internal/blue/stall.go:294`).
12. **The framing line.** Old §6 item 7: added to every service answer on a link name. Code: only to
    answers of requests carried by a session, not by a key (`internal/blue/proxy.go:643-647`; the
    comment at 665-668 still says "every answer").
13. **Blue's own answers** carry `X-Content-Type-Options: nosniff` and `Referrer-Policy: no-referrer`
    on every restricted portal (`ownHeaders`, `internal/blue/linkpath.go:109`); old text gave
    `Referrer-Policy` to pages only. The 421 and the 503 when stopping carry none.
14. **Connections closed "within a second"** when a name stops being served (old §5): there is no such
    constant; it is synchronous at a grant, by a timer at expiry, with a one-minute backstop
    (`internal/blue/conns.go:273`).
15. **Displacement.** Old §10: red closes the displaced tunnel; code also bounds the telling to one
    second (`displaceWait`, `internal/red/portal.go:157`). Not a contradiction; stated now.
16. **Red's idle timeout.** Old §11: "Red has no idle timeout of its own." True for clients'
    connections; port 80 has 10 seconds (`internal/red/redirect.go:107-110`) and the tunnel 90.
17. **The 870 MB reckoning** of blue's worst memory (old §10) is not in code or a test; left out.

## Rules left out because they could not be confirmed

- The 870 MB reckoning above; the review's estimate that a pushed file holds "about 23" largest
  grants.
- Certificate retry delays "from one minute to six hours, eight attempts in the first hour" are the
  library's (certmagic), not portalgun's code; stated only as "the library's delays".
- That `--dial` keeps `tunnel.<zone>` as the name blue expects (inferred, stated briefly in §9).
- Safari: tested once by the owner (old §6, 2026-11-13); no automated test.

## Rules in the code the old text never stated

- `portalgun` exit status 3: the change is kept, the push did not go through (`internal/admin/admin.go:48`).
- The admin waits up to two seconds for its clock to pass the newest signing time (`maxSigningWait`,
  `internal/admin/sign.go:89`), and `Allocate` refuses equality too.
- `clockSlack` 300 s before `clock-behind` (`internal/blue/accept.go:12`).
- A ninth session on a connection: the request is aborted with no answer (`internal/blue/linkpath.go:218`).
- `maxRouteTarget` 8,192 bytes; an absolute-form target is never on a route (`internal/blue/route.go:21`).
- The default largest body of a route, 1 MiB (`defaultMaxBody`, `internal/admin/commands.go:390`).
- Port 80: path and query over 2,000 bytes are 400; `Authorization` in any letter case is 403.
- Red's status read-back drops reports, largest first, to fit 16 MB; at most 4,096 machines.
- `portal-red run` exits 1 when the DNS address cannot be bound at start; it retries only later opens.
- `portal-red` has no `help` command.
- The alarm queue's rooms (one per kind, four certificates, three links); conditions repeat daily,
  events never (`internal/blue/alarm.go`).
- `links full` alarm; `memory unsaved` alarm.
- Key prompt: echo, quit and suspend characters off (`internal/admin/keyinput.go`).
- Held-back applies only to names that were active; a pending name leaves nothing.
- The `gateway add` `--wait` default of ten minutes, polled every 30 seconds.
- The `wildcard-issuer --profile` flag; the short-lived profile only for the first authority.
- Report `counts.grants_refused` counts statements too.

## Manual pages and help text that disagree with the code

- `man/portalgun.1` 454-457: a closed wildcard's label is held back "until check and the certificates
  allow it": nothing releases it.
- `man/portalgun.1` 414-415, 541-542: states only that an open portal is refused beside a restricted
  one; the code refuses either order.
- `man/portalgun.1` 121-125: `--resolver` is for `verify` and `check`; `gateway add` uses it too.
- `man/portalgun.1` 389-393: the static CAA record is not said to carry `validationmethods=tls-alpn-01`.
- `man/portalgun.1` 923-929: `link list` omits the `payload` field.
- `man/portalgun.1` 278-281: `machine rm` also prints an active wildcard's three records.
- `man/portalgun.1` 1021-1028: `check`'s list omits counts risen, new state, displacements, failing
  certificates and missing certificates.
- `portalgun help` omits exit status 3 (the man page has it).
- `deploy/README.md`: the status line is `machine <m>: serves <name>: <open|restricted>, socket …`,
  not `serves <portal>: socket …`; "four timer units" are two services and two timers.
- `man/portal-red.8` 74-75: DNS answered "while it runs"; only once a pushed file is loaded.
- `man/portal-red.8` 162-164: red "tries again" when the DNS address cannot be bound at start; `run`
  exits 1 then.
- `man/portal-red.8` 22: "Red never ends TLS for a name": it ends TLS for `tunnel.<zone>`.
- `man/portal-red.8` 125: a `busy` or `size` push gets a refused answer and exit 0, not one fixed line.
- `man/portal-blue.1` 877-907: ALARMS lists `certificate` only; the code also raises `grant-overdue`,
  `refused`, `clock-behind`, `displaced`, `links unread|unsaved|full`, `memory unsaved`; and the daily
  repeat applies to conditions only.
- `man/portal-blue.1` 185-191: `--alarm` omits the clean-path, no-symlink and parent-directory rules,
  the empty environment, standard input and the 30-second stop.
- `man/portal-blue.1` 908-914: FILES omits `memory.json`, the envelopes, `config.json`, the account
  records.
- `man/portal-blue.1` 122-123: `setup` again "changes nothing" only once an account is recorded.
- `man/portal-blue.1` 25: "listens on no network port": blue holds one loopback port bound, never
  listening.
- Code comments: `internal/blue/blue.go:454-465` still describes `Referer` removal and
  `Referrer-Policy` on key requests (removed in phase O); `proxy.go:665-668` says the framing line is
  on every answer.
- Possibly: `internal/admin/host/portal-red.service` passes `--listen-dns ${PORTAL_RED_DNS}`; with no
  `dns.conf` systemd gives an empty argument, which red reads as no DNS address. Not tested.

## Rules in the new document believed to have no test

- §4: the grant's 30-day lifetime has a registry test; `credentials_until` at seven days has no
  dedicated `Proves` line found.
- §5: the wildcard probe name `probe.<label>` (no `Proves` line found by that word); the held loopback
  port's failure path.
- §6: the default 15-second links pass and one-minute socket walk (tests set their own); the 4,096
  spent-records boundary by name; `links full`; absolute-form targets on an open portal.
- §9: `--max-body` default of 1 MiB.
- §11: TLS 1.1 refused; the 503 while blue stops; `maxGateNames`; red's accept back-offs; the
  `portal-key-taken` reason in red's tests; the 1 GB memory limit (only a unit test of the file).
- §15: the operating order is shown by the smoke scripts, not a `Proves` comment.

## How the cited section numbers map

Each number keeps its broad subject: §4 architecture, §5 portals and certificates, §6 access, §7
state, §8 security, §9 commands, §10 formats, §11 limits and the data path, §12 keys, §13 testing,
§15 operating (was deliverables). Moved: old §8's wildcard responder and challenge rules (phase C) are
in §5 and §11; the number of names per machine in §5 and §11; reconnection and displacement (cited
as §5) in §10; old §14 (login providers) is folded into the new §14, "Not built, and decided". The
full table is `section-map.md`.
