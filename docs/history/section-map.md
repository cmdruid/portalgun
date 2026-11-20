# Test comments and the new specification

Tests carry `// Proves SPEC §N (…): <rule>`. Those written before 2026-11-18 cite
`SPEC-through-phase-O.md`. This table says where each form's rules now stand in `docs/SPEC.md`.
Counts are of comments in `*.go` and `*.sh` files on 2026-11-18 (`git grep -o 'Proves SPEC §…'`);
a comment that names two sections (`§5, §10`) is counted under the first. The tests are not edited.

## Unlabelled forms

Each old number keeps its broad subject in the new document, so these stay roughly true.

| Form | Count | Old subject | New place |
|---|---|---|---|
| `§4` (and `§4 "Pairing"` 12, `"serial numbers"` 4, `"Real browsers"` 3, other quoted 5) | 246 | architecture: grants, acceptance, time floor, serials, statement, pairing, reports | §4, same subjects; "Real browsers" (TLS through the tunnel) is §10 "The tunnel" and §11 |
| `§5` (and `"Certificates"` 4, `"Names"` 2) | 262 | names, wildcards, certificates, displacement, the handshake's name | §5; reconnection and displacement moved to §10 "The tunnel" |
| `§6` | 273 | magic links: the exchange, sessions, the cross-site rule, what the service receives | §6 "The exchange", "Sessions", "What protects a link and its session", "What a service behind a portal receives" |
| `§7` | 39 | state directories | §7 |
| `§8` (and `(rule 5)` 3) | 251 | security model; also the wildcard's responder, challenges and limits of phase C | §8; responder and challenges: §5 "Certificates" and §11 "Red's limits"; names per machine: §5 "Names" and §11 "Sizes"; old rule 5 (red refuses what it sees is not granted) is new standing rule 4 |
| `§9` (and quoted 9) | 403 | commands, `check`, `status`, `verify`, blue's alarm, notify program, accounts and confinement | §9; confinement of units: §6 "Destinations" and §15 |
| `§10` (and `"Tunnel handshake"` 2, `"Inside the tunnel"` 1) | 491 | formats, envelopes, the pushed file, red's acceptance, the tunnel | §10 |
| `§11` (and `"A full house"` 1) | 244 | limits; request and answer shape on the data path | §11 "The data path", "Blue's limits", "Red's limits", "Sizes" |
| `§12` | 57 | signing key, TPM | §12 |
| `§13`, `§13 (testing)` | 30 | testing; the server's fixed timeouts | §13; the timeouts themselves are §11 |
| `§13 ("every answer blue gives by itself, with its header")` | 1 | blue's own answers | §11 "The data path" |
| `§15`, `§15 (phase B, step B2)` | 3 | deliverables; set up by commands alone | §15 "Operating it" |

## Labelled forms

| Form | Count | New place |
|---|---|---|
| `§4`, `§5`, `§6`, `§8`, `§9`, `§10`, `§11` `("Proposed for phase P")`, with the proposal's rule numbers `P-A1`…, `P-B1`…, `P-C1`…, `D-1`… | 311 (on 2026-11-19) | `release` and the hold-back (P-A): §5 "A name taken back", §8 "Accepted exposures", §9 `release`, `list --held`. `set` (P-B): §5 "Open and restricted", §6 "Sessions", §9 `set`, §10 "The tunnel" (the cut on a changed entry). The wildcard portal (P-C): §5 "Names", "Pending and active", "The wildcard and its issuer", "Certificates"; §6 "The order of checks" (the sibling `Host` rule), "What a service behind a portal receives"; §8 standing rule 4, "A hostile visitor", "Accepted exposures"; §9 `open --wildcard`, `set`, `close`, `list`, `status`, `check`; §10 "The grant", "The report", "The tunnel" (routing, pace, window budget); §11 "Red's limits", "Sizes". Sockets only and the machine's choices (P-D, D-1 to D-6, D-9, D-14): §4 "Signed grants" (the sockets-only refusal), "Pairing", "Reports"; §6 "Destinations" (sockets only, `directory replaced`, the directory rule); §9 `machine add`, `machine list`, `issuer-account`, pasted lines, `portal-blue setup`, `check`; §10 "Pairing strings". Stage (iii)'s rules, built: no bound port (D-5): §5 "Certificates"; the unit and its drop-ins (D-7, D-8, D-11): §15 "Blue's unit"; what blue opens and resolves (D-10, D-11): §7; the relay (D-12, D-13): §4 "Signed grants", §5 "Certificates", §10 "The relay request", §11 "Red's limits" (port 80); the self-test (D-14) and what the unit leaves in reach: §8 "The confined machine", §9 `portal-blue run`; the alarm program (D-15): §9 and `deploy/README.md`. Abstract sockets: §14 |
| `§6 ("Proposed for phase N")`, with `N-27`, `N-31`, `N-42`, `N-45`, `V-5` to `V-17` | 293 | §6 "Destinations" (sockets, ports), "Keys", "Links", "The window" (window, spent record, `links_from`, lost files); §9 (`open`, short names N-34, `list` N-39, `status` N-40); §10 (format, grant fields); §11 "Sizes" |
| `§6 ("Proposed for phase O")`, with `"Versions"` | 221 | §5 "Open and restricted"; §6 "The order of checks", "Keys"; §9 `key add`, `key generate`, `link generate`; §10 "Versions"; §11 port 80 and "Sizes"; §15 "Upgrading" |
| `§6 ("The consumer's certificate")` | 68 | §5 "The wildcard and its issuer" and "Certificates" |
| `§6 ("Proposed for phase K")` | 28 | the route: §6 "The order of checks"; override headers: §11 "The data path"; keys in flight: §11 "Blue's limits". Path keys, payloads on keys and the directory of sockets are gone |
| `§6 ("Before phase B is built", item 5/6/7/8 and 9)` | 15 | item 5: §6 "Keys", "Links"; item 6: §4 "Blue's time"; item 7: §11 blue's own answers; items 8, 9: §6 "The exchange", §4 "Signed grants" (a grant takes effect unsaved) |
| `§6 (Proposed, "when blue cannot save its state")`, `(Proposed, item 6)` | 2 | §4 "Signed grants"; §4 "Blue's time" |
| `§6 ("What protects a link and its session")` | 2 | §6, same heading |
| `§6 ("a change to the name ends its links")` | 1 | §6 "Sessions" (a grant ends sessions whose portal changed) |
| `§6 ("Proposed for phase M")` | 1 | §5 "Names" (unlisted names); accounts are gone |
| `§9 ("Proposed for phase L")` | 16 | §9 "Rules for every program" (usage, help, exit statuses) and `Next:` lines; §5 "Names" (forms of `--name`) |
| `§9 (proposed, "Blue's alarm, exactly")`, `§9 "Blue's alarm, exactly"`, `(… the links kind)` | 14 | §9 "Blue's alarm" |
| `§9 (Proposed, the invite and the pairing string)`, `(Proposed, \`portal-blue setup\`)` | 6 | §10 "Pairing strings"; §9 `setup` |
| `§9 (proposed, "When blue reports")` | 2 | §4 "Reports" |
| `§9 (proposed, "The notify command and blue's alarm command")` | 1 | §9 "The notify program" |
| `§9 (plan step C6)`, `§8 (plan step C6)` | 2 | §5 "Certificates" (the wildcard's retries), §9 `status` |
| `§8 ("The most names a machine holds")` | 6 | §5 "Names" and §11 "Sizes" (40, `grant.MaxNames`; measured report) |
| `§8 ("The responder's limits")`, `("The responder's answers")`, `("Where the responder listens")` | 4 | §11 "Red's limits" (the DNS responder) and §9 `portal-red run` |
| `§8 ("Proposed for names under a wildcard")` | 1 | §5 "Names" and "Pending and active" |
| `§8 ("A value is sent again when the tunnel comes back …")` | 1 | §5 "Certificates" |
| `§4 ("blue signs its reports", with this version's SendTimeout)` | 1 | §4 "Reports" |

Superseded rules that some old comments may still name (accounts, requests and approval, random
names and `map`, the shared directory of sockets, the kernel's questions about who listens, keys in
the path, four access words, format negotiation, `upgrade-registry`, blue's control socket) are not in
the new document: their code is gone, and a test that still cites one proves the rule that replaced it.

## Rules a sample found only implied or absent (2026-11-18)

An independent review followed one comment per package into the new document and found seven rules
that it stated only by implication or not at all. Each is now stated:

| Rule (test) | Where `docs/SPEC.md` states it |
|---|---|
| Red says nothing of DNS with no address and no wildcard (`internal/red/wildcard_challenge_test.go`) | §11 "The DNS responder" |
| The expectation of a push is exactly 43 characters (`internal/redcmd/redcmd_test.go`) | §10 "A push says what it replaces" |
| A wildcard is not a name (`internal/names/names_test.go`) | §5 "Names", "what counts as a name" |
| A subdirectory of a state directory is private (`internal/state/state_test.go`) | §7, on the one state directory for each program |
| The rules of an issued record (`internal/registry/v2_test.go`) | §4 "Reports" (what the admin records before a push) |
| A manual page is plain ASCII, lines of at most 100 characters (`internal/bluecmd/man_test.go`) | §13 |
| An empty DNS answer carries the SOA in its authority section (`internal/dnsanswer/dnsanswer_test.go`) | §11 "The DNS responder" |

A test of the `[cut]` marker on a value shown cut (`internal/admin/judge_test.go`) is now in §8, "Who
is trusted with what". Some subjects have moved since the old numbers were written (pairing, cited as
§9, is §10; the DNS responder, cited as §8, is §11): rely on this map, not on the number alone.
