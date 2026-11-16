#!/usr/bin/env bash
# The smoke script: the commands an operator types, run against the three
# built programs on one machine's loopback. See README.md.
#
# Two kinds of code live here. Everything between the lines marked
# "STAND-IN" is loopback scaffolding that a run on real machines replaces.
# Everything under "THE OPERATOR'S COMMANDS" is what an operator types.
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && git rev-parse --show-toplevel)
cd "$ROOT"
export PATH="$HOME/.local/go/bin:$PATH"

NAME=smoke.example.test
ZONE=example.test
STEP=start
PASSED=no
PIDS=()

if [ ! -x bin/pebble ] || [ ! -f bin/pebble-certs/pebble.minica.pem ]; then
	echo "smoke: bin/pebble is missing; run 'make tools'" >&2
	exit 1
fi

WORK=$(mktemp -d)
BIN=$WORK/bin
mkdir -p "$BIN"

# ---------------------------------------------------------------- bookkeeping

tails() {
	local f
	for f in red.log blue.log standin.log; do
		echo "--- tail of $f"
		tail -n 25 "$WORK/$f" 2>/dev/null || true
	done
}

cleanup() {
	local rc=$?
	trap - EXIT
	set +e
	if [ "$PASSED" != yes ]; then
		echo "smoke: FAILED at $STEP" >&2
		tails >&2
		[ "$rc" -eq 0 ] && rc=1
	fi
	local pid
	for pid in "${PIDS[@]}"; do kill "$pid" 2>/dev/null; done
	for pid in "${PIDS[@]}"; do wait "$pid" 2>/dev/null; done
	# Nothing started here may outlive it: wait briefly for stragglers.
	local i
	for i in 1 2 3 4 5 6 7 8 9 10; do
		pgrep -f "$WORK" >/dev/null || break
		sleep 0.5
	done
	if pgrep -f "$WORK" >/dev/null; then
		echo "smoke: processes left behind:" >&2
		pgrep -fa "$WORK" >&2
		pkill -9 -f "$WORK"
		[ "$rc" -eq 0 ] && rc=1
	fi
	rm -rf "$WORK"
	exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

step() { STEP=$1; }
ok() { echo "ok: $1"; }
# field WORD TEXT: the word after WORD in TEXT.
field() { printf '%s\n' "$2" | tr -s ' \t' '\n\n' | awk -v w="$1" 'f { print; exit } $0 == w { f = 1 }'; }
# freeport: a free loopback TCP port.
freeport() { python3 -I -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])'; }
background() { # LOGFILE COMMAND...
	local log=$1
	shift
	"$@" >"$WORK/$log" 2>&1 &
	PIDS+=("$!")
}

# ------------------------------------------------------------------- build

step "build"
CGO_ENABLED=0 go build -trimpath -o "$BIN/portalgun" ./cmd/portalgun
CGO_ENABLED=0 go build -trimpath -o "$BIN/portal-red" ./cmd/portal-red
CGO_ENABLED=0 go build -trimpath -o "$BIN/portal-blue" ./cmd/portal-blue
go build -o "$BIN/standin" ./test/smoke/standin
ok "built portalgun, portal-red and portal-blue without cgo"

# ======================================================================
# STAND-IN: what loopback lacks. Real machines replace this whole block
# with their own settings for the variables it ends with.
# ======================================================================

# Red binds this port some seconds from now. It is taken from below the
# range the kernel hands out by itself, so nothing else is given it meanwhile.
TLS_PORT=$(python3 -I -c 'import random, socket
while True:
    p = random.randrange(10000, 30000)
    s = socket.socket()
    try:
        s.bind(("127.0.0.1", p))
    except OSError:
        continue
    print(p)
    break')
mkdir "$WORK/standin-dir"
step "stand-in"
background standin.log "$BIN/standin" --dir "$WORK/standin-dir" --tls-port "$TLS_PORT"
for _ in $(seq 1 60); do
	[ -f "$WORK/standin-dir/ready.env" ] && break
	kill -0 "${PIDS[0]}" 2>/dev/null || { echo "smoke: the stand-in exited" >&2; exit 1; }
	sleep 1
done
[ -f "$WORK/standin-dir/ready.env" ]
# shellcheck disable=SC1091
. "$WORK/standin-dir/ready.env"
RECORDS=$WORK/standin-dir/caa-records
: >"$RECORDS"

# portalgun clears the environment of its ssh program except PATH, so the
# stand-in for ssh has its paths written in. It ignores every option and
# runs the push receiver as the locked account's command would. As ssh does,
# it joins the words after the destination with one space: that is the
# remote command, `push <what it replaces>` or `status`.
SPOOL=$WORK/spool
cat >"$WORK/fake-ssh" <<FAKE
#!/bin/sh
while [ "\$#" -gt 0 ] && [ "\$1" != "--" ]; do shift; done
shift 2
SSH_ORIGINAL_COMMAND="\$*" exec "$BIN/portal-red" receive --spool "$SPOOL"
FAKE
chmod 0700 "$WORK/fake-ssh"

# The service the machine will publish: a directory with one known file.
SERVICE_PORT=$(freeport)
mkdir "$WORK/www"
KNOWN=hello.txt
printf 'smoke service content\n' >"$WORK/www/$KNOWN"
background service.log python3 -I -m http.server "$SERVICE_PORT" --bind 127.0.0.1 --directory "$WORK/www"

# What the operator's commands below use. On real machines these name the
# real SSH program, a public resolver, the authority's staging directory
# and the public host's real address.
SSH_PROGRAM=$WORK/fake-ssh
RESOLVER=$DOH_URL
RESOLVER_ROOTS=$DOH_ROOT
AUTHORITY=$AUTHORITY_URL
AUTHORITY_ROOTS=$AUTHORITY_API_ROOT
RED_SSH_DESTINATION=push@public.example.test
RED_LISTEN=127.0.0.1:$TLS_PORT # where red listens, and where blue dials
publish_caa() { printf '%s %s\n' "$NAME" "$1" >>"$RECORDS"; } # "publishing" the record
# curl at the public name: a request reaches red on its own TLS port.
fetch() {
	curl --silent --fail --max-time 5 --cacert "$AUTHORITY_ISSUER_ROOT" \
		--connect-to "$NAME:443:127.0.0.1:$TLS_PORT" "https://$NAME/$KNOWN"
}

# ======================================================================
# THE OPERATOR'S COMMANDS
# ======================================================================

portalgun() {
	"$BIN/portalgun" --dir "$WORK/admin" --ssh "$SSH_PROGRAM" \
		--resolver "$RESOLVER" --resolver-roots "$RESOLVER_ROOTS" "$@"
}

step "gateway add (admin)"
out=$(portalgun gateway add red1 "$RED_SSH_DESTINATION" --zone "$ZONE" --by-hand)
ADMIN_KEY=$(field --admin-key "$out")
[ -n "$ADMIN_KEY" ]
ok "portalgun gateway add printed the admin key"

step "portal-red init"
TUNNEL_KEY=$("$BIN/portal-red" init --zone "$ZONE" --admin-key "$ADMIN_KEY" --state "$WORK/red-state")
[ -n "$TUNNEL_KEY" ]
ok "portal-red init printed the tunnel key"

step "portal-red run"
background red.log "$BIN/portal-red" run --state "$WORK/red-state" --spool "$SPOOL" --listen "$RED_LISTEN" --listen-http ""
ok "portal-red is running"

step "gateway add --prepared"
portalgun gateway add red1 "$RED_SSH_DESTINATION" --zone "$ZONE" --prepared "$TUNNEL_KEY" >/dev/null
ok "portalgun knows the tunnel key and pushed"

# This gateway was prepared by hand, so gateway upgrade, which needs the host
# gateway add prepared and the SSH key it recorded, refuses it before any session.
step "gateway upgrade"
out=$(portalgun gateway upgrade red1 "$RED_SSH_DESTINATION" --show)
grep -qF 'portalgun gateway upgrade' <<<"$out"
if portalgun gateway upgrade red1 "$RED_SSH_DESTINATION" --binary "$BIN/portal-red" 2>"$WORK/upgrade.err"; then
	echo "smoke: gateway upgrade took a gateway prepared by hand" >&2
	exit 1
fi
grep -qF 'was not prepared by `gateway add`' "$WORK/upgrade.err"
ok "portalgun gateway upgrade shows what it runs, and refuses a gateway prepared by hand"

step "gateway show"
INVITE=$(portalgun gateway show red1)
[ -n "$INVITE" ]
ok "portalgun gateway show printed an invite"

step "portal-blue setup"
PAIR=$("$BIN/portal-blue" setup "$INVITE" --agree-tos --state "$WORK/blue-state" \
	--authority "$AUTHORITY" --authority-roots "$AUTHORITY_ROOTS")
[ -n "$PAIR" ]
ok "portal-blue setup printed a pairing string"

step "machine add"
portalgun machine add private --gateway red1 --pair "$PAIR" >/dev/null
ok "portalgun machine add"

step "portal-blue run"
mkdir -m 0700 "$WORK/run"
SOCKET=$WORK/run/control.sock
background blue.log "$BIN/portal-blue" run --state "$WORK/blue-state" --control "$SOCKET" --dial "$RED_LISTEN"
ok "portal-blue is running"

step "open"
out=$(portalgun open --on private --name smoke --to "port:$SERVICE_PORT" --access public)
CAA_VALUE=$(printf '%s\n' "$out" | sed -n "s/^$NAME\\. CAA 0 issue \"\\(.*\\)\"\$/\\1/p" | head -n 1)
[ -n "$CAA_VALUE" ]
ok "portalgun open printed a CAA record"

step "verify (before the record is published)"
rc=0
portalgun verify "$NAME" >/dev/null 2>&1 || rc=$?
[ "$rc" -eq 1 ]
ok "verify refuses without the CAA record (exit 1)"

step "verify (after)"
publish_caa "$CAA_VALUE"
portalgun verify "$NAME" >/dev/null
ok "verify succeeds once the record is published"

step "the name is served"
served=no
for _ in $(seq 1 60); do
	if body=$(fetch 2>/dev/null) && [ "$body" = "smoke service content" ]; then
		served=yes
		break
	fi
	sleep 1
done
[ "$served" = yes ]
ok "https://$NAME/$KNOWN returned the service's file"

step "portal-blue portals"
out=$("$BIN/portal-blue" portals --control "$SOCKET")
printf '%s\n' "$out" | grep -q "$NAME"
ok "portal-blue portals shows $NAME"

# On loopback every program runs as one account, and that account is blue's
# own, which may not ask: the request's flow itself, with an asking account
# and a socket named after it, is in test/e2e (TestAskEndToEnd) and on real
# machines in real-ask.sh. Here the operator sees the refusal and the admin's
# side with nothing pending.
step "ask (as the service's own account)"
code=0
"$BIN/portal-blue" ask --name asked --to "port:$SERVICE_PORT" --access public --control "$SOCKET" \
	>"$WORK/ask.out" 2>"$WORK/ask.err" || code=$?
[ "$code" -eq 1 ] && [ ! -s "$WORK/ask.out" ]
grep -qxF "portal-blue: this account may not ask for a portal: root, nobody, the service's own account and an account without exactly one entry in the account file cannot" "$WORK/ask.err"
code=0
"$BIN/portal-blue" ask --cancel 0123abcd --control "$SOCKET" >"$WORK/ask.out" 2>"$WORK/ask.err" || code=$?
[ "$code" -eq 1 ] && grep -qF "no single pending request of this account matches that" "$WORK/ask.err"
ok "portal-blue ask is refused to the service's own account, and ask --cancel finds nothing to withdraw"

step "requests and approve (nothing pending)"
out=$(portalgun requests)
[ -z "$out" ]
code=0
portalgun approve private/0123abcd </dev/null >"$WORK/approve.out" 2>"$WORK/approve.err" || code=$?
[ "$code" -eq 1 ] && [ ! -s "$WORK/approve.out" ]
grep -qxF "portalgun: refused: the machine's newest report holds no such request" "$WORK/approve.err"
ok "portalgun requests lists nothing, and approve refuses a request the machine does not hold"

step "list"
out=$(portalgun list)
printf '%s\n' "$out" | grep "$NAME" | grep -q active
ok "portalgun list shows $NAME active"

step "status"
out=$(portalgun status)
printf '%s\n' "$out" | grep -q "private"
ok "portalgun status shows the machine"

step "check (healthy)"
# The zone's own CAA record, which forbids all issuance; on a real zone it
# is published before the public host is recorded.
printf '%s %s\n' "$ZONE" ";" >>"$RECORDS"
healthy=no
for _ in $(seq 1 40); do
	# Blue's report with its certificate arrives within some seconds.
	if out=$(portalgun check); then
		healthy=yes
		break
	fi
	sleep 1
done
[ "$healthy" = yes ] || { printf '%s\n' "$out" >&2; false; }
ok "portalgun check finds nothing that needs attention"

step "check (a changed CAA record)"
NOTIFY=$WORK/notify
NOTIFIED=$WORK/notified
printf '#!/bin/sh\ncat > %s\n' "$NOTIFIED" >"$NOTIFY"
chmod 700 "$NOTIFY"
cp "$RECORDS" "$RECORDS.good"
printf '%s %s\n%s %s\n' "$ZONE" ";" "$NAME" "ca.example.test" >"$RECORDS"
code=0
portalgun check --notify "$NOTIFY" >/dev/null || code=$?
[ "$code" -eq 1 ]
grep -q "portal $NAME" "$NOTIFIED"
cp "$RECORDS.good" "$RECORDS"
portalgun check >/dev/null
ok "a changed CAA record fails check and reaches the notify program; restored, check passes"

step "close"
portalgun close "$NAME" >/dev/null
gone=no
for _ in $(seq 1 20); do
	if ! fetch >/dev/null 2>&1; then
		gone=yes
		break
	fi
	sleep 1
done
[ "$gone" = yes ]
ok "after close the name is no longer served"

step "push"
out=$(portalgun push)
printf '%s\n' "$out" | grep -q accepted
ok "portalgun push exits 0 and says accepted"

PASSED=yes
echo "smoke: passed"
