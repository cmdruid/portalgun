#!/usr/bin/env bash
# The mixed-version smoke: this tree's portalgun against a previous build's
# portal-red and portal-blue, then with each replaced by this tree's in the
# order of an upgrade (gateway, then machine), on one machine's loopback.
#
#   test/smoke/mixed.sh <directory of the previous build's programs>
#
# The directory holds portal-red and portal-blue as built before phase M.
# The old programs are driven with their own command words: the build of
# phase K names `portal-blue init`, `run --socket` and `names` what this
# tree names `setup`, `run --control` and `portals`. Not wired into make.
#
# What it shows: a named public portal opened, verified, pushed and served
# through the old programs, with status and check clean; an unlisted portal
# for an account other than the wildcard's (which needs grant format 2)
# refused while the gateway is old, with the gateway's sentence; refused
# while the machine is old, with the machine's; and accepted, pushed and
# held by the machine once both are new and `status` has kept the new
# machine's report. The named portal is served throughout.
set -euo pipefail

if [ "$#" -ne 1 ] || [ ! -x "$1/portal-red" ] || [ ! -x "$1/portal-blue" ]; then
	echo "usage: test/smoke/mixed.sh <directory with the previous build's portal-red and portal-blue>" >&2
	exit 2
fi
OLD=$(cd "$1" && pwd)

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && git rev-parse --show-toplevel)
cd "$ROOT"
export PATH="$HOME/.local/go/bin:$PATH"

NAME=smoke.example.test
ZONE=example.test
WILD=apps
STEP=start
PASSED=no
PIDS=()

if [ ! -x bin/pebble ] || [ ! -f bin/pebble-certs/pebble.minica.pem ]; then
	echo "mixed: bin/pebble is missing; run 'make tools'" >&2
	exit 1
fi

WORK=$(mktemp -d)
BIN=$WORK/bin
mkdir -p "$BIN"

# ---------------------------------------------------------------- bookkeeping

tails() {
	local f
	for f in red-old.log red-new.log blue-old.log blue-new.log standin.log; do
		[ -f "$WORK/$f" ] || continue
		echo "--- tail of $f"
		tail -n 25 "$WORK/$f" 2>/dev/null || true
	done
}

cleanup() {
	local rc=$?
	trap - EXIT
	set +e
	if [ "$PASSED" != yes ]; then
		echo "mixed: FAILED at $STEP" >&2
		tails >&2
		[ "$rc" -eq 0 ] && rc=1
	fi
	local pid
	for pid in "${PIDS[@]}"; do kill "$pid" 2>/dev/null; done
	for pid in "${PIDS[@]}"; do wait "$pid" 2>/dev/null; done
	local i
	for i in 1 2 3 4 5 6 7 8 9 10; do
		pgrep -f "$WORK" >/dev/null || break
		sleep 0.5
	done
	if pgrep -f "$WORK" >/dev/null; then
		echo "mixed: processes left behind:" >&2
		pgrep -fa "$WORK" >&2
		pkill -9 -f "$WORK"
		[ "$rc" -eq 0 ] && rc=1
	fi
	# MIXED_LOGS=<dir> keeps the programs' logs there.
	if [ -n "${MIXED_LOGS:-}" ]; then
		mkdir -p "$MIXED_LOGS" && cp "$WORK"/*.log "$MIXED_LOGS"/
	fi
	rm -rf "$WORK"
	exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

step() { STEP=$1; }
ok() { echo "ok: $1"; }
field() { printf '%s\n' "$2" | tr -s ' \t' '\n\n' | awk -v w="$1" 'f { print; exit } $0 == w { f = 1 }'; }
freeport() { python3 -I -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])'; }
# background LOGFILE COMMAND...: starts COMMAND and sets LAST_PID.
background() {
	local log=$1
	shift
	"$@" >"$WORK/$log" 2>&1 &
	LAST_PID=$!
	PIDS+=("$LAST_PID")
}
# stop PID: stops one program started by background, and waits for it.
stop() {
	kill "$1" 2>/dev/null || true
	wait "$1" 2>/dev/null || true
}

# ------------------------------------------------------------------- build

step "build"
CGO_ENABLED=0 go build -trimpath -o "$BIN/portalgun" ./cmd/portalgun
CGO_ENABLED=0 go build -trimpath -o "$BIN/portal-red" ./cmd/portal-red
CGO_ENABLED=0 go build -trimpath -o "$BIN/portal-blue" ./cmd/portal-blue
go build -o "$BIN/standin" ./test/smoke/standin
ok "built this tree's programs; the old ones are in $OLD"

# ======================================================================
# STAND-IN, as in smoke.sh.
# ======================================================================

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
STANDIN_PID=$LAST_PID
for _ in $(seq 1 60); do
	[ -f "$WORK/standin-dir/ready.env" ] && break
	kill -0 "$STANDIN_PID" 2>/dev/null || { echo "mixed: the stand-in exited" >&2; exit 1; }
	sleep 1
done
[ -f "$WORK/standin-dir/ready.env" ]
# shellcheck disable=SC1091
. "$WORK/standin-dir/ready.env"
RECORDS=$WORK/standin-dir/caa-records
: >"$RECORDS"

# The fake ssh runs whichever portal-red is the gateway's now: the link
# $WORK/red-bin/portal-red, which the upgrade below points elsewhere.
SPOOL=$WORK/spool
mkdir "$WORK/red-bin"
ln -s "$OLD/portal-red" "$WORK/red-bin/portal-red"
cat >"$WORK/fake-ssh" <<FAKE
#!/bin/sh
while [ "\$#" -gt 0 ] && [ "\$1" != "--" ]; do shift; done
shift 2
SSH_ORIGINAL_COMMAND="\$*" exec "$WORK/red-bin/portal-red" receive --spool "$SPOOL"
FAKE
chmod 0700 "$WORK/fake-ssh"

SERVICE_PORT=$(freeport)
mkdir "$WORK/www"
KNOWN=hello.txt
printf 'smoke service content\n' >"$WORK/www/$KNOWN"
background service.log python3 -I -m http.server "$SERVICE_PORT" --bind 127.0.0.1 --directory "$WORK/www"
# The unlisted portal's port: nothing need listen there for it to be held.
OTHER_PORT=$(freeport)

SSH_PROGRAM=$WORK/fake-ssh
RESOLVER=$DOH_URL
RESOLVER_ROOTS=$DOH_ROOT
AUTHORITY=$AUTHORITY_URL
AUTHORITY_ROOTS=$AUTHORITY_API_ROOT
RED_SSH_DESTINATION=push@public.example.test
RED_LISTEN=127.0.0.1:$TLS_PORT
fetch() {
	curl --silent --fail --max-time 5 --cacert "$AUTHORITY_ISSUER_ROOT" \
		--connect-to "$NAME:443:127.0.0.1:$TLS_PORT" "https://$NAME/$KNOWN"
}
served() {
	local _
	for _ in $(seq 1 60); do
		if body=$(fetch 2>/dev/null) && [ "$body" = "smoke service content" ]; then
			return 0
		fi
		sleep 1
	done
	return 1
}
# The wildcard's account is the one running this script; the other account
# is daemon, which every Debian-like machine has. Both are real, so blue
# finds them in its account file.
W_ACCOUNT="$(id -un):$(id -u)"
X_ACCOUNT=$(awk -F: '$1 == "daemon" { print $1 ":" $3 }' /etc/passwd)
[ -n "$X_ACCOUNT" ] || { echo "mixed: this machine has no account daemon" >&2; exit 1; }

# ======================================================================
# THE OPERATOR'S COMMANDS
# ======================================================================

portalgun() {
	"$BIN/portalgun" --dir "$WORK/admin" --ssh "$SSH_PROGRAM" \
		--resolver "$RESOLVER" --resolver-roots "$RESOLVER_ROOTS" "$@"
}
# The command that needs grant format 2: an unlisted portal of an account
# other than the wildcard's.
open_other() {
	portalgun open --on private --to "port:$OTHER_PORT" --access link --account "$X_ACCOUNT"
}
# refused_unchanged SENTENCE: open_other is refused with exactly SENTENCE,
# and the registry's names and the gateway's spool are as they were.
refused_unchanged() {
	local want=$1 before spool_before rc=0
	before=$(portalgun list)
	spool_before=$(find "$SPOOL" -type f -exec sha256sum {} + | sort)
	open_other >"$WORK/open.out" 2>"$WORK/open.err" || rc=$?
	if [ "$rc" -ne 1 ] || [ "$(cat "$WORK/open.err")" != "portalgun: $want" ] || [ -s "$WORK/open.out" ]; then
		echo "mixed: open for another account: exit $rc" >&2
		cat "$WORK/open.out" "$WORK/open.err" >&2
		return 1
	fi
	[ "$(portalgun list)" = "$before" ] || { echo "mixed: the refused open changed the names" >&2; return 1; }
	[ "$(find "$SPOOL" -type f -exec sha256sum {} + | sort)" = "$spool_before" ] ||
		{ echo "mixed: the refused open pushed" >&2; return 1; }
}
# fresh_report SINCE: status shows a report of the machine made at SINCE
# (UTC, as status prints it) or later: the gateway passed it on and the admin
# took it.
fresh_report() {
	local since=$1 made _
	for _ in $(seq 1 60); do
		made=$({ portalgun status 2>/dev/null || true; } | sed -n 's/^machine private: newest report made \([^,]*\),.*/\1/p')
		if [ -n "$made" ] && [[ ! "$made" < "$since" ]]; then
			return 0
		fi
		sleep 1
	done
	echo "mixed: no report of the machine made since $since (newest: ${made:-none})" >&2
	return 1
}
push_accepted() {
	local out
	out=$(portalgun push)
	printf '%s\n' "$out" | grep -q accepted || { printf '%s\n' "$out" >&2; return 1; }
}

# ---------------------------------------- the old gateway and the old machine

step "old portal-red init and run"
out=$(portalgun gateway add red1 "$RED_SSH_DESTINATION" --zone "$ZONE" --by-hand)
ADMIN_KEY=$(field --admin-key "$out")
[ -n "$ADMIN_KEY" ]
TUNNEL_KEY=$("$OLD/portal-red" init --zone "$ZONE" --admin-key "$ADMIN_KEY" --state "$WORK/red-state")
[ -n "$TUNNEL_KEY" ]
background red-old.log "$OLD/portal-red" run --state "$WORK/red-state" --spool "$SPOOL" --listen "$RED_LISTEN" --listen-http ""
RED_PID=$LAST_PID
portalgun gateway add red1 "$RED_SSH_DESTINATION" --zone "$ZONE" --prepared "$TUNNEL_KEY" >/dev/null
ok "the old portal-red is prepared and took the new admin's first push"

step "old portal-blue init and run"
INVITE=$(portalgun gateway show red1)
PAIR=$("$OLD/portal-blue" init "$INVITE" --agree-tos --state "$WORK/blue-state" \
	--authority "$AUTHORITY" --authority-roots "$AUTHORITY_ROOTS")
[ -n "$PAIR" ]
portalgun machine add private --gateway red1 --pair "$PAIR" >/dev/null
mkdir -m 0700 "$WORK/run"
SOCKET=$WORK/run/control.sock
background blue-old.log "$OLD/portal-blue" run --state "$WORK/blue-state" --socket "$SOCKET" --dial "$RED_LISTEN"
BLUE_PID=$LAST_PID
ok "the old portal-blue is paired by the new admin and running"

step "open, verify and serve a named portal (old gateway, old machine)"
out=$(portalgun open --on private --name smoke --to "port:$SERVICE_PORT" --access public)
CAA_VALUE=$(printf '%s\n' "$out" | sed -n "s/^$NAME\\. CAA 0 issue \"\\(.*\\)\"\$/\\1/p" | head -n 1)
[ -n "$CAA_VALUE" ]
printf '%s %s\n' "$NAME" "$CAA_VALUE" >>"$RECORDS"
portalgun verify "$NAME" >/dev/null
served
push_accepted
"$OLD/portal-blue" names --socket "$SOCKET" | grep -q "$NAME"
ok "https://$NAME/ is served through the old programs; push says accepted; the old portal-blue names it"

step "status and check (old gateway, old machine)"
portalgun status | grep -q private
printf '%s %s\n' "$ZONE" ";" >>"$RECORDS"
healthy=no
for _ in $(seq 1 40); do
	if out=$(portalgun check 2>&1); then
		healthy=yes
		break
	fi
	sleep 1
done
[ "$healthy" = yes ] || { printf '%s\n' "$out" >&2; false; }
ok "portalgun status shows the machine; check finds nothing that needs attention"

step "a wildcard (old gateway, old machine)"
out=$(portalgun machine wildcard private --label "$WILD" --account "$W_ACCOUNT")
WILD_CAA=$(printf '%s\n' "$out" | sed -n "s/^$WILD\\.$ZONE\\. CAA 0 issue \"\\(.*\\)\"\$/\\1/p" | head -n 1)
[ -n "$WILD_CAA" ] || { printf '%s\n' "$out" >&2; false; }
printf '%s.%s %s\n' "$WILD" "$ZONE" "$WILD_CAA" >>"$RECORDS"
portalgun verify "*.$WILD.$ZONE" >/dev/null
push_accepted
ok "the wildcard of $W_ACCOUNT is active and pushed in format 1, accepted by the old gateway"

step "an unlisted portal for another account (old gateway)"
refused_unchanged "refused: the gateway does not read this yet; upgrade it with portalgun gateway upgrade, then run portalgun push"
ok "open --account $X_ACCOUNT is refused with the gateway's sentence and changes nothing"

# ------------------------------------------------- the gateway is replaced

step "replace portal-red"
stop "$RED_PID"
SINCE=$(date -u +%Y-%m-%dT%H:%M:%SZ)
ln -sfn "$BIN/portal-red" "$WORK/red-bin/portal-red"
background red-new.log "$BIN/portal-red" run --state "$WORK/red-state" --spool "$SPOOL" --listen "$RED_LISTEN" --listen-http ""
RED_PID=$LAST_PID
push_accepted
served
fresh_report "$SINCE"
ok "the new portal-red took a push, serves $NAME to the old portal-blue and passes on its report"

step "an unlisted portal for another account (new gateway, old machine)"
refused_unchanged "refused: portal-blue on private does not read this yet: upgrade it, then run portalgun status"
ok "open --account $X_ACCOUNT is refused with the machine's sentence and changes nothing"

# ------------------------------------------------- the machine is replaced

step "replace portal-blue"
stop "$BLUE_PID"
SINCE=$(date -u +%Y-%m-%dT%H:%M:%SZ)
background blue-new.log "$BIN/portal-blue" run --state "$WORK/blue-state" --control "$SOCKET" --dial "$RED_LISTEN"
BLUE_PID=$LAST_PID
served
fresh_report "$SINCE"
ok "the new portal-blue serves $NAME from the old one's state, and its report reaches the admin"

step "an unlisted portal for another account (new gateway, new machine)"
opened=no
for _ in $(seq 1 60); do
	portalgun status >/dev/null || true
	if out=$(open_other 2>"$WORK/open.err"); then
		opened=yes
		break
	fi
	grep -qF "does not read this yet: upgrade it, then run portalgun status" "$WORK/open.err" ||
		{ cat "$WORK/open.err" >&2; false; }
	sleep 1
done
[ "$opened" = yes ] || { cat "$WORK/open.err" >&2; false; }
DOOR=$(printf '%s\n' "$out" | grep -E "^[a-z2-7]{26}\\.$WILD\\.$ZONE\$" | head -n 1)
[ -n "$DOOR" ] || { printf '%s\n' "$out" >&2; false; }
push_accepted
held=no
for _ in $(seq 1 30); do
	if "$BIN/portal-blue" portals --control "$SOCKET" 2>/dev/null | grep -q "^$DOOR "; then
		held=yes
		break
	fi
	sleep 1
done
[ "$held" = yes ] || { "$BIN/portal-blue" portals --control "$SOCKET" >&2; false; }
served
ok "after status, open --account $X_ACCOUNT is accepted, pushed, and the new portal-blue lists $DOOR; $NAME still served"

PASSED=yes
echo "mixed: passed"
