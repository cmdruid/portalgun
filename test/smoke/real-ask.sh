#!/usr/bin/env bash
# The smoke script for `portal-blue ask` on real machines: an account asks for
# an unlisted portal with key access to a service on a Unix socket named after
# it, the admin lists and approves the request, and the account makes a key
# that reaches its service. It checks with real accounts and the real kernel
# what test/e2e/ask_test.go (TestAskEndToEnd) can check on loopback only with
# accounts played. See README.md and real.env.example.
#
#   test/smoke/real-ask.sh --prepare   on the private machine: the two
#                                      throwaway accounts ASK_ACCOUNT and
#                                      ASK_OTHER, both in the portal-blue group
#                                      (so they may use the control socket),
#                                      and ASK_ACCOUNT's test service on
#                                      /run/portal-blue-sockets/<ASK_ACCOUNT>-ask.sock
#   test/smoke/real-ask.sh             ask, refuse what must be refused,
#                                      list, approve, make a key and use it,
#                                      withdraw a second request by its id
#   test/smoke/real-ask.sh --remove    revoke the keys, close the portal,
#                                      withdraw what is pending, stop the test
#                                      services, remove the sockets, the
#                                      accounts and the unit
#
# What it proves, in order: (i) ASK_ACCOUNT's `ask --to socket:<A>-ask
# --access key --route GET:<ASK_ROUTE>` with no --name is accepted; (ii)
# ASK_OTHER asking for that socket is refused as "not named after" it; (iii) a
# socket named after ASK_ACCOUNT, its file ASK_ACCOUNT's, but accepted by
# ASK_OTHER's process, is refused to ASK_ACCOUNT (staged as root: ASK_OTHER's
# service makes the socket, root gives the file to ASK_ACCOUNT, as
# real-keys.sh stages its bystander's socket as root); (iv) the admin lists
# the request with every column and approves it with --yes, and the portal
# appears in `portal-blue portals` for ASK_ACCOUNT with the request's 8 digits
# and is hidden from ASK_OTHER; (v) `key new <A>-ask` prints the whole
# address, and a request to it answers from ASK_ACCOUNT's service with the
# key's identifier in X-Portalgun-Key; (vi) ASK_OTHER's `key new <A>-ask`
# gets the same refusal as for a name that does not exist; (vii) a second
# request is withdrawn with `ask --cancel` by its id (and ASK_OTHER cannot);
# (viii) --remove undoes it all.
#
# The wildcard is the operator's (see real-wild.sh), added and verified
# before this script runs. The directory of sockets and its group are made by
# real-keys.sh --prepare. The admin, the gateway and the machine must read
# grant format 2 (an unlisted portal of an account other than the wildcard's
# needs it). It reaches the private machine over SSH as a login that may use
# sudo there. It never prints a key. Exit status: 0 passed, 1 a step failed,
# 2 not set up.
set -euo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ENV_FILE=${REAL_ENV:-$HERE/real.env}
STEP=start
PASSED=no
BODY=$(mktemp)
DOOR=
KEYMADE=no
PENDING=()

# cleanup: runs on every exit. A run that did not reach its passing end
# withdraws the requests it made and left pending, and revokes the keys it
# made; failure there is ignored. It never prints a key.
cleanup() {
	local rc=$?
	trap - EXIT INT TERM
	rm -f "$BODY"
	if [ "$PASSED" != yes ] && [ "$PASSED" != notready ]; then
		local id
		for id in "${PENDING[@]}"; do
			as "$ASK_ACCOUNT" ask --cancel "$id" >/dev/null 2>&1 || true
		done
		if [ "$KEYMADE" = yes ] && [ -n "$DOOR" ]; then
			as "$ASK_ACCOUNT" key revoke "$DOOR" --all >/dev/null 2>&1 || true
			echo "smoke: a key was made in this run and the run did not end: revoked all keys of $DOOR as $ASK_ACCOUNT (failure ignored)" >&2
		fi
	fi
	if [ "$PASSED" = no ]; then
		echo "smoke: FAILED at $STEP" >&2
		[ "$rc" -eq 0 ] && rc=1
	fi
	exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

step() { STEP=$1; }
ok() { echo "ok: $1"; }
fail() { echo "FAIL: $STEP: $1" >&2; exit 1; }
not_ready() {
	PASSED=notready
	echo "smoke: $1" >&2
	exit 2
}

MODE=run
case "${1:-}" in
"") ;;
--prepare) MODE=prepare ;;
--remove) MODE=remove ;;
*) PASSED=notready; echo "usage: real-ask.sh [--prepare | --remove]" >&2; exit 2 ;;
esac
[ $# -le 1 ] || { PASSED=notready; echo "usage: real-ask.sh [--prepare | --remove]" >&2; exit 2; }

[ -f "$ENV_FILE" ] || not_ready "$ENV_FILE does not exist; copy real.env.example to real.env and fill it in"
# shellcheck disable=SC1090
. "$ENV_FILE"
for v in ZONE BLUE_NAME PORTALGUN PORTALGUN_DIR CA_ROOT JAIL_SSH WILD_LABEL; do
	[ -n "${!v:-}" ] || not_ready "$v is not set in $ENV_FILE"
done
CONNECT_IP=${CONNECT_IP:-}
ASK_ACCOUNT=${ASK_ACCOUNT:-pg-ask-a}
ASK_OTHER=${ASK_OTHER:-pg-ask-b}
ASK_ROUTE=${ASK_ROUTE:-/echo}
[ -f "$CA_ROOT" ] || not_ready "CA_ROOT names no file: $CA_ROOT"
read -r -a PG <<<"$PORTALGUN"
command -v "${PG[0]}" >/dev/null 2>&1 || not_ready "PORTALGUN names no program: ${PG[0]}"
command -v curl >/dev/null 2>&1 || not_ready "curl is not installed"
case "$ASK_ROUTE" in /*) ;; *) not_ready "ASK_ROUTE must start with /" ;; esac
for a in "$ASK_ACCOUNT" "$ASK_OTHER"; do
	[[ $a =~ ^[a-z][a-z0-9-]{0,20}[a-z0-9]$ ]] || not_ready "ASK_ACCOUNT and ASK_OTHER must be lower-case letters, digits and hyphens (a socket is named after them): $a"
done
[ "$ASK_ACCOUNT" != "$ASK_OTHER" ] || not_ready "ASK_ACCOUNT and ASK_OTHER must differ"
case "$ASK_OTHER" in "$ASK_ACCOUNT"-*) not_ready "ASK_OTHER must not begin with ASK_ACCOUNT-: its sockets would be named after ASK_ACCOUNT" ;; esac

SUFFIX=".$WILD_LABEL.$ZONE"
SOCKDIR=/run/portal-blue-sockets
SOCKGROUP=portal-blue-sock
ASK_SOCKET=$ASK_ACCOUNT-ask
SOCKPATH=$SOCKDIR/$ASK_SOCKET.sock
STEAL_SOCKET=$ASK_ACCOUNT-steal
STEALPATH=$SOCKDIR/$STEAL_SOCKET.sock
UNIT=pg-ask-hello
STEAL_UNIT=pg-ask-steal
BLUE=/usr/local/bin/portal-blue
HELLO=/usr/local/bin/portal-hello
MISSING=pg-no-such-portal

portalgun() { "${PG[@]}" --dir "$PORTALGUN_DIR" "$@"; }
# sq WORD: WORD in single quotes, for any POSIX shell (no bash-only $'...').
sq() {
	local s=$1 q="'\\''"
	printf "'%s'" "${s//\'/$q}"
}
# jail COMMAND: run a shell command on the private machine, as root, under
# sh (which may be dash). A one-line command goes in the command line; a
# script of several lines goes to `sh -s` on standard input.
jail() {
	case "$1" in
	*$'\n'*) printf '%s\n' "$1" | ssh -o BatchMode=yes "$JAIL_SSH" sudo sh -s ;;
	*) ssh -o BatchMode=yes "$JAIL_SSH" "sudo sh -c $(sq "$1")" ;;
	esac
}
# as ACCOUNT ARGS...: run portal-blue on the private machine as that account;
# each argument reaches it as one argument. Prints standard output and
# standard error together, then "exit=N". Not for `key new`: that one's
# standard output is the key.
as() {
	local who=$1 cmd a
	shift
	cmd="sudo -u $(sq "$who") $(sq "$BLUE")"
	for a in "$@"; do
		cmd+=" $(sq "$a")"
	done
	jail "$cmd 2>&1; echo exit=\$?"
}
# door: the unlisted portal on ASK_SOCKET, from list. Prints nothing if
# there is none; fails if list fails.
door() {
	local list
	list=$(portalgun list) || { echo "smoke: list failed" >&2; return 1; }
	awk -F'\t' -v blue="$BLUE_NAME" -v sock="socket $ASK_SOCKET" -v suf="$SUFFIX" '
		$7 == "unlisted" && $2 == blue && $4 == sock && substr($1, length($1) - length(suf) + 1) == suf { print $1; exit }' <<<"$list"
}
# wait_for TRIES WHAT COMMAND...: run the command until it succeeds. A wait
# that runs portalgun is paced with PAUSE=12: each run is an SSH connection to
# the public host, whose firewall may limit new connections (6 in 30 s, counting the ones it
# refuses, so a faster pace never recovers).
wait_for() {
	local limit=$1 what=$2 i=0
	shift 2
	until "$@"; do
		i=$((i + 1))
		[ "$i" -lt "$limit" ] || fail "$what: not within $limit tries"
		sleep "${PAUSE:-1}"
	done
}
# start_unit UNIT ACCOUNT PATH: the test service on the socket PATH, as
# ACCOUNT, in a transient unit; nothing if it runs.
start_unit() {
	jail "systemctl is-active --quiet $1.service || { systemctl reset-failed $1.service 2>/dev/null || true; systemd-run --quiet --unit $1 -p User=$2 -p Restart=always $HELLO --socket $3; }"
}
stop_unit() {
	jail "systemctl stop $1.service 2>/dev/null || true; systemctl reset-failed $1.service 2>/dev/null || true"
}
socket_at() { jail "test -S $1" 2>/dev/null; }
# pending_of ACCOUNT: the 8 digits of each request ACCOUNT has pending, as
# `portal-blue portals` lists them after its line "requests".
pending_of() {
	as "$1" portals | awk '/^requests$/ { r = 1; next } r && $1 ~ /^[0-9a-f]{8}$/ { print $1 }'
}
# ask_id OUTPUT: the identifier in `requested an unlisted portal: <id>`.
ask_id() { sed -n 's/^requested an unlisted portal: \([0-9a-f]\{32\}\)$/\1/p' <<<"$1" | head -n 1; }

if [ "$MODE" = remove ]; then
	step "revoke the keys and close the portal"
	DOOR=$(door)
	if [ -n "$DOOR" ]; then
		out=$(as "$ASK_ACCOUNT" key revoke "$DOOR" --all || true)
		case "$out" in *"revoked "*) echo "smoke: ${out%%$'\n'*}" ;; *) echo "smoke: key revoke --all got: $out" >&2 ;; esac
		portalgun close "$DOOR"
	else
		echo "smoke: no unlisted portal for socket $ASK_SOCKET in list" >&2
	fi
	step "withdraw what is pending"
	for who in "$ASK_ACCOUNT" "$ASK_OTHER"; do
		if jail "id $who" >/dev/null 2>&1; then
			for id in $(pending_of "$who"); do
				as "$who" ask --cancel "$id" >/dev/null || true
			done
		fi
	done
	step "stop the test services, remove the sockets and the accounts"
	stop_unit "$UNIT"
	stop_unit "$STEAL_UNIT"
	jail "rm -f $SOCKPATH $STEALPATH
for a in $ASK_ACCOUNT $ASK_OTHER; do
	if id \$a >/dev/null 2>&1; then pkill -u \$a 2>/dev/null || true; userdel \$a; fi
done"
	ok "keys revoked, portal closed, requests withdrawn, $UNIT stopped, sockets removed, $ASK_ACCOUNT and $ASK_OTHER removed"
	PASSED=yes
	exit 0
fi

step "the wildcard is recorded"
LIST=$(portalgun list) || fail "list failed"
awk -F'\t' -v w="*$SUFFIX" '$1 == w { f = 1 } END { exit !f }' <<<"$LIST" ||
	not_ready "*$SUFFIX is not in list; add and verify the wildcard first (see real-wild.sh)"

step "the directory of sockets"
out=$(jail "stat -c '%U:%G:%a' $SOCKDIR" 2>/dev/null || true)
[ "$out" = "portal-blue:$SOCKGROUP:3733" ] || not_ready "$SOCKDIR is not portal-blue:$SOCKGROUP 3733 ($out); run real-keys.sh --prepare first"

if [ "$MODE" = prepare ]; then
	step "the two accounts"
	jail "set -eu
for a in $ASK_ACCOUNT $ASK_OTHER; do
	id \$a >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin \$a
	usermod -aG portal-blue \$a
done"
	members=$(jail "getent group $SOCKGROUP | cut -d: -f4")
	[ "$members" = portal-blue ] || fail "the group $SOCKGROUP must have no member but portal-blue: $members"
	ok "$ASK_ACCOUNT and $ASK_OTHER exist and are in the portal-blue group, not in $SOCKGROUP"

	step "the test service on the socket"
	jail "rm -f $SOCKPATH"
	start_unit "$UNIT" "$ASK_ACCOUNT" "$SOCKPATH"
	wait_for 20 "the socket made" socket_at "$SOCKPATH"
	out=$(jail "stat -c '%U:%G:%a' $SOCKPATH")
	[ "$out" = "$ASK_ACCOUNT:$SOCKGROUP:660" ] || fail "the socket is $out, want $ASK_ACCOUNT:$SOCKGROUP:660"
	PASSED=yes
	ok "$SOCKPATH is $out"
	echo "smoke: prepared; now run real-ask.sh"
	exit 0
fi

# ------------------------------------------------------------- the checks

step "set up"
jail "id $ASK_ACCOUNT && id $ASK_OTHER" >/dev/null 2>&1 || not_ready "$ASK_ACCOUNT or $ASK_OTHER does not exist; run real-ask.sh --prepare"
socket_at "$SOCKPATH" || not_ready "$SOCKPATH is not there; run real-ask.sh --prepare"
[ -z "$(door)" ] || not_ready "an unlisted portal on socket $ASK_SOCKET is open already; run real-ask.sh --remove, then --prepare"
[ -z "$(pending_of "$ASK_ACCOUNT")" ] || not_ready "$ASK_ACCOUNT has requests pending; run real-ask.sh --remove, then --prepare"
UID_A=$(jail "id -u $ASK_ACCOUNT")
ok "$ASK_ACCOUNT ($UID_A) serves $SOCKPATH, with no portal and no request yet"

step "(i) ask, as the account"
out=$(as "$ASK_ACCOUNT" ask --to "socket:$ASK_SOCKET" --access key --route "GET:$ASK_ROUTE")
ID=$(ask_id "$out")
case "$out" in *"exit=0"*) ;; *) fail "ask got: $out" ;; esac
[ -n "$ID" ] || fail "ask printed no identifier: $out"
PENDING+=("${ID:0:8}")
case "$out" in *"portalgun approve <machine>/${ID:0:8}"*) ;; *) fail "ask did not say the next step: $out" ;; esac
ok "requested an unlisted portal: $ID"

step "(ii) another account asks for the socket"
out=$(as "$ASK_OTHER" ask --to "socket:$ASK_SOCKET" --access key --route "GET:$ASK_ROUTE")
case "$out" in *"a socket asked for must be named after the account that asks"*"exit=1"*) ;; *) fail "ask as $ASK_OTHER got: $out" ;; esac
ok "$ASK_OTHER is refused: the socket is not named after it"

step "(iii) a socket named after the account, its file the account's, accepted by another account's process"
stop_unit "$STEAL_UNIT"
jail "rm -f $STEALPATH"
start_unit "$STEAL_UNIT" "$ASK_OTHER" "$STEALPATH"
wait_for 20 "the other account's socket made" socket_at "$STEALPATH"
jail "chown $ASK_ACCOUNT:$SOCKGROUP $STEALPATH && chmod 0660 $STEALPATH"
out=$(jail "stat -c '%U:%G:%a' $STEALPATH")
[ "$out" = "$ASK_ACCOUNT:$SOCKGROUP:660" ] || fail "the staged socket is $out, want $ASK_ACCOUNT:$SOCKGROUP:660"
out=$(as "$ASK_ACCOUNT" ask --to "socket:$STEAL_SOCKET" --access link)
stop_unit "$STEAL_UNIT"
jail "rm -f $STEALPATH"
case "$out" in *"only the account whose service is listening on that socket"*"exit=1"*) ;; *)
	id=$(ask_id "$out")
	[ -z "$id" ] || PENDING+=("${id:0:8}")
	fail "ask for a socket accepted by $ASK_OTHER got: $out" ;;
esac
ok "the file is $ASK_ACCOUNT's but $ASK_OTHER's process accepts on it: refused"

step "(iv) the admin lists and approves the request"
WANT_LINE="$BLUE_NAME/${ID:0:8}	unlisted	socket $ASK_SOCKET	key	GET $ASK_ROUTE	$ASK_ACCOUNT:$UID_A	made "
listed() {
	local o
	o=$(portalgun requests 2>/dev/null) || return 1
	grep -qF -- "$WANT_LINE" <<<"$o"
}
PAUSE=12 wait_for 12 "requests to list the request" listed
line=$(portalgun requests | grep -F -- "$WANT_LINE")
case "$line" in *"not valid"*) fail "requests says the request is not valid: $line" ;; esac
ok "requests: $line"
out=$(portalgun approve "$BLUE_NAME/${ID:0:8}" --yes) || fail "approve failed: $out"
for want in "machine: $BLUE_NAME" "request: $ID, made " "account: $ASK_ACCOUNT ($UID_A)" "leads to: socket $ASK_SOCKET" \
	"portal: unlisted (a random name will be made)" "access: key" "route: GET $ASK_ROUTE" "body limit: 1048576 bytes" "longest key life: keys never expire"; do
	grep -qF -- "$want" <<<"$out" || fail "approve did not show \"$want\": $out"
done
DOOR=$(sed -n 's/^opened \(.*\)$/\1/p' <<<"$out" | head -n 1)
[ -n "$DOOR" ] && [ "$DOOR" = "$(door)" ] || fail "approve opened no portal that list shows: $out"
PENDING=()
shown() {
	local o
	o=$(as "$ASK_ACCOUNT" portals)
	grep -Eq "^$DOOR[[:space:]]+key[[:space:]]+socket $ASK_SOCKET[[:space:]]+yes.*[[:space:]]unlisted[[:space:]]+${ID:0:8}$" <<<"$o" &&
		! grep -qx requests <<<"$o"
}
wait_for 180 "the portal served and shown with its request's digits, and no request pending" shown
out=$(as "$ASK_OTHER" portals)
case "$out" in *"exit=0"*) ;; *) fail "portals as $ASK_OTHER got: $out" ;; esac
case "$out" in *"$DOOR"* | *"${ID:0:8}"*) fail "portals as $ASK_OTHER shows the portal or its request" ;; esac
ok "approved: $DOOR, shown to $ASK_ACCOUNT with ${ID:0:8} and nothing pending, hidden from $ASK_OTHER"

step "(v) key new, and a request with the key"
URL=https://$DOOR
CURL=(curl --silent --show-error --max-time 15 --http1.1 --cacert "$CA_ROOT")
if [ -n "$CONNECT_IP" ]; then
	CURL+=(--resolve "$DOOR:443:$CONNECT_IP")
fi
# req METHOD ADDRESS: one request; HTTP_CODE is the status (000 if none
# came) and the body is in $BODY. The address, which holds the key, goes to
# curl on its standard input and not on its command line.
req() {
	: >"$BODY"
	HTTP_CODE=$(printf 'url = "%s"\n' "$2" |
		"${CURL[@]}" -K - -X "$1" -o "$BODY" -w '%{http_code}' 2>/dev/null) || true
	[ -n "$HTTP_CODE" ] || HTTP_CODE=000
}
fixed_up() { req GET "$URL/"; [ "$HTTP_CODE" = 404 ]; }
wait_for 120 "the portal answering 404 to a request with no key" fixed_up
KEYMADE=yes
res=$(jail "e=\$(mktemp); o=\$(sudo -u $ASK_ACCOUNT $BLUE key new $ASK_SOCKET 2>\$e); rc=\$?
printf 'out=%s\\n' \"\$o\"; echo exit=\$rc; sed 's/^/err=/' \$e; rm -f \$e")
ADDR=$(sed -n 's/^out=//p' <<<"$res" | head -n 1)
RC=$(sed -n 's/^exit=//p' <<<"$res" | head -n 1)
KEYID=$(sed -n 's/^err=key \([0-9a-f]*\), expires .*/\1/p' <<<"$res" | head -n 1)
KEY=${ADDR#"https://$DOOR/"}
KEY=${KEY%"$ASK_ROUTE"}
{ [ "$RC" = 0 ] && [[ $KEY =~ ^[A-Za-z0-9_-]{43}$ ]] && [ "$ADDR" = "https://$DOOR/$KEY$ASK_ROUTE" ]; } ||
	fail "key new $ASK_SOCKET gave no address of https://name/key/route (exit ${RC:-?})"
[ -n "$KEYID" ] || fail "key new printed no identifier on standard error"
req GET "$ADDR"
[ "$HTTP_CODE" = 200 ] || fail "status $HTTP_CODE, want 200"
grep -qF "\"X-Portalgun-Key\":[\"$KEYID\"]" "$BODY" || fail "the service was not told the key's identifier in X-Portalgun-Key"
! grep -qF -f <(printf '%s' "$KEY") "$BODY" || fail "the service's echo holds the key"
KEY=
ADDR=
ok "key new $ASK_SOCKET printed the whole address; 200 from $ASK_ACCOUNT's service with X-Portalgun-Key $KEYID"

step "(vi) another account's key new"
o1=$(as "$ASK_OTHER" key new "$ASK_SOCKET")
o2=$(as "$ASK_OTHER" key new "$MISSING")
case "$o1" in *"exit=0"*) fail "key new as $ASK_OTHER succeeded" ;; esac
[ "$o1" = "$o2" ] || fail "key new as $ASK_OTHER: the portal's socket name gives \"$o1\", a name that does not exist \"$o2\""
ok "key new as $ASK_OTHER: the same refusal as for a name that does not exist"

step "(vii) withdraw a second request by its id"
out=$(as "$ASK_ACCOUNT" ask --to "socket:$ASK_SOCKET" --access link)
ID2=$(ask_id "$out")
[ -n "$ID2" ] || fail "the second ask got: $out"
PENDING+=("${ID2:0:8}")
WANT2="$BLUE_NAME/${ID2:0:8}	unlisted	socket $ASK_SOCKET	link	-	$ASK_ACCOUNT:$UID_A	made "
listed2() { portalgun requests 2>/dev/null | grep -qF -- "$WANT2"; }
PAUSE=12 wait_for 12 "requests to list the second request" listed2
out=$(as "$ASK_OTHER" ask --cancel "${ID2:0:8}")
case "$out" in *"no single pending request of this account matches that"*"exit=1"*) ;; *) fail "ask --cancel as $ASK_OTHER got: $out" ;; esac
out=$(as "$ASK_ACCOUNT" ask --cancel "${ID2:0:8}")
case "$out" in *"request ${ID2:0:8} withdrawn"*"exit=0"*) ;; *) fail "ask --cancel got: $out" ;; esac
PENDING=()
unlisted2() { ! portalgun requests 2>/dev/null | grep -qF -- "$BLUE_NAME/${ID2:0:8}"; }
PAUSE=12 wait_for 12 "the second request to leave requests" unlisted2
ok "$ASK_OTHER cannot withdraw it; $ASK_ACCOUNT withdrew ${ID2:0:8} and it left requests"

PASSED=yes
echo "smoke: passed; run real-ask.sh --remove to undo it"
