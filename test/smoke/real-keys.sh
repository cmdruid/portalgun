#!/usr/bin/env bash
# The smoke script for a key portal on a Unix socket on real machines: an
# unlisted portal under a wildcard, a service on a socket, a key made by the wildcard's
# account, and what the gateway and the machine do with requests that carry it and requests
# that do not. It checks on the real machines what test/e2e/key_test.go
# (TestKeyEndToEnd) checks on loopback. See README.md and real.env.example.
#
#   test/smoke/real-keys.sh --prepare   on the private machine: the socket's
#                                       group with portal-blue in it, the
#                                       service's own directory under /run, if
#                                       missing; the test service on a socket;
#                                       on the admin: open the unlisted portal and push
#   test/smoke/real-keys.sh             make a key and use it, refuse what must
#                                       be refused, end the key two ways
#   test/smoke/real-keys.sh --remove    revoke the keys, close the portal, stop
#                                       the test service, remove the socket
#
# The wildcard is the operator's (see real-wild.sh): it was added and verified
# with `portalgun machine wildcard ...` before this script runs, and its
# account WILD_ACCOUNT exists on the private machine. The script never adds the
# wildcard and never touches DNS. The unlisted portal it opens is under the wildcard's
# certificate, so it needs no record of its own. It reaches the private machine
# over SSH as a login that may use sudo there. It never prints a key. Exit
# status: 0 passed, 1 a step failed, 2 not set up.
set -euo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ENV_FILE=${REAL_ENV:-$HERE/real.env}
STEP=start
PASSED=no
BODY=$(mktemp)
BIG=$(mktemp)
KEY=
KEYID=
KEY2=
KEY2ID=
DOOR=
KEYMADE=no

# cleanup: runs on every exit. A key made in this run (mkkey ran) and a run
# that did not reach its passing end: the owner's keys of the portal are all
# revoked, so no live key stays on the machines; failure there is ignored. It
# never prints a key: the output of the revoke is dropped.
cleanup() {
	local rc=$?
	trap - EXIT INT TERM
	rm -f "$BODY" "$BIG"
	if [ "$KEYMADE" = yes ] && [ "$PASSED" != yes ] && [ -n "$DOOR" ]; then
		as "$WILD_ACCOUNT" key revoke "$DOOR" --all >/dev/null 2>&1 || true
		echo "smoke: a key was made in this run and the run did not end: revoked all keys of $DOOR as $WILD_ACCOUNT (failure ignored)" >&2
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
*) PASSED=notready; echo "usage: real-keys.sh [--prepare | --remove]" >&2; exit 2 ;;
esac
[ $# -le 1 ] || { PASSED=notready; echo "usage: real-keys.sh [--prepare | --remove]" >&2; exit 2; }

[ -f "$ENV_FILE" ] || not_ready "$ENV_FILE does not exist; copy real.env.example to real.env and fill it in"
# shellcheck disable=SC1090
. "$ENV_FILE"
for v in ZONE BLUE_NAME PORTALGUN PORTALGUN_DIR CA_ROOT JAIL_SSH WILD_LABEL WILD_ACCOUNT KEY_SOCKET KEY_ROUTE; do
	[ -n "${!v:-}" ] || not_ready "$v is not set in $ENV_FILE"
done
CONNECT_IP=${CONNECT_IP:-}
KEY_BYSTANDER=${KEY_BYSTANDER:-pg-bystander}
[ -f "$CA_ROOT" ] || not_ready "CA_ROOT names no file: $CA_ROOT"
read -r -a PG <<<"$PORTALGUN"
command -v "${PG[0]}" >/dev/null 2>&1 || not_ready "PORTALGUN names no program: ${PG[0]}"
command -v curl >/dev/null 2>&1 || not_ready "curl is not installed"
case "$KEY_ROUTE" in /*) ;; *) not_ready "KEY_ROUTE must start with /" ;; esac
[ "$KEY_BYSTANDER" != "$WILD_ACCOUNT" ] || not_ready "KEY_BYSTANDER must not be WILD_ACCOUNT"

SUFFIX=".$WILD_LABEL.$ZONE"
# The socket lives in a directory of the service's own (deploy/README.md, "A
# service behind a socket"), in a group whose other member is portal-blue.
SOCKDIR=/run/$KEY_SOCKET
SOCKPATH=$SOCKDIR/$KEY_SOCKET.sock
SOCKGROUP=$KEY_SOCKET-sock
UNIT=pg-key-hello
BLUE=/usr/local/bin/portal-blue
HELLO=/usr/local/bin/portal-hello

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
# each argument reaches it as one argument.
# Prints standard output and standard error together, then "exit=N". Not for
# `key new`: that one's standard output is the key.
as() {
	local who=$1 cmd a
	shift
	cmd="sudo -u $(sq "$who") $(sq "$BLUE")"
	for a in "$@"; do
		cmd+=" $(sq "$a")"
	done
	jail "$cmd 2>&1; echo exit=\$?"
}
# door: the unlisted portal's name, from list: the line marked unlisted, of
# this machine, access key, on this socket, under the wildcard. Prints nothing if there is none;
# fails if list fails. The listing is read whole first: no pipe is cut
# short by an early exit.
door() {
	local list
	list=$(portalgun list) || { echo "smoke: list failed" >&2; return 1; }
	awk -F'\t' -v blue="$BLUE_NAME" -v sock="socket $SOCKPATH" -v suf="$SUFFIX" '
		$7 == "unlisted" && $2 == blue && $3 == "key" && $4 == sock && substr($1, length($1) - length(suf) + 1) == suf { print $1; exit }' <<<"$list"
}
# wait_for SECONDS WHAT COMMAND...: run the command until it succeeds.
wait_for() {
	local limit=$1 what=$2 i=0
	shift 2
	until "$@"; do
		i=$((i + 1))
		[ "$i" -lt "$limit" ] || fail "$what: not within $limit tries"
		sleep "${PAUSE:-1}"
	done
}
# start_unit UNIT ACCOUNT: the test service on the socket, as ACCOUNT in the
# socket's group, in a transient unit; nothing if it runs.
start_unit() {
	jail "systemctl is-active --quiet $1.service || { systemctl reset-failed $1.service 2>/dev/null || true; systemd-run --quiet --unit $1 -p User=$2 -p Group=$SOCKGROUP -p UMask=0117 -p Restart=always $HELLO --socket $SOCKPATH; }"
}
stop_unit() {
	jail "systemctl stop $1.service 2>/dev/null || true; systemctl reset-failed $1.service 2>/dev/null || true"
}
# socket_is_there: the file exists, as a socket, on the private machine.
socket_is_there() { jail "test -S $SOCKPATH" 2>/dev/null; }
# path_word WORD: portalgun status says WORD for the socket's path.
path_word() { portalgun status | grep -qF "serves $DOOR: socket $SOCKPATH, path $1"; }
# echo_count: how many requests for /echo the service on the socket has had;
# asked as root, which may open any socket.
echo_count() {
	local n
	n=$(jail "curl --silent --max-time 10 --unix-socket $SOCKPATH http://localhost/count" | sed -n 's/.*"\/echo": *\([0-9][0-9]*\).*/\1/p')
	echo "${n:-0}"
}

if [ "$MODE" = remove ]; then
	step "revoke the keys and close the unlisted portal"
	DOOR=$(door)
	if [ -n "$DOOR" ]; then
		out=$(as "$WILD_ACCOUNT" key revoke "$DOOR" --all || true)
		case "$out" in *"revoked "*) echo "smoke: ${out%%$'\n'*}" ;; *) echo "smoke: key revoke --all got: $out" >&2 ;; esac
		portalgun close "$DOOR"
	else
		echo "smoke: no unlisted portal for socket $SOCKPATH in list" >&2
	fi
	step "stop the test service and remove the socket"
	stop_unit "$UNIT"
	jail "rm -f $SOCKPATH"
	ok "keys revoked, portal closed, test service stopped, $SOCKPATH removed; $SOCKDIR, the group $SOCKGROUP and portal-blue's membership stay (remove them by hand: rmdir $SOCKDIR; groupdel $SOCKGROUP; systemctl restart portal-blue), and so does $KEY_BYSTANDER"
	PASSED=yes
	exit 0
fi

step "the wildcard is recorded"
LIST=$(portalgun list) || fail "list failed"
awk -F'\t' -v w="*$SUFFIX" '$1 == w { f = 1 } END { exit !f }' <<<"$LIST" ||
	not_ready "*$SUFFIX is not in list; add and verify the wildcard first (see real-wild.sh)"

if [ "$MODE" = prepare ]; then
	step "the socket's group and directory on the private machine"
	stop_unit "$UNIT"
	out=$(jail "set -eu
id portal-blue >/dev/null 2>&1 || { echo 'no account portal-blue here: install blue first' >&2; exit 1; }
id $WILD_ACCOUNT >/dev/null 2>&1 || { echo 'no account $WILD_ACCOUNT here' >&2; exit 1; }
getent group $SOCKGROUP >/dev/null 2>&1 || groupadd --system $SOCKGROUP
changed=no
if ! id -nG portal-blue | tr ' ' '\n' | grep -qx $SOCKGROUP; then usermod -aG $SOCKGROUP portal-blue; changed=yes; fi
if [ \$changed = yes ] && systemctl is-active --quiet portal-blue.service; then systemctl restart portal-blue.service; echo restarted; fi
install -d -o $WILD_ACCOUNT -g $SOCKGROUP -m 0750 $SOCKDIR
echo members=\$(getent group $SOCKGROUP | cut -d: -f4)
stat -c 'dir=%U:%G:%a' $SOCKDIR
sudo -u portal-blue test -x $SOCKDIR && echo searchable")
	case "$out" in *"members=portal-blue"$'\n'*) ;; *) fail "the group $SOCKGROUP must have no member but portal-blue: $out" ;; esac
	case "$out" in *"dir=$WILD_ACCOUNT:$SOCKGROUP:750"*) ;; *) fail "$SOCKDIR is not $WILD_ACCOUNT:$SOCKGROUP mode 750: $out" ;; esac
	case "$out" in *searchable*) ;; *) fail "portal-blue cannot search $SOCKDIR (it has a new group only after a restart): $out" ;; esac
	case "$out" in *restarted*) ok "portal-blue joined $SOCKGROUP and was restarted; $SOCKDIR is $WILD_ACCOUNT:$SOCKGROUP 750" ;; *) ok "$SOCKGROUP has portal-blue and no one else; $SOCKDIR is $WILD_ACCOUNT:$SOCKGROUP 750" ;; esac

	step "the test service on the socket"
	jail "id $KEY_BYSTANDER >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin $KEY_BYSTANDER
usermod -aG portal-blue $KEY_BYSTANDER
rm -f $SOCKPATH"
	start_unit "$UNIT" "$WILD_ACCOUNT"
	wait_for 20 "the socket made" socket_is_there
	out=$(jail "stat -c '%U:%G:%a' $SOCKPATH; sudo -u portal-blue test -w $SOCKPATH && echo writable")
	case "$out" in "$WILD_ACCOUNT:$SOCKGROUP:660"$'\n'writable) ;; *) fail "the socket is $out, want $WILD_ACCOUNT:$SOCKGROUP:660 and writable by portal-blue" ;; esac
	ok "$SOCKPATH is $WILD_ACCOUNT:$SOCKGROUP:660, writable by portal-blue; $KEY_BYSTANDER may reach blue's control socket"

	step "the unlisted portal"
	DOOR=$(door)
	if [ -n "$DOOR" ]; then
		ok "$DOOR is already open"
	else
		# open pushes by itself.
		out=$(portalgun open --on "$BLUE_NAME" --to "socket:$SOCKPATH" --access key \
			--route "GET,POST:$KEY_ROUTE" --max-body 1024)
		DOOR=$(door)
		[ -n "$DOOR" ] || { printf '%s\n' "$out" >&2; fail "open printed no unlisted portal that list shows"; }
		ok "the unlisted portal $DOOR opened and pushed"
	fi
	served() {
		local o
		o=$(as "$WILD_ACCOUNT" portals)
		grep -Eq "^$DOOR[[:space:]]+key[[:space:]]+socket $SOCKPATH[[:space:]]+yes.*[[:space:]]unlisted$" <<<"$o"
	}
	wait_for 180 "the portal shown as served by portal-blue portals" served
	ok "portal-blue portals shows $DOOR served"
	path_ok() { path_word ok; }
	wait_for 180 "portalgun status saying path ok" path_ok
	PASSED=yes
	ok "portalgun status says the socket's path is ok"
	echo "smoke: prepared; now run real-keys.sh"
	exit 0
fi

# ------------------------------------------------------------- the checks

step "the unlisted portal is open"
DOOR=$(door)
[ -n "$DOOR" ] || not_ready "no unlisted portal on socket $SOCKPATH in list; run real-keys.sh --prepare"
URL=https://$DOOR
CURL=(curl --silent --show-error --max-time 15 --http1.1 --cacert "$CA_ROOT")
if [ -n "$CONNECT_IP" ]; then
	CURL+=(--resolve "$DOOR:443:$CONNECT_IP" --resolve "$DOOR:80:$CONNECT_IP")
fi
# req METHOD ADDRESS [CURL ARGS...]: one request; HTTP_CODE is the status (000
# if none came) and the body is in $BODY. The address, which holds the key,
# goes to curl on its standard input and not on its command line.
req() {
	local method=$1 address=$2
	shift 2
	: >"$BODY"
	HTTP_CODE=$(printf 'url = "%s"\n' "$address" |
		"${CURL[@]}" -K - -X "$method" -o "$BODY" -w '%{http_code}' "$@" 2>/dev/null) || true
	[ -n "$HTTP_CODE" ] || HTTP_CODE=000
}
# body_lacks TEXT: TEXT is not in the last body.
body_lacks() { ! grep -qF -f <(printf '%s' "$1") "$BODY"; }
# mkkey ACCOUNT: `key new` as ACCOUNT. Sets NEWADDR (the first line of standard
# output: the whole address), NEWKEY (the key in it; empty if none came), NEWID
# and NEWRC. Standard output and standard error are kept apart on the private
# machine; nothing is printed here, and no file holds the key.
mkkey() {
	local res
	KEYMADE=yes
	res=$(jail "e=\$(mktemp); o=\$(sudo -u $1 $BLUE key new $DOOR --payload smoke 2>\$e); rc=\$?
printf 'out=%s\\n' \"\$o\"; echo exit=\$rc; sed 's/^/err=/' \$e; rm -f \$e")
	NEWADDR=$(printf '%s\n' "$res" | sed -n 's/^out=//p')
	NEWADDR=${NEWADDR%%$'\n'*}
	NEWKEY=${NEWADDR#"https://$DOOR/"}
	NEWKEY=${NEWKEY%"$KEY_ROUTE"}
	NEWRC=$(printf '%s\n' "$res" | sed -n 's/^exit=//p')
	NEWRC=${NEWRC%%$'\n'*}
	NEWID=$(printf '%s\n' "$res" | sed -n 's/^err=key \([0-9a-f]*\), expires .*/\1/p')
	NEWID=${NEWID%%$'\n'*}
}
# refused WHAT STATUS METHOD ADDRESS [CURL ARGS...]: the status is STATUS and
# the service on the socket heard nothing.
refused() {
	local what=$1 want=$2 before after
	shift 2
	before=$(echo_count)
	req "$@"
	[ "$HTTP_CODE" = "$want" ] || fail "$what: status $HTTP_CODE, want $want"
	after=$(echo_count)
	[ "$after" = "$before" ] || fail "$what: the service on the socket heard it ($before then $after requests for /echo)"
	ok "$what: $want, and the service heard nothing"
}

step "the portal answers, and the socket's path passes"
fixed_up() { req GET "$URL/"; [ "$HTTP_CODE" = 404 ]; }
wait_for 120 "the portal answering 404 to a request with no key" fixed_up
[ "$(jail "stat -c '%U:%G:%a' $SOCKPATH")" = "$WILD_ACCOUNT:$SOCKGROUP:660" ] || fail "the socket is not $WILD_ACCOUNT:$SOCKGROUP:660; run --prepare"
path_word ok || fail "portalgun status does not say path ok for $SOCKPATH; run --prepare"
ok "$DOOR answers 404 with no key; $SOCKPATH is $WILD_ACCOUNT:$SOCKGROUP:660 and its path is ok"

step "a) key new, as the account"
mkkey "$WILD_ACCOUNT"
{ [ "$NEWRC" = 0 ] && [[ $NEWKEY =~ ^[A-Za-z0-9_-]{43}$ ]] && [ "$NEWADDR" = "https://$DOOR/$NEWKEY$KEY_ROUTE" ]; } || fail "key new gave no address of https://name/key/route with a key of 43 characters (exit ${NEWRC:-?})"
[ -n "$NEWID" ] || fail "key new printed no identifier on standard error"
KEY=$NEWKEY
KEYID=$NEWID
ok "key new: the address is the one line on standard output; identifier $KEYID"

step "b) a request with the key reaches the service"
before=$(echo_count)
req GET "$URL/$KEY$KEY_ROUTE?x=1"
[ "$HTTP_CODE" = 200 ] || fail "status $HTTP_CODE, want 200"
grep -qF "\"path\":\"$KEY_ROUTE\"" "$BODY" || fail "the echo's path is not $KEY_ROUTE"
grep -qF '"query":"x=1"' "$BODY" || fail "the echo's query is not x=1"
grep -qF "\"X-Portalgun-Key\":[\"$KEYID\"]" "$BODY" || fail "the service was not told the key's identifier in X-Portalgun-Key"
grep -qF '"X-Portalgun-Payload":["smoke"]' "$BODY" || fail "the service was not told the payload in X-Portalgun-Payload"
body_lacks "$KEY" || fail "the service's echo holds the key"
[ "$(echo_count)" = $((before + 1)) ] || fail "the service did not count exactly one request"
ok "200: path $KEY_ROUTE, query x=1, X-Portalgun-Key $KEYID, payload smoke, and no key in the echo"

step "c) refusals"
head -c 2000 /dev/zero | tr '\0' 'a' >"$BIG"
wrong=$(printf 'A%.0s' $(seq 1 43))
refused "no key" 404 GET "$URL$KEY_ROUTE"
refused "a wrong key of the right length" 404 GET "$URL/$wrong$KEY_ROUTE"
refused "the key with another path" 404 GET "$URL/$KEY${KEY_ROUTE}x"
refused "DELETE" 404 DELETE "$URL/$KEY$KEY_ROUTE"
refused "a body over 1024 bytes" 413 POST "$URL/$KEY$KEY_ROUTE" --data-binary "@$BIG"
refused "a chunked body" 411 POST "$URL/$KEY$KEY_ROUTE" -H 'Transfer-Encoding: chunked' --data-binary 'x'

step "d) another account"
mkkey "$KEY_BYSTANDER"
{ [ -z "$NEWADDR" ] && [ "$NEWRC" != 0 ]; } || fail "key new as $KEY_BYSTANDER gave a key or exit 0 (exit ${NEWRC:-?})"
out=$(as "$KEY_BYSTANDER" portals)
case "$out" in *"exit=0"*) ;; *) fail "portals as $KEY_BYSTANDER got: $out" ;; esac
case "$out" in *"$DOOR"*) fail "portals as $KEY_BYSTANDER shows the portal" ;; esac
out=$(as "$WILD_ACCOUNT" portals)
case "$out" in *"$DOOR"*) ;; *) fail "portals as $WILD_ACCOUNT does not show the portal" ;; esac
ok "key new as $KEY_BYSTANDER: refused, no key; portals shows the portal to $WILD_ACCOUNT and not to $KEY_BYSTANDER"

step "e) port 80"
code=$(printf 'url = "http://%s/%s%s"\n' "$DOOR" "$KEY" "$KEY_ROUTE" |
	"${CURL[@]}" -K - -D "$BODY" -o /dev/null -w '%{http_code}' 2>/dev/null) || true
[ "${code:-000}" = 403 ] || fail "port 80: status ${code:-000}, want 403"
! grep -qi '^location:' "$BODY" || fail "port 80: the answer has a Location header"
ok "http://$DOOR/...: 403 and no Location; the key is not redirected"

step "f) a directory of another account on the way is refused"
req GET "$URL/$KEY$KEY_ROUTE"
[ "$HTTP_CODE" = 200 ] || fail "before the change: status $HTTP_CODE, want 200"
# The socket's directory given to the bystander: neither root's nor the
# socket owner's, so the walk refuses it, and portal-blue connects to nothing.
jail "chown $KEY_BYSTANDER $SOCKDIR"
before=$(echo_count)
req GET "$URL/$KEY$KEY_ROUTE"
code=$HTTP_CODE
jail "chown $WILD_ACCOUNT $SOCKDIR"
[ "$code" = 502 ] || fail "status $code with $SOCKDIR the bystander's, want 502"
[ "$(echo_count)" = "$before" ] || fail "the service heard a request through a directory of another account"
owner_word() { path_word "directory owner" || portalgun status | grep -qF "serves $DOOR: socket $SOCKPATH, path ok, last connection directory owner"; }
wait_for 120 "portalgun status saying directory owner" owner_word
ok "502 with the directory the bystander's; the service heard nothing; status says directory owner"
works() { req GET "$URL/$KEY$KEY_ROUTE"; [ "$HTTP_CODE" = 200 ]; }
wait_for 60 "the key working again with the directory the owner's" works
ok "the directory the owner's again: the key answers 200"

step "g) key revoke, and revoke --keys"
out=$(as "$WILD_ACCOUNT" key revoke "$DOOR" "$KEYID")
case "$out" in *"revoked 1 key"*"exit=0"*) ;; *) fail "key revoke got: $out" ;; esac
req GET "$URL/$KEY$KEY_ROUTE"
[ "$HTTP_CODE" = 404 ] || fail "the revoked key: status $HTTP_CODE, want 404"
ok "key revoke by the owner: the key now gets 404"
mkkey "$WILD_ACCOUNT"
{ [ "$NEWRC" = 0 ] && [ -n "$NEWKEY" ]; } || fail "key new gave no address"
KEY2=$NEWKEY
KEY2ID=$NEWID
req GET "$URL/$KEY2$KEY_ROUTE"
[ "$HTTP_CODE" = 200 ] || fail "the second key: status $HTTP_CODE, want 200"
portalgun revoke "$DOOR" --keys
ended() { req GET "$URL/$KEY2$KEY_ROUTE"; [ "$HTTP_CODE" = 404 ]; }
wait_for 120 "the second key ended by revoke --keys and a push" ended
ok "portalgun revoke --keys: the second key ($KEY2ID) now gets 404"
KEY=
KEY2=

PASSED=yes
echo "smoke: passed"
