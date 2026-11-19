#!/usr/bin/env bash
# The smoke script for keys on a restricted portal on a Unix socket on real
# machines: an unlisted portal under a wildcard, a service on a socket, a key
# generated on the admin host with `portalgun key generate`, a key the
# application made listed with `portalgun key add --file`, both sent as
# `Authorization: Bearer <key>`, and what the gateway and the machine do with
# requests that carry them and requests that do not. It checks on the real
# machines what test/e2e/key_test.go (TestKeyEndToEnd) checks on loopback. See
# README.md and real.env.example.
#
#   test/smoke/real-keys.sh --prepare   on the private machine: the socket's
#                                       group with portal-blue in it, the
#                                       service's own directory under /run, if
#                                       missing; the test service on a socket;
#                                       on the admin: open the unlisted portal and push
#   test/smoke/real-keys.sh             generate a key and add one, use them,
#                                       refuse what must be refused, end the
#                                       keys two ways
#   test/smoke/real-keys.sh --remove    revoke the keys, close the portal, stop
#                                       the test service, remove the socket
#
# The private machine's unit is the confined one: it must bind the socket's
# directory (the drop-in sockets.conf, from install-blue.sh --socket-dir), and
# --prepare says so, and stops, when it does not.
#
# The wildcard is the operator's (see real-wild.sh): it was added and verified
# with `portalgun machine wildcard ...` before this script runs, and the account
# SERVICE_ACCOUNT, which runs the test service, exists on the private machine. The script never adds the
# wildcard and never touches DNS. The unlisted portal it opens is under the wildcard's
# certificate, so it needs no record of its own. It reaches the private machine
# over SSH as a login that may use sudo there. It never prints a key: a key is
# only ever in a shell variable of this script, in curl's standard input, in
# the key file of mode 0600 that `key add --file` reads, and in the echo of
# the test service, which goes to a temporary file; the files are removed on
# exit.
# Exit status: 0 passed, 1 a step failed, 2 not set up.
set -euo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ENV_FILE=${REAL_ENV:-$HERE/real.env}
STEP=start
PASSED=no
BODY=$(mktemp)
BIG=$(mktemp)
# mktemp makes the file mode 0600, as `key add --file` requires.
KEYFILE=$(mktemp)
KEY=
KEYID=
APPKEY=
APPID=
UNLISTED_NAME=
KEYMADE=no

# cleanup: runs on every exit. A key made in this run (mkkey ran) and a run
# that did not reach its passing end: every key of the portal is revoked on the
# admin host, so no live key stays on the machines; failure there is ignored.
cleanup() {
	local rc=$?
	trap - EXIT INT TERM
	rm -f "$BODY" "$BIG" "$KEYFILE"
	if [ "$KEYMADE" = yes ] && [ "$PASSED" != yes ] && [ -n "$UNLISTED_NAME" ]; then
		portalgun key revoke "$UNLISTED_NAME" --all >/dev/null 2>&1 || true
		echo "smoke: a key was made in this run and the run did not end: revoked all keys of $UNLISTED_NAME (failure ignored)" >&2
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
for v in ZONE BLUE_NAME PORTALGUN PORTALGUN_DIR CA_ROOT JAIL_SSH WILD_LABEL SERVICE_ACCOUNT KEY_SOCKET KEY_ROUTE; do
	[ -n "${!v:-}" ] || not_ready "$v is not set in $ENV_FILE"
done
CONNECT_IP=${CONNECT_IP:-}
KEY_BYSTANDER=${KEY_BYSTANDER:-nobody}
[ -f "$CA_ROOT" ] || not_ready "CA_ROOT names no file: $CA_ROOT"
read -r -a PG <<<"$PORTALGUN"
command -v "${PG[0]}" >/dev/null 2>&1 || not_ready "PORTALGUN names no program: ${PG[0]}"
command -v curl >/dev/null 2>&1 || not_ready "curl is not installed"
case "$KEY_ROUTE" in /*) ;; *) not_ready "KEY_ROUTE must start with /" ;; esac
[ "$KEY_BYSTANDER" != "$SERVICE_ACCOUNT" ] || not_ready "KEY_BYSTANDER must not be SERVICE_ACCOUNT"

SUFFIX=".$WILD_LABEL.$ZONE"
# The socket lives in a directory of the service's own (deploy/README.md, "A
# service behind a socket"), in a group whose other member is portal-blue.
SOCKDIR=/run/$KEY_SOCKET
SOCKPATH=$SOCKDIR/$KEY_SOCKET.sock
SOCKGROUP=$KEY_SOCKET-sock
UNIT=pg-key-hello
HELLO=/usr/local/bin/portal-hello

# Every run of portalgun may open an SSH connection to the public host, whose
# firewall may limit new connections (6 in 30 s, counting the ones it
# refuses): each run waits ADMIN_PACE seconds first (0 for none).
portalgun() {
	sleep "${ADMIN_PACE:-7}"
	"${PG[@]}" --dir "$PORTALGUN_DIR" "$@"
}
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
# unlisted_name: the unlisted portal's name, from list: the line marked unlisted (field
# 8), of this machine, restricted, on this socket, under the wildcard. Prints nothing if there is none;
# fails if list fails. The listing is read whole first: no pipe is cut
# short by an early exit.
unlisted_name() {
	local list
	list=$(portalgun list) || { echo "smoke: list failed" >&2; return 1; }
	awk -v blue="$BLUE_NAME" -v sock="$SOCKPATH" -v suf="$SUFFIX" '
		$8 == "unlisted" && $2 == blue && $4 == "restricted" && $3 == sock && substr($1, length($1) - length(suf) + 1) == suf { print $1; exit }' <<<"$list"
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
path_word() { portalgun status | grep -qF "serves $UNLISTED_NAME: restricted, socket $SOCKPATH, path $1"; }
# echo_count: how many requests for /echo the service on the socket has had;
# asked as root, which may open any socket.
echo_count() {
	local n
	n=$(jail "curl --silent --max-time 10 --unix-socket $SOCKPATH http://localhost/count" | sed -n 's/.*"\/echo": *\([0-9][0-9]*\).*/\1/p')
	echo "${n:-0}"
}

if [ "$MODE" = remove ]; then
	step "revoke the keys and close the unlisted portal"
	UNLISTED_NAME=$(unlisted_name)
	if [ -n "$UNLISTED_NAME" ]; then
		out=$(portalgun key revoke "$UNLISTED_NAME" --all 2>&1 || true)
		echo "smoke: key revoke --all: ${out%%$'\n'*}"
		portalgun close "$UNLISTED_NAME"
	else
		echo "smoke: no unlisted portal for socket $SOCKPATH in list" >&2
	fi
	step "stop the test service and remove the socket"
	stop_unit "$UNIT"
	jail "rm -f $SOCKPATH"
	ok "keys revoked, portal closed, test service stopped, $SOCKPATH removed; $SOCKDIR, the group $SOCKGROUP and portal-blue's membership stay (remove them by hand: rmdir $SOCKDIR; groupdel $SOCKGROUP; systemctl restart portal-blue)"
	PASSED=yes
	exit 0
fi

step "the wildcard is recorded"
LIST=$(portalgun list) || fail "list failed"
awk -v w="*$SUFFIX" '$1 == w { f = 1 } END { exit !f }' <<<"$LIST" ||
	not_ready "*$SUFFIX is not in list; add and verify the wildcard first (see real-wild.sh)"

if [ "$MODE" = prepare ]; then
	step "the socket's group and directory on the private machine"
	stop_unit "$UNIT"
	out=$(jail "set -eu
id portal-blue >/dev/null 2>&1 || { echo 'no account portal-blue here: install blue first' >&2; exit 1; }
id $SERVICE_ACCOUNT >/dev/null 2>&1 || { echo 'no account $SERVICE_ACCOUNT here' >&2; exit 1; }
getent group $SOCKGROUP >/dev/null 2>&1 || groupadd --system $SOCKGROUP
changed=no
# blue sees a directory only if the unit binds it (sockets.conf, written by
# install-blue.sh --socket-dir) and it exists when blue starts.
[ -d $SOCKDIR ] || changed=yes
if ! id -nG portal-blue | tr ' ' '\n' | grep -qx $SOCKGROUP; then usermod -aG $SOCKGROUP portal-blue; changed=yes; fi
if [ \$changed = yes ] && systemctl is-active --quiet portal-blue.service; then systemctl restart portal-blue.service; echo restarted; fi
install -d -o $SERVICE_ACCOUNT -g $SOCKGROUP -m 0750 $SOCKDIR
grep -qxF 'BindReadOnlyPaths=-$SOCKDIR' /etc/systemd/system/portal-blue.service.d/sockets.conf 2>/dev/null || echo unbound
echo members=\$(getent group $SOCKGROUP | cut -d: -f4)
stat -c 'dir=%U:%G:%a' $SOCKDIR
sudo -u portal-blue test -x $SOCKDIR && echo searchable")
	case "$out" in *unbound*) fail "blue's unit does not bind $SOCKDIR: run, on the private machine, install-blue.sh <portal-blue binary> --socket-dir $SOCKDIR (with every other socket directory too: the flags replace the list), then systemctl restart portal-blue" ;; esac
	case "$out" in *"members=portal-blue"$'\n'*) ;; *) fail "the group $SOCKGROUP must have no member but portal-blue: $out" ;; esac
	case "$out" in *"dir=$SERVICE_ACCOUNT:$SOCKGROUP:750"*) ;; *) fail "$SOCKDIR is not $SERVICE_ACCOUNT:$SOCKGROUP mode 750: $out" ;; esac
	case "$out" in *searchable*) ;; *) fail "portal-blue cannot search $SOCKDIR (it has a new group only after a restart): $out" ;; esac
	case "$out" in *restarted*) ok "portal-blue joined $SOCKGROUP and was restarted; $SOCKDIR is $SERVICE_ACCOUNT:$SOCKGROUP 750" ;; *) ok "$SOCKGROUP has portal-blue and no one else; $SOCKDIR is $SERVICE_ACCOUNT:$SOCKGROUP 750" ;; esac

	step "the test service on the socket"
	jail "id $KEY_BYSTANDER >/dev/null 2>&1 || { echo 'no account $KEY_BYSTANDER here' >&2; exit 1; }
rm -f $SOCKPATH"
	start_unit "$UNIT" "$SERVICE_ACCOUNT"
	wait_for 20 "the socket made" socket_is_there
	out=$(jail "stat -c '%U:%G:%a' $SOCKPATH; sudo -u portal-blue test -w $SOCKPATH && echo writable")
	case "$out" in "$SERVICE_ACCOUNT:$SOCKGROUP:660"$'\n'writable) ;; *) fail "the socket is $out, want $SERVICE_ACCOUNT:$SOCKGROUP:660 and writable by portal-blue" ;; esac
	ok "$SOCKPATH is $SERVICE_ACCOUNT:$SOCKGROUP:660, writable by portal-blue"

	step "the unlisted portal"
	UNLISTED_NAME=$(unlisted_name)
	if [ -n "$UNLISTED_NAME" ]; then
		ok "$UNLISTED_NAME is already open"
	else
		# open pushes by itself.
		out=$(portalgun open "$BLUE_NAME" "$SOCKPATH" \
			--route "GET,POST:$KEY_ROUTE" --max-body 1024)
		UNLISTED_NAME=$(unlisted_name)
		[ -n "$UNLISTED_NAME" ] || { printf '%s\n' "$out" >&2; fail "open printed no unlisted portal that list shows"; }
		ok "the unlisted portal $UNLISTED_NAME opened and pushed"
	fi
	path_ok() { path_word ok; }
	wait_for 180 "portalgun status saying path ok" path_ok
	PASSED=yes
	ok "portalgun status says the socket's path is ok"
	echo "smoke: prepared; now run real-keys.sh"
	exit 0
fi

# ------------------------------------------------------------- the checks

step "the unlisted portal is open"
UNLISTED_NAME=$(unlisted_name)
[ -n "$UNLISTED_NAME" ] || not_ready "no unlisted portal on socket $SOCKPATH in list; run real-keys.sh --prepare"
URL=https://$UNLISTED_NAME
CURL=(curl --silent --show-error --max-time 15 --http1.1 --cacert "$CA_ROOT")
if [ -n "$CONNECT_IP" ]; then
	CURL+=(--resolve "$UNLISTED_NAME:443:$CONNECT_IP" --resolve "$UNLISTED_NAME:80:$CONNECT_IP")
fi
# req METHOD ADDRESS TOKEN [CURL ARGS...]: one request, with the header
# Authorization: Bearer TOKEN unless TOKEN is empty; HTTP_CODE is the status
# (000 if none came) and the body is in $BODY. The token goes to curl on its
# standard input and not on its command line.
req() {
	local method=$1 address=$2 token=$3
	shift 3
	: >"$BODY"
	HTTP_CODE=$({
		printf 'url = "%s"\n' "$address"
		[ -z "$token" ] || printf 'header = "Authorization: Bearer %s"\n' "$token"
	} | "${CURL[@]}" -K - -X "$method" -o "$BODY" -w '%{http_code}' "$@" 2>/dev/null) || true
	[ -n "$HTTP_CODE" ] || HTTP_CODE=000
}
# body_lacks TEXT: TEXT is not in the last body.
body_lacks() { ! grep -qF -f <(printf '%s' "$1") "$BODY"; }
# mkkey: `portalgun key generate` on the admin host. Sets NEWKEY (standard
# output, which is the key alone; empty if none came), NEWID (from standard
# error) and NEWRC. Nothing is printed here, and no file holds the key:
# standard error, which never holds it, goes to a file of its own.
mkkey() {
	local errf
	KEYMADE=yes
	errf=$(mktemp)
	NEWRC=0
	NEWKEY=$(portalgun key generate "$UNLISTED_NAME" 2>"$errf") || NEWRC=$?
	NEWKEY=${NEWKEY%%$'\n'*}
	NEWID=$(sed -n "s/^key \([0-9a-f]\{32\}\) of $UNLISTED_NAME expires .*/\1/p" "$errf")
	NEWID=${NEWID%%$'\n'*}
	rm -f "$errf"
}
# refused WHAT STATUS METHOD ADDRESS TOKEN [CURL ARGS...]: the status is
# STATUS and the service on the socket heard nothing.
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
fixed_up() { req GET "$URL$KEY_ROUTE" ""; [ "$HTTP_CODE" = 401 ]; }
wait_for 120 "the portal answering 401 to a request with no key" fixed_up
grep -qi '^www-authenticate: bearer' < <(printf 'url = "%s"\n' "$URL$KEY_ROUTE" | "${CURL[@]}" -K - -D - -o /dev/null 2>/dev/null) ||
	fail "the refusal has no WWW-Authenticate: Bearer"
[ "$(jail "stat -c '%U:%G:%a' $SOCKPATH")" = "$SERVICE_ACCOUNT:$SOCKGROUP:660" ] || fail "the socket is not $SERVICE_ACCOUNT:$SOCKGROUP:660; run --prepare"
path_word ok || fail "portalgun status does not say path ok for $SOCKPATH; run --prepare"
ok "$UNLISTED_NAME answers 401 with WWW-Authenticate: Bearer with no key; $SOCKPATH is $SERVICE_ACCOUNT:$SOCKGROUP:660 and its path is ok"

step "a) key generate, on the admin host"
mkkey
{ [ "$NEWRC" = 0 ] && [[ $NEWKEY =~ ^[A-Za-z0-9_-]{43}$ ]]; } || fail "key generate gave no key of 43 characters alone on standard output (exit ${NEWRC:-?})"
[ -n "$NEWID" ] || fail "key generate printed no identifier on standard error"
KEY=$NEWKEY
KEYID=$NEWID
ok "key generate: the key is the one line on standard output; identifier $KEYID"

step "b) a request with the generated key reaches the service, without it"
# The gateway took the grant before key generate printed; the machine has it
# once it fetches it, within seconds.
works() { req GET "$URL$KEY_ROUTE" "$KEY"; [ "$HTTP_CODE" = 200 ]; }
wait_for 120 "the key working once the machine has the grant" works
before=$(echo_count)
req GET "$URL$KEY_ROUTE?x=1" "$KEY"
[ "$HTTP_CODE" = 200 ] || fail "status $HTTP_CODE, want 200"
grep -qF "\"path\":\"$KEY_ROUTE\"" "$BODY" || fail "the echo's path is not $KEY_ROUTE"
grep -qF '"query":"x=1"' "$BODY" || fail "the echo's query is not x=1"
grep -qF "\"X-Portalgun-Key\":[\"$KEYID\"]" "$BODY" || fail "the service was not told the key's identifier in X-Portalgun-Key"
grep -qF '"X-Portalgun-Payload"' "$BODY" && fail "the service was told a payload for a key"
grep -qF '"Authorization"' "$BODY" && fail "a generated key's Authorization reached the service"
body_lacks "$KEY" || fail "the service's echo holds the generated key"
[ "$(echo_count)" = $((before + 1)) ] || fail "the service did not count exactly one request"
ok "200: path $KEY_ROUTE, query x=1, X-Portalgun-Key $KEYID, no payload, and neither Authorization nor the key in the echo"

step "c) key add --file, on the admin host: the application's own key"
APPKEY=$(head -c 32 /dev/urandom | base64 | tr '+/' '-_' | tr -d '=\n')
printf '%s\n' "$APPKEY" >"$KEYFILE"
[ "$(stat -c '%a' "$KEYFILE")" = 600 ] || fail "the key file is not mode 0600"
errf=$(mktemp)
rc=0
APPID=$(portalgun key add "$UNLISTED_NAME" --file "$KEYFILE" 2>"$errf") || rc=$?
KEYMADE=yes
grep -qF "$APPKEY" "$errf" && { rm -f "$errf"; fail "key add printed the key on standard error"; }
rm -f "$errf"
{ [ "$rc" = 0 ] && [[ $APPID =~ ^[0-9a-f]{32}$ ]]; } || fail "key add gave no identifier alone on standard output (exit $rc)"
added() { req GET "$URL$KEY_ROUTE" "$APPKEY"; [ "$HTTP_CODE" = 200 ]; }
wait_for 120 "the added key working once the machine has the grant" added
grep -qF "\"X-Portalgun-Key\":[\"$APPID\"]" "$BODY" || fail "the service was not told the added key's identifier in X-Portalgun-Key"
grep -qF "\"Authorization\":[\"Bearer $APPKEY\"]" "$BODY" || fail "the added key's Authorization did not reach the service unchanged"
ok "key add: identifier $APPID; the application's key reaches it in Authorization, unchanged, with X-Portalgun-Key"
rc=0
out=$(portalgun key add "$UNLISTED_NAME" --file "$KEYFILE" 2>&1) || rc=$?
[ "$rc" = 1 ] && [ "$out" = "portalgun: refused: this key is listed already, as key $APPID of $UNLISTED_NAME" ] ||
	fail "the same key again: exit $rc"
ok "the same key again is refused, naming $APPID"

step "d) refusals"
head -c 2000 /dev/zero | tr '\0' 'a' >"$BIG"
wrong=$(printf 'A%.0s' $(seq 1 43))
refused "no key" 401 GET "$URL$KEY_ROUTE" ""
refused "a wrong key of the right length" 401 GET "$URL$KEY_ROUTE" "$wrong"
refused "the key in the path, as before phase O" 401 GET "$URL/$KEY$KEY_ROUTE" ""
refused "the key with another path" 404 GET "$URL${KEY_ROUTE}x" "$KEY"
refused "DELETE" 404 DELETE "$URL$KEY_ROUTE" "$KEY"
refused "a body over 1024 bytes" 413 POST "$URL$KEY_ROUTE" "$KEY" --data-binary "@$BIG"
refused "a chunked body" 411 POST "$URL$KEY_ROUTE" "$KEY" -H 'Transfer-Encoding: chunked' --data-binary 'x'

step "e) key list"
out=$(portalgun key list "$UNLISTED_NAME")
grep -q "^$KEYID made .* expires .* generated\$" <<<"$out" || fail "key list does not show $KEYID as generated"
grep -q "^$APPID made .* expires never added\$" <<<"$out" || fail "key list does not show $APPID as added, with no expiry"
grep -qF "$KEY" <<<"$out" && fail "key list shows the generated key"
grep -qF "$APPKEY" <<<"$out" && fail "key list shows the added key"
ok "key list shows $KEYID generated and $APPID added, and no key"

step "f) port 80"
code=$({
	printf 'url = "http://%s%s"\n' "$UNLISTED_NAME" "$KEY_ROUTE"
	printf 'header = "Authorization: Bearer %s"\n' "$KEY"
} | "${CURL[@]}" -K - -D "$BODY" -o /dev/null -w '%{http_code}' 2>/dev/null) || true
[ "${code:-000}" = 403 ] || fail "port 80: status ${code:-000}, want 403"
! grep -qi '^location:' "$BODY" || fail "port 80: the answer has a Location header"
ok "http://$UNLISTED_NAME$KEY_ROUTE with Authorization: 403 and no Location; the key is not redirected"

step "g) a directory of another account on the way is refused"
req GET "$URL$KEY_ROUTE" "$KEY"
[ "$HTTP_CODE" = 200 ] || fail "before the change: status $HTTP_CODE, want 200"
# The socket's directory given to the bystander: neither root's nor the
# socket owner's, so the walk refuses it, and portal-blue connects to nothing.
jail "chown $KEY_BYSTANDER $SOCKDIR"
before=$(echo_count)
req GET "$URL$KEY_ROUTE" "$KEY"
code=$HTTP_CODE
jail "chown $SERVICE_ACCOUNT $SOCKDIR"
[ "$code" = 502 ] || fail "status $code with $SOCKDIR the bystander's, want 502"
[ "$(echo_count)" = "$before" ] || fail "the service heard a request through a directory of another account"
owner_word() { path_word "directory owner" || portalgun status | grep -qF "serves $UNLISTED_NAME: restricted, socket $SOCKPATH, path ok, last connection directory owner"; }
wait_for 120 "portalgun status saying directory owner" owner_word
ok "502 with the directory the bystander's; the service heard nothing; status says directory owner"
wait_for 60 "the key working again with the directory the owner's" works
ok "the directory the owner's again: the key answers 200"

step "h) key revoke, and revoke --keys"
out=$(portalgun key revoke "$UNLISTED_NAME" "${KEYID:0:8}")
case "$out" in "key $KEYID of $UNLISTED_NAME ends when the machine receives the grant"*) ;; *) fail "key revoke got: $out" ;; esac
revoked() { req GET "$URL$KEY_ROUTE" "$KEY"; [ "$HTTP_CODE" = 401 ]; }
wait_for 120 "the revoked key getting 401 once the machine has the grant" revoked
ok "key revoke on the admin host: the generated key now gets 401"
wait_for 10 "the added key still working" added
portalgun revoke "$UNLISTED_NAME" --keys
ended() { req GET "$URL$KEY_ROUTE" "$APPKEY"; [ "$HTTP_CODE" = 401 ]; }
wait_for 120 "the added key ended by revoke --keys and a push" ended
ok "portalgun revoke --keys: the added key ($APPID) now gets 401"
KEY=
APPKEY=

PASSED=yes
echo "smoke: passed"
