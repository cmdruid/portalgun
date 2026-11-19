#!/usr/bin/env bash
# The smoke script for a wildcard on real machines (plan step C8): two chosen
# names under a wildcard, served on the wildcard's one certificate, names the
# grant does not hold closed, and the gateway's DNS answering as it should. An
# unlisted portal under the wildcard is proved by real-keys.sh and
# real-links.sh. With WILDP_LABEL and WILDP_SOCKET set, the run ends with a
# wildcard portal (`open --open --wildcard`) on that socket; without them that
# section is skipped. The chosen names lead to a port, so the machine must have
# been set up with --allow-ports. See README.md and real.env.example.
#
#   test/smoke/real-wild.sh --prepare   start the test service on the private
#                                       machine for the chosen names, and add
#                                       them
#   test/smoke/real-wild.sh             check the names, and ask the gateway's DNS
#   test/smoke/real-wild.sh --remove    stop the test service, and remove the
#                                       chosen names again
#
# The wildcard itself is the operator's: it was added with
# `portalgun machine wildcard ...` and verified before this script runs.
# The script never adds or removes it and never touches DNS records. It reaches
# the private machine over SSH as a login that may use sudo there. Exit status:
# 0 passed, 1 a step failed, 2 not set up.
set -euo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ENV_FILE=${REAL_ENV:-$HERE/real.env}
STEP=start
PASSED=no

cleanup() {
	local rc=$?
	trap - EXIT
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
skip() { echo "skip: $1"; }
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
*) PASSED=notready; echo "usage: real-wild.sh [--prepare | --remove]" >&2; exit 2 ;;
esac
[ $# -le 1 ] || { PASSED=notready; echo "usage: real-wild.sh [--prepare | --remove]" >&2; exit 2; }

[ -f "$ENV_FILE" ] || not_ready "$ENV_FILE does not exist; copy real.env.example to real.env and fill it in"
# shellcheck disable=SC1090
. "$ENV_FILE"
for v in ZONE BLUE_NAME PORTALGUN PORTALGUN_DIR CA_ROOT JAIL_SSH WILD_LABEL WILD_FIXED_NAME WILD_FIXED_NAME_B WILD_FIXED_PORT; do
	[ -n "${!v:-}" ] || not_ready "$v is not set in $ENV_FILE"
done
CONNECT_IP=${CONNECT_IP:-}
RED_DNS=${RED_DNS:-}
WILDP_LABEL=${WILDP_LABEL:-}
WILDP_SOCKET=${WILDP_SOCKET:-}
[ -f "$CA_ROOT" ] || not_ready "CA_ROOT names no file: $CA_ROOT"
read -r -a PG <<<"$PORTALGUN"
command -v "${PG[0]}" >/dev/null 2>&1 || not_ready "PORTALGUN names no program: ${PG[0]}"
command -v curl >/dev/null 2>&1 || not_ready "curl is not installed"

WILD="*.$WILD_LABEL.$ZONE"
SUFFIX=".$WILD_LABEL.$ZONE"
case "$WILD_FIXED_NAME" in
*"$SUFFIX") ;;
*) not_ready "WILD_FIXED_NAME $WILD_FIXED_NAME is not under $WILD" ;;
esac
case "$WILD_FIXED_NAME_B" in
*"$SUFFIX") ;;
*) not_ready "WILD_FIXED_NAME_B $WILD_FIXED_NAME_B is not under $WILD" ;;
esac
[ "$WILD_FIXED_NAME" != "$WILD_FIXED_NAME_B" ] || not_ready "WILD_FIXED_NAME and WILD_FIXED_NAME_B must differ"

FIXED_UNIT=pg-wild-fixed
HELLO=/usr/local/bin/portal-hello

# Every run of portalgun may open an SSH connection to the public host, whose
# firewall may limit new connections (6 in 30 s, counting the ones it
# refuses): each run waits ADMIN_PACE seconds first (0 for none).
portalgun() {
	sleep "${ADMIN_PACE:-7}"
	"${PG[@]}" --dir "$PORTALGUN_DIR" "$@"
}
# jail COMMAND: run one shell command on the private machine, as root.
jail() { ssh -o BatchMode=yes "$JAIL_SSH" "sudo sh -c $(printf '%q' "$1")"; }
CURL=(curl --silent --show-error --max-time 15 --cacert "$CA_ROOT")
# cu_at ADDRESS NAME ARGS...: curl, connecting to ADDRESS (if not empty) for NAME.
cu_at() {
	local addr=$1 name=$2
	shift 2
	if [ -n "$addr" ]; then
		"${CURL[@]}" --resolve "$name:443:$addr" "$@"
	else
		"${CURL[@]}" "$@"
	fi
}
cu() { cu_at "$CONNECT_IP" "$@"; }
code_of() { cu "$1" -o /dev/null -w '%{http_code}' "https://$1/echo" 2>/dev/null || true; }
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
# closed ADDRESS NAME: succeeds if the handshake with NAME does not complete:
# curl fails, and not for want of a route (6 no such host, 7 no connection,
# 28 timed out), and no HTTP status came back.
closed() {
	local rc=0 got
	got=$(cu_at "$1" "$2" -o /dev/null -w '%{http_code}' "https://$2/echo" 2>/dev/null) || rc=$?
	[ "$rc" -ne 0 ] && [ "$rc" -ne 6 ] && [ "$rc" -ne 7 ] && [ "$rc" -ne 28 ] && [ "${got:-000}" = 000 ]
}
in_list() { portalgun list | awk -v n="$1" '$1 == n { f = 1 } END { exit !f }'; }

if [ "$MODE" = remove ]; then
	step "stop the test service"
	jail "systemctl stop $FIXED_UNIT.service 2>/dev/null || true; systemctl reset-failed $FIXED_UNIT.service 2>/dev/null || true"
	step "remove the chosen names"
	for n in "$WILD_FIXED_NAME" "$WILD_FIXED_NAME_B"; do
		if in_list "$n"; then
			portalgun close "$n"
		else
			echo "smoke: $n is not there" >&2
		fi
	done
	ok "chosen names and test service removed; the wildcard $WILD stays"
	PASSED=yes
	exit 0
fi

step "the wildcard is recorded"
in_list "$WILD" || not_ready "$WILD is not in list; add and verify it first"

if [ "$MODE" = prepare ]; then
	step "the test service on the private machine"
	jail "systemctl is-active --quiet $FIXED_UNIT.service || systemd-run --quiet --unit $FIXED_UNIT -p DynamicUser=yes -p Restart=always $HELLO --port $WILD_FIXED_PORT"
	ok "the test service listens on $WILD_FIXED_PORT"

	step "the chosen names"
	for n in "$WILD_FIXED_NAME" "$WILD_FIXED_NAME_B"; do
		if in_list "$n"; then
			ok "$n is already added"
		else
			# open pushes by itself.
			portalgun open "$BLUE_NAME" "$WILD_FIXED_PORT" --open --name "${n%."$ZONE"}"
			ok "$n added and pushed"
		fi
	done
	PASSED=yes
	echo "smoke: prepared; now run real-wild.sh"
	exit 0
fi

# ------------------------------------------------------------- the names

step "the wildcard is active"
line=$(portalgun list | awk -v n="$WILD" '$1 == n { print }')
case "$line" in
*" active "*) ok "list shows $WILD active" ;;
*) fail "list shows: $line" ;;
esac

step "the chosen names answer under the wildcard's certificate"
for n in "$WILD_FIXED_NAME" "$WILD_FIXED_NAME_B"; do
	in_list "$n" || not_ready "$n is not added; run real-wild.sh --prepare"
done
fixed_up() { [ "$(code_of "$WILD_FIXED_NAME")" = 200 ]; }
wait_for 180 "the first chosen name served" fixed_up
ok "https://$WILD_FIXED_NAME/echo answered 200 with the trusted certificate"
fixed_b_up() { [ "$(code_of "$WILD_FIXED_NAME_B")" = 200 ]; }
wait_for 180 "the second chosen name served" fixed_b_up
ok "https://$WILD_FIXED_NAME_B/echo answered 200 with the trusted certificate"
cert_has_wild() {
	local to=()
	command -v timeout >/dev/null 2>&1 && to=(timeout 20)
	"${to[@]+"${to[@]}"}" openssl s_client -connect "${CONNECT_IP:-$1}:443" -servername "$1" -CAfile "$CA_ROOT" </dev/null 2>/dev/null |
		openssl x509 -noout -text 2>/dev/null | grep -qF "DNS:$WILD"
}
if command -v openssl >/dev/null 2>&1; then
	cert_has_wild "$WILD_FIXED_NAME" || fail "the certificate presented has no subject alternative name $WILD"
	ok "the certificate has the subject alternative name $WILD"
	cert_has_wild "$WILD_FIXED_NAME_B" || fail "the certificate on $WILD_FIXED_NAME_B has no subject alternative name $WILD"
	ok "$WILD_FIXED_NAME_B is under the same wildcard certificate"
else
	skip "the certificate's names not checked: openssl is not installed"
fi

step "headless browsers: two names under one certificate"
# The reuse-and-421 case of test/browsers (go test -tags realbrowsers): in
# Chromium and in Firefox, load the first chosen name's page, then ask for the
# second while the browser holds the first name's connection. A browser
# may send the second name's request on that connection; blue answers 421 and
# the browser makes it again on a connection of its own. Whether it reuses the
# connection is reported, not required; the second name's answer must come
# from the second name. It needs Go on this machine, and both names served by
# portal-hello, as they are now.
GO=${GO:-go}
if ! command -v "$GO" >/dev/null 2>&1; then
	skip "browsers not run: no Go found (set GO in $ENV_FILE to the go program)"
else
	wild_log=$(mktemp)
	trap 'rm -f "$wild_log"; cleanup' EXIT
	if (cd "$HERE/../.." && env REAL_WILD_NAME_A="$WILD_FIXED_NAME" REAL_WILD_NAME_B="$WILD_FIXED_NAME_B" \
		REAL_CA_ROOT="$CA_ROOT" REAL_CONNECT_IP="$CONNECT_IP" \
		"$GO" test -tags realbrowsers -count=1 -timeout 10m -v -run TestRealWildcardBrowsers ./test/browsers/ >"$wild_log" 2>&1); then
		grep -E '^\s*(---|ok|PASS)|(reused|saw 421|request to B succeeded):' "$wild_log" || true
		ok "in Chromium and Firefox: $WILD_FIXED_NAME_B was asked for with $WILD_FIXED_NAME's connection held, and answered as itself"
	else
		tail -n 60 "$wild_log" >&2
		fail "the browsers' reuse case failed; the output is above"
	fi
fi

step "names never made, and a name too deep, are closed"
never="never-smoke$SUFFIX"
deep="a.$WILD_FIXED_NAME"
ADDR=${CONNECT_IP:-$RED_DNS}
if [ -z "$ADDR" ]; then
	skip "$never and $deep not asked: set CONNECT_IP or RED_DNS (the names must be steered to the gateway)"
else
	closed "$ADDR" "$never" || fail "the handshake with $never did not fail"
	ok "$never: the handshake fails"
	closed "$ADDR" "$deep" || fail "the handshake with $deep did not fail"
	ok "$deep: the handshake fails"
fi

# ------------------------------------------------------------- the gateway's DNS

step "the gateway's DNS"
DIG=
for p in dig kdig; do
	command -v "$p" >/dev/null 2>&1 && { DIG=$p; break; }
done
if [ -z "$RED_DNS" ]; then
	skip "the gateway's DNS not asked: RED_DNS is not set"
elif [ -z "$DIG" ]; then
	skip "the gateway's DNS not asked: neither dig nor kdig is installed"
else
	dns_addr=${RED_DNS#[}
	dns_addr=${dns_addr%]}
	# ask TYPE NAME [CLASS]: the whole answer, as the tool prints it.
	ask() { "$DIG" "@$dns_addr" +time=3 +tries=1 -c "${3:-IN}" -t "$1" "$2" 2>&1 || true; }
	status_of() { printf '%s\n' "$1" | grep -oiE 'status: *[A-Za-z]+' | head -n 1 | sed 's/^[^:]*: *//' | tr 'a-z' 'A-Z'; }
	challenge="_acme-challenge.$WILD_LABEL.$ZONE"
	out=$(ask TXT "$challenge")
	[ "$(status_of "$out")" = NOERROR ] || { printf '%s\n' "$out" >&2; fail "$challenge TXT: not NOERROR"; }
	ok "$challenge TXT: NOERROR"
	if printf '%s\n' "$out" | grep -i 'flags:' | head -n 1 | sed 's/;.*QUERY.*//' | grep -qiw ra; then
		fail "recursion is available: the answer has the ra flag"
	fi
	ok "no recursion: the answer has no ra flag"
	out=$(ask A "$ZONE")
	[ "$(status_of "$out")" = REFUSED ] || { printf '%s\n' "$out" >&2; fail "$ZONE A: not REFUSED"; }
	ok "$ZONE A: REFUSED"
	out=$(ask TXT version.bind CH)
	[ "$(status_of "$out")" = REFUSED ] || { printf '%s\n' "$out" >&2; fail "version.bind CH TXT: not REFUSED"; }
	ok "version.bind CH TXT: REFUSED"
	for q in "$challenge" "$ZONE"; do
		short=$("$DIG" "@$dns_addr" +time=3 +tries=1 +short -t ANY "$q" 2>&1 || true)
		[ -z "$short" ] || fail "ANY $q was answered: $short"
		ok "ANY $q: no records"
	done
fi

# ------------------------------------------------------------- a wildcard portal

# A wildcard portal (phase P): one service on a socket answers every name one
# label under WILDP_LABEL, whether or not anyone made the name. It is a label of
# its own, not WILD_LABEL (that one is the machine's wildcard, which the
# wildcard portal's name would collide with), and its records are the
# operator's like the first wildcard's: `open` prints them, `verify` needs them
# published. Skipped, with a message, unless WILDP_LABEL and WILDP_SOCKET are set.
step "a wildcard portal"
if [ -z "$WILDP_LABEL" ] || [ -z "$WILDP_SOCKET" ]; then
	skip "no wildcard portal section: set WILDP_LABEL and WILDP_SOCKET in $ENV_FILE to run it"
else
	[ "$WILDP_LABEL" != "$WILD_LABEL" ] || not_ready "WILDP_LABEL must differ from WILD_LABEL"
	case "$WILDP_SOCKET" in /*) ;; *) not_ready "WILDP_SOCKET must be an absolute path" ;; esac
	WP="*.$WILDP_LABEL.$ZONE"
	WPBARE="$WILDP_LABEL.$ZONE"
	if in_list "$WP"; then
		ok "$WP is already open"
	else
		# open pushes by itself and prints the records to publish.
		portalgun open "$BLUE_NAME" "$WILDP_SOCKET" --open --wildcard "$WILDP_LABEL"
		ok "open --wildcard $WILDP_LABEL printed the records and pushed"
	fi
	rc=0
	portalgun verify "$WP" || rc=$?
	if [ "$rc" -ne 0 ]; then
		PASSED=notready
		echo "smoke: $WP does not verify yet; publish the records 'open' printed, then run this script again" >&2
		exit 3
	fi
	ok "verify passed for $WP"

	wp_host() {
		local body
		body=$(cu "$1" "https://$1/echo" 2>/dev/null) || return 1
		printf '%s' "$body" | grep -qF "\"host\":\"$1\""
	}
	wp_a="alpha.$WILDP_LABEL.$ZONE"
	wp_b="beta.$WILDP_LABEL.$ZONE"
	wp_made="made-up-$RANDOM.$WILDP_LABEL.$ZONE"
	wp_a_up() { wp_host "$wp_a"; }
	wait_for 180 "the first name under the wildcard portal served" wp_a_up
	ok "https://$wp_a/echo is answered with its own Host"
	for n in "$wp_b" "$wp_made"; do
		wp_host "$n" || fail "$n was not answered with its own Host"
		ok "https://$n/echo is answered with its own Host (nobody made the name)"
	done
	if [ -z "$ADDR" ]; then
		skip "the bare label not asked: set CONNECT_IP or RED_DNS"
	else
		closed "$ADDR" "$WPBARE" || fail "the handshake with the bare label $WPBARE did not fail"
		ok "$WPBARE: the handshake fails"
	fi

	step "close the wildcard portal"
	portalgun close "$WP"
	gone() { ! wp_host "$wp_a"; }
	wait_for 120 "the wildcard portal's names not served after close" gone
	ok "close ended $WP"
fi

PASSED=yes
echo "smoke: passed"
