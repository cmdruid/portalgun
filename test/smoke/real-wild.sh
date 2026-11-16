#!/usr/bin/env bash
# The smoke script for a wildcard on real machines (plan step C8): a fixed
# name and a random name under a wildcard, served on the wildcard's one
# certificate, and the gateway's DNS answering as it should. See README.md and
# real.env.example.
#
#   test/smoke/real-wild.sh --prepare   start the test service on the private
#                                       machine for the fixed name and for the
#                                       random names, and add the fixed name
#   test/smoke/real-wild.sh             check the names, map a random name as
#                                       the wildcard's account, and ask the gateway's DNS
#   test/smoke/real-wild.sh --remove    unmap, stop the test services, and remove
#                                       the fixed name again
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
for v in ZONE BLUE_NAME PORTALGUN PORTALGUN_DIR CA_ROOT JAIL_SSH WILD_LABEL WILD_ACCOUNT WILD_PORT WILD_FIXED_NAME WILD_FIXED_PORT; do
	[ -n "${!v:-}" ] || not_ready "$v is not set in $ENV_FILE"
done
CONNECT_IP=${CONNECT_IP:-}
RED_DNS=${RED_DNS:-}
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
[ "$WILD_PORT" != "$WILD_FIXED_PORT" ] || not_ready "WILD_PORT and WILD_FIXED_PORT must differ"

BYSTANDER=pg-bystander
UNIT=pg-wild-hello
FIXED_UNIT=pg-wild-fixed
BLUE=/usr/local/bin/portal-blue
HELLO=/usr/local/bin/portal-hello

portalgun() { "${PG[@]}" --dir "$PORTALGUN_DIR" "$@"; }
# jail COMMAND: run one shell command on the private machine, as root.
jail() { ssh -o BatchMode=yes "$JAIL_SSH" "sudo sh -c $(printf '%q' "$1")"; }
# as ACCOUNT ARGS...: run portal-blue on the private machine as that account.
# Prints standard output and standard error together, then "exit=N".
as() {
	local who=$1
	shift
	jail "sudo -u $who $BLUE $* 2>&1; echo exit=\$?"
}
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
# randoms: the random names of the wildcard in list, active, one a line.
randoms() {
	portalgun list | awk -F'\t' -v suf="$SUFFIX" -v fixed="$WILD_FIXED_NAME" '
		length($1) == 16 + length(suf) && substr($1, 17) == suf && $1 != fixed && $6 == "active" { print $1 }'
}
in_list() { portalgun list | awk -F'\t' -v n="$1" '$1 == n { f = 1 } END { exit !f }'; }

if [ "$MODE" = remove ]; then
	step "unmap the random names"
	if in_list "$WILD"; then
		for n in $(randoms); do
			out=$(as "$WILD_ACCOUNT" unmap "$n" 2>&1 || true)
			case "$out" in *"unmapped $n"*) echo "smoke: unmapped $n" ;; esac
		done
	fi
	step "stop the test services"
	jail "for u in $UNIT $FIXED_UNIT; do systemctl stop \$u.service 2>/dev/null || true; systemctl reset-failed \$u.service 2>/dev/null || true; done"
	step "remove the fixed name"
	if in_list "$WILD_FIXED_NAME"; then
		portalgun close "$WILD_FIXED_NAME"
	else
		echo "smoke: $WILD_FIXED_NAME is not there" >&2
	fi
	ok "fixed name and test services removed; the wildcard $WILD stays"
	PASSED=yes
	exit 0
fi

step "the wildcard is recorded"
in_list "$WILD" || not_ready "$WILD is not in list; add and verify it first"

if [ "$MODE" = prepare ]; then
	step "the test services on the private machine"
	jail "set -e
id $WILD_ACCOUNT >/dev/null 2>&1 || { echo 'no account $WILD_ACCOUNT here' >&2; exit 1; }
id $BYSTANDER >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin $BYSTANDER
usermod -aG portal-blue $WILD_ACCOUNT
usermod -aG portal-blue $BYSTANDER
systemctl is-active --quiet $UNIT.service || systemd-run --quiet --unit $UNIT -p User=$WILD_ACCOUNT -p Restart=always $HELLO --port $WILD_PORT
systemctl is-active --quiet $FIXED_UNIT.service || systemd-run --quiet --unit $FIXED_UNIT -p User=$WILD_ACCOUNT -p Restart=always $HELLO --port $WILD_FIXED_PORT"
	ok "test services run as $WILD_ACCOUNT on $WILD_PORT and $WILD_FIXED_PORT; $BYSTANDER may reach the socket"

	step "the fixed name"
	if in_list "$WILD_FIXED_NAME"; then
		ok "$WILD_FIXED_NAME is already added"
	else
		# open pushes by itself.
		portalgun open --on "$BLUE_NAME" --name "${WILD_FIXED_NAME%."$ZONE"}" --to "port:$WILD_FIXED_PORT" --access public
		ok "$WILD_FIXED_NAME added and pushed"
	fi
	PASSED=yes
	echo "smoke: prepared; now run real-wild.sh"
	exit 0
fi

# ------------------------------------------------------------- the names

step "the wildcard is active, and has random names"
line=$(portalgun list | awk -F'\t' -v n="$WILD" '$1 == n { print }')
case "$line" in
*"	active") ok "list shows $WILD active" ;;
*) fail "list shows: $line" ;;
esac
RANDOM_A=$(randoms | sed -n 1p)
RANDOM_B=$(randoms | sed -n 2p)
[ -n "$RANDOM_A" ] && [ -n "$RANDOM_B" ] ||
	fail "fewer than two active random names under $WILD in list: add them with --random"
ok "random names: $RANDOM_A and $RANDOM_B"

step "the fixed name answers under the wildcard's certificate"
in_list "$WILD_FIXED_NAME" || not_ready "$WILD_FIXED_NAME is not added; run real-wild.sh --prepare"
fixed_up() { [ "$(code_of "$WILD_FIXED_NAME")" = 200 ]; }
wait_for 180 "the fixed name served" fixed_up
ok "https://$WILD_FIXED_NAME/echo answered 200 with the trusted certificate"
cert_has_wild() {
	local to=()
	command -v timeout >/dev/null 2>&1 && to=(timeout 20)
	"${to[@]+"${to[@]}"}" openssl s_client -connect "${CONNECT_IP:-$1}:443" -servername "$1" -CAfile "$CA_ROOT" </dev/null 2>/dev/null |
		openssl x509 -noout -text 2>/dev/null | grep -qF "DNS:$WILD"
}
if command -v openssl >/dev/null 2>&1; then
	cert_has_wild "$WILD_FIXED_NAME" || fail "the certificate presented has no subject alternative name $WILD"
	ok "the certificate has the subject alternative name $WILD"
else
	skip "the certificate's names not checked: openssl is not installed"
fi

step "a random name is closed before it is mapped"
closed "$CONNECT_IP" "$RANDOM_A" || fail "the handshake with $RANDOM_A did not fail (is it mapped already? run --remove)"
ok "$RANDOM_A: the handshake fails before mapping"

step "the wildcard's account maps it"
out=$(as "$WILD_ACCOUNT" map "$RANDOM_A" "$WILD_PORT")
case "$out" in *"mapped $RANDOM_A to port $WILD_PORT"*"exit=0"*) ;; *) fail "map got: $out" ;; esac
mapped_up() { [ "$(code_of "$RANDOM_A")" = 200 ]; }
wait_for 60 "the mapped name served" mapped_up
ok "$RANDOM_A mapped to $WILD_PORT answers 200"
if command -v openssl >/dev/null 2>&1; then
	cert_has_wild "$RANDOM_A" || fail "the certificate on $RANDOM_A has no subject alternative name $WILD"
	ok "$RANDOM_A is under the same wildcard certificate"
fi

step "headless browsers: two names under one certificate"
# The reuse-and-421 case of test/browsers (go test -tags realbrowsers): in
# Chromium and in Firefox, load the fixed name's page, then ask for the mapped
# random name while the browser holds the fixed name's connection. A browser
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
	if (cd "$HERE/../.." && env REAL_WILD_NAME_A="$WILD_FIXED_NAME" REAL_WILD_NAME_B="$RANDOM_A" \
		REAL_CA_ROOT="$CA_ROOT" REAL_CONNECT_IP="$CONNECT_IP" \
		"$GO" test -tags realbrowsers -count=1 -timeout 10m -v -run TestRealWildcardBrowsers ./test/browsers/ >"$wild_log" 2>&1); then
		grep -E '^\s*(---|ok|PASS)|(reused|saw 421|request to B succeeded):' "$wild_log" || true
		ok "in Chromium and Firefox: $RANDOM_A was asked for with $WILD_FIXED_NAME's connection held, and answered as itself"
	else
		tail -n 60 "$wild_log" >&2
		fail "the browsers' reuse case failed; the output is above"
	fi
fi

# Each `status` is one SSH connection to the public host, and a host's
# firewall may refuse an address that opens more than a few in half a minute.
# So this loop asks no more than once in twenty seconds.
step "status shows the mapping"
seen=no
out=
for _ in $(seq 1 15); do
	out=$(portalgun status 2>&1) || true
	if printf '%s\n' "$out" | grep -F "maps $RANDOM_A:" >/dev/null; then
		seen=yes
		break
	fi
	sleep 20
done
[ "$seen" = yes ] || { printf '%s\n' "$out" >&2; fail "no 'maps $RANDOM_A' line in status"; }
ok "portalgun status shows maps $RANDOM_A"

step "another account cannot map"
out=$(as "$BYSTANDER" map "$RANDOM_B" "$WILD_PORT")
case "$out" in *"exit=0"*) fail "the bystander mapped $RANDOM_B: $out" ;; *"exit="*) ok "refused: the bystander cannot map $RANDOM_B" ;; *) fail "bystander got: $out" ;; esac
closed "$CONNECT_IP" "$RANDOM_B" || fail "$RANDOM_B answers after the bystander's refused map"
ok "$RANDOM_B stays closed"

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

step "unmap closes the name"
out=$(as "$WILD_ACCOUNT" unmap "$RANDOM_A")
case "$out" in *"unmapped $RANDOM_A"*"exit=0"*) ;; *) fail "unmap got: $out" ;; esac
is_closed() { closed "$CONNECT_IP" "$RANDOM_A"; }
wait_for 30 "the unmapped name closed" is_closed
ok "$RANDOM_A is closed again after unmap"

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

PASSED=yes
echo "smoke: passed"
