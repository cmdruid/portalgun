#!/usr/bin/env bash
# The smoke script for real machines: the commands an operator types, run
# against a machine that is already set up. See README.md and real.env.example.
#
#   test/smoke/real.sh            publish the name and check that it is served
#   test/smoke/real.sh --remove   remove the name again
#
# The name leads to a port: the machine must have been set up with
# --allow-ports (portal-blue setup, and the unit's allow-ports.conf).
# It assumes the public host is recorded and the machine paired. It changes
# nothing else, removes nothing but with --remove, and downloads nothing: the
# authority's root is a file the operator supplies. Exit status: 0 passed,
# 1 a step failed, 2 not set up, 3 the DNS records must be published first.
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
# not_ready MESSAGE: stop without a failure line, for a setup that is missing.
not_ready() {
	PASSED=notready
	echo "smoke: $1" >&2
	exit 2
}

MODE=publish
case "${1:-}" in
"") ;;
--remove) MODE=remove ;;
*) PASSED=notready; echo "usage: real.sh [--remove]" >&2; exit 2 ;;
esac
[ $# -le 1 ] || { PASSED=notready; echo "usage: real.sh [--remove]" >&2; exit 2; }

[ -f "$ENV_FILE" ] || not_ready "$ENV_FILE does not exist; copy real.env.example to real.env and fill it in"
# shellcheck disable=SC1090
. "$ENV_FILE"
for v in ZONE RED_NAME BLUE_NAME NAME SERVICE_PORT PORTALGUN PORTALGUN_DIR CA_ROOT; do
	[ -n "${!v:-}" ] || not_ready "$v is not set in $ENV_FILE"
done
CONNECT_IP=${CONNECT_IP:-}
[ -f "$CA_ROOT" ] || not_ready "CA_ROOT names no file: $CA_ROOT"
# PORTALGUN may be a command with words, such as "sudo /usr/local/sbin/portalgun".
read -r -a PG <<<"$PORTALGUN"
command -v "${PG[0]}" >/dev/null 2>&1 || not_ready "PORTALGUN names no program: ${PG[0]}"
command -v curl >/dev/null 2>&1 || not_ready "curl is not installed"

# Every run of portalgun may open an SSH connection to the public host, whose
# firewall may limit new connections (6 in 30 s, counting the ones it
# refuses): each run waits ADMIN_PACE seconds first (0 for none).
portalgun() {
	sleep "${ADMIN_PACE:-7}"
	"${PG[@]}" --dir "$PORTALGUN_DIR" "$@"
}

if [ "$MODE" = remove ]; then
	step "close"
	portalgun close "$NAME"
	echo "Delete the DNS records for $NAME that are shown above, at the registrar."
	PASSED=yes
	echo "smoke: removed $NAME"
	exit 0
fi

CURL=(curl --silent --show-error --max-time 10 --cacert "$CA_ROOT")
HTTP_CURL=(curl --silent --show-error --max-time 10)
if [ -n "$CONNECT_IP" ]; then
	CURL+=(--resolve "$NAME:443:$CONNECT_IP")
	HTTP_CURL+=(--resolve "$NAME:80:$CONNECT_IP")
fi

# ------------------------------------------------------------ what is set up

step "gateway recorded"
portalgun gateway list | awk -v n="$RED_NAME" '$1 == n { f = 1 } END { exit !f }' ||
	not_ready "no public host named $RED_NAME is recorded; run 'portalgun gateway add' first"
ok "public host $RED_NAME is recorded"

step "machine paired"
portalgun machine list | awk -v n="$BLUE_NAME" '$1 == n { f = 1 } END { exit !f }' ||
	not_ready "no private machine named $BLUE_NAME is paired; run 'portalgun machine add' first"
ok "private machine $BLUE_NAME is paired"

# ------------------------------------------------------------------ the machine

step "open"
if portalgun list | awk -v n="$NAME" '$1 == n { f = 1 } END { exit !f }'; then
	ok "$NAME is already open"
else
	portalgun open "$BLUE_NAME" "$SERVICE_PORT" --open --name "${NAME%."$ZONE"}"
	ok "portalgun open printed the records for $NAME"
fi

step "verify"
rc=0
portalgun verify "$NAME" || rc=$?
if [ "$rc" -ne 0 ]; then
	PASSED=halt
	echo "smoke: the records for $NAME are not published yet (or not visible yet)." >&2
	echo "smoke: publish the two records 'open' printed, wait for them to spread," >&2
	echo "smoke: then run this script again. If they were not printed in this run, they are:" >&2
	echo "smoke:   $NAME. A/AAAA the same address records as tunnel.$ZONE." >&2
	echo "smoke:   $NAME. CAA the record shown by 'portalgun open' (close the portal with --remove to see it again)." >&2
	exit 3
fi
ok "verify passed for $NAME"

# ----------------------------------------------------------------- the service

step "the name is served"
body=
served=no
for _ in $(seq 1 60); do
	if body=$("${CURL[@]}" --fail "https://$NAME/echo" 2>/dev/null) &&
		printf '%s' "$body" | grep -q '"X-Forwarded-Proto":"https"' &&
		printf '%s' "$body" | grep -q "\"host\":\"$NAME\""; then
		served=yes
		break
	fi
	sleep 5
done
[ "$served" = yes ] || { echo "smoke: last answer: ${body:-none}" >&2; false; }
ok "https://$NAME/echo answered with X-Forwarded-Proto https and the name as host"

step "stream"
lines=$("${CURL[@]}" --fail --no-buffer "https://$NAME/stream" | grep -c '^line ')
[ "$lines" -eq 5 ] || { echo "smoke: /stream gave $lines lines, not 5" >&2; false; }
ok "/stream arrived, five lines"
echo "note: the WebSocket round trip is left to the browser step: open https://$NAME/ and look for 'got ping'."

# ------------------------------------------------------------------ the admin

# Each `status` and each `check` is one SSH connection to the public host,
# and a host's firewall may refuse an address that opens more than a few in
# half a minute (found on the first real host: six in thirty seconds). So
# these two loops ask no more than once in twenty seconds.
step "status"
seen=no
out=
for _ in $(seq 1 15); do
	out=$(portalgun status 2>&1) || true
	if printf '%s\n' "$out" | grep "machine $BLUE_NAME: certificate $NAME" >/dev/null; then
		seen=yes
		break
	fi
	sleep 20
done
[ "$seen" = yes ] || { printf '%s\n' "$out" >&2; false; }
ok "portalgun status shows the machine with a certificate for $NAME"

step "check"
healthy=no
out=
for _ in $(seq 1 6); do
	if out=$(portalgun check 2>&1); then
		healthy=yes
		break
	fi
	sleep 20
done
[ "$healthy" = yes ] || { printf '%s\n' "$out" >&2; false; }
ok "portalgun check finds nothing that needs attention"

# ------------------------------------------------------------ the public host

step "port 80 redirects"
got=$("${HTTP_CURL[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' "http://$NAME/")
[ "$got" = "308 https://$NAME/" ] || { echo "smoke: port 80 gave: $got" >&2; false; }
ok "http://$NAME/ redirects with 308 to https://$NAME/"

PASSED=yes
echo "smoke: passed; $NAME stays published for the browser step (real.sh --remove removes it)"
