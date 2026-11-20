#!/usr/bin/env bash
# real-confined.sh: read-only checks, on a real private machine, that the
# installed portal-blue runs confined ("Proposed for phase P", D-7 to
# D-14). It changes nothing: it reads the unit's effective properties,
# looks at the running service from inside its own view, and sends one UDP
# datagram to a documentation address (192.0.2.1, port 9) from a transient
# unit given the same network properties.
#
#   sudo test/smoke/real-confined.sh <gateway address>
#
# <gateway address> is the one IP address of --dial in the unit's
# gateway.conf drop-in (without its port). Each check prints one line,
# PASS or FAIL and what it checked; the exit status is 0 when every check
# passed, 1 when one failed, 2 for a usage error or a machine where the
# checks cannot run.
set -uo pipefail

UNIT=portal-blue.service
ACCOUNT=portal-blue

usage() {
	echo "usage: sudo $0 <gateway address>" >&2
	echo "  checks, read-only, that the running $UNIT is confined: its IP address" >&2
	echo "  properties, its view of /run and /proc, no inet listener, a UDP send" >&2
	echo "  refused inside the same properties, and its start-up self-test passed" >&2
	exit 2
}

[ $# -eq 1 ] || usage
GATEWAY=$1
case $GATEWAY in '' | -* | *[!0-9a-fA-F.:]*) usage ;; esac
if [ "$(id -u)" -ne 0 ]; then
	echo "real-confined: run it as root (sudo): it reads the service's view with nsenter" >&2
	exit 2
fi
for p in systemctl systemd-run journalctl nsenter ss id; do
	if ! command -v "$p" >/dev/null 2>&1; then
		echo "real-confined: $p is missing" >&2
		exit 2
	fi
done
PID=$(systemctl show -p MainPID --value "$UNIT")
if [ -z "$PID" ] || [ "$PID" = 0 ]; then
	echo "real-confined: $UNIT is not running" >&2
	exit 2
fi
UID_=$(id -u "$ACCOUNT") && GID_=$(id -g "$ACCOUNT") || {
	echo "real-confined: there is no account $ACCOUNT" >&2
	exit 2
}

FAILED=0
pass() { echo "PASS $1"; }
fail() {
	echo "FAIL $1"
	FAILED=1
}
check() { # WHAT COMMAND...: PASS when the command succeeds
	local what=$1
	shift
	if "$@"; then pass "$what"; else fail "$what"; fi
}

# 1. The unit's effective network properties: everything denied, the
# gateway's address allowed (with loopback only where allow-ports.conf
# says so).
DENY=$(systemctl show -p IPAddressDeny --value "$UNIT")
ALLOW=$(systemctl show -p IPAddressAllow --value "$UNIT")
echo "     IPAddressDeny=$DENY"
echo "     IPAddressAllow=$ALLOW"
denies_all() { case " $DENY " in *" 0.0.0.0/0 "*) case " $DENY " in *" ::/0 "*) return 0 ;; esac ;; esac; return 1; }
allows_gateway() { case " $ALLOW " in *" $GATEWAY "* | *" $GATEWAY/32 "* | *" $GATEWAY/128 "*) return 0 ;; esac; return 1; }
check "IPAddressDeny holds every address (0.0.0.0/0 and ::/0)" denies_all
check "IPAddressAllow holds the gateway's address $GATEWAY" allows_gateway

# 2. Its view of /run and /proc, as its own account inside its own mount
# namespace.
inside() { nsenter -t "$PID" -m --setuid "$UID_" --setgid "$GID_" -- "$@"; }
RUN_OPTS=$(nsenter -t "$PID" -m -- findmnt -no OPTIONS /run 2>/dev/null)
echo "     /run as it sees it ($RUN_OPTS):" $(inside ls -A /run 2>/dev/null)
run_ro() { case ",$RUN_OPTS," in *,ro,*) return 0 ;; esac; return 1; }
check "its /run is read-only" run_ro
PROCS=$(inside sh -c 'for d in /proc/[0-9]*; do echo "${d#/proc/}"; done' 2>/dev/null)
echo "     processes it sees in /proc:" $PROCS
no_pid1() { ! printf '%s\n' "$PROCS" | grep -qx 1; }
sees_self() { printf '%s\n' "$PROCS" | grep -qx "$PID"; }
check "its /proc shows its own processes ($PID among them)" sees_self
check "its /proc does not show process 1" no_pid1
no_proc_files() { ! inside test -e /proc/meminfo 2>/dev/null; }
check "its /proc holds no system files (/proc/meminfo absent)" no_proc_files

# 3. No inet listener of its own.
LISTENERS=$(ss -H -ltnup 2>/dev/null | grep -F "pid=$PID," || true)
[ -z "$LISTENERS" ] || printf '     %s\n' "$LISTENERS"
no_listener() { [ -z "$LISTENERS" ]; }
check "no TCP or UDP socket of portal-blue listens or is bound (ss -ltnup)" no_listener

# 4. The start-up self-test's send, inside a transient unit with the same
# IP properties: refused at once (EPERM), not sent.
OUT=$(systemd-run --quiet --wait --pipe --collect -p DynamicUser=yes \
	-p "IPAddressDeny=$DENY" -p "IPAddressAllow=$ALLOW" \
	/bin/bash -c 'exec 3>/dev/udp/192.0.2.1/9 && printf x >&3' 2>&1)
echo "     the UDP send to 192.0.2.1:9 said: ${OUT:-nothing}"
send_refused() { case $OUT in *"Operation not permitted"*) return 0 ;; esac; return 1; }
check "a UDP datagram to 192.0.2.1:9 under the unit's IP properties is refused (EPERM)" send_refused

# 5. The running instance's start-up self-test passed: its log has the
# PASS line, and "service started" after it (a refusal exits before
# anything starts).
INV=$(systemctl show -p InvocationID --value "$UNIT")
LOG=$(journalctl -q -o cat _SYSTEMD_INVOCATION_ID="$INV" 2>/dev/null)
started() { printf '%s\n' "$LOG" | grep -q 'msg="service started"'; }
confined() { printf '%s\n' "$LOG" | grep -q 'msg="network confinement: confined (start-up test)"'; }
check "this run of $UNIT started (journalctl, invocation $INV)" started
check "its start-up self-test found the network confined (the log says 'network confinement: confined (start-up test)')" confined

exit "$FAILED"
