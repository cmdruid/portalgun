#!/bin/sh
# Install portal-blue on a private machine. Run as root.
#   install-blue.sh <path to portal-blue binary>
#   install-blue.sh --remove [--purge]
# Safe to run again. It does not enable, start or restart the service.
#
# A socket that portal-blue leads to lives in a directory of its service's
# own (deploy/README.md). The service listens for no local command, so no
# group grants anything: the group portal-blue is the service account's own.
set -eu

ACCOUNT=portal-blue
BIN=/usr/local/bin/portal-blue
UNIT=/etc/systemd/system/portal-blue.service
MANDIR=/usr/local/share/man/man1
MAN=$MANDIR/portal-blue.1
STATE=/var/lib/portal-blue
HERE=$(cd "$(dirname "$0")" && pwd)
PAGE=$HERE/../man/portal-blue.1

die() { echo "install-blue: $1" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "run this as root"
command -v systemctl >/dev/null 2>&1 || die "systemctl is not here; this needs systemd"

if [ "${1:-}" = "--remove" ]; then
	purge=no
	[ $# -le 2 ] || die "usage: install-blue.sh --remove [--purge]"
	if [ "${2:-}" = "--purge" ]; then
		purge=yes
	elif [ $# -gt 1 ]; then
		die "usage: install-blue.sh --remove [--purge]"
	fi
	systemctl disable --now portal-blue.service >/dev/null 2>&1 || true
	rm -f "$UNIT" "$BIN" "$MAN"
	systemctl daemon-reload
	if [ "$purge" = yes ]; then
		rm -rf "$STATE"
		if id "$ACCOUNT" >/dev/null 2>&1; then userdel "$ACCOUNT" || true; fi
		echo "removed the service, the binary, the manual page, the account and $STATE"
	else
		echo "removed the service, the binary and the manual page."
		echo "left in place: $STATE and the account $ACCOUNT. The keys live in $STATE;"
		echo "to remove them too, run: install-blue.sh --remove --purge"
	fi
	exit 0
fi

[ $# -eq 1 ] || die "usage: install-blue.sh <path to portal-blue binary>"
[ -f "$1" ] || die "the binary named is not a file"
[ -f "$HERE/portal-blue.service" ] || die "portal-blue.service is not next to this script"

if ! id "$ACCOUNT" >/dev/null 2>&1; then
	nologin=/usr/sbin/nologin
	[ -x "$nologin" ] || nologin=/bin/false
	useradd --system --user-group --home-dir "$STATE" --no-create-home --shell "$nologin" "$ACCOUNT"
fi

install -o root -g root -m 0755 "$1" "$BIN"
echo "installed $BIN"
if command -v sha256sum >/dev/null 2>&1; then
	echo "sha256 $(sha256sum "$BIN" | cut -d ' ' -f 1)"
fi

if [ -f "$PAGE" ]; then
	install -d -o root -g root -m 0755 "$MANDIR"
	install -o root -g root -m 0644 "$PAGE" "$MAN"
	echo "installed $MAN"
else
	echo "install-blue: the manual page man/portal-blue.1 is not beside this repository's deploy directory; not installed, going on" >&2
fi

install -d -o "$ACCOUNT" -g "$ACCOUNT" -m 0700 "$STATE"

install -o root -g root -m 0644 "$HERE/portal-blue.service" "$UNIT"
if command -v systemd-analyze >/dev/null 2>&1; then
	out=$(systemd-analyze verify "$UNIT" 2>&1) || true
	if [ -n "$out" ]; then
		printf '%s\n' "$out" >&2
		die "systemd-analyze verify reported the lines above; stopped"
	fi
fi
systemctl daemon-reload

cat <<NEXT

Not started, and not restarted if it was running: a new binary or unit
takes effect at: systemctl restart portal-blue
For a new install, with the invite from the admin host:
  sudo -u $ACCOUNT $BIN setup <invite> --agree-tos --state $STATE
Take the pairing string it prints to the admin host (portalgun machine add), then:
  systemctl enable --now portal-blue
NEXT
