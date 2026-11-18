#!/bin/sh
# Install portalgun on the admin host. Run as root, by the owner.
#   install-admin.sh <path to portalgun binary>
#   install-admin.sh --remove
# Safe to run again. It does not enable the timers and never writes sudoers.
set -eu

BIN=/usr/local/sbin/portalgun
NOTIFY=/usr/local/sbin/portalgun-notify
MANDIR=/usr/local/share/man/man1
MAN=$MANDIR/portalgun.1
DIR=/var/lib/portalgun
UNITS="portalgun-push.service portalgun-push.timer portalgun-check.service portalgun-check.timer"
HERE=$(cd "$(dirname "$0")" && pwd)
PAGE=$HERE/../man/portalgun.1

die() { echo "install-admin: $1" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "run this as root"
command -v systemctl >/dev/null 2>&1 || die "systemctl is not here; this needs systemd"

if [ "${1:-}" = "--remove" ]; then
	[ $# -eq 1 ] || die "usage: install-admin.sh --remove"
	systemctl disable --now portalgun-push.timer portalgun-check.timer >/dev/null 2>&1 || true
	for u in $UNITS; do rm -f "/etc/systemd/system/$u"; done
	rm -f "$BIN" "$MAN"
	systemctl daemon-reload
	echo "removed the binary, the manual page and the four units."
	echo "left in place: $DIR (the registry and keys) and $NOTIFY (yours, if you changed it)."
	exit 0
fi

[ $# -eq 1 ] || die "usage: install-admin.sh <path to portalgun binary>"
[ -f "$1" ] || die "the binary named is not a file"
for u in $UNITS portalgun-notify.example; do
	[ -f "$HERE/$u" ] || die "$u is not next to this script"
done

install -d -o root -g root -m 0755 /usr/local/sbin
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
	echo "install-admin: the manual page man/portalgun.1 is not beside this repository's deploy directory; not installed, going on" >&2
fi

install -d -o root -g root -m 0700 "$DIR"

if [ -e "$NOTIFY" ]; then
	echo "kept the existing $NOTIFY"
else
	install -o root -g root -m 0755 "$HERE/portalgun-notify.example" "$NOTIFY"
	echo "installed the example notify program as $NOTIFY; replace it with your own"
fi

for u in $UNITS; do
	install -o root -g root -m 0644 "$HERE/$u" "/etc/systemd/system/$u"
done
if command -v systemd-analyze >/dev/null 2>&1; then
	out=$(cd /etc/systemd/system && systemd-analyze verify $UNITS 2>&1) || true
	if [ -n "$out" ]; then
		printf '%s\n' "$out" >&2
		die "systemd-analyze verify reported the lines above; stopped"
	fi
fi
systemctl daemon-reload

cat <<NEXT

The timers are not enabled. To enable them:
  systemctl enable --now portalgun-push.timer
  systemctl enable --now portalgun-check.timer
The push timer runs portalgun push every day. It must keep running: every
key and link stops seven days after the last push.
A sudoers line you might add by hand, with visudo -f /etc/sudoers.d/portalgun
(it lets one named account run exactly this program; narrow it to the
subcommands that account needs):
  OPERATOR ALL=(root) NOPASSWD: $BIN
Replace OPERATOR with the account's name. Nothing was written to sudoers.
NEXT
