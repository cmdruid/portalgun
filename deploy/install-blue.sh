#!/bin/sh
# Install portal-blue on a private machine. Run as root.
#   install-blue.sh <path to portal-blue binary>
#   install-blue.sh --remove [--purge]
# Safe to run again. It does not enable or start the service, but it
# restarts a running one when the account's group list changed (the group
# portal-blue-sock, for the directory of sockets) or when the mount of that
# directory was replaced. The directory of sockets,
# /run/portal-blue-sockets, is a small tmpfs mount of its own, from a mount
# unit this script writes.
set -eu

ACCOUNT=portal-blue
BIN=/usr/local/bin/portal-blue
UNIT=/etc/systemd/system/portal-blue.service
MANDIR=/usr/local/share/man/man1
MAN=$MANDIR/portal-blue.1
STATE=/var/lib/portal-blue
SOCKGROUP=portal-blue-sock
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
		. "$HERE/portal-blue-sockets-mount.sh"
		systemctl disable --now "$MOUNTUNIT" >/dev/null 2>&1 || true
		rm -f "/etc/systemd/system/$MOUNTUNIT" /etc/tmpfiles.d/portal-blue-sockets.conf
		systemctl daemon-reload
		rm -rf "$STATE"
		if id "$ACCOUNT" >/dev/null 2>&1; then userdel "$ACCOUNT" || true; fi
		if getent group "$SOCKGROUP" >/dev/null 2>&1; then groupdel "$SOCKGROUP" || true; fi
		echo "removed the service, the binary, the manual page, the account, the group $SOCKGROUP, the mount of $SOCKDIR and $STATE"
	else
		echo "removed the service, the binary and the manual page."
		echo "left in place: $STATE and the account $ACCOUNT. The keys live in $STATE;"
		echo "also left: the group $SOCKGROUP and the mount unit of /run/portal-blue-sockets, still mounted (remove them by hand if no service uses them)"
		echo "to remove them too, run: install-blue.sh --remove --purge"
	fi
	exit 0
fi

[ $# -eq 1 ] || die "usage: install-blue.sh <path to portal-blue binary>"
[ -f "$1" ] || die "the binary named is not a file"
[ -f "$HERE/portal-blue.service" ] || die "portal-blue.service is not next to this script"
[ -f "$HERE/portal-blue-sockets-mount.sh" ] || die "portal-blue-sockets-mount.sh is not next to this script"

if ! id "$ACCOUNT" >/dev/null 2>&1; then
	nologin=/usr/sbin/nologin
	[ -x "$nologin" ] || nologin=/bin/false
	useradd --system --user-group --home-dir "$STATE" --no-create-home --shell "$nologin" "$ACCOUNT"
fi

# The group of the directory of sockets: no member but the account, and
# nobody's primary group. Blue is restarted below if it has to learn it.
regroup=no
getent group "$SOCKGROUP" >/dev/null 2>&1 || groupadd --system "$SOCKGROUP"
if ! id -nG "$ACCOUNT" | tr ' ' '\n' | grep -qx "$SOCKGROUP"; then
	usermod -aG "$SOCKGROUP" "$ACCOUNT"
	regroup=yes
fi
members=$(getent group "$SOCKGROUP" | cut -d: -f4)
[ "$members" = "$ACCOUNT" ] || echo "install-blue: the group $SOCKGROUP has members '$members'; it must have no member but $ACCOUNT" >&2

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

# The directory of sockets: a small tmpfs mount of its own, before the service unit that names it.
. "$HERE/portal-blue-sockets-mount.sh"
sockets_mount_make || die "the directory of sockets is not in order; stopped"

install -o root -g root -m 0644 "$HERE/portal-blue.service" "$UNIT"
if command -v systemd-analyze >/dev/null 2>&1; then
	out=$(systemd-analyze verify "$UNIT" 2>&1) || true
	if [ -n "$out" ]; then
		printf '%s\n' "$out" >&2
		die "systemd-analyze verify reported the lines above; stopped"
	fi
fi
systemctl daemon-reload

if [ "$regroup" = yes ] && systemctl is-active --quiet portal-blue.service; then
	systemctl restart portal-blue.service
	echo "restarted portal-blue: its account is now in the group $SOCKGROUP"
	restarted=yes
else
	restarted=no
fi
if [ "$SOCKETS_MOUNT_REPLACED" = yes ]; then
	if [ "$restarted" = no ] && systemctl is-active --quiet portal-blue.service; then
		systemctl restart portal-blue.service
		echo "restarted portal-blue: the mount of $SOCKDIR was replaced"
	fi
	echo "install-blue: the mount of $SOCKDIR was replaced and its sockets are gone: every service with a socket in that directory must be restarted to bind in the new mount" >&2
fi

cat <<NEXT

Not started. Next, with the invite from the admin host:
  sudo -u $ACCOUNT $BIN setup <invite> --agree-tos --state $STATE
Take the pairing string it prints to the admin host (portalgun machine add), then:
  systemctl enable --now portal-blue
NEXT
