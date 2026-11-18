#!/bin/sh
# Install portal-blue on a private machine. Run as root.
#   install-blue.sh <path to portal-blue binary>
#   install-blue.sh --remove [--purge]
# Safe to run again. It does not enable, start or restart the service.
#
# A socket that portal-blue leads to lives in a directory of its service's
# own (deploy/README.md); there is no shared directory of sockets any more.
# What an older install made for one (the mount of /run/portal-blue-sockets,
# its unit, its tmpfiles line and the group portal-blue-sock) is removed
# here once nothing remains in that directory. The service listens for no
# local command, so no group grants anything: the group portal-blue is the
# service account's own, and its other members, if an older install had any,
# are named for removal.
set -eu

ACCOUNT=portal-blue
BIN=/usr/local/bin/portal-blue
UNIT=/etc/systemd/system/portal-blue.service
MANDIR=/usr/local/share/man/man1
MAN=$MANDIR/portal-blue.1
STATE=/var/lib/portal-blue
HERE=$(cd "$(dirname "$0")" && pwd)
PAGE=$HERE/../man/portal-blue.1

# What older installs made for the shared directory of sockets.
OLDDIR=/run/portal-blue-sockets
OLDMOUNT='run-portal\x2dblue\x2dsockets.mount'
OLDTMPFILES=/etc/tmpfiles.d/portal-blue-sockets.conf
OLDGROUP=portal-blue-sock

die() { echo "install-blue: $1" >&2; exit 1; }

# remove_old_sockets: the old shared directory of sockets, its mount unit,
# its tmpfiles line and its group go, but only once the directory holds
# nothing at any depth (stopping the mount destroys every file in it); else it
# says which step is left and changes nothing. The mount is stopped first and
# checked gone with mountpoint; if it is not, the script fails and removes
# nothing else. Safe to run twice.
remove_old_sockets() {
	if [ -d "$OLDDIR" ] && [ -n "$(find "$OLDDIR" -mindepth 1 -print 2>/dev/null | head -n 1)" ]; then
		echo "install-blue: $OLDDIR still holds files (a socket or anything else): the services using it must move to a directory of their own first (deploy/README.md), their portals be opened on the new paths, and the files removed; then run this again to remove the old mount, its unit and the group $OLDGROUP. Nothing was changed." >&2
		return 0
	fi
	if [ -f "/etc/systemd/system/$OLDMOUNT" ] || mountpoint -q "$OLDDIR" 2>/dev/null; then
		systemctl disable --now "$OLDMOUNT" >/dev/null 2>&1 || true
		if mountpoint -q "$OLDDIR" 2>/dev/null; then
			die "the old mount of $OLDDIR is still there and could not be stopped; nothing else was removed. Unmount it by hand, then run this again"
		fi
		rm -f "/etc/systemd/system/$OLDMOUNT"
		systemctl daemon-reload
		echo "removed the old mount of $OLDDIR and its unit"
	fi
	if [ -f "$OLDTMPFILES" ]; then
		rm -f "$OLDTMPFILES"
		echo "removed $OLDTMPFILES"
	fi
	if [ -d "$OLDDIR" ]; then
		rmdir "$OLDDIR" || die "$OLDDIR could not be removed; look at it and remove it by hand"
		echo "removed $OLDDIR"
	fi
	if getent group "$OLDGROUP" >/dev/null 2>&1; then
		groupdel "$OLDGROUP"
		echo "removed the group $OLDGROUP (portal-blue drops it at its next restart)"
	fi
}

# say_group_members: the group portal-blue grants nothing; its members other
# than the service account, which earlier installs added so that they could use
# the control socket, are listed for removal.
say_group_members() {
	members=$(getent group "$ACCOUNT" 2>/dev/null | cut -d: -f4 | tr ',' '\n' | grep -vx "$ACCOUNT" | tr '\n' ' ' || true)
	if [ -n "${members% }" ]; then
		echo "the group $ACCOUNT grants nothing any more; remove its other members: ${members% } (gpasswd -d <account> $ACCOUNT)"
	fi
}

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
		remove_old_sockets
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

remove_old_sockets
say_group_members

cat <<NEXT

Not started, and not restarted if it was running: a new binary or unit
takes effect at: systemctl restart portal-blue
For a new install, with the invite from the admin host:
  sudo -u $ACCOUNT $BIN setup <invite> --agree-tos --state $STATE
Take the pairing string it prints to the admin host (portalgun machine add), then:
  systemctl enable --now portal-blue
NEXT
