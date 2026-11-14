# Shared shell, sourced (not run) by install-blue.sh and test/smoke/real-keys.sh
# on the private machine, as root, with `set -eu`. It makes
# /run/portal-blue-sockets a small tmpfs mount of its own, so that an account
# that fills the directory fills only that mount and not the machine's /run.
#
# Wants: ACCOUNT (portal-blue) and SOCKGROUP (portal-blue-sock), both existing,
# before sockets_mount_make is called. Sets SOCKDIR and MOUNTUNIT. Prints notes
# on standard output and warnings on standard error.
SOCKDIR=/run/portal-blue-sockets
MOUNTUNIT=$(systemd-escape -p --suffix=mount "$SOCKDIR")

# sockets_mount_unit: the mount unit's text, from the account's and the group's
# numbers as they are now.
sockets_mount_unit() {
	_uid=$(id -u "$ACCOUNT")
	_gid=$(getent group "$SOCKGROUP" | cut -d: -f3)
	[ -n "$_uid" ] && [ -n "$_gid" ] || { echo "the account $ACCOUNT or the group $SOCKGROUP has no number" >&2; exit 1; }
	cat <<UNIT
# Written by install-blue.sh; do not edit. The directory of sockets of
# portal-blue, a small mount of its own (1 MB, 1024 files).
[Unit]
Description=The directory of sockets of portal-blue
Before=portal-blue.service

[Mount]
What=tmpfs
Where=$SOCKDIR
Type=tmpfs
Options=mode=3733,uid=$_uid,gid=$_gid,size=1m,nr_inodes=1024,nosuid,nodev,noexec

[Install]
WantedBy=multi-user.target
UNIT
}

# sockets_mount_make: write the unit if it differs, drop the old tmpfiles
# line, mount. Changes nothing when the unit is as wanted and mounted.
sockets_mount_make() {
	_file=/etc/systemd/system/$MOUNTUNIT
	_new=$(mktemp)
	sockets_mount_unit >"$_new" || { rm -f "$_new"; exit 1; }
	_changed=no
	if [ -f /etc/tmpfiles.d/portal-blue-sockets.conf ]; then
		rm -f /etc/tmpfiles.d/portal-blue-sockets.conf
		echo "removed the old /etc/tmpfiles.d/portal-blue-sockets.conf"
	fi
	if ! cmp -s "$_new" "$_file" 2>/dev/null; then
		install -o root -g root -m 0644 "$_new" "$_file"
		_changed=yes
		echo "wrote $_file"
	fi
	rm -f "$_new"
	systemctl daemon-reload
	if [ "$_changed" = yes ] && mountpoint -q "$SOCKDIR"; then
		# The numbers changed: the old mount goes, with its sockets.
		systemctl stop "$MOUNTUNIT" || { echo "could not unmount $SOCKDIR; stop what uses it and run this again" >&2; exit 1; }
	fi
	if ! mountpoint -q "$SOCKDIR" && [ -d "$SOCKDIR" ] && [ -n "$(ls -A "$SOCKDIR")" ]; then
		echo "$SOCKDIR is a plain directory with files in it (an older install). Mounting over it hides them: services with sockets there must be restarted to bind in the new mount." >&2
	fi
	systemctl enable --now "$MOUNTUNIT"
	mountpoint -q "$SOCKDIR" || { echo "$SOCKDIR is not a mount point after enabling $MOUNTUNIT" >&2; exit 1; }
	echo "$SOCKDIR is a tmpfs mount of its own (unit $MOUNTUNIT)"
}
