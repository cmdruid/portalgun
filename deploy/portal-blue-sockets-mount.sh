# Shared shell, sourced (not run) by install-blue.sh and test/smoke/real-keys.sh
# on the private machine, as root, with `set -eu`. It makes
# /run/portal-blue-sockets a small tmpfs mount of its own, so that an account
# that fills the directory fills only that mount and not the machine's /run.
#
# Wants: ACCOUNT (portal-blue) and SOCKGROUP (portal-blue-sock), both existing,
# before sockets_mount_make is called. Sets SOCKDIR and MOUNTUNIT. Prints notes
# on standard output and warnings on standard error.
#
# The functions never call exit (they are sourced; an exit would skip the
# caller's cleanup) and never set a trap: they return 1 on failure, and the
# caller must act on that. A caller that runs them in a condition (`f || ...`)
# runs without `set -e` inside them, which is why each step is checked here.
#
# After sockets_mount_make, SOCKETS_MOUNT_REPLACED is "yes" if a mount that was
# active was stopped and mounted again (its sockets are gone, and what holds a
# socket in it is orphaned), else "no".
SOCKDIR=/run/portal-blue-sockets
MOUNTUNIT=$(systemd-escape -p --suffix=mount "$SOCKDIR")
SOCKETS_MOUNT_REPLACED=no

# sockets_mount_unit: the mount unit's text, from the account's and the group's
# numbers as they are now. Sets _uid and _gid, for the caller's use: call it
# in the current shell, not in $(...).
sockets_mount_unit() {
	_uid=$(id -u "$ACCOUNT") || return 1
	_gid=$(getent group "$SOCKGROUP" | cut -d: -f3)
	[ -n "$_uid" ] && [ -n "$_gid" ] || { echo "the account $ACCOUNT or the group $SOCKGROUP has no number" >&2; return 1; }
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

# sockets_mount_opts_ok OPTIONS: the live mount's options, as findmnt prints
# them, are the unit's: mode, uid, gid, size (1m, shown as 1024k or in bytes)
# and nr_inodes. Needs _uid and _gid from sockets_mount_unit.
sockets_mount_opts_ok() {
	_opts=,$1,
	case $_opts in *,mode=3733,*) ;; *) return 1 ;; esac
	case $_opts in *,uid="$_uid",*) ;; *) return 1 ;; esac
	case $_opts in *,gid="$_gid",*) ;; *) return 1 ;; esac
	case $_opts in *,nr_inodes=1024,*) ;; *) return 1 ;; esac
	case $_opts in *,size=1024k,* | *,size=1m,* | *,size=1048576,*) ;; *) return 1 ;; esac
	return 0
}

# sockets_mount_make: write the unit if it differs, drop the old tmpfiles
# line, mount. Changes nothing when the unit is as wanted and the live mount
# is as the unit says. If an active mount is out of date (the unit changed, or
# the live options differ from the unit's) it is stopped and mounted again, and
# SOCKETS_MOUNT_REPLACED is set to yes. Returns 1 if a step failed.
sockets_mount_make() {
	SOCKETS_MOUNT_REPLACED=no
	_file=/etc/systemd/system/$MOUNTUNIT
	_new=$(mktemp) || return 1
	if ! sockets_mount_unit >"$_new"; then
		rm -f "$_new"
		return 1
	fi
	_changed=no
	if [ -f /etc/tmpfiles.d/portal-blue-sockets.conf ]; then
		rm -f /etc/tmpfiles.d/portal-blue-sockets.conf
		echo "removed the old /etc/tmpfiles.d/portal-blue-sockets.conf"
	fi
	if ! cmp -s "$_new" "$_file" 2>/dev/null; then
		if ! install -o root -g root -m 0644 "$_new" "$_file"; then
			rm -f "$_new"
			return 1
		fi
		_changed=yes
		echo "wrote $_file"
	fi
	rm -f "$_new"
	systemctl daemon-reload || return 1
	if mountpoint -q "$SOCKDIR"; then
		_live=$(findmnt -n -o OPTIONS "$SOCKDIR" 2>/dev/null || true)
		if [ "$_changed" = yes ] || ! sockets_mount_opts_ok "$_live"; then
			# The numbers or the options changed: the old mount goes, with its sockets.
			if ! systemctl stop "$MOUNTUNIT" || mountpoint -q "$SOCKDIR"; then
				echo "could not unmount $SOCKDIR; stop what uses it and run this again" >&2
				return 1
			fi
			SOCKETS_MOUNT_REPLACED=yes
		fi
	fi
	if ! mountpoint -q "$SOCKDIR" && [ -d "$SOCKDIR" ] && [ -n "$(ls -A "$SOCKDIR")" ]; then
		echo "$SOCKDIR is a plain directory with files in it (an older install). Mounting over it hides them: services with sockets there must be restarted to bind in the new mount." >&2
	fi
	systemctl enable --now "$MOUNTUNIT" || return 1
	mountpoint -q "$SOCKDIR" || { echo "$SOCKDIR is not a mount point after enabling $MOUNTUNIT" >&2; return 1; }
	echo "$SOCKDIR is a tmpfs mount of its own (unit $MOUNTUNIT)"
}
