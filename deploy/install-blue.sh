#!/bin/sh
# Install portal-blue on a private machine. Run as root.
#   install-blue.sh <path to portal-blue binary> [--socket-dir <dir>]... [--allow-ports]
#   install-blue.sh --remove [--purge]
# Safe to run again. It does not enable, start or restart the service.
#
# The unit is confined (deploy/README.md): blue sees no socket of the
# machine but those in the directories named with --socket-dir, which go to
# the drop-in sockets.conf. Given, they replace the drop-in's list; not
# given, the drop-in is kept as it is. --allow-ports installs the drop-in
# allow-ports.conf, for a machine set up with `portal-blue setup
# --allow-ports`; without it an installed one is kept.
#
# A socket that portal-blue leads to lives in a directory of its service's
# own (deploy/README.md). The service listens for no local command, so no
# group grants anything: the group portal-blue is the service account's own.
set -eu
# No expansion of a name as a pattern, anywhere: the directories are checked
# as given, and exactly the list checked is written.
set -f

ACCOUNT=portal-blue
BIN=/usr/local/bin/portal-blue
UNIT=/etc/systemd/system/portal-blue.service
DROPINS=/etc/systemd/system/portal-blue.service.d
MANDIR=/usr/local/share/man/man1
MAN=$MANDIR/portal-blue.1
STATE=/var/lib/portal-blue
HERE=$(cd "$(dirname "$0")" && pwd)
PAGE=$HERE/../man/portal-blue.1
USAGE="usage: install-blue.sh <path to portal-blue binary> [--socket-dir <dir>]... [--allow-ports]"

die() { echo "install-blue: $1" >&2; exit 1; }

# plaindir refuses a --socket-dir name that is not a plain absolute path: a
# newline, a space, a pattern character, %, a backslash, a quote or anything
# but A-Z a-z 0-9 . _ @ + - and /, a leading -, an empty part, a . or ..
# part, or a / at the end. The message does not repeat the name.
NL='
'
plaindir() {
	case $1 in
	*"$NL"*) die "refused: a socket directory's name holds a newline" ;;
	-*) die "refused: a socket directory's name begins with -" ;;
	/*) ;;
	*) die "refused: a socket directory is named by its plain absolute path" ;;
	esac
	case $1 in
	*[!A-Za-z0-9._@+/-]* | */ | *//* | */./* | */../* | */. | */..)
		die "refused: a socket directory is named by its plain absolute path"
		;;
	esac
}

# rootparents refuses a socket directory one of whose parents, up to /, is
# not root's or is writable by group or others. The bind follows the path
# again at each start of blue: the owner of a parent could put a link, to
# /run/dbus say, in the directory's place. The directory itself is its
# service's (the socket walk judges it at each connection).
rootparents() {
	p=${1%/*}
	while :; do
		[ -n "$p" ] || p=/
		# %u the owner, %A the mode as ls shows it: the 6th character is
		# the group's write, the 9th the others'.
		st=$(stat -c '%u %A' -- "$p") || die "refused: a parent of the socket directory $1 cannot be read"
		case $st in
		"0 "?????[!w]??[!w]*) ;;
		*) die "refused: a parent of the socket directory $1 is not root's, or is writable by group or others; its owner could put a link in the directory's place" ;;
		esac
		[ "$p" != / ] || break
		p=${p%/*}
	done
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
	rm -f "$UNIT" "$BIN" "$MAN" "$DROPINS/sockets.conf" "$DROPINS/allow-ports.conf"
	rmdir "$DROPINS" 2>/dev/null || true
	systemctl daemon-reload
	if [ "$purge" = yes ]; then
		rm -rf "$STATE"
		if id "$ACCOUNT" >/dev/null 2>&1; then userdel "$ACCOUNT" || true; fi
		echo "removed the service, its drop-ins, the binary, the manual page, the account and $STATE"
	else
		echo "removed the service, its drop-ins, the binary and the manual page."
		echo "left in place: $STATE and the account $ACCOUNT. The keys live in $STATE;"
		echo "to remove them too, run: install-blue.sh --remove --purge"
	fi
	exit 0
fi

[ $# -ge 1 ] || die "$USAGE"
SRC=$1
shift
DIRS=
DIRCOUNT=0
PORTS=no
while [ $# -gt 0 ]; do
	case $1 in
	--socket-dir)
		[ $# -ge 2 ] || die "$USAGE"
		# Checked before anything else is done: DIRS holds only names
		# with no space, newline or pattern character, so splitting it
		# (with set -f) gives back exactly these names.
		plaindir "$2"
		DIRS="$DIRS $2"
		DIRCOUNT=$((DIRCOUNT + 1))
		shift 2
		;;
	--allow-ports)
		PORTS=yes
		shift
		;;
	*) die "$USAGE" ;;
	esac
done
[ -f "$SRC" ] || die "the binary named is not a file"
[ -f "$HERE/portal-blue.service" ] || die "portal-blue.service is not next to this script"
[ -f "$HERE/portal-blue.service.d/allow-ports.conf" ] || die "portal-blue.service.d/allow-ports.conf is not next to this script"

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

# A state directory set up by another version of portalgun is refused
# before anything is installed. The new binary judges it as it would at
# start, with `check-state`, which reads the configuration alone: read-only,
# without following a link or waiting on a FIFO, only a regular file within
# its size limit, and nothing else in the directory, which the service's
# account owns and may fill with anything. Nothing is copied (a copy of a
# FIFO waits for ever).
if [ -e "$STATE/config.json" ] || [ -L "$STATE/config.json" ]; then
	install -m 0755 "$SRC" "$TMP/portal-blue"
	said=$("$TMP/portal-blue" check-state --state "$STATE" 2>&1 >/dev/null) || true
	case $said in
	*"another version of portalgun"*)
		printf '%s\n' "$said" >&2
		die "refused: $STATE was set up by another version of portalgun; nothing was installed. Move it aside and set the machine up again (deploy/README.md, \"Setting a machine up again\")"
		;;
	esac
fi

# The socket directories (D-9). Each must be a plain absolute path to a
# directory, reached without a symbolic link, outside what the unit hides or
# keeps for blue, and the same directory for blue's whole run: one that a
# unit makes again at each start (RuntimeDirectory= without
# RuntimeDirectoryPreserve=yes) is refused.
AFTER=
if [ "$DIRCOUNT" -gt 0 ]; then
	# Every service unit systemd knows of, installed or loaded; a template
	# itself has no directory to show.
	{
		systemctl list-unit-files --type=service --no-legend --plain 2>/dev/null | awk '{print $1}'
		systemctl list-units --type=service --all --no-legend --plain 2>/dev/null | awk '{print $1}'
	} | grep -v '@\.service$' | sort -u >"$TMP/units"
	: >"$TMP/runtime"
	if [ -s "$TMP/units" ]; then
		# One line per directory: <unit> <preserve> /run/<dir>.
		# shellcheck disable=SC2046
		systemctl show -p Id -p RuntimeDirectory -p RuntimeDirectoryPreserve -- $(cat "$TMP/units") 2>/dev/null |
			awk 'BEGIN { RS = ""; FS = "\n" }
			{
				id = ""; pre = ""; dirs = ""
				for (i = 1; i <= NF; i++) {
					if ($i ~ /^Id=/) id = substr($i, 4)
					else if ($i ~ /^RuntimeDirectoryPreserve=/) pre = substr($i, 26)
					else if ($i ~ /^RuntimeDirectory=/) dirs = substr($i, 18)
				}
				n = split(dirs, d, " ")
				for (j = 1; j <= n; j++) print id, pre, "/run/" d[j]
			}' >"$TMP/runtime" || true
	fi
	for d in $DIRS; do
		plaindir "$d"
		[ -d "$d" ] || die "refused: $d is not a directory"
		[ "$(readlink -f "$d")" = "$d" ] || die "refused: $d is reached through a symbolic link; name the directory itself"
		rootparents "$d"
		case $d in
		/ | /run | /run/dbus | /run/dbus/* | /run/user | /run/user/* | /run/systemd | /run/systemd/* | \
			/home | /home/* | /root | /root/* | /tmp | /tmp/* | /var/tmp | /var/tmp/* | \
			/var/lib/portal-blue | /var/lib/portal-blue/* | /run/portal-blue | /run/portal-blue/* | \
			/var/lib/portalgun | /var/lib/portalgun/* | /etc/portalgun | /etc/portalgun/*)
			die "refused: $d is a directory the unit keeps from blue, or blue's own"
			;;
		esac
		while read -r unit preserve dir; do
			case $d in
			"$dir" | "$dir"/*)
				if [ "$preserve" != yes ]; then
					die "refused: a unit makes this directory again at each start; blue would lose it (see deploy/README.md): $unit, $dir"
				fi
				case " $AFTER " in *" $unit "*) ;; *) AFTER="$AFTER $unit" ;; esac
				;;
			esac
		done <"$TMP/runtime"
	done
	echo "install-blue: only the units systemd knows of were checked: a socket directory that anything else makes again at each start is lost to blue at that restart (deploy/README.md, \"A service behind a socket\")" >&2
fi

if ! id "$ACCOUNT" >/dev/null 2>&1; then
	nologin=/usr/sbin/nologin
	[ -x "$nologin" ] || nologin=/bin/false
	useradd --system --user-group --home-dir "$STATE" --no-create-home --shell "$nologin" "$ACCOUNT"
fi

# Given the installed program itself (to change only the socket directories),
# there is nothing to copy: install refuses to copy a file onto itself.
if [ "$SRC" -ef "$BIN" ]; then
	echo "kept $BIN"
else
	install -o root -g root -m 0755 "$SRC" "$BIN"
	echo "installed $BIN"
fi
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
install -d -o root -g root -m 0755 "$DROPINS"
if [ "$DIRCOUNT" -gt 0 ]; then
	{
		echo "# Written by install-blue.sh --socket-dir: the socket directories blue may"
		echo "# reach, each the same directory for blue's whole run (deploy/README.md)."
		echo "# A directory missing when blue starts is skipped; its portals say"
		echo "# \`missing\` until blue is restarted."
		if [ -n "$AFTER" ]; then
			echo "[Unit]"
			echo "# The units that make these directories, with RuntimeDirectoryPreserve=yes."
			for u in $AFTER; do echo "After=$u"; done
		fi
		echo "[Service]"
		for d in $DIRS; do echo "BindReadOnlyPaths=-$d"; done
	} >"$TMP/sockets.conf"
	install -o root -g root -m 0644 "$TMP/sockets.conf" "$DROPINS/sockets.conf"
	echo "installed $DROPINS/sockets.conf"
elif [ -f "$DROPINS/sockets.conf" ]; then
	echo "kept $DROPINS/sockets.conf"
else
	echo "install-blue: no --socket-dir: blue reaches no socket of this machine until one is named" >&2
fi
if [ "$PORTS" = yes ]; then
	install -o root -g root -m 0644 "$HERE/portal-blue.service.d/allow-ports.conf" "$DROPINS/allow-ports.conf"
	echo "installed $DROPINS/allow-ports.conf"
elif [ -f "$DROPINS/allow-ports.conf" ]; then
	echo "kept $DROPINS/allow-ports.conf"
fi

if command -v systemd-analyze >/dev/null 2>&1; then
	out=$(systemd-analyze verify "$UNIT" 2>&1) || true
	if [ -n "$out" ]; then
		printf '%s\n' "$out" >&2
		die "systemd-analyze verify reported the lines above; stopped"
	fi
fi
systemctl daemon-reload

SETUP="sudo -u $ACCOUNT $BIN setup <invite> --agree-tos --state $STATE"
[ "$PORTS" = yes ] && SETUP="$SETUP --allow-ports"
cat <<NEXT

Not started, and not restarted if it was running: a new binary, unit or
drop-in takes effect at: systemctl restart portal-blue
For a new install, with the invite from the admin host (add --production
for the production authority; see deploy/README.md for --allow-unconfined):
  $SETUP
Take the pairing string it prints to the admin host, where
  portalgun machine add <machine> --gateway <gateway>
reads it from standard input; then:
  systemctl enable --now portal-blue
Then check what blue sees (ProtectProc= and ProcSubset= are ignored on
kernels older than 5.8 and on some container hosts; see deploy/README.md):
  nsenter -t "\$(systemctl show -P MainPID portal-blue)" -m ls -A /run
  nsenter -t "\$(systemctl show -P MainPID portal-blue)" -m -S "\$(id -u portal-blue)" -G "\$(id -g portal-blue)" ls /proc
NEXT
