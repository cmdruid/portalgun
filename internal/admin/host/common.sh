# portalgun's functions for a public host (SPEC §9). portalgun sends this
# text first and the script that uses it after it, as one text on the
# standard input of
#
#   sudo -n sh -s -- <arguments>
#
# over the operator's own login: gateway add's script (setup.sh) or gateway
# upgrade's (upgrade.sh). Nothing in this text runs but the three lines
# below; the rest defines functions. Standard output is kept as descriptor
# 3 for the lines portalgun reads, and everything else goes to standard
# error.

set -eu
umask 022
exec 3>&1 1>&2

# BEGIN ARGUMENTS
# The checks of the arguments: each refuses, with status 10, a value outside
# the alphabet portalgun has held it to.
bad() {
	echo "portal-red host script: the arguments are not valid" >&2
	exit 10
}
check_zone() {
	case $1 in '' | [!a-z0-9]* | *[!a-z0-9.-]*) bad ;; esac
}
check_admin_key() {
	case $1 in '' | [!A-Za-z0-9]* | *[!A-Za-z0-9_-]*) bad ;; esac
}
check_base64() { # one argument or more
	for b in "$@"; do
		case $b in '' | [!A-Za-z0-9]* | *[!A-Za-z0-9+/=]*) bad ;; esac
	done
}
check_temp() {
	case $1 in
	/tmp/portal-red.[A-Za-z0-9][A-Za-z0-9][A-Za-z0-9][A-Za-z0-9][A-Za-z0-9][A-Za-z0-9][A-Za-z0-9][A-Za-z0-9][A-Za-z0-9][A-Za-z0-9]) ;;
	*) bad ;;
	esac
}
check_sum() {
	case $1 in '' | *[!0-9a-f]*) bad ;; esac
	[ ${#1} -eq 64 ] || bad
}
# END ARGUMENTS

# take_binary <temporary file> <SHA-256>: copies the binary the operator's
# session left in the temporary file into a root-owned file beside its
# place, /usr/local/bin/portal-red.new, and checks it there, so that nothing
# can change it after the check. The temporary file is removed. A binary
# that is not there, or is not the one sent, ends the script with status 12
# and leaves nothing behind.
take_binary() {
	mkdir -p /usr/local/bin
	if [ ! -f "$1" ] || [ -L "$1" ]; then
		echo "portal-red host script: the copied binary is not there" >&2
		exit 12
	fi
	install -o root -g root -m 0755 "$1" /usr/local/bin/portal-red.new
	rm -f "$1"
	got=$(sha256sum /usr/local/bin/portal-red.new)
	if [ "${got%% *}" != "$2" ]; then
		rm -f /usr/local/bin/portal-red.new
		echo "portal-red host script: the binary's SHA-256 is not the one sent" >&2
		exit 12
	fi
}

# read_tunnel_key <program> <zone> <admin key> [--new-key]: runs the
# program's init as the gateway's own account on its state, and sets key to the
# tunnel key it prints. On a state made for the same zone and admin key,
# init without --new-key changes nothing. A state made for another zone or
# admin key ends the script with status 13; any other failure returns 1,
# with what the program said on standard error.
read_tunnel_key() {
	prog=$1
	shift
	set -- --zone "$1" --admin-key "$2" --state /var/lib/portal-red ${3+"$3"}
	errors=$(mktemp)
	if ! key=$(cd / && runuser -u portal-red -- "$prog" init "$@" 2>"$errors"); then
		if grep -qxF 'portal-red: the state directory was initialised with another zone or admin key' "$errors"; then
			rm -f "$errors"
			echo "portal-red host script: red's state belongs to another zone or admin key" >&2
			exit 13
		fi
		cat "$errors" >&2
		rm -f "$errors"
		return 1
	fi
	rm -f "$errors"
}
