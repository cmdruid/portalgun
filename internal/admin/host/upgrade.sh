# portalgun gateway upgrade: puts a new portal-red on a public host that
# gateway add prepared, and changes nothing else (SPEC §9). portalgun runs it as
# root over the operator's own login, after the functions in common.sh:
#
#   sudo -n sh -s -- <zone> <admin key> <temporary file> <SHA-256> \
#       <service unit> <firewall unit> <firewall rules>
#
# with this text on standard input. Nothing in this text varies. The zone
# and the admin key are the gateway's own, which the new portal-red's init must
# accept without changing anything; the temporary file is where the
# operator's session left the new portal-red. The last three are the files
# this version of gateway add installs, in base64: they are compared with the
# host's, and never written. If one differs, nothing is changed: gateway add
# must be run again.
#
# Standard output carries the lines portalgun reads, and nothing else. When
# the new portal-red is in place and answers:
#   old-sha256 <the SHA-256 of the portal-red it replaced>
#   tunnel-key <the tunnel key in the gateway's state>
#   down-ms <milliseconds from asking for the restart to the first answer>
# When a file differs, one line for each that does:
#   differs service | differs firewall-service | differs firewall-rules
# Everything else goes to standard error. The exit status says what happened:
#   10 the arguments            11 a program this needs is missing
#   12 the binary is not the one sent
#   13 the gateway's state belongs to another zone or admin key
#   16 the host was not prepared by gateway add
#   17 a unit or the firewall rules differ
#   18 the new portal-red did not answer; the old one is back and answers
#   20 the new portal-red did not answer, and the old one, put back, did not either
#   21 the new portal-red could not read the gateway's state
#   19 anything else
# Only after 18 and 20 has anything changed: the service was restarted.

# Whatever happens, a new binary not yet in its place is removed.
finish() {
	status=$?
	rm -f /usr/local/bin/portal-red.new
	case $status in
	0 | 1[0-3] | 1[678] | 2[01]) ;;
	*) exit 19 ;;
	esac
}
trap finish EXIT

# answers restarts the service and asks it for its status through the
# locked account's own command, which waits up to 30 seconds for the
# service to answer. It succeeds only if the service answered.
answers() {
	systemctl restart portal-red.service || return 1
	(cd / && runuser -u portal-push -- env SSH_ORIGINAL_COMMAND=status \
		/usr/local/bin/portal-red receive --spool /var/spool/portal-red >/dev/null)
}

# The shell reads the whole of main before running any of it, so nothing it
# runs can read the rest of this text from standard input.
main() {
	# BEGIN ARGUMENTS
	[ $# -eq 7 ] || bad
	zone=$1
	admin_key=$2
	tmp=$3
	sum=$4
	unit=$5
	fw_unit=$6
	fw_rules=$7
	check_zone "$zone"
	check_admin_key "$admin_key"
	check_temp "$tmp"
	check_sum "$sum"
	check_base64 "$unit" "$fw_unit" "$fw_rules"
	# END ARGUMENTS

	for p in base64 cmp date getent install ln runuser sha256sum systemctl; do
		if ! command -v "$p" >/dev/null 2>&1; then
			rm -f "$tmp"
			echo "portal-red upgrade: a program this script needs is missing" >&2
			exit 11
		fi
	done

	# What gateway add made. A host without it was not prepared by gateway add.
	for f in /usr/local/bin/portal-red /etc/systemd/system/portal-red.service \
		/etc/systemd/system/portal-red-firewall.service /etc/portal-red/firewall.nft; do
		if [ ! -f "$f" ] || [ -L "$f" ]; then
			rm -f "$tmp"
			echo "portal-red upgrade: the host was not prepared by gateway add" >&2
			exit 16
		fi
	done
	if [ ! -d /var/lib/portal-red ] || [ ! -d /var/spool/portal-red ] ||
		! getent passwd portal-red >/dev/null || ! getent passwd portal-push >/dev/null; then
		rm -f "$tmp"
		echo "portal-red upgrade: the host was not prepared by gateway add" >&2
		exit 16
	fi

	# The files this version needs, compared with the host's.
	differs=
	same() { # <base64> <path> <word>
		if ! printf '%s' "$1" | base64 -d | cmp -s - "$2"; then
			echo "differs $3" >&3
			differs=yes
		fi
	}
	same "$unit" /etc/systemd/system/portal-red.service service
	same "$fw_unit" /etc/systemd/system/portal-red-firewall.service firewall-service
	same "$fw_rules" /etc/portal-red/firewall.nft firewall-rules
	if [ -n "$differs" ]; then
		rm -f "$tmp"
		echo "portal-red upgrade: the units or the firewall rules differ from this version's; nothing was changed" >&2
		exit 17
	fi

	# The new binary, checked, and able to read red's state as it is.
	take_binary "$tmp" "$sum"
	if ! read_tunnel_key /usr/local/bin/portal-red.new "$zone" "$admin_key"; then
		echo "portal-red upgrade: the new portal-red could not read the gateway's state; nothing was changed" >&2
		exit 21
	fi

	# The old binary is kept beside the new one until the new one answers.
	old=$(sha256sum /usr/local/bin/portal-red)
	old=${old%% *}
	ln -f /usr/local/bin/portal-red /usr/local/bin/portal-red.old
	mv -f /usr/local/bin/portal-red.new /usr/local/bin/portal-red
	start=$(date +%s%N)
	if answers; then
		end=$(date +%s%N)
		rm -f /usr/local/bin/portal-red.old
		printf 'old-sha256 %s\ntunnel-key %s\ndown-ms %s\n' "$old" "$key" $(((end - start) / 1000000)) >&3
		return 0
	fi
	echo "portal-red upgrade: the new portal-red did not answer; putting the old one back" >&2
	mv -f /usr/local/bin/portal-red.old /usr/local/bin/portal-red
	if answers; then
		exit 18
	fi
	exit 20
}

main "$@" </dev/null
