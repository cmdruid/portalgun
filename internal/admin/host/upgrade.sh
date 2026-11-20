# portalgun gateway upgrade: puts a new portal-red, and this version's units
# and firewall rules, on a public host that gateway add prepared, and changes
# nothing else (SPEC §9). portalgun runs it as root over the operator's own
# login, after the functions in common.sh:
#
#   sudo -n sh -s -- <zone> <admin key> <temporary file> <SHA-256> \
#       <service unit> <firewall unit> <firewall rules>
#
# with this text on standard input. Nothing in this text varies. The zone
# and the admin key are the gateway's own, which the new portal-red's init must
# accept without changing anything; the temporary file is where the
# operator's session left the new portal-red. The last three are the files
# this version of gateway add installs, in base64. Each that differs from the
# host's is written beside its place (<path>.new), and the set as it would be
# is verified (systemd-analyze verify of the two units, nft -c of the rules)
# before anything takes its place. Each then takes its place with the new
# binary, and is put back with the old binary if the new one does not answer.
#
# Standard output carries the lines portalgun reads, and nothing else. When
# the new portal-red is in place and answers, one line for each file that
# was replaced, in this order:
#   replaced service | replaced firewall-service | replaced firewall-rules
# and then:
#   old-sha256 <the SHA-256 of the portal-red it replaced>
#   tunnel-key <the tunnel key in the gateway's state>
#   down-ms <milliseconds from asking for the restart to the first answer>
# Everything else goes to standard error. The exit status says what happened:
#   10 the arguments            11 a program this needs is missing
#   12 the binary is not the one sent
#   13 the gateway's state belongs to another zone or admin key
#   14 this version's units or firewall rules did not pass verification
#   16 the host was not prepared by gateway add
#   18 the new portal-red did not answer; the old one, with the old units
#      and firewall rules, is back and answers
#   20 the new portal-red did not answer, and the old one, put back with the
#      old units and firewall rules, did not either
#   21 the new portal-red could not read the gateway's state
#   19 anything else
# Only after 18 and 20 has anything changed: the services were restarted.

# A session that drops must not stop this script between putting the new
# files in their places and putting the old ones back. Standard output and
# standard error are the session: once it is gone, a write to them fails
# instead of ending the script with SIGPIPE, and a hang-up is ignored. The
# message written before the old files are put back may fail.
trap '' PIPE HUP

# Whatever happens, a new binary or file not yet in its place is removed,
# and so is the directory the units were verified in.
vdir=
finish() {
	status=$?
	rm -f /usr/local/bin/portal-red.new /etc/systemd/system/portal-red.service.new \
		/etc/systemd/system/portal-red-firewall.service.new /etc/portal-red/firewall.nft.new
	if [ -n "$vdir" ]; then
		rm -rf "$vdir"
	fi
	case $status in
	0 | 1[0-4] | 1[68] | 2[01]) ;;
	*) exit 19 ;;
	esac
}
trap finish EXIT

# path_of <word>: the place of the file the word names.
path_of() {
	case $1 in
	service) echo /etc/systemd/system/portal-red.service ;;
	firewall-service) echo /etc/systemd/system/portal-red-firewall.service ;;
	firewall-rules) echo /etc/portal-red/firewall.nft ;;
	*) exit 19 ;;
	esac
}

# chosen <word>: the file the word names as it would be after the upgrade:
# the new copy if one was staged, else the host's.
chosen() {
	case " $staged " in
	*" $1 "*) echo "$(path_of "$1").new" ;;
	*) path_of "$1" ;;
	esac
}

# quiet <command...>: runs a check that must succeed and say nothing.
quiet() {
	found=$("$@" 2>&1) || {
		printf '%s\n' "$found" >&2
		return 1
	}
	if [ -n "$found" ]; then
		printf '%s\n' "$found" >&2
		return 1
	fi
}

# activate reloads systemd's view of the units and restarts the firewall's
# service, when a file was replaced or put back.
activate() {
	[ -n "$staged" ] || return 0
	systemctl daemon-reload || return 1
	case " $staged " in
	*" firewall-"*) systemctl restart portal-red-firewall.service || return 1 ;;
	esac
}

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

	for p in /usr/sbin/nft base64 chmod chown cmp cp date getent install ln mktemp mv \
		runuser sha256sum systemctl systemd-analyze; do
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

	# The files this version installs: each that differs from the host's is
	# written beside its place, and the set as it would be is verified.
	staged=
	stage() { # <base64> <word>
		place=$(path_of "$2")
		if ! printf '%s' "$1" | base64 -d | cmp -s - "$place"; then
			printf '%s' "$1" | base64 -d >"$place.new"
			chown root:root "$place.new"
			chmod 0644 "$place.new"
			staged="$staged $2"
		fi
	}
	stage "$unit" service
	stage "$fw_unit" firewall-service
	stage "$fw_rules" firewall-rules
	staged=${staged# }
	if [ -n "$staged" ]; then
		vdir=$(mktemp -d)
		cp "$(chosen service)" "$vdir/portal-red.service"
		cp "$(chosen firewall-service)" "$vdir/portal-red-firewall.service"
		if ! quiet systemd-analyze verify --recursive-errors=no \
			"$vdir/portal-red.service" "$vdir/portal-red-firewall.service" ||
			! quiet /usr/sbin/nft -c -f "$(chosen firewall-rules)"; then
			rm -f "$tmp"
			echo "portal-red upgrade: this version's units or firewall rules did not pass verification; nothing was changed" >&2
			exit 14
		fi
	fi

	# The new binary, checked, and able to read red's state as it is.
	take_binary "$tmp" "$sum"
	if ! read_tunnel_key /usr/local/bin/portal-red.new "$zone" "$admin_key"; then
		echo "portal-red upgrade: the new portal-red could not read the gateway's state; nothing was changed" >&2
		exit 21
	fi

	# The old binary and files are kept beside the new ones until the new
	# portal-red answers.
	old=$(sha256sum /usr/local/bin/portal-red)
	old=${old%% *}
	ln -f /usr/local/bin/portal-red /usr/local/bin/portal-red.old
	for w in $staged; do
		place=$(path_of "$w")
		ln -f "$place" "$place.old"
	done
	mv -f /usr/local/bin/portal-red.new /usr/local/bin/portal-red
	for w in $staged; do
		place=$(path_of "$w")
		mv -f "$place.new" "$place"
	done
	start=$(date +%s%N)
	if activate && answers; then
		end=$(date +%s%N)
		rm -f /usr/local/bin/portal-red.old
		for w in $staged; do
			place=$(path_of "$w")
			rm -f "$place.old"
			echo "replaced $w" >&3
		done
		printf 'old-sha256 %s\ntunnel-key %s\ndown-ms %s\n' "$old" "$key" $(((end - start) / 1000000)) >&3
		return 0
	fi
	echo "portal-red upgrade: the new portal-red did not answer; putting the old one and the old files back" >&2 || :
	mv -f /usr/local/bin/portal-red.old /usr/local/bin/portal-red
	for w in $staged; do
		place=$(path_of "$w")
		mv -f "$place.old" "$place"
	done
	if activate && answers; then
		exit 18
	fi
	exit 20
}

main "$@" </dev/null
