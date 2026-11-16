# portalgun gateway add: prepares a public host (SPEC §9, "accounts and
# confinement"). portalgun runs it as root over the operator's own login,
# after the functions in common.sh:
#
#   sudo -n sh -s -- <zone> <admin key> <SSH key> <temporary file> <SHA-256> \
#       <service unit> <firewall unit> <firewall rules> <keep|new>
#
# with this text on standard input. Nothing in this text varies: everything
# that does is an argument, and portalgun has held each one to the alphabet
# checked below before it ran this. <SSH key> is the base64 of the Ed25519
# key the admin pushes with; <temporary file> is where the operator's session
# left portal-red; the next three are files, in base64. The last is the word
# keep, or new to replace the gateway's tunnel key (SPEC §12), which portalgun gives
# when it has this gateway recorded already. Running it again with the same
# arguments and keep changes nothing but the binary and the files.
#
# Standard output carries the two lines portalgun reads, and nothing else:
#   tunnel-key <the gateway's tunnel key>
#   host-key ssh-ed25519 <this host's SSH key>
# and after them, if the host's ufw is active and does not plainly allow
# port 53 over UDP and TCP from anywhere, the line
#   ufw-dns-closed
# This script changes nothing in ufw: the operator decides.
# Everything else goes to standard error. The exit status says what failed:
#   10 the arguments            11 a program this needs is missing
#   12 the binary is not the one sent
#   13 the gateway's state belongs to another zone or admin key
#   14 the units or the rules did not pass verification
#   15 the host has no Ed25519 SSH host key
#   19 anything else

finish() {
	status=$?
	case $status in
	0 | 1[0-5]) ;;
	*) exit 19 ;;
	esac
}
trap finish EXIT

# BEGIN UFW
# ufw_blocks_dns succeeds if ufw is installed and active and its rules do not
# plainly allow port 53 from anywhere, over both UDP and TCP: a rule for 53
# alone, or 53/udp and 53/tcp, or a list of ports holding 53. A range, a
# rule for some sources only and an application profile are not read, and
# the operator is told to look.
ufw_blocks_dns() {
	command -v ufw >/dev/null 2>&1 || return 1
	ufw_status=$(LC_ALL=C ufw status 2>/dev/null) || return 1
	case $ufw_status in "Status: active"*) ;; *) return 1 ;; esac
	printf '%s\n' "$ufw_status" | awk '
		$2 == "ALLOW" && ($3 == "Anywhere" || ($3 == "IN" && $4 == "Anywhere")) {
			n = split($1, to, "/")
			proto = (n > 1) ? to[2] : "any"
			m = split(to[1], ports, ",")
			for (i = 1; i <= m; i++) {
				if (ports[i] != "53") continue
				if (proto == "any" || proto == "tcp") tcp = 1
				if (proto == "any" || proto == "udp") udp = 1
			}
		}
		END { exit (tcp && udp) ? 1 : 0 }'
}
# END UFW

# The shell reads the whole of main before running any of it, so nothing it
# runs can read the rest of this text from standard input.
main() {
	# BEGIN ARGUMENTS
	[ $# -eq 9 ] || bad
	zone=$1
	admin_key=$2
	ssh_key=$3
	tmp=$4
	sum=$5
	unit=$6
	fw_unit=$7
	fw_rules=$8
	key_mode=$9
	check_zone "$zone"
	check_admin_key "$admin_key"
	check_base64 "$ssh_key"
	check_temp "$tmp"
	check_sum "$sum"
	check_base64 "$unit" "$fw_unit" "$fw_rules"
	case $key_mode in keep | new) ;; *) bad ;; esac
	# END ARGUMENTS

	# The programs. nft is installed only where the system is Debian's kind;
	# the distribution's own nftables service is neither enabled nor started.
	if [ ! -x /usr/sbin/nft ]; then
		if [ -r /etc/debian_version ] && command -v apt-get >/dev/null 2>&1; then
			DEBIAN_FRONTEND=noninteractive apt-get -q update
			DEBIAN_FRONTEND=noninteractive apt-get -q install -y --no-install-recommends nftables
		else
			echo "portal-red setup: nft is missing, and this is not a system this script installs it on" >&2
			exit 11
		fi
	fi
	for p in /usr/sbin/nft base64 chown getent groupadd install runuser sha256sum systemctl systemd-analyze useradd usermod; do
		if ! command -v "$p" >/dev/null 2>&1; then
			echo "portal-red setup: a program this script needs is missing" >&2
			exit 11
		fi
	done
	if [ ! -f /etc/ssh/ssh_host_ed25519_key.pub ]; then
		echo "portal-red setup: the host has no Ed25519 SSH host key" >&2
		exit 15
	fi

	# The binary, checked before it takes its place.
	take_binary "$tmp" "$sum"
	mv -f /usr/local/bin/portal-red.new /usr/local/bin/portal-red

	# The accounts: the gateway's service, and the locked account that takes pushes.
	# They share the spool through the group portal-spool.
	getent group portal-spool >/dev/null || groupadd --system portal-spool
	if ! getent passwd portal-red >/dev/null; then
		useradd --system --user-group --groups portal-spool \
			--home-dir /var/lib/portal-red --no-create-home --shell /usr/sbin/nologin portal-red
	fi
	usermod -a -G portal-spool portal-red
	if ! getent passwd portal-push >/dev/null; then
		useradd --system --user-group --groups portal-spool \
			--home-dir /var/lib/portal-push --no-create-home --shell /bin/sh portal-push
	fi
	usermod -a -G portal-spool --shell /bin/sh portal-push
	case $(getent shadow portal-push | cut -d: -f2) in
	'!'*) ;;
	*) usermod --lock portal-push ;;
	esac

	# The places.
	mkdir -p /var/lib/portal-red /var/spool/portal-red/in /var/spool/portal-red/out \
		/var/lib/portal-push/.ssh /etc/portal-red
	chown portal-red:portal-red /var/lib/portal-red
	chmod 0700 /var/lib/portal-red
	for d in /var/spool/portal-red /var/spool/portal-red/in /var/spool/portal-red/out; do
		chown portal-red:portal-spool "$d"
		chmod 2770 "$d"
	done
	for d in /var/lib/portal-push /var/lib/portal-push/.ssh /etc/portal-red; do
		chown root:root "$d"
		chmod 0755 "$d"
	done

	# The files, each written beside its place and renamed into it.
	put() { # <base64> <path>
		printf '%s' "$1" | base64 -d >"$2.new"
		chown root:root "$2.new"
		chmod 0644 "$2.new"
		mv -f "$2.new" "$2"
	}
	put "$unit" /etc/systemd/system/portal-red.service
	put "$fw_unit" /etc/systemd/system/portal-red-firewall.service
	put "$fw_rules" /etc/portal-red/firewall.nft

	found=$(systemd-analyze verify --recursive-errors=no \
		/etc/systemd/system/portal-red.service /etc/systemd/system/portal-red-firewall.service 2>&1) || {
		printf '%s\n' "$found" >&2
		exit 14
	}
	if [ -n "$found" ]; then
		printf '%s\n' "$found" >&2
		exit 14
	fi
	found=$(/usr/sbin/nft -c -f /etc/portal-red/firewall.nft 2>&1) || {
		printf '%s\n' "$found" >&2
		exit 14
	}
	if [ -n "$found" ]; then
		printf '%s\n' "$found" >&2
		exit 14
	fi

	# The gateway's state and tunnel key, made by its own account. The same zone
	# and admin key again changes nothing, but with new the tunnel key is
	# replaced, and what the gateway stored for the old one removed; another zone or
	# admin key is refused. The service, restarted below, takes the new key.
	set -- "$zone" "$admin_key"
	if [ "$key_mode" = new ]; then
		set -- "$@" --new-key
	fi
	read_tunnel_key /usr/local/bin/portal-red "$@" || exit 19

	# The locked account's one key. The directory and the file belong to
	# root, so the account cannot change them, and neither is writable by
	# group or others, as sshd's StrictModes requires.
	printf 'restrict,command="/usr/local/bin/portal-red receive --spool /var/spool/portal-red" ssh-ed25519 %s\n' "$ssh_key" \
		>/var/lib/portal-push/.ssh/authorized_keys.new
	chown root:root /var/lib/portal-push/.ssh/authorized_keys.new
	chmod 0644 /var/lib/portal-push/.ssh/authorized_keys.new
	mv -f /var/lib/portal-push/.ssh/authorized_keys.new /var/lib/portal-push/.ssh/authorized_keys

	systemctl daemon-reload
	systemctl enable portal-red-firewall.service portal-red.service
	systemctl restart portal-red-firewall.service
	systemctl restart portal-red.service

	host_type= host_key=
	read -r host_type host_key _ </etc/ssh/ssh_host_ed25519_key.pub || [ -n "$host_key" ]
	printf 'tunnel-key %s\nhost-key %s %s\n' "$key" "$host_type" "$host_key" >&3
	if ufw_blocks_dns; then
		echo ufw-dns-closed >&3
	fi
}

main "$@" </dev/null
