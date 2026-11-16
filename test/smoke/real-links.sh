#!/usr/bin/env bash
# The smoke script for magic links on real machines (plan step B8): the
# commands an operator and a service's account type, under real accounts
# made for the test on the private machine. See README.md and real.env.example.
#
#   test/smoke/real-links.sh --prepare   make the accounts and the test service,
#                                        file a request as the owner, approve it,
#                                        and print the DNS records to publish
#   test/smoke/real-links.sh             verify the names, then make, use and
#                                        end links as each account
#   test/smoke/real-links.sh --remove    remove the names, the accounts and the
#                                        test service again
#
# It assumes the public host is recorded and the machine paired and running the
# build under test. It reaches the private machine over SSH as a login that may
# use sudo there. Exit status: 0 passed, 1 a step failed, 2 not set up, 3 the
# DNS records must be published first.
set -euo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ENV_FILE=${REAL_ENV:-$HERE/real.env}
STEP=start
PASSED=no

cleanup() {
	local rc=$?
	trap - EXIT
	if [ "$PASSED" = no ]; then
		echo "smoke: FAILED at $STEP" >&2
		[ "$rc" -eq 0 ] && rc=1
	fi
	exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

step() { STEP=$1; }
ok() { echo "ok: $1"; }
fail() { echo "smoke: $STEP: $1" >&2; exit 1; }
not_ready() {
	PASSED=notready
	echo "smoke: $1" >&2
	exit 2
}

MODE=run
case "${1:-}" in
"") ;;
--prepare) MODE=prepare ;;
--remove) MODE=remove ;;
*) PASSED=notready; echo "usage: real-links.sh [--prepare | --remove]" >&2; exit 2 ;;
esac

[ -f "$ENV_FILE" ] || not_ready "$ENV_FILE does not exist; copy real.env.example to real.env and fill it in"
# shellcheck disable=SC1090
. "$ENV_FILE"
for v in ZONE BLUE_NAME PORTALGUN PORTALGUN_DIR CA_ROOT JAIL_SSH LINK_NAME LINK_PORT SIBLING_NAME SIBLING_PORT; do
	[ -n "${!v:-}" ] || not_ready "$v is not set in $ENV_FILE"
done
CONNECT_IP=${CONNECT_IP:-}
[ -f "$CA_ROOT" ] || not_ready "CA_ROOT names no file: $CA_ROOT"
read -r -a PG <<<"$PORTALGUN"
command -v "${PG[0]}" >/dev/null 2>&1 || not_ready "PORTALGUN names no program: ${PG[0]}"
command -v curl >/dev/null 2>&1 || not_ready "curl is not installed"

LINK_LABEL=${LINK_NAME%."$ZONE"}
SIBLING_LABEL=${SIBLING_NAME%."$ZONE"}
OWNER=pg-owner
BYSTANDER=pg-bystander
OUTSIDER=pg-outsider
UNIT=pg-owner-hello
BLUE=/usr/local/bin/portal-blue
HELLO=/usr/local/bin/portal-hello

portalgun() { "${PG[@]}" --dir "$PORTALGUN_DIR" "$@"; }
# jail COMMAND: run one shell command on the private machine, as root.
jail() { ssh -o BatchMode=yes "$JAIL_SSH" "sudo sh -c $(printf '%q' "$1")"; }
# as ACCOUNT ARGS...: run portal-blue on the private machine as that account.
# Prints standard output and standard error together, then "exit=N".
as() {
	local who=$1
	shift
	jail "sudo -u $who $BLUE $* 2>&1; echo exit=\$?"
}
CURL=(curl --silent --show-error --max-time 15 --cacert "$CA_ROOT")
if [ -n "$CONNECT_IP" ]; then
	CURL+=(--resolve "$LINK_NAME:443:$CONNECT_IP" --resolve "$SIBLING_NAME:443:$CONNECT_IP")
fi
# wait_for SECONDS WHAT COMMAND...: run the command until it succeeds.
wait_for() {
	local limit=$1 what=$2 i=0
	shift 2
	until "$@"; do
		i=$((i + 1))
		[ "$i" -lt "$limit" ] || fail "$what: not within $limit tries"
		sleep "${PAUSE:-1}"
	done
}

if [ "$MODE" = remove ]; then
	step "close the portals"
	for n in "$LINK_NAME" "$SIBLING_NAME"; do
		portalgun close "$n" || echo "smoke: close $n did not succeed (it may not exist)" >&2
	done
	step "remove the accounts and the test service"
	jail "systemctl stop $UNIT.service 2>/dev/null || true; systemctl reset-failed $UNIT.service 2>/dev/null || true
for a in $OWNER $BYSTANDER $OUTSIDER; do if id \$a >/dev/null 2>&1; then userdel \$a; fi; done"
	ok "names, accounts and test service removed; delete the names' DNS records"
	PASSED=yes
	exit 0
fi

if [ "$MODE" = prepare ]; then
	step "accounts and the test service on the private machine"
	jail "set -e
for a in $OWNER $BYSTANDER $OUTSIDER; do id \$a >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin \$a; done
usermod -aG portal-blue $OWNER
usermod -aG portal-blue $BYSTANDER
systemctl is-active --quiet $UNIT.service || systemd-run --quiet --unit $UNIT -p User=$OWNER -p Restart=always $HELLO --port $LINK_PORT"
	owner_uid=$(jail "id -u $OWNER")
	ok "accounts made; the owner's number is $owner_uid; its service listens on $LINK_PORT"

	step "an account outside the group cannot reach the socket"
	out=$(as "$OUTSIDER" portals)
	case "$out" in *"cannot be reached"*"exit=1"*) ok "outside the group: the socket cannot be reached" ;; *) fail "got: $out" ;; esac

	step "a member of the group may ask for names"
	out=$(as "$BYSTANDER" portals)
	case "$out" in *"exit=0"*) ok "a member of the group is answered" ;; *) fail "got: $out" ;; esac

	step "the bystander cannot ask for a name on the owner's port"
	# A name nobody holds, so that the port is what refuses it.
	out=$(as "$BYSTANDER" ask --name pg-smoke-refused --to "port:$LINK_PORT" --access link)
	case "$out" in *"only the account whose service takes connections on that port"*"exit=1"*) ok "refused: the port is not the bystander's" ;; *) fail "got: $out" ;; esac

	step "a privileged port cannot be asked for"
	out=$(as "$OWNER" ask --name "$LINK_LABEL" --to port:1 --access link)
	case "$out" in *"privileged port"*"exit=1"*) ok "refused: a privileged port" ;; *) fail "got: $out" ;; esac

	step "an account the service manager makes for the moment cannot ask"
	out=$(jail "systemd-run --quiet --wait --pipe -p DynamicUser=yes -p SupplementaryGroups=portal-blue $BLUE ask --name $LINK_LABEL --to port:$LINK_PORT --access link 2>&1; echo exit=\$?")
	case "$out" in *"may not ask"*"exit=1"*) ok "refused: an account with no entry in the account file" ;; *) fail "got: $out" ;; esac

	step "the owner asks for the name"
	out=$(as "$OWNER" ask --name "$LINK_LABEL" --to "port:$LINK_PORT" --access link)
	case "$out" in
	*"requested $LINK_NAME: "*"exit=0"*) ;;
	*"already been asked for"*) ;;
	*) fail "got: $out" ;;
	esac
	ok "the owner's request is pending"

	step "the request reaches the admin"
	found() { line=$(portalgun requests 2>/dev/null | grep -F "	$LINK_NAME	" || true); [ -n "$line" ]; }
	PAUSE=6 wait_for 20 "the request in requests" found
	echo "$line"
	case "$line" in *"$OWNER:$owner_uid"*) ;; *) fail "the request does not carry $OWNER:$owner_uid" ;; esac
	case "$line" in *"not valid"*) fail "the admin finds the request not valid" ;; esac
	id=$(printf '%s' "$line" | cut -f1)
	ok "requests shows it with the account's name and number from the kernel"

	step "approve the request, and open the sibling portal"
	portalgun approve "$id" --yes
	portalgun open --on "$BLUE_NAME" --name "$SIBLING_LABEL" --to "port:$SIBLING_PORT" --access public || true
	PASSED=notready
	echo "smoke: publish the DNS records printed above, then run real-links.sh" >&2
	exit 3
fi

# The run proper comes with the records published.
step "verify the names"
for n in "$LINK_NAME" "$SIBLING_NAME"; do
	portalgun verify "$n" || { PASSED=notready; echo "smoke: $n does not verify yet; its DNS records must be published first" >&2; exit 3; }
done
ok "both names verified, and the grant pushed"

step "the names are served"
sibling_up() { [ "$("${CURL[@]}" -o /dev/null -w '%{http_code}' "https://$SIBLING_NAME/echo" 2>/dev/null)" = 200 ]; }
link_up() { [ "$("${CURL[@]}" -o /dev/null -w '%{http_code}' "https://$LINK_NAME/" 2>/dev/null)" = 401 ]; }
wait_for 180 "the sibling name served" sibling_up
wait_for 180 "the link name served, answering 401 without a session" link_up
hdr=$("${CURL[@]}" -o /dev/null -D - "https://$LINK_NAME/echo")
case "$hdr" in *[Xx]-[Pp]ortalgun-[Aa]nswer:\ session-required*) ok "no session: 401 with X-Portalgun-Answer: session-required" ;; *) fail "no X-Portalgun-Answer on the 401" ;; esac

step "blue dropped the request once the name was granted"
gone() { ! portalgun requests 2>/dev/null | grep -qF "	$LINK_NAME	"; }
PAUSE=6 wait_for 20 "the request gone from requests" gone
ok "the request is gone from blue's report"

step "only the owner makes links"
out=$(as "$BYSTANDER" link new "$LINK_NAME")
case "$out" in *"may not manage links"*"exit=1"*) ok "the bystander may not make a link" ;; *) fail "bystander got: $out" ;; esac
out=$(as "$OWNER" link new "$LINK_NAME" --uses 2 --payload smoke-payload)
link=$(printf '%s\n' "$out" | grep -m1 "^https://$LINK_NAME/.portalgun/link?t=" || true)
[ -n "$link" ] || fail "the owner got no link: ${out//t=*/t=…}"
link_id=$(printf '%s\n' "$out" | sed -n 's/^link \([0-9a-f]\{32\}\), expires .*/\1/p')
[ -n "$link_id" ] || fail "no identifier printed"
ok "the owner made link $link_id"
out=$(as root link list "$LINK_NAME")
case "$out" in *"link	$link_id	"*"exit=0"*) ok "root can list it" ;; *) fail "root's list: $out" ;; esac
out=$(as "$BYSTANDER" link list "$LINK_NAME")
case "$out" in *"may not manage links"*"exit=1"*) ok "the bystander may not list" ;; *) fail "bystander's list: $out" ;; esac
out=$(as "$BYSTANDER" link revoke "$LINK_NAME" "$link_id")
case "$out" in *"may not manage links"*"exit=1"*) ok "the bystander may not revoke" ;; *) fail "bystander's revoke: $out" ;; esac

step "the exchange over the internet"
jar=$(mktemp)
trap 'rm -f "$jar"; cleanup' EXIT
code=$("${CURL[@]}" -o /dev/null -w '%{http_code}' "$link")
[ "$code" = 200 ] || fail "opening the link answered $code"
code=$("${CURL[@]}" -o /dev/null -w '%{http_code}' "$link")
[ "$code" = 200 ] || fail "opening the link again answered $code: opening must use nothing"
token=${link##*t=}
code=$("${CURL[@]}" -o /dev/null -w '%{http_code}' -X POST --data "t=$token" "https://$LINK_NAME/.portalgun/link")
[ "$code" = 403 ] || fail "a confirmation with no browser's marks answered $code, not 403"
ok "a confirmation that is not a browser's own is refused"
# Blue counts a confirmation only a second after it served the link's page.
sleep 2
code=$("${CURL[@]}" -o /dev/null -w '%{http_code}' -c "$jar" -X POST --data "t=$token" \
	-H 'Sec-Fetch-Site: same-origin' -H 'Sec-Fetch-Mode: navigate' -H 'Sec-Fetch-Dest: document' -H 'Origin: null' \
	"https://$LINK_NAME/.portalgun/link")
[ "$code" = 303 ] || fail "the confirmation answered $code, not 303"
grep -q '__Host-portalgun.session' "$jar" || fail "no session cookie was set"
ok "the confirmation gave the session cookie"
echo_out=$("${CURL[@]}" -b "$jar" -H 'X-Portalgun-Link: forged' "https://$LINK_NAME/echo")
case "$echo_out" in *"$link_id"*) ;; *) fail "the service did not receive the link's identifier" ;; esac
case "$echo_out" in *smoke-payload*) ;; *) fail "the service did not receive the payload" ;; esac
case "$echo_out" in *forged*) fail "the service received a forged X-Portalgun-Link" ;; esac
case "$echo_out" in *__Host-portalgun.session*) fail "the service received blue's cookie" ;; esac
ok "the service received the link's identifier and payload, no forged header and not blue's cookie"

step "revoking ends the session"
out=$(as "$OWNER" link revoke "$LINK_NAME" "$link_id")
case "$out" in *"revoked; 1 sessions ended"*"exit=0"*) ;; *) fail "revoke: $out" ;; esac
code=$("${CURL[@]}" -o /dev/null -w '%{http_code}' -b "$jar" "https://$LINK_NAME/echo")
[ "$code" = 401 ] || fail "after revocation the cookie answered $code, not 401"
code=$("${CURL[@]}" -o /dev/null -w '%{http_code}' "$link")
[ "$code" = 403 ] || fail "after revocation the link answered $code, not 403"
ok "revoked: the session and the link are dead"

step "the admin ends every link"
out=$(as "$OWNER" link new "$LINK_NAME")
link2=$(printf '%s\n' "$out" | grep -m1 "^https://$LINK_NAME/.portalgun/link?t=" || true)
[ -n "$link2" ] || fail "no second link"
portalgun revoke "$LINK_NAME" --links
dead() { [ "$("${CURL[@]}" -o /dev/null -w '%{http_code}' "$link2" 2>/dev/null)" = 403 ]; }
wait_for 60 "the link dead after revoke --links" dead
ok "portalgun revoke --links ended the name's links on the private machine"

step "an account's number given to another account"
owner_uid=$(jail "id -u $OWNER")
jail "set -e
systemctl stop $UNIT.service
userdel $OWNER
useradd --system --no-create-home --shell /usr/sbin/nologin -u $owner_uid pg-impostor
usermod -aG portal-blue pg-impostor"
out=$(as pg-impostor link new "$LINK_NAME")
jail "set -e
userdel pg-impostor
useradd --system --no-create-home --shell /usr/sbin/nologin -u $owner_uid $OWNER
usermod -aG portal-blue $OWNER
systemd-run --quiet --unit $UNIT -p User=$OWNER -p Restart=always $HELLO --port $LINK_PORT"
case "$out" in *"may not manage links"*"exit=1"*) ok "the number under another name is refused" ;; *) fail "the impostor got: ${out//t=*/t=…}" ;; esac
out=$(as "$OWNER" link new "$LINK_NAME")
case "$out" in *"https://$LINK_NAME/.portalgun/link?t="*"exit=0"*) ok "the owner, restored, makes links again" ;; *) fail "the restored owner got: ${out//t=*/t=…}" ;; esac

step "headless browsers over the internet"
# The walk of test/browsers (go test -tags realbrowsers): in Chromium and in
# Firefox, follow a link and press its button, reach portal-hello with a
# session, and show that a page on the sibling name cannot use that session.
# It needs Go on this machine, and the two names served by a portal-hello that
# has /count, /attack and /own.
GO=${GO:-go}
if ! command -v "$GO" >/dev/null 2>&1; then
	ok "browsers not run: no Go found (set GO in $ENV_FILE to the go program)"
else
	# The link name answers 401 without a session, so only the open name can be asked;
	# both names are served by the one program installed at $HELLO.
	[ "$("${CURL[@]}" -o /dev/null -w '%{http_code}' "https://$SIBLING_NAME/count" 2>/dev/null)" = 200 ] ||
		fail "https://$SIBLING_NAME/count is not answered 200: install the portal-hello of this build at $HELLO on the private machine and restart both services"
	# A link has one use: each browser has one of its own, made by the owner.
	make_link() {
		local out
		out=$(as "$OWNER" link new "$LINK_NAME")
		link_url=$(printf '%s\n' "$out" | grep -m1 "^https://$LINK_NAME/.portalgun/link?t=" || true)
		[ -n "$link_url" ] || fail "the owner got no link for a browser: ${out//t=*/t=…}"
		link_ident=$(printf '%s\n' "$out" | sed -n 's/^link \([0-9a-f]\{32\}\), expires .*/\1/p')
		[ -n "$link_ident" ] || fail "no identifier printed for a browser's link"
	}
	make_link
	browser_url=$link_url
	browser_id=$link_ident
	make_link
	browser_url_2=$link_url
	browser_id_2=$link_ident
	ok "the owner made two links for the browsers: $browser_id and $browser_id_2"
	log=$(mktemp)
	trap 'rm -f "$jar" "$log"; cleanup' EXIT
	if (cd "$HERE/../.." && env REAL_LINK_URL="$browser_url" REAL_LINK_ID="$browser_id" \
		REAL_LINK_URL_2="$browser_url_2" REAL_LINK_ID_2="$browser_id_2" \
		REAL_LINK_NAME="$LINK_NAME" REAL_SIBLING_NAME="$SIBLING_NAME" \
		REAL_CA_ROOT="$CA_ROOT" REAL_CONNECT_IP="$CONNECT_IP" \
		"$GO" test -tags realbrowsers -count=1 -timeout 10m -v -run TestRealBrowsers ./test/browsers/ >"$log" 2>&1); then
		grep -E '^\s*(---|ok|PASS)' "$log" || true
		ok "in Chromium and Firefox: the link, the press and the session worked, and a page on $SIBLING_NAME could not use the session"
	else
		tail -n 60 "$log" >&2
		fail "the browsers' walk failed; the output is above"
	fi
fi

PASSED=yes
echo "smoke: passed"
