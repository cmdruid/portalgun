#!/usr/bin/env bash
# The smoke script: the commands an operator types, run against the three
# built programs on one machine's loopback. See README.md.
#
# Two kinds of code live here. Everything between the lines marked
# "STAND-IN" is loopback scaffolding that a run on real machines replaces.
# Everything under "THE OPERATOR'S COMMANDS" is what an operator types.
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && git rev-parse --show-toplevel)
cd "$ROOT"
export PATH="$HOME/.local/go/bin:$PATH"

NAME=smoke.example.test
ZONE=example.test
STEP=start
PASSED=no
PIDS=()

if [ ! -x bin/pebble ] || [ ! -f bin/pebble-certs/pebble.minica.pem ]; then
	echo "smoke: bin/pebble is missing; run 'make tools'" >&2
	exit 1
fi

WORK=$(mktemp -d)
BIN=$WORK/bin
mkdir -p "$BIN"

# ---------------------------------------------------------------- bookkeeping

tails() {
	local f
	for f in red.log blue.log standin.log; do
		echo "--- tail of $f"
		tail -n 25 "$WORK/$f" 2>/dev/null || true
	done
}

cleanup() {
	local rc=$?
	trap - EXIT
	set +e
	if [ "$PASSED" != yes ]; then
		echo "smoke: FAILED at $STEP" >&2
		tails >&2
		[ "$rc" -eq 0 ] && rc=1
	fi
	local pid
	for pid in "${PIDS[@]}"; do kill "$pid" 2>/dev/null; done
	for pid in "${PIDS[@]}"; do wait "$pid" 2>/dev/null; done
	# Nothing started here may outlive it: wait briefly for stragglers.
	local i
	for i in 1 2 3 4 5 6 7 8 9 10; do
		pgrep -f "$WORK" >/dev/null || break
		sleep 0.5
	done
	if pgrep -f "$WORK" >/dev/null; then
		echo "smoke: processes left behind:" >&2
		pgrep -fa "$WORK" >&2
		pkill -9 -f "$WORK"
		[ "$rc" -eq 0 ] && rc=1
	fi
	rm -rf "$WORK"
	exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

step() { STEP=$1; }
ok() { echo "ok: $1"; }
# field WORD TEXT: the word after WORD in TEXT.
field() { printf '%s\n' "$2" | tr -s ' \t' '\n\n' | awk -v w="$1" 'f { print; exit } $0 == w { f = 1 }'; }
# freeport: a free loopback TCP port.
freeport() { python3 -I -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])'; }
background() { # LOGFILE COMMAND...
	local log=$1
	shift
	"$@" >"$WORK/$log" 2>&1 &
	PIDS+=("$!")
}

# ------------------------------------------------------------------- build

step "build"
CGO_ENABLED=0 go build -trimpath -o "$BIN/portalgun" ./cmd/portalgun
CGO_ENABLED=0 go build -trimpath -o "$BIN/portal-red" ./cmd/portal-red
CGO_ENABLED=0 go build -trimpath -o "$BIN/portal-blue" ./cmd/portal-blue
go build -o "$BIN/standin" ./test/smoke/standin
ok "built portalgun, portal-red and portal-blue without cgo"
# The same three programs with the test hooks set that no flag, file or
# environment variable of the real ones reaches (test/programs): the
# admin's table of known authorities holds localhost, red's relay may
# reach the test authority on loopback and on its port, and blue's
# start-up self-test sends nothing and says what PORTALGUN_TEST_PROBE
# says. They run where a hook is needed: portalgun, portal-red run and
# portal-blue run.
TBIN=$WORK/test-bin
mkdir -p "$TBIN"
for p in portalgun portal-red portal-blue; do
	CGO_ENABLED=0 go build -trimpath -o "$TBIN/$p" "./test/programs/$p"
done
ok "built the test programs"

# ======================================================================
# STAND-IN: what loopback lacks. Real machines replace this whole block
# with their own settings for the variables it ends with.
# ======================================================================

# Red binds this port some seconds from now. It is taken from below the
# range the kernel hands out by itself, so nothing else is given it meanwhile.
TLS_PORT=$(python3 -I -c 'import random, socket
while True:
    p = random.randrange(10000, 30000)
    s = socket.socket()
    try:
        s.bind(("127.0.0.1", p))
    except OSError:
        continue
    print(p)
    break')
mkdir "$WORK/standin-dir"
# Red's DNS listener, which answers the wildcard portal's challenge name.
DNS_PORT=$(freeport)
WILD_BASE=sites.example.test
step "stand-in"
background standin.log "$BIN/standin" --dir "$WORK/standin-dir" --tls-port "$TLS_PORT" \
	--forward-txt "_acme-challenge.$WILD_BASE=127.0.0.1:$DNS_PORT"
for _ in $(seq 1 60); do
	[ -f "$WORK/standin-dir/ready.env" ] && break
	kill -0 "${PIDS[0]}" 2>/dev/null || { echo "smoke: the stand-in exited" >&2; exit 1; }
	sleep 1
done
[ -f "$WORK/standin-dir/ready.env" ]
# shellcheck disable=SC1091
. "$WORK/standin-dir/ready.env"
RECORDS=$WORK/standin-dir/caa-records
: >"$RECORDS"
# The machines reach the test authority by a name its certificate holds,
# through the gateway's relay on port 80 (phase P, D-12): the relay takes a
# name, never an address. Red's port 80 is on loopback.
AUTHORITY_PORT=${AUTHORITY_URL##*:}
AUTHORITY_PORT=${AUTHORITY_PORT%%/*}
HTTP_PORT=$(freeport)
export PORTALGUN_TEST_AUTHORITY_PORT=$AUTHORITY_PORT PORTALGUN_TEST_RELAY_PORT=$HTTP_PORT PORTALGUN_TEST_PROBE=confined

# portalgun clears the environment of its ssh program except PATH, so the
# stand-in for ssh has its paths written in. It ignores every option and
# runs the push receiver as the locked account's command would. As ssh does,
# it joins the words after the destination with one space: that is the
# remote command, `push <what it replaces>` or `status`.
SPOOL=$WORK/spool
cat >"$WORK/fake-ssh" <<FAKE
#!/bin/sh
while [ "\$#" -gt 0 ] && [ "\$1" != "--" ]; do shift; done
shift 2
SSH_ORIGINAL_COMMAND="\$*" exec "$BIN/portal-red" receive --spool "$SPOOL"
FAKE
chmod 0700 "$WORK/fake-ssh"

# The service the machine will publish: a directory with one known file.
SERVICE_PORT=$(freeport)
mkdir "$WORK/www"
KNOWN=hello.txt
printf 'smoke service content\n' >"$WORK/www/$KNOWN"
# It writes the Authorization and X-Portalgun-Key headers of each request it
# serves, one request to a line, to $WORK/service.heard.
cat >"$WORK/service.py" <<'PY'
import functools, http.server, sys

port, directory, heard = int(sys.argv[1]), sys.argv[2], sys.argv[3]


class Handler(http.server.SimpleHTTPRequestHandler):
    def do_GET(self):
        with open(heard, "a") as f:
            f.write("auth=%s key=%s\n" % (self.headers.get("Authorization", "-"), self.headers.get("X-Portalgun-Key", "-")))
        super().do_GET()


http.server.ThreadingHTTPServer(("127.0.0.1", port), functools.partial(Handler, directory=directory)).serve_forever()
PY
: >"$WORK/service.heard"
background service.log python3 -I "$WORK/service.py" "$SERVICE_PORT" "$WORK/www" "$WORK/service.heard"

# The service behind the wildcard portal: it routes by Host, so it answers
# with the Host it was asked.
SITES_PORT=$(freeport)
cat >"$WORK/sites.py" <<'PY'
import http.server, sys


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = ("site %s\n" % self.headers.get("Host", "-")).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), Handler).serve_forever()
PY
background sites.log python3 -I "$WORK/sites.py" "$SITES_PORT"

# What the operator's commands below use. On real machines these name the
# real SSH program, a public resolver, the authority's staging directory
# and the public host's real address.
SSH_PROGRAM=$WORK/fake-ssh
RESOLVER=$DOH_URL
RESOLVER_ROOTS=$DOH_ROOT
AUTHORITY=https://localhost:$AUTHORITY_PORT/dir
AUTHORITY_ROOTS=$AUTHORITY_API_ROOT
RED_SSH_DESTINATION=push@public.example.test
RED_LISTEN=127.0.0.1:$TLS_PORT # where red listens, and where blue dials
RED_HTTP=127.0.0.1:$HTTP_PORT  # red's port 80, where its relay is
publish_caa() { printf '%s %s\n' "$NAME" "$1" >>"$RECORDS"; } # "publishing" the record
# curl at the public name: a request reaches red on its own TLS port.
fetch() {
	curl --silent --fail --max-time 5 --cacert "$AUTHORITY_ISSUER_ROOT" \
		--connect-to "$NAME:443:127.0.0.1:$TLS_PORT" "https://$NAME/$KNOWN"
}

# ======================================================================
# THE OPERATOR'S COMMANDS
# ======================================================================

portalgun() {
	"$TBIN/portalgun" --dir "$WORK/admin" --ssh "$SSH_PROGRAM" \
		--resolver "$RESOLVER" --resolver-roots "$RESOLVER_ROOTS" "$@"
}

step "gateway add (admin)"
out=$(portalgun gateway add red1 "$RED_SSH_DESTINATION" --zone "$ZONE" --by-hand)
ADMIN_KEY=$(field --admin-key "$out")
[ -n "$ADMIN_KEY" ]
ok "portalgun gateway add printed the admin key"

step "portal-red init"
TUNNEL_KEY=$("$BIN/portal-red" init --zone "$ZONE" --admin-key "$ADMIN_KEY" --state "$WORK/red-state")
[ -n "$TUNNEL_KEY" ]
ok "portal-red init printed the tunnel key"

step "portal-red run"
background red.log "$TBIN/portal-red" run --state "$WORK/red-state" --spool "$SPOOL" --listen "$RED_LISTEN" --listen-http "$RED_HTTP" \
	--listen-dns "127.0.0.1:$DNS_PORT"
ok "portal-red is running"

step "gateway add --prepared"
portalgun gateway add red1 "$RED_SSH_DESTINATION" --zone "$ZONE" --prepared "$TUNNEL_KEY" >/dev/null
ok "portalgun knows the tunnel key and pushed"

# This gateway was prepared by hand, so gateway upgrade, which needs the host
# gateway add prepared and the SSH key it recorded, refuses it before any session.
step "gateway upgrade"
out=$(portalgun gateway upgrade red1 "$RED_SSH_DESTINATION" --show)
grep -qF 'portalgun gateway upgrade' <<<"$out"
if portalgun gateway upgrade red1 "$RED_SSH_DESTINATION" --binary "$BIN/portal-red" 2>"$WORK/upgrade.err"; then
	echo "smoke: gateway upgrade took a gateway prepared by hand" >&2
	exit 1
fi
grep -qF 'was not prepared by `gateway add`' "$WORK/upgrade.err"
ok "portalgun gateway upgrade shows what it runs, and refuses a gateway prepared by hand"

step "gateway show"
INVITE=$(portalgun gateway show red1)
[ -n "$INVITE" ]
ok "portalgun gateway show printed an invite"

step "portal-blue setup"
# The service is on a port, so this machine is set up with --allow-ports: a
# machine takes sockets only by default.
PAIR=$("$BIN/portal-blue" setup "$INVITE" --agree-tos --allow-ports --state "$WORK/blue-state" \
	--authority "$AUTHORITY" --authority-roots "$AUTHORITY_ROOTS")
[ -n "$PAIR" ]
ok "portal-blue setup --allow-ports printed a pairing string"

step "machine add"
# The pairing string is pasted on standard input, never on the command line.
printf '%s\n' "$PAIR" | portalgun machine add private --gateway red1 >/dev/null
ok "portalgun machine add took the pairing string on standard input"

step "portal-blue run"
# run takes the gateway by its address alone (phase P, D-11): without --dial
# it is a usage error.
rc=0
"$BIN/portal-blue" run --state "$WORK/blue-state" >/dev/null 2>&1 || rc=$?
[ "$rc" -eq 2 ]
background blue.log "$TBIN/portal-blue" run --state "$WORK/blue-state" --dial "$RED_LISTEN"
ok "portal-blue run needs --dial, and is running with --dial $RED_LISTEN"

step "open"
out=$(portalgun open private "$SERVICE_PORT" --open --name smoke)
CAA_VALUE=$(printf '%s\n' "$out" | sed -n "s/^$NAME\\. CAA 0 issue \"\\(.*\\)\"\$/\\1/p" | head -n 1)
[ -n "$CAA_VALUE" ]
ok "portalgun open printed a CAA record"

step "verify (before the record is published)"
rc=0
portalgun verify "$NAME" >/dev/null 2>&1 || rc=$?
[ "$rc" -eq 1 ]
ok "verify refuses without the CAA record (exit 1)"

step "verify (after)"
publish_caa "$CAA_VALUE"
portalgun verify "$NAME" >/dev/null
ok "verify succeeds once the record is published"

step "the name is served"
served=no
for _ in $(seq 1 60); do
	if body=$(fetch 2>/dev/null) && [ "$body" = "smoke service content" ]; then
		served=yes
		break
	fi
	sleep 1
done
[ "$served" = yes ]
ok "https://$NAME/$KNOWN returned the service's file"

step "the certificate came through the gateway's relay"
# Red logs each relay it carried, when it ends, with the machine and the
# authority's host; the relay's connections end within its idle time.
relayed=no
for _ in $(seq 1 90); do
	if grep -q 'msg="port 80: relay ended" portal=private host=localhost ' "$WORK/red.log"; then
		relayed=yes
		break
	fi
	sleep 1
done
[ "$relayed" = yes ]
ok "red's log shows the machine's relay to the authority through port 80"

step "status shows what the machine serves"
# Blue's report with its grant arrives within some seconds.
shown=no
for _ in $(seq 1 60); do
	if portalgun status | grep -qF "serves $NAME: open, port $SERVICE_PORT"; then
		shown=yes
		break
	fi
	sleep 1
done
[ "$shown" = yes ] || { portalgun status >&2; false; }
# An open portal on a port carries no warning.
line=$(portalgun status | grep -F "serves $NAME: open, port $SERVICE_PORT")
case "$line" in
*"reachable by any local account"*) printf '%s\n' "$line" >&2; false ;;
esac
ok "portalgun status shows $NAME served on port $SERVICE_PORT, with no warning for an open portal"

step "list"
out=$(portalgun list)
printf '%s\n' "$out" | grep "$NAME" | grep -q active
ok "portalgun list shows $NAME active"

step "status"
out=$(portalgun status)
printf '%s\n' "$out" | grep -q "private"
ok "portalgun status shows the machine"

step "check (healthy)"
# The zone's own CAA record, which forbids all issuance; on a real zone it
# is published before the public host is recorded.
printf '%s %s\n' "$ZONE" ";" >>"$RECORDS"
healthy=no
for _ in $(seq 1 40); do
	# Blue's report with its certificate arrives within some seconds.
	if out=$(portalgun check); then
		healthy=yes
		break
	fi
	sleep 1
done
[ "$healthy" = yes ] || { printf '%s\n' "$out" >&2; false; }
ok "portalgun check finds nothing that needs attention"

step "check (a changed CAA record)"
NOTIFY=$WORK/notify
NOTIFIED=$WORK/notified
printf '#!/bin/sh\ncat > %s\n' "$NOTIFIED" >"$NOTIFY"
chmod 700 "$NOTIFY"
cp "$RECORDS" "$RECORDS.good"
printf '%s %s\n%s %s\n' "$ZONE" ";" "$NAME" "ca.example.test" >"$RECORDS"
code=0
portalgun check --notify "$NOTIFY" >/dev/null || code=$?
[ "$code" -eq 1 ]
grep -q "portal $NAME" "$NOTIFIED"
cp "$RECORDS.good" "$RECORDS"
portalgun check >/dev/null
ok "a changed CAA record fails check and reaches the notify program; restored, check passes"

step "close"
portalgun close "$NAME" >/dev/null
gone=no
for _ in $(seq 1 20); do
	if ! fetch >/dev/null 2>&1; then
		gone=yes
		break
	fi
	sleep 1
done
[ "$gone" = yes ]
ok "after close the name is no longer served"

step "release"
portalgun list --held | grep -q "^$NAME private closed .* held\$"
code=0
out=$(portalgun release "$NAME" 2>&1) || code=$?
[ "$code" -eq 1 ]
[ "$out" = "portalgun: refused: the CAA records that govern the name, at it or the nearest above it in its zone, do not forbid every authority to issue for it; make them do so, then release" ]
grep -v "^$NAME " "$RECORDS" >"$RECORDS.new"
mv "$RECORDS.new" "$RECORDS"
out=$(portalgun release "$NAME")
printf '%s\n' "$out" | grep -q "^name $NAME is released; another machine may have it from "
portalgun list --held | grep -q "^$NAME private closed .* free from "
out=$(portalgun release "$NAME" --accept-old-certificates 2>"$WORK/release.err")
[ "$out" = "name $NAME is released now" ]
grep -q "^the old machine may still hold a certificate for this name, valid until at most " "$WORK/release.err"
ok "release refuses while the CAA record allows, then frees the name after the wait, or at once with the flag"

step "a restricted portal, on the admin host"
KEY_NAME=keyed.$ZONE
out=$(portalgun open private "$SERVICE_PORT" --route "GET:/$KNOWN" --name keyed)
printf '%s\n' "$out" | grep -qF "the portal serves no one until a key or a link is added"
printf '%s\n' "$out" | grep -qxF "Next: portalgun key add $KEY_NAME"
printf '%s\n' "$out" | grep -qxF "Next: portalgun key generate $KEY_NAME"
printf '%s\n' "$out" | grep -qxF "Next: portalgun link generate $KEY_NAME"
caa=$(printf '%s\n' "$out" | sed -n "s/^$KEY_NAME\\. CAA 0 issue \"\\(.*\\)\"\$/\\1/p" | head -n 1)
[ -n "$caa" ]
printf '%s %s\n' "$KEY_NAME" "$caa" >>"$RECORDS"
portalgun verify "$KEY_NAME" >/dev/null
portalgun list | grep -q "^$KEY_NAME private port:$SERVICE_PORT restricted GET:/$KNOWN 1048576 active - keys 0 links 0\$"
ok "open makes a restricted portal, says it serves no one yet and names key add, key generate and link generate"

step "key generate, on the admin host"
# The key is the one line on standard output, and is kept in this variable
# only.
key=$(portalgun key generate "$KEY_NAME" 2>"$WORK/key.err")
[[ $key =~ ^[A-Za-z0-9_-]{43}$ ]]
key_id=$(sed -n "s/^key \\([0-9a-f]\\{32\\}\\) of $KEY_NAME expires [0-9TZ:-]*\$/\\1/p" "$WORK/key.err")
[ -n "$key_id" ]
grep -qxF "A program sends it in the header Authorization: Bearer <key>." "$WORK/key.err"
if grep -qF "$key" "$WORK/key.err"; then false; fi
portalgun key list "$KEY_NAME" | grep -q "^$key_id made .* expires .* generated\$"
# The generated key reaches the service as a bearer token, with its
# Authorization removed and X-Portalgun-Key set; a request without it gets
# 401 with WWW-Authenticate: Bearer and the service hears nothing. Blue has
# the grant a little after the command.
keyfetch() { # TOKEN: the body on standard output, the response headers in $WORK/keyfetch.head
	local auth=()
	[ -z "$1" ] || auth=(-H "Authorization: Bearer $1")
	curl --silent --max-time 5 --cacert "$AUTHORITY_ISSUER_ROOT" --dump-header "$WORK/keyfetch.head" \
		--connect-to "$KEY_NAME:443:127.0.0.1:$TLS_PORT" "${auth[@]}" "https://$KEY_NAME/$KNOWN"
}
keyserved=no
for _ in $(seq 1 60); do
	if [ "$(keyfetch "$key" 2>/dev/null)" = "smoke service content" ]; then
		keyserved=yes
		break
	fi
	sleep 1
done
[ "$keyserved" = yes ] || { cat "$WORK/keyfetch.head" >&2; false; }
[ "$(tail -n 1 "$WORK/service.heard")" = "auth=- key=$key_id" ]
heard=$(wc -l <"$WORK/service.heard")
keyfetch "" >/dev/null
grep -q '^HTTP/[0-9.]* 401' "$WORK/keyfetch.head"
grep -qi '^www-authenticate: Bearer' "$WORK/keyfetch.head"
keyfetch "$(printf 'x%.0s' $(seq 1 43))" >/dev/null
grep -q '^HTTP/[0-9.]* 401' "$WORK/keyfetch.head"
[ "$(wc -l <"$WORK/service.heard")" -eq "$heard" ]
ok "key generate printed the key alone and its identifier apart, key list says generated, the key is served as a bearer token without its Authorization and no token or a wrong one gets 401 with WWW-Authenticate: Bearer"

step "key add, on the admin host"
APP_KEY=$(python3 -I -c 'import secrets; print(secrets.token_urlsafe(32))')
APP_KEY2=$(python3 -I -c 'import secrets; print(secrets.token_urlsafe(32))')
(umask 077 && printf '%s\n' "$APP_KEY" >"$WORK/app.key")
added_id=$(portalgun key add "$KEY_NAME" --file "$WORK/app.key" 2>"$WORK/add.err")
[[ $added_id =~ ^[0-9a-f]{32}$ ]]
grep -qxF "key $added_id of $KEY_NAME expires never" "$WORK/add.err"
grep -qF "A key must be random" "$WORK/add.err"
stdin_id=$(printf '%s\n' "$APP_KEY2" | portalgun key add "$KEY_NAME" --ttl 10d 2>"$WORK/add2.err")
[[ $stdin_id =~ ^[0-9a-f]{32}$ ]]
portalgun key list "$KEY_NAME" | grep -q "^$added_id made .* expires never added\$"
portalgun key list "$KEY_NAME" | grep -q "^$stdin_id made .* expires .*Z added\$"
[ "$(portalgun key list "$KEY_NAME" | wc -l)" -eq 3 ]
# The added key reaches the service with its Authorization unchanged and
# X-Portalgun-Key: $added_id.
addedserved=no
for _ in $(seq 1 60); do
	if [ "$(keyfetch "$APP_KEY" 2>/dev/null)" = "smoke service content" ]; then
		addedserved=yes
		break
	fi
	sleep 1
done
[ "$addedserved" = yes ] || { cat "$WORK/keyfetch.head" >&2; false; }
[ "$(tail -n 1 "$WORK/service.heard")" = "auth=Bearer $APP_KEY key=$added_id" ]
ok "key add took the application's key from a file of mode 0600 and from standard input, and printed only its identifier"

step "key add refusals"
refused() { # WANT COMMAND...: exit 1, nothing on standard output, WANT on standard error
	local want=$1 rc=0 o
	shift
	o=$("$@" 2>"$WORK/refused.err") || rc=$?
	[ "$rc" -eq 1 ] && [ -z "$o" ] && grep -qF "$want" "$WORK/refused.err"
}
chmod 0640 "$WORK/app.key"
refused "refused: --file may be read or written by others than its owner" portalgun key add "$KEY_NAME" --file "$WORK/app.key"
chmod 0600 "$WORK/app.key"
ln -s "$WORK/app.key" "$WORK/app.link"
refused "refused: --file is a symbolic link" portalgun key add "$KEY_NAME" --file "$WORK/app.link"
refused "refused: this key is listed already, as key $added_id of $KEY_NAME" portalgun key add "$KEY_NAME" --file "$WORK/app.key"
printf 'short\n' >"$WORK/short.in"
refused "refused: a key is 32 to 512 bytes, each from 0x21 to 0x7E" portalgun key add "$KEY_NAME" <"$WORK/short.in"
printf '%s\n%s\n' "$APP_KEY2" "$APP_KEY2" >"$WORK/two.in"
refused "refused: the input holds more than the key's one line" portalgun key add "$KEY_NAME" <"$WORK/two.in"
for gone in "key new $KEY_NAME" "link new $KEY_NAME" "key generate $KEY_NAME --payload p"; do
	rc=0
	# shellcheck disable=SC2086
	portalgun $gone >/dev/null 2>&1 || rc=$?
	[ "$rc" -eq 2 ]
done
rc=0
portalgun open private "$SERVICE_PORT" --public --name gone >/dev/null 2>&1 || rc=$?
[ "$rc" -eq 2 ]
[ "$(portalgun key list "$KEY_NAME" | wc -l)" -eq 3 ]
for k in "$key" "$APP_KEY" "$APP_KEY2"; do
	if grep -rqF "$k" "$WORK/admin" "$WORK"/*.err; then false; fi
done
ok "key add refuses a file others can read, a symbolic link, a key listed already, a short key and two lines; key new, link new, --payload and --public are unknown; no key is in the admin directory or any output"

step "set"
rc=0
portalgun set "$KEY_NAME" >/dev/null 2>"$WORK/set.err" || rc=$?
[ "$rc" -eq 2 ] && grep -qxF "portalgun: set needs --to, --route, --no-route or --max-body" "$WORK/set.err"
out=$(portalgun set "$KEY_NAME" --max-body 2048)
printf '%s\n' "$out" | grep -qxF "portal $KEY_NAME changed"
printf '%s\n' "$out" | grep -qxF "$KEY_NAME private port:$SERVICE_PORT restricted GET:/$KNOWN 2048 active - keys 3 links 0"
printf '%s\n' "$out" | grep -q accepted
portalgun list | grep -q "^$KEY_NAME private port:$SERVICE_PORT restricted GET:/$KNOWN 2048 active - keys 3 links 0\$"
[ "$(portalgun set "$SERVICE_PORT" --to "$SERVICE_PORT" --route "GET:/$KNOWN" --max-body 2048 2>/dev/null)" = "portal $KEY_NAME unchanged" ]
# The keys are kept: the added key still reaches the service once the
# machine has the new grant.
setserved=no
for _ in $(seq 1 60); do
	if [ "$(keyfetch "$APP_KEY" 2>/dev/null)" = "smoke service content" ]; then
		setserved=yes
		break
	fi
	sleep 1
done
[ "$setserved" = yes ]
ok "set needs a change, changes the route's largest body in place keeping the keys, and a change to nothing says unchanged"

step "key revoke"
out=$(portalgun key revoke "$KEY_NAME" "$key_id")
printf '%s\n' "$out" | grep -qxF "key $key_id of $KEY_NAME ends when the machine receives the grant"
if portalgun key list "$KEY_NAME" | grep -qF "$key_id"; then false; fi
# The revoked key no longer reaches the service once the machine has the
# grant: a key still valid is served until the grant arrives, so the service's
# count is taken after the refusal.
revoked=no
for _ in $(seq 1 60); do
	keyfetch "$key" >/dev/null 2>&1 || true
	if grep -q '^HTTP/[0-9.]* 401' "$WORK/keyfetch.head"; then
		revoked=yes
		break
	fi
	sleep 1
done
[ "$revoked" = yes ]
heard=$(wc -l <"$WORK/service.heard")
keyfetch "$key" >/dev/null
grep -q '^HTTP/[0-9.]* 401' "$WORK/keyfetch.head"
[ "$(wc -l <"$WORK/service.heard")" -eq "$heard" ]
[ "$(keyfetch "$APP_KEY")" = "smoke service content" ]
portalgun key revoke "$KEY_NAME" --all >/dev/null
[ -z "$(portalgun key list "$KEY_NAME")" ]
portalgun close "$KEY_NAME" >/dev/null
ok "key revoke ends one key, then --all every key"

step "push"
out=$(portalgun push)
printf '%s\n' "$out" | grep -q accepted
ok "portalgun push exits 0 and says accepted"

step "a machine that takes sockets only"
JAIL_PAIR=$("$BIN/portal-blue" setup "$INVITE" --agree-tos --state "$WORK/jail-state" \
	--authority "$AUTHORITY" --authority-roots "$AUTHORITY_ROOTS")
printf '%s\n' "$JAIL_PAIR" | portalgun machine add jail --gateway red1 >/dev/null
out=$(portalgun machine list)
printf '%s\n' "$out" | grep -q "^private	.*	ports\$" || { printf '%s\n' "$out" >&2; false; }
printf '%s\n' "$out" | grep -q "^jail	.*	sockets-only\$" || { printf '%s\n' "$out" >&2; false; }
rc=0
out=$(portalgun open jail 8080 --open --name jailed 2>&1) || rc=$?
[ "$rc" -eq 1 ]
[ "$out" = "portalgun: refused: this machine takes sockets only; it was set up without --allow-ports" ]
ok "machine list shows ports and sockets-only; open to a port on a machine that takes sockets only is refused"

step "a machine on a host that does not confine the network"
# jail was set up without --allow-unconfined: its start-up self-test finds
# the network not confined, and run refuses, having started nothing.
rc=0
PORTALGUN_TEST_PROBE=unconfined "$TBIN/portal-blue" run --state "$WORK/jail-state" --dial "$RED_LISTEN" \
	>"$WORK/unconfined.out" 2>&1 || rc=$?
[ "$rc" -eq 1 ]
grep -qxF "portal-blue: the unit does not confine the network; nothing was started; only a machine set up with --allow-unconfined runs on such a host" "$WORK/unconfined.out"
# Nothing listens or connects: the refusal comes before the tunnel is dialled.
# loose is set up with --allow-unconfined: it runs there, and says so.
LOOSE_PAIR=$("$BIN/portal-blue" setup "$INVITE" --agree-tos --allow-unconfined --state "$WORK/loose-state" \
	--authority "$AUTHORITY" --authority-roots "$AUTHORITY_ROOTS")
printf '%s\n' "$LOOSE_PAIR" | portalgun machine add loose --gateway red1 >/dev/null
portalgun machine list | grep -q "^loose	.*	sockets-only	unconfined\$"
background loose.log env PORTALGUN_TEST_PROBE=unconfined "$TBIN/portal-blue" run --state "$WORK/loose-state" --dial "$RED_LISTEN"
shown=no
for _ in $(seq 1 60); do
	if portalgun status | grep -qxF "machine loose: its report says its unit does not confine the network"; then
		shown=yes
		break
	fi
	sleep 1
done
[ "$shown" = yes ] || { portalgun status >&2; false; }
ok "on an unconfined host run refuses with its sentence unless set up with --allow-unconfined; then it runs and status says so"

step "a wildcard portal"
out=$(portalgun open private "$SITES_PORT" --open --wildcard sites)
caa=$(printf '%s\n' "$out" | sed -n "s/^$WILD_BASE\\. CAA 0 issue \"\\(.*\\)\"\$/\\1/p" | head -n 1)
[ -n "$caa" ]
printf '%s\n' "$out" | grep -qxF "_acme-challenge.$WILD_BASE. NS tunnel.$ZONE."
printf '%s\n' "$out" | grep -qxF "Next: portalgun verify '*.$WILD_BASE'"
printf '%s %s\n' "$WILD_BASE" "$caa" >>"$RECORDS"
portalgun verify "*.$WILD_BASE" >/dev/null
portalgun list | grep -q "^\\*\\.$WILD_BASE private port:$SITES_PORT open - - active - keys 0 links 0\$"
sitefetch() { # NAME: the body
	curl --silent --fail --max-time 5 --cacert "$AUTHORITY_ISSUER_ROOT" \
		--connect-to "$1:443:127.0.0.1:$TLS_PORT" "https://$1/"
}
wildserved=no
for _ in $(seq 1 90); do
	if [ "$(sitefetch "alpha.$WILD_BASE" 2>/dev/null)" = "site alpha.$WILD_BASE" ]; then
		wildserved=yes
		break
	fi
	sleep 1
done
[ "$wildserved" = yes ]
# Any name one label under it, one nobody registered too, reaches the one
# service with its own Host; the label itself and deeper names do not.
for site in "beta.$WILD_BASE" "made-up-$RANDOM.$WILD_BASE"; do
	[ "$(sitefetch "$site")" = "site $site" ]
done
if sitefetch "$WILD_BASE" >/dev/null 2>&1 || sitefetch "a.b.$WILD_BASE" >/dev/null 2>&1; then
	echo "smoke: the label itself or a deeper name was served" >&2
	false
fi
shown=no
for _ in $(seq 1 60); do
	if portalgun status | grep -qF "serves *.$WILD_BASE: open, port $SITES_PORT"; then
		shown=yes
		break
	fi
	sleep 1
done
[ "$shown" = yes ] || { portalgun status >&2; false; }
portalgun close "*.$WILD_BASE" >/dev/null
gone=no
for _ in $(seq 1 20); do
	if ! sitefetch "alpha.$WILD_BASE" >/dev/null 2>&1; then
		gone=yes
		break
	fi
	sleep 1
done
[ "$gone" = yes ]
ok "open --wildcard sites: verified, every name one label under it reaches the service with its Host, status and list show it, close ends it"

step "a socket of portal-blue's own account"
# One account runs everything here, so a socket made here is portal-blue's
# own, which portal-blue refuses (a socket that serves is proved on real
# machines only).
mkdir -m 0750 "$WORK/svc"
SOCK_PATH=$WORK/svc/s.sock
python3 -I -c 'import socket, sys; socket.socket(socket.AF_UNIX).bind(sys.argv[1])' "$SOCK_PATH"
SOCK_NAME=sock.$ZONE
out=$(portalgun open private "$SOCK_PATH" --open --name sock)
caa=$(printf '%s\n' "$out" | sed -n "s/^$SOCK_NAME\\. CAA 0 issue \"\\(.*\\)\"\$/\\1/p" | head -n 1)
[ -n "$caa" ]
printf '%s %s\n' "$SOCK_NAME" "$caa" >>"$RECORDS"
portalgun verify "$SOCK_NAME" >/dev/null
refused=no
for _ in $(seq 1 60); do
	if portalgun status | grep -qF "serves $SOCK_NAME: open, socket $SOCK_PATH, path owned by portal-blue"; then
		refused=yes
		break
	fi
	sleep 1
done
[ "$refused" = yes ] || { portalgun status >&2; false; }
ok "portalgun status says the socket is owned by portal-blue"

PASSED=yes
echo "smoke: passed"
