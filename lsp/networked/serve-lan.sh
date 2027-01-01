#!/bin/sh
# serve-lan.sh -- plain-ws LAN bring-up for the sepolicy LSP daemon (no TLS, no auth).
#
# Starts the daemon on loopback TCP, then runs a websocat bridge that exposes it over ws:// to the LAN.
# Intended for testing the server-on-VM / client-in-Kate topology before the mTLS front door is wired in.
# Point Kate at ws://<this-host>:$WS_PORT/ using kate-lspclient.ws.json.
#
# Mode (exactly one):
#   POLICY_FETCH_BASE   fetch mode: base CILs are pulled from the editing client's sep-serve endpoint, so no
#                       ROM_ROOT lives here. POLICY_FETCH_CERT/KEY/CA add mutual TLS to the fetch.
#   ROM_ROOT            local mode: extracted policy tree the daemon loads (a dir containing */etc/selinux).
#
# Environment:
#   PYTHON      python interpreter to run the daemon with. Default: the first of $VENV/bin/python,
#               <script dir>/.venv/bin/python, <script dir>/bin/python that exists. The interpreter must have
#               pygls/lsprotocol installed, so a bare system python3 is not used as a fallback.
#   VENV        venv holding pygls/lsprotocol (its bin/python is tried first when PYTHON is unset)
#   SEPINJECT   path to sepinject.py (default: let the daemon locate it via its own search)
#   TCP_PORT    loopback port for the daemon (default 2087)
#   WS_PORT     ws port exposed to the LAN (default 8082)
#   WS_BIND     interface for the ws listener (default 0.0.0.0)
set -eu

here="$(CDPATH= cd "$(dirname "$0")" && pwd)"
# websocat and the bundled secilc live under the script's own bin/, regardless of the caller's cwd.
PATH="$PATH:$here/bin"
POLICY_FETCH_BASE="${POLICY_FETCH_BASE:-}"
TCP_PORT="${TCP_PORT:-2087}"
WS_PORT="${WS_PORT:-8082}"
WS_BIND="${WS_BIND:-0.0.0.0}"

command -v websocat >/dev/null 2>&1 || { echo "serve-lan: websocat not found on PATH (looked in $here/bin)" >&2; exit 1; }

# Resolve the daemon interpreter explicitly, so a missing venv fails loudly here rather than silently: a
# backgrounded "$VENV/bin/python" that cannot exec still lets & return success, leaving websocat to bridge to a
# dead port. Candidates are tried in order; the first that exists wins.
PYTHON="${PYTHON:-}"
if [ -z "$PYTHON" ]; then
	for cand in "${VENV:+$VENV/bin/python}" "$here/.venv/bin/python" "$here/bin/python"; do
		[ -n "$cand" ] && [ -x "$cand" ] && { PYTHON="$cand"; break; }
	done
fi
[ -n "$PYTHON" ] && [ -x "$PYTHON" ] || {
	echo "serve-lan: no daemon python found (set PYTHON or VENV; tried \$VENV/bin/python, $here/.venv/bin/python, $here/bin/python)" >&2
	exit 1
}

# Build the daemon argument list. Exactly one mode must be selected; --tcp is always present so the daemon
# listens on loopback for the websocat bridge. --sepinject is passed only when SEPINJECT is set, otherwise the
# daemon's own _find_sepinject search applies. Positional params keep spaces in paths intact.
if [ -n "$POLICY_FETCH_BASE" ]; then
	set -- --tcp "$TCP_PORT" --policy-fetch-base "$POLICY_FETCH_BASE"
	[ -n "${POLICY_FETCH_CERT:-}" ] && set -- "$@" \
		--policy-fetch-cert "$POLICY_FETCH_CERT" \
		--policy-fetch-key "$POLICY_FETCH_KEY" \
		--policy-fetch-ca "$POLICY_FETCH_CA"
else
	ROM_ROOT="${ROM_ROOT:?set ROM_ROOT to the extracted policy tree, or POLICY_FETCH_BASE for fetch mode}"
	set -- --tcp "$TCP_PORT" --rom-root "$ROM_ROOT"
fi
[ -n "${SEPINJECT:-}" ] && set -- "$@" --sepinject "$SEPINJECT"

# The daemon writes a self-contained session-finalize script here once its gitomic session is established.
# teardown runs it to seal the session unattended (gitomic finish) before the daemon is killed, so an
# ungraceful client drop still finalizes rather than leaving an open session with unsealed commits. A stale
# script from a prior run is removed first, so teardown never runs one that this run did not (re)write.
finish_script="/tmp/sep-finish.$WS_PORT.sh"
rm -f "$finish_script"
set -- "$@" --finish-script "$finish_script"

# Reap a prior same-port session before binding. A previous run can leave a websocat squatting WS_PORT -- its
# ws-listen socket keeps the port when the client crashes (the listener waits for a reconnect rather than
# exiting on data EOF), which fails this run's bind with EADDRINUSE and presents as "connects once, reboot to
# reconnect". The pidfile records that run's daemon, bridge and shell pids; killing the shell trips its own
# teardown, and the explicit kills cover the rest. The brief sleep lets the listener socket close.
pidfile="/tmp/sep-serve-lan.$WS_PORT.pids"
if [ -f "$pidfile" ]; then
	while read -r stale_pid; do
		[ -n "$stale_pid" ] && kill "$stale_pid" 2>/dev/null || :
	done < "$pidfile"
	rm -f "$pidfile"
	sleep 1
fi

"$PYTHON" "$here/sepolicy_lsp.py" "$@" &
daemon=$!
sleep 1

# --exit-on-eof makes websocat release the ws-listen socket when the client disconnects, instead of leaking it
# across sessions (this websocat version prints a socket-leak warning for exactly that case without the flag).
# --binary keeps the LSP Content-Length byte stream intact. The daemon stays on loopback; websocat is the only
# thing exposed to the LAN.
websocat --exit-on-eof --binary "ws-listen:$WS_BIND:$WS_PORT" "tcp:127.0.0.1:$TCP_PORT" &
bridge=$!

# serve-lan stays as the parent of both processes (no exec), so it reaps them -- no zombie -- and records their
# PIDs plus its own, so sep-session tears the session down by number. busybox pkill -f did not reliably match
# the long command lines, which left stale websocats squatting the ws port and orphaning the daemon as a zombie.
pidfile="/tmp/sep-serve-lan.$WS_PORT.pids"
printf '%s\n%s\n%s\n' "$daemon" "$bridge" "$$" > "$pidfile"
echo "serve-lan: daemon pid $daemon ($PYTHON) on 127.0.0.1:$TCP_PORT; bridge pid $bridge on ws://$WS_BIND:$WS_PORT/" >&2

# Both children fall together: an INT/TERM from remote_kill, or the bridge exiting on client EOF (--exit-on-eof).
teardown() {
	[ -f "$finish_script" ] && sh "$finish_script" >&2 || :   # seal the gitomic session before the daemon dies
	kill "$daemon" "$bridge" 2>/dev/null || :
	rm -f "$pidfile" "$finish_script"
}
trap teardown INT TERM
wait "$bridge" || :
teardown
wait 2>/dev/null || :
