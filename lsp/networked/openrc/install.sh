#!/bin/sh
# install.sh -- deploy the sep-daemon + sep-bridge OpenRC services on the VM.
#
# Idempotent and re-runnable. It:
#   - symlinks both init scripts into /etc/init.d (a symlink tracks the repo, so a git pull updates them and the
#     shebang can never drift from a hand-edited copy -- the failure this installer exists to prevent),
#   - writes /etc/conf.d/sep-lan from the template ONLY when it is absent (an existing, edited conf is never
#     clobbered; it is only warned about if it still holds the CHANGE-ME placeholder),
#   - enables both services at the default runlevel, (re)starts them (daemon first; the bridge needs it),
#   - verifies the daemon and bridge ports are actually listening.
#
# Usage:
#   sudo ./install.sh [CLIENT_IP]
# CLIENT_IP is also read from $SEP_CLIENT_IP. It is required only when /etc/conf.d/sep-lan does not yet exist,
# to fill POLICY_FETCH_BASE (the client's sep-serve address). Run from the repo's lsp/server/openrc directory.

here="$(cd "$(dirname "$0")" && pwd)"            # .../lsp/server/openrc -- the init scripts and template live here

die()  { printf 'install: %s\n' "$*" >&2; exit 1; }
note() { printf 'install: %s\n' "$*" >&2; }

[ "$(id -u)" = 0 ] || die "run as root (writes /etc/init.d and /etc/conf.d, calls rc-update/rc-service)"

for f in sep-daemon sep-bridge sep-lan.conf; do
	[ -f "$here/$f" ] || die "missing $here/$f -- run this from the repo's lsp/server/openrc directory"
done

# --- init scripts: symlink, so they track the repo and cannot drift ------------------------------------------
for svc in sep-daemon sep-bridge; do
	ln -sf "$here/$svc" "/etc/init.d/$svc" || die "could not link /etc/init.d/$svc"
	note "linked /etc/init.d/$svc -> $here/$svc"
done

# --- shared conf: create from the template only when absent; never overwrite an edited one -------------------
conf=/etc/conf.d/sep-lan
if [ -f "$conf" ]; then
	note "$conf exists -- left unchanged"
	grep -q 'CHANGE-ME-CLIENT-IP' "$conf" && note "WARNING: $conf still has CHANGE-ME-CLIENT-IP; edit POLICY_FETCH_BASE"
else
	client_ip="${1:-${SEP_CLIENT_IP:-}}"
	[ -n "$client_ip" ] || die "no $conf and no client IP -- pass it as arg 1 or set SEP_CLIENT_IP"
	sed "s|CHANGE-ME-CLIENT-IP|${client_ip}|" "$here/sep-lan.conf" > "$conf" || die "could not write $conf"
	note "wrote $conf (POLICY_FETCH_BASE host -> ${client_ip})"
fi

# --- service user sanity: the conf sets SEP_USER; the account must exist for command_user to drop to it -------
sep_user="$(. "$conf"; printf '%s' "${SEP_USER%%:*}")"
[ -n "$sep_user" ] && ! id "$sep_user" >/dev/null 2>&1 && note "WARNING: service user '$sep_user' does not exist"

# --- enable at boot + (re)start ------------------------------------------------------------------------------
for svc in sep-daemon sep-bridge; do
	rc-update add "$svc" default >/dev/null 2>&1    # idempotent: a second add is a no-op
done
rc-service sep-daemon restart || die "sep-daemon did not start -- check 'rc-service sep-daemon status' and its log"
rc-service sep-bridge restart || die "sep-bridge did not start -- check 'rc-service sep-bridge status' and its log"

# --- verify the ports are actually held ----------------------------------------------------------------------
tcp_port="$(. "$conf"; printf '%s' "${TCP_PORT:-2087}")"
ws_port="$(.  "$conf"; printf '%s' "${WS_PORT:-8082}")"
listening() { { ss -ltn 2>/dev/null || netstat -ltn 2>/dev/null; } | grep -q ":$1 "; }

ok=1
if listening "$tcp_port"; then note "daemon listening on :$tcp_port"; else note "FAIL: nothing on :$tcp_port"; ok=0; fi
if listening "$ws_port";  then note "bridge listening on :$ws_port";  else note "FAIL: nothing on :$ws_port";  ok=0; fi

[ "$ok" = 1 ] || die "services started but a port is not listening -- check the service logs under ~${sep_user}/log"
note "done -- sep-daemon + sep-bridge are up and enabled at boot"
