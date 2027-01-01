#!/bin/bash
# sep-session.sh -- one-shot client-side bring-up for a networked SEPolicy LSP editing session.
#
# Run from anywhere inside a ROM work tree. The sequence:
#   1. Locate the super-root (super/lp_images) by the same upward walk SEPcheck uses.
#   2. Start the daemon on the VM in fetch mode over ssh (serve-lan.sh with POLICY_FETCH_BASE pointed back at
#      this client), which also brings up the websocat bridge Kate connects to.
#   3. Start sep-serve locally, scoped to the super-root, so the daemon can pull the four core CILs.
#   4. Launch a blocking editor (Kate by default).
#   5. When the editor exits, stop sep-serve, then stop the VM-side daemon and bridge.
#
# Authentication for the remote launch relies on ssh key auth (no interactive credential prompt). Transport is
# plain HTTP by default for LAN/VPN; TLS is selected with --scheme https plus the client certificate options.
#
# Usage:
#   sep-session.sh --vm user@vmhost [options]
#
# Options (env var in parentheses):
#   --vm USER@HOST        ssh target running the daemon                     (SEP_VM)         [required]
#   --remote-dir PATH     directory holding serve-lan.sh on the VM          (SEP_REMOTE_DIR) [required]
#   --port N              sep-serve port on this client                     (SEP_PORT)       [default 8003]
#   --ws-port N           websocat bridge port on the VM (Kate connects)    (SEP_WS_PORT)    [default 8082]
#   --tcp-port N          daemon loopback port on the VM                    (SEP_TCP_PORT)   [default 2087]
#   --client-ip IP        address the VM reaches this client on            (SEP_CLIENT_IP)  [default: auto]
#   --root DIR            override the located super-root
#   --open PATH           file to open (absolute, or relative to the super-root)   [default: plat_sepolicy.cil]
#   --editor CMD          blocking editor command                          (SEP_EDITOR)     [default 'kate --block']
#   --scheme http|https   fetch transport                                                   [default http]
#   --cert/--key/--ca F   server cert/key and client-signing CA for --scheme https (on this client's sep-serve)
#   --remote              ssh-launch serve-lan.sh on the VM for this session (the old per-session model). OFF by
#                         default, because the VM normally runs a persistent daemon (e.g. the OpenRC service); a
#                         second launch collides with it on the daemon/bridge ports.
#   --no-remote           no-op matching the default (no ssh-launch); kept so existing invocations keep working.
#                         Either way only sep-serve + the editor start here, and the VM daemon is left running.
#   --dry-run             print the plan and exit without launching anything
#   -h|--help             this text
#
# Config is layered (global ~/.config/sep-edit/env, then a per-project sep-edit.env beside super/), each file
# optional and loaded before the defaults so it overrides them; command-line options override both. SEP_ENV
# overrides the global path. See sep-session.env.example.

# Resolve the script's real location through any symlink (it is invoked as ~/.local/bin/SEPedit), so a
# repo-relative path still resolves if ever needed. readlink -f follows the symlink chain.
self="$(readlink -f "$0" 2>/dev/null || printf '%s' "$0")"
here="$(CDPATH= cd "$(dirname "$self")" && pwd)"

# Locate the project directory (the one holding super/) by an upward walk from the current directory. This
# runs before config is loaded because it also fixes where the per-project config lives. It is kept distinct
# from the super-root (ROM_ROOT, below): a failed walk skips only the project overlay while the global config
# still loads, and only ROM_ROOT then requires --root.
find_project_dir() {
	[ -d super ] && { pwd; return 0; }
	local dir; dir="$(pwd)"
	while [ "$dir" != "/" ]; do
		dir="$(dirname "$dir")"
		[ -d "$dir/super" ] && { printf '%s' "$dir"; return 0; }
	done
	return 1
}
PROJECT_DIR="$(find_project_dir || true)"

# Layered config: global first, per-project overlay second, command-line options over both. A directory
# (~/.config/sep-edit/) rather than a bare file so mTLS certs can sit beside env later. set -a exports each
# assignment so child processes (ssh, sep-serve) inherit it. Sourced files are trusted config, not arbitrary
# input. No strict mode here: this launcher is run and tweaked interactively.
GLOBAL_ENV="${SEP_ENV:-$HOME/.config/sep-edit/env}"
PROJECT_ENV="${PROJECT_DIR:+$PROJECT_DIR/sep-edit.env}"
set -a
[ -f "$GLOBAL_ENV" ] && . "$GLOBAL_ENV"
[ -n "$PROJECT_ENV" ] && [ -f "$PROJECT_ENV" ] && . "$PROJECT_ENV"
set +a

VM="${SEP_VM:-}"
REMOTE_DIR="${SEP_REMOTE_DIR:-}"
PORT="${SEP_PORT:-8003}"
WS_PORT="${SEP_WS_PORT:-8082}"
TCP_PORT="${SEP_TCP_PORT:-2087}"
CLIENT_IP="${SEP_CLIENT_IP:-}"
ROOT_OVERRIDE=""
OPEN_TARGET=""
EDITOR_CMD="${SEP_EDITOR:-kate --block}"
SCHEME="http"
CERT="" KEY="" CA=""
DRY_RUN=0
NO_REMOTE=1                 # default: no ssh-launch -- the VM runs a persistent daemon (OpenRC). --remote opts in.

die() { printf 'sep-session: %s\n' "$*" >&2; exit 1; }

while [ $# -gt 0 ]; do
	case "$1" in
		--vm) VM="$2"; shift 2 ;;
		--remote-dir) REMOTE_DIR="$2"; shift 2 ;;
		--port) PORT="$2"; shift 2 ;;
		--ws-port) WS_PORT="$2"; shift 2 ;;
		--tcp-port) TCP_PORT="$2"; shift 2 ;;
		--client-ip) CLIENT_IP="$2"; shift 2 ;;
		--root) ROOT_OVERRIDE="$2"; shift 2 ;;
		--open) OPEN_TARGET="$2"; shift 2 ;;
		--editor) EDITOR_CMD="$2"; shift 2 ;;
		--scheme) SCHEME="$2"; shift 2 ;;
		--cert) CERT="$2"; shift 2 ;;
		--key) KEY="$2"; shift 2 ;;
		--ca) CA="$2"; shift 2 ;;
		--remote) NO_REMOTE=0; shift ;;
		--no-remote) NO_REMOTE=1; shift ;;
		--dry-run) DRY_RUN=1; shift ;;
		-h|--help) sed -n '2,/^set -euo/p' "$0" | sed 's/^# \{0,1\}//; /^set -euo/d'; exit 0 ;;
		*) die "unknown option: $1" ;;
	esac
done

[ -n "$VM" ] || die "--vm USER@HOST is required (or set SEP_VM)"
[ -n "$REMOTE_DIR" ] || die "--remote-dir PATH is required (or set SEP_REMOTE_DIR)"

# --- 1. Resolve the super-root from the project directory located above --------------------------------------
# PROJECT_DIR is the tree holding super/ (found during config loading); the super-root sep-serve is scoped to
# is super/lp_images beneath it. --root overrides. Discovery already ran, so only the override and the
# existence check remain.
if [ -n "$ROOT_OVERRIDE" ]; then
	ROM_ROOT="$ROOT_OVERRIDE"
elif [ -n "$PROJECT_DIR" ]; then
	ROM_ROOT="$PROJECT_DIR/super/lp_images"
else
	die "no super/ directory found from $(pwd) upward; run inside a ROM work tree or pass --root"
fi
[ -d "$ROM_ROOT" ] || die "super-root does not exist: $ROM_ROOT"

# Open the policy file itself, never the super-root. super/lp_images holds the entire extracted ROM (all of
# system/vendor/system_ext), and pointing Kate at it triggers a full-tree project scan that locks up the
# client and raises "can't use folders without git projects". Default to plat_sepolicy.cil (the common edit
# target); --open overrides (absolute, or relative to the super-root). If nothing resolves, open no file.
if [ -n "$OPEN_TARGET" ]; then
	case "$OPEN_TARGET" in /*) : ;; *) OPEN_TARGET="$ROM_ROOT/$OPEN_TARGET" ;; esac
	[ -e "$OPEN_TARGET" ] || die "open target does not exist: $OPEN_TARGET"
else
	for rel in system/fs_tree/system/etc/selinux/plat_sepolicy.cil system/etc/selinux/plat_sepolicy.cil; do
		[ -f "$ROM_ROOT/$rel" ] && { OPEN_TARGET="$ROM_ROOT/$rel"; break; }
	done
fi

# --- 2. Determine the address the VM reaches this client on ---------------------------------------------------
if [ -z "$CLIENT_IP" ]; then
	vm_host="${VM#*@}"                                   # strip user@
	vm_ip="$(getent ahostsv4 "$vm_host" 2>/dev/null | awk 'NR==1{print $1}')"
	[ -n "$vm_ip" ] || vm_ip="$vm_host"                 # already an IP, or let ip route try
	CLIENT_IP="$(ip -4 route get "$vm_ip" 2>/dev/null | sed -n 's/.*src \([0-9.]*\).*/\1/p' | head -n1)"
	[ -n "$CLIENT_IP" ] || CLIENT_IP="$(hostname -I 2>/dev/null | awk '{print $1}')"
	[ -n "$CLIENT_IP" ] || die "could not determine this client's IP; pass --client-ip"
fi

FETCH_BASE="$SCHEME://$CLIENT_IP:$PORT"

# serve-lan.sh records the daemon, bridge, and its own PIDs in a per-ws-port file; teardown kills exactly those,
# by number. The former substring pkill fallback ('sepolicy_lsp.py --tcp <port>' and 'tcp:127.0.0.1:<port>') was
# removed: those patterns also match a persistent OpenRC sep-daemon/sep-bridge on the same ports, so a session
# that had ssh-launched a daemon would tear down the services it never started on exit -- the "one --remote run
# kills the persistent stack forever" failure. With only the pidfile kill, remote_kill touches nothing but what
# this session launched; a missing pidfile (serve-lan already self-tore-down on client EOF) makes it a no-op.
remote_kill() {
	ssh "$VM" "
	f=/tmp/sep-serve-lan.$WS_PORT.pids
	[ -f \"\$f\" ] && { kill \$(cat \"\$f\") 2>/dev/null; rm -f \"\$f\"; }
	" 2>/dev/null || true
}

cat >&2 <<EOF
sep-session plan:
  super-root : $ROM_ROOT
  vm         : $VM   (remote dir $REMOTE_DIR)
  fetch base : $FETCH_BASE   (VM dials back to this client)
  kate ws    : ws://${VM#*@}:$WS_PORT/   (daemon loopback tcp $TCP_PORT)
  editor     : $EDITOR_CMD   (opening ${OPEN_TARGET:-<no file>})
EOF

if [ "$DRY_RUN" -eq 1 ]; then
	printf 'sep-session: dry run, nothing launched\n' >&2
	exit 0
fi

# --- 3. Start the VM-side daemon + bridge in fetch mode -------------------------------------------------------
remote_env="POLICY_FETCH_BASE='$FETCH_BASE' TCP_PORT='$TCP_PORT' WS_PORT='$WS_PORT'"
[ "$SCHEME" = https ] && remote_env="$remote_env POLICY_FETCH_CERT='$CERT' POLICY_FETCH_KEY='$KEY' POLICY_FETCH_CA='$CA'"
if [ "$NO_REMOTE" -eq 0 ]; then
	# setsid + </dev/null fully detaches the remote process into its own session, so ssh closing this channel
	# delivers no HUP/TERM to serve-lan during its pre-bridge window. Without this, the session teardown can
	# interrupt serve-lan before the websocat handoff.
	ssh "$VM" "cd '$REMOTE_DIR' && $remote_env setsid sh -c './serve-lan.sh' </dev/null >/tmp/sep-serve-lan.$WS_PORT.log 2>&1 &" \
		|| die "remote launch failed (ssh $VM)"
else
	printf 'sep-session: --no-remote; assuming the daemon+bridge are already up (e.g. the OpenRC service)\n' >&2
fi

cleanup() {
	trap - EXIT INT TERM
	[ -n "${sepserve_pid:-}" ] && kill "$sepserve_pid" 2>/dev/null || true
	if [ "$NO_REMOTE" -eq 0 ]; then
		remote_kill
		printf 'sep-session: stopped sep-serve and the VM daemon\n' >&2
	else
		printf 'sep-session: stopped sep-serve (VM daemon left running)\n' >&2
	fi
}
trap cleanup EXIT INT TERM

# wait for the VM ws bridge to accept connections (bridge comes up ~1s after the daemon)
for _ in $(seq 1 20); do
	(exec 3<>"/dev/tcp/${VM#*@}/$WS_PORT") 2>/dev/null && { exec 3>&- 3<&-; break; }
	sleep 0.5
done

# --- 4. Start sep-serve locally, scoped to the super-root ----------------------------------------------------
serve_args=(--host 0.0.0.0 --port "$PORT" --root "$ROM_ROOT")
[ "$SCHEME" = https ] && serve_args+=(--cert "$CERT" --key "$KEY" --ca "$CA")
python3 "$here/sep-serve.py" "${serve_args[@]}" &
sepserve_pid=$!
sleep 0.5
kill -0 "$sepserve_pid" 2>/dev/null || die "sep-serve failed to start (see its output above)"

# --- 5. Blocking editor; teardown runs from the EXIT trap ----------------------------------------------------
printf 'sep-session: ready -- launching editor (close it to end the session)\n' >&2
# Open the resolved policy file, never the super-root tree. shellcheck disable=SC2086 for word-split EDITOR_CMD.
# shellcheck disable=SC2086
if [ -n "$OPEN_TARGET" ]; then
	$EDITOR_CMD "$OPEN_TARGET" || true
else
	$EDITOR_CMD || true
fi
