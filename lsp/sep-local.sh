#!/bin/bash
# Local-stdio launcher for the SEPolicy LSP. The editor spawns this script; it execs the daemon
# on stdin/stdout against a locally extracted ROM tree. No websocat, bridge, VM, or network is
# involved. exec replaces this process with the interpreter, so no wrapper process persists
# alongside the daemon (the transport stays single-layer).
#
# Levers, overridable in the environment or in ~/.config/sep-edit/local.env:
#   SEP_ROM_ROOT  extracted ROM root: the ancestor of etc/selinux that holds the base CILs
#                 (the tree sep-serve --root pointed at). Required; there is no network fallback.
#   SEP_VENV      virtualenv holding pygls and the server deps (see sep-local-setup.sh).
#                 Default: ~/.venvs/sepolicy-lsp
#   SEP_SERVER    the lsp directory. Derived from this script's own location in the checkout
#                 by default; set only to override a nonstandard layout.

# The launcher ships at lsp/client/ inside a checkout, so the server directory is derivable from its
# own path; readlink -f resolves a symlinked launcher back into the checkout.
here="$(cd "$(dirname "$(readlink -f "$0" 2>/dev/null || echo "$0")")" && pwd)"

repo_root="$(cd "$here/.." 2>/dev/null && pwd)"
env_file="${SEP_EDIT_ENV:-$repo_root/.sep-edit/local.env}"
[ -r "$env_file" ] && . "$env_file"

: "${SEP_VENV:=$repo_root/.venv}"
: "${SEP_SERVER:=$here}"
: "${SEP_ROM_ROOT:=}"

py="$SEP_VENV/bin/python"
server="$SEP_SERVER/sepolicy_lsp.py"

# Diagnostics go to stderr, which the editor surfaces in its LSP log; stdout carries only the
# JSON-RPC stream and is never written to here.
if [ ! -x "$py" ]; then
    echo "sep-local: interpreter not found at $py (run sep-local-setup.sh)" >&2
    exit 127
fi
if [ ! -f "$server" ]; then
    echo "sep-local: sepolicy_lsp.py not found at $server (set SEP_SERVER)" >&2
    exit 127
fi
if [ -z "$SEP_ROM_ROOT" ]; then
    echo "sep-local: SEP_ROM_ROOT is unset; point it at the extracted ROM root" >&2
    exit 78
fi

exec "$py" "$server" --rom-root "$SEP_ROM_ROOT" --no-git-session "$@"
