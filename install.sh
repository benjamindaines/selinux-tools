#!/bin/bash
# Turnkey installer for the SEPolicy LSP (local-stdio mode). Run once from the repo root:
#     bash install.sh [ROM_ROOT]
# Creates the venv, installs deps, makes the launcher executable, installs the Kate syntax
# definitions, writes ~/.config/sep-edit/local.env, and generates a ready-to-paste Kate config.
# Every path is derived from this script's location at the repo root; ROM_ROOT (the extracted ROM
# tree, outside the checkout) is the one value that cannot be inferred -- pass it as the first
# argument or fill it into local.env afterward. Re-running is safe.

here="$(cd "$(dirname "$(readlink -f "$0" 2>/dev/null || echo "$0")")" && pwd)"   # repo root
server_dir="$here/lsp"
launcher="$here/lsp/sep-local.sh"
rom_root="${1:-}"

: "${SEP_VENV:=$HOME/.venvs/sepolicy-lsp}"

say() { printf '>> %s\n' "$*"; }
die() { printf '!! %s\n' "$*" >&2; exit 1; }

[ -f "$server_dir/sepolicy_lsp.py" ] || die "sepolicy_lsp.py not found under $server_dir; run from the repo root"

say "repo     : $here"
say "lsp      : $server_dir"
say "launcher : $launcher"
say "venv     : $SEP_VENV"

command -v python3 >/dev/null 2>&1 || die "python3 is not on PATH"
python3 -m venv "$SEP_VENV" || die "python3 -m venv failed (is the venv module installed?)"
"$SEP_VENV/bin/pip" install --quiet --upgrade pip || die "pip self-upgrade failed (network?)"
"$SEP_VENV/bin/pip" install --quiet -r "$server_dir/requirements.txt" || die "dependency install failed (see pip output above)"
"$SEP_VENV/bin/python" -c "import pygls" 2>/dev/null || die "pygls not importable after install; the venv is incomplete"
say "venv ready and pygls importable"

chmod +x "$launcher" 2>/dev/null
say "launcher marked executable"

synth="$HOME/.local/share/org.kde.syntax-highlighting/syntax"
mkdir -p "$synth"
if cp -f "$here/editor/syntax/secil.xml" "$here/editor/syntax/te.xml" "$synth/" 2>/dev/null; then
    say "Kate syntax definitions installed -> $synth"
else
    say "Kate syntax definitions not found under $here/editor/syntax (skipped)"
fi

mkdir -p "$HOME/.config/sep-edit"
env_file="$HOME/.config/sep-edit/local.env"
{
    echo "# Written by install.sh -- paths pinned to this checkout. ROM_ROOT is external to the checkout."
    echo "SEP_SERVER=$server_dir"
    echo "SEP_VENV=$SEP_VENV"
    if [ -n "$rom_root" ]; then
        echo "SEP_ROM_ROOT=$rom_root"
    else
        echo "SEP_ROM_ROOT=   # <-- REQUIRED: extracted ROM root (the ancestor of etc/selinux)"
    fi
} > "$env_file" || die "could not write $env_file"
say "wrote $env_file"

kate_json="$HOME/.config/sep-edit/kate-lspclient.json"
cat > "$kate_json" <<JSON
{
    "servers": {
        "cil": {
            "servers": {
                "sepolicy": {
                    "command": ["bash", "$launcher"],
                    "root": ""
                }
            }
        }
    }
}
JSON
say "generated Kate config -> $kate_json"

echo
say "DONE."
[ -z "$rom_root" ] && say "ACTION: SEP_ROM_ROOT is empty in $env_file -- set it before editing."
say "neovim : add to init.lua ->  dofile('$here/editor/nvim/sepolicy.lua')"
say "kate   : paste the contents of $kate_json into Settings -> LSP Client -> User Server Settings"
