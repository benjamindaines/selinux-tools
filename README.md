# SEPolicy LSP

A language server for Android SELinux policy (`.cil` and `.te`), with a bundled `secilc`, that runs
locally over stdio -- the editor spawns it directly, no network. The `sepinject/` suite (policy
injection, neverallow rewriting, sanitize/audit tooling) ships alongside it.

## Quick start

```
bash install.sh /path/to/extracted/rom      # venv + deps + editor syntax defs + generated configs
```

Then wire your editor:

- **Kate:** paste `~/.config/sep-edit/kate-lspclient.json` into Settings -> LSP Client -> User Server Settings.
- **Neovim:** `dofile('<repo>/editor/nvim/sepolicy.lua')` in your init.lua.

Open a `.cil` and the server attaches.

## Repository layout

- `install.sh` -- turnkey installer (local-stdio).
- `editor/` -- editor config: Kate config, Neovim config, `syntax/` highlight defs.
- `lsp/` -- the language server: daemon, modules, `sep-local.sh` launcher, bundled `bin/secilc`, `tests/`.
  - `lsp/networked/` -- optional networked mode (OpenRC services, websocat bridge, HTTP policy receiver).
- `sepinject/` -- the policy tooling suite and its own installer.

---

# sepolicy-lsp

SEPolicy Language Server providing context-aware editing for Android `.te` and `.cil` policy files.

## Features

- **Context-aware completions**: types, attributes, classes, permissions, macros — filtered by cursor position within access-vector rules, type declarations, typeattribute statements, etc.
- **Semantic diagnostics**: unknown types/attributes, unknown classes, unknown permissions flagged on edit.
- **Compile diagnostics on save**: the buffer is converted to CIL (via `sepinject.rules_to_cil`) and compiled against the loaded base policy with `secilc`; real compiler errors are surfaced. A version-pinned static `secilc` is bundled (`bin/secilc`), so the check does not depend on the system libsepol. A clean compile emits a brief success notification; a `.cil` buffer is compiled directly (no rule transform), so its diagnostics anchor to the buffer's own line numbers.
- **Hover information**: type attributes, attribute members, class permissions, macro expansions.
- **Code actions**: add missing semicolons, declare unknown types, trigger neverallow conflict checks.
- **Neverallow conflict checks**: invoke `sepinject`'s `find_neverallow_conflicts` in-process on the rule under the cursor.
- **Edit history via gitomic**: every edited `.te` file is mirrored into a dedicated history repo the LSP owns, where gitomic records each settled burst as its own commit — a diffable, revertable history that never touches the repositories the files live in (see below).

## Requirements

- Python 3.10+
- `pygls` 2.x and `lsprotocol` — see [Installation](#installation). pygls 2.x specifically: the server
  imports `LanguageServer` from `pygls.lsp.server`, a module absent from pygls 1.x
- One or more CIL files from the target ROM (typically `plat_sepolicy.cil`)
- Optional: `sepinject.py` (repo root) for neverallow conflict resolution and the secilc compile path
- `secilc` for compile diagnostics — a static x86_64 build is bundled at `bin/secilc`; see `bin/README.md` to rebuild natively or for another architecture
- `gitomic` v2.0 or later on `PATH` for edit history. Required, not optional: every commit must pass
  gitomic's write gate, so without it recording is disabled rather than performed through an un-gated path.
  `build-safe`, `init --max-commit-ms` and `init --on-foreign-session` are all relied on, and all are
  present on `gitomic` `main` at v2.0. Capability is detected by use; the version is logged, not enforced.
  Everything other than edit history works without it.

## Installation

A distribution package is visible only to the interpreter version it was built against. Both dependencies
are packaged (Arch: `python-pygls` and `python-lsprotocol`, both in `extra`), and those packages are the
lighter option where the system interpreter matches. A Python upgrade, however, leaves an older package
behind in the previous version's `site-packages` directory, where no current interpreter looks, producing a
`ModuleNotFoundError` for a package that `pacman -Ql` still lists as installed. A virtual environment avoids
the coupling:

```sh
python3 -m venv ~/.venvs/sep-lsp
~/.venvs/sep-lsp/bin/pip install -r requirements.txt
```

Placing the environment outside the working tree keeps it out of the repository. Verify with the import the
server actually performs, rather than a bare `import pygls`:

```sh
~/.venvs/sep-lsp/bin/python -c 'from pygls.lsp.server import LanguageServer; import lsprotocol'
~/.venvs/sep-lsp/bin/python sepolicy_lsp.py --help
```

A virtual environment references its base interpreter, so a major Python upgrade requires
`python3 -m venv --upgrade ~/.venvs/sep-lsp`, or recreating it. To diagnose a server that fails to start,
run it standalone: the import guard reports the interpreter in use alongside the missing module.

## Usage

### Standalone (stdio mode, for editor integration)

```bash
python3 sepolicy_lsp.py --cil /path/to/plat_sepolicy.cil [--sepinject /path/to/sepinject.py] [--rom-root /path/to/rom]
```

### TCP mode (for development/debugging)

```bash
python3 sepolicy_lsp.py --tcp 2087 --cil /path/to/plat_sepolicy.cil
```

### Multiple CIL files

```bash
python3 sepolicy_lsp.py --cil plat_sepolicy.cil plat_sepolicy_30.0.cil vendor_sepolicy.cil
```

Loading via `--rom-root` discovers the standard CIL files automatically and makes them available to the neverallow and secilc features as well.

## Edit history (gitomic)

The server records a history of the `.te` files edited through it **without touching the repositories those
files live in**. It owns a dedicated history repo (default `$XDG_DATA_HOME/sepolicy-lsp/history`) and, on each
open/change/save, mirrors the edited file into it by source path (e.g. `/home/ben/rom/foo.te` is written to
`<history-repo>/home/ben/rom/foo.te`). Only files actually edited are recorded.

A single long-running gitomic session on the history repo commits the changes:

1. On first use the history repo is created (`git init`, with a repo-local identity) if absent, and a gitomic
   session is started on it if one is not already running.
2. `gitomic`'s watcher commits each settled burst as its own commit — a burst closes after roughly
   `--session-debounce-ms` (default 5000 ms) of quiescence, or after `--session-max-commit-ms` (default
   60000 ms) of uninterrupted editing, whichever comes first. Cross-burst coalescing is disabled, so once a
   commit is recorded it is never amended: a later undo of an earlier edit becomes a new commit. The intent is
   preservation — any intermediate policy state may be the one that boots.
3. No commit is ever issued by the server. The mirror write is a file write; gitomic's watcher observes it
   and commits, which is what keeps every commit behind gitomic's write gate. When gitomic cannot take the
   history repo, no mirror is written either -- a file no commit will capture is worse than nothing -- and
   the author is told once that history is off.
4. The session persists across LSP process lifetimes. On exit the watcher is stopped and nothing else is: the
   base marker and every recorded commit survive, and the next run's `init` resumes the same session. The
   watcher is ended rather than left running because the server is the only writer to the history repo —
   there is nothing to capture while it is down, and a watcher outliving every server process would occupy
   `gitomic active` and `gitomic switch` indefinitely. Pass `--keep-session-on-exit` to leave it running.
   The session is never finalized or aborted automatically; finalizing rewrites history and is the author's
   decision, not a side effect of closing an editor.

The server writes **files**; gitomic writes **commits and refs**. The one exception is the creation of the
history repo itself (`git init` plus an initial commit), which brings the repository into existence rather
than mutating tracked state. `git` is otherwise invoked only to read the history back. Every commit and ref move afterwards is performed by gitomic's watcher, and so
passes through gitomic's write gate. The mirror is one-way: the real file is written by the editor on save,
never by the server.

This design deliberately does **not** run gitomic inside the user's working tree. An earlier version cut a
branch and started a watcher in whatever repo an opened `.te` resolved to, which could switch the author off an
active branch and collide with a gitomic session already running there. The dedicated history repo avoids all
of that; your ROM/policy repos and their own gitomic sessions are never disturbed.

gitomic settings are isolated from the global configuration: a private `gitomic.cfg` is written under the
history repo's `.git/sepolicy-lsp/xdg/gitomic/` and gitomic is pointed at it via `XDG_CONFIG_HOME`, so
`~/.config/gitomic/gitomic.cfg` is untouched. If gitomic is not installed, the recorder falls back to a direct
`git commit` per save so history is still kept.

### History flags

- `--no-git-session` — disable edit-history recording entirely.
- `--gitomic <path>` — gitomic binary used on the history repo (default: `gitomic`).
- `--history-repo <path>` — history repo location (default: `$XDG_DATA_HOME/sepolicy-lsp/history`).
- `--session-debounce-ms <ms>` — burst quiescence window (default: 5000).
- `--session-max-commit-ms <ms>` — wall-clock cap per commit, sealing one during sustained typing even with
  no pause (default: 60000; `0` disables the cap). Passed to `gitomic init --max-commit-ms`; it is a
  per-session option, not a gitomic config key, and a `max_commit_ms` line in `gitomic.cfg` is ignored.
- `--keep-session-on-exit` — leave the history repo's watcher running when the server exits.

Session state is read from `gitomic build-safe`'s exit code (`0` no session, `1` session open, `2` gitomic
cannot answer), not from the prose of `gitomic status`, whose wording is not an interface. `init` is invoked
unconditionally because it is idempotent: it starts a session when none is open, resumes one whose watcher is
not live, and reports and exits successfully when a watcher is already running. It is passed
`--on-foreign-session branch`, because a session on a shared filesystem held by another host must never be
resumed from here, and because without the flag `init` prompts — and a prompt with no terminal, which is the
server's situation, is an error that would silently demote recording to the direct-commit path. Child
processes are run with stdin redirected from `/dev/null`: in stdio mode the server's own stdin is the editor's
JSON-RPC stream, and a child reading from it would consume protocol bytes.

## Compile checks (secilc)

On save, the buffer's rules are converted to a CIL fragment and compiled with the other loaded CIL files,
mirroring the project's `sepcheck.sh` Pass 1:

```
secilc -M true -G -N -c <policyvers> <base CILs...> <buffer.cil> -o <tmp> -f /dev/null
```

`-N` disables neverallow checking so intentional carve-outs in the base policy do not abort the syntax and
resolution check (neverallow conflicts are handled by `sepolicy.checkNeverallow`). The policy version defaults
to **33**, matching the device's `/sys/fs/selinux/policyvers`; the value does not change which resolution or
syntax errors are reported, only which policydb-format features secilc accepts (override with
`--secilc-policyvers`). This is distinct from the vendor's platform-sepolicy compatibility version (the `31.0`
mapping), which is a different axis entirely. Resolution needs the full CIL set, so run with `--rom-root`, all
four `--cil` files, or `--policy-fetch-base` — otherwise the check reports resolution noise. secilc is resolved
in the order `--secilc` → `$SEPOLICY_LSP_SECILC` → bundled `bin/secilc` → `PATH`.

### secilc flags

- `--secilc <path>` — override the secilc binary (default: bundled static build, then PATH).
- `--secilc-policyvers <n>` — policy version passed to `secilc -c` (default: 33).

## Policy source modes

The base CIL set the compile check resolves against comes from one of three mutually exclusive modes:

- `--rom-root <dir>` — discover the four core CILs under an extracted super-root (see `CIL_CANDIDATES`).
- `--cil <path>...` — name the CIL files explicitly.
- `--policy-fetch-base <url>` — pull the base from the editing client's own tree (below).

### Fetch mode (`--policy-fetch-base`)

For the networked deployment, the base CILs live on the editing client, not on the daemon's host. The daemon
derives the super-root from the path of the `.cil` buffer being edited (carried in its LSP URI), then pulls the
four core CILs from a small read-only endpoint on the client (`client/sep-serve.py`). The design goal is zero
user setup: there is **no per-repo hook and no per-switch action**. The on-save compile the user already
triggers also refreshes the base, and a branch switch or worktree change is reflected automatically because the
derived paths and their ETags change with the tree. Each file is fetched conditionally (`If-None-Match`), so an
unchanged base costs four `304`s and no transfer; the universe is re-parsed only when a file actually changes.
If the client is unreachable, the daemon falls back to its last cached copy and never blocks a save.

The edited buffer substitutes for its own file in the fetched base (by basename), so editing `plat_sepolicy.cil`
compiles the buffer against the other three, not against a doubled copy of itself.

Transport mirrors the websocket layer: plain HTTP for LAN/VPN, or mutual TLS for the secured path.

```bash
# daemon (on the VM), plain HTTP:
sepolicy_lsp.py --policy-fetch-base http://tardis.lan:8003
# daemon, mutual TLS:
sepolicy_lsp.py --policy-fetch-base https://tardis.lan:8443 \
    --policy-fetch-cert client.pem --policy-fetch-key client.key --policy-fetch-ca server-ca.pem
```

`sep-serve` runs on the client. It answers only for the four core CIL basenames whose resolved path stays under
`--root` (default `$HOME`); everything else is a `404`. It is read-only and holds no state.

```bash
# client (plain HTTP, LAN/VPN):
sep-serve.py --host 0.0.0.0 --port 8003 --root "$HOME"
# client (mutual TLS):
sep-serve.py --host 0.0.0.0 --port 8443 --root "$HOME" \
    --cert server.pem --key server.key --ca client-ca.pem
```

Run it once as a user service so no per-repo or per-switch step is ever needed (`sep-serve.service` is a
template):

```bash
cp client/sep-serve.py  ~/.local/share/sepolicy-lsp/
cp client/sep-serve.service ~/.config/systemd/user/
systemctl --user enable --now sep-serve
```

Fetch mode requires the daemon's host to reach `sep-serve` on the client — fine on a shared LAN or VPN/mesh. For
a client behind NAT with the daemon elsewhere, use push instead: `receiver.py` accepts a pushed policy tar and
atomically swaps it into the daemon's `--rom-root` directory (outbound-only from the client).

### One-shot session (`sep-session.sh`)

`client/sep-session.sh`, run from anywhere inside a ROM work tree, brings up a whole session and tears it down
again. It locates the super-root (`super/lp_images`) by SEPcheck's upward walk, starts the VM daemon in fetch
mode over ssh (`serve-lan.sh` with `POLICY_FETCH_BASE` pointed back at this client, which also raises the
websocat bridge Kate connects to), starts `sep-serve` scoped to that super-root, launches a blocking editor,
and — when the editor exits — stops `sep-serve` and the VM daemon. ssh key auth is assumed (no credential
prompt); `--dry-run` prints the plan without launching anything.

```bash
sep-session.sh --vm ben@vmhost --remote-dir /srv/sep-lsp          # Kate (default)
sep-session.sh --vm ben@vmhost --remote-dir /srv/sep-lsp --editor nvim
```

The VM teardown kills the daemon and bridge by their port-scoped command patterns rather than a tracked PID,
since `serve-lan.sh` execs websocat and its own trap does not survive the exec. Kate must already be configured
(User Server Settings) to connect to `ws://<vmhost>:<ws-port>/`.

### Run the daemon as an OpenRC service

For an always-on single-client deployment, run the daemon and bridge as supervised OpenRC services instead of
launching them per session over ssh. `server/openrc/` holds two init scripts and a config file:

```sh
ln -s <repo>/lsp/server/openrc/sep-daemon /etc/init.d/sep-daemon
ln -s <repo>/lsp/server/openrc/sep-bridge /etc/init.d/sep-bridge
cp    <repo>/lsp/server/openrc/sep-lan.conf /etc/conf.d/sep-lan      # then set POLICY_FETCH_BASE
rc-update add sep-daemon default && rc-update add sep-bridge default
rc-service sep-daemon start && rc-service sep-bridge start
```

The init scripts are proper `openrc-run` scripts (unlike `serve-lan.sh`, whose fork-then-exec shape does not
supervise cleanly), so symlinking them is fine. They use the declarative `command_background="yes"` form: the
daemon runs in the foreground, and OpenRC backgrounds it via `start-stop-daemon` and tracks the pidfile. This
is not supervision — `start-stop-daemon` does not respawn a crashed process; s6 is the documented Alpine
upgrade path if crash-restart becomes a requirement. `sep-bridge` `need`s `sep-daemon` (starts after it, stops
before it). Shared config lives in `/etc/conf.d/sep-lan` (KEY=value), including `POLICY_FETCH_BASE` pointed at
the editing client and optional mutual-TLS cert paths. The service runs the daemon as `command_user`; PATH is
*extended* rather than replaced so gitomic, secilc, and websocat resolve while OpenRC's own helpers stay on
PATH, and logs are written under the service user's home (`SEP_LOG_DIR`, default `~/log`, created in
`start_pre` via `checkpath`) because the dropped-privilege account cannot write `/var/log`.

A static service bakes in one client address and fixed ports (single client); multiple concurrent clients are
the broker's job (future). With the service running, do not also launch the daemon via `sep-session.sh` — the
ports collide; use `sep-session.sh --no-remote` (skips the ssh launch, just runs `sep-serve` + the editor).

## Custom commands

- `sepolicy.checkNeverallow` — check the allow rule on a line against the loaded CIL neverallows.
- `sepolicy.reloadUniverse` — hot-reload the policy universe from CIL files.
- `sepolicy.history.status` — show `gitomic status` (or recent commits) for the history repo.
- `sepolicy.history.diff` — list recent history commits; optional first argument scopes the log to one file URI.
- `sepolicy.history.path` — report the history repo location.

## Kate configuration

For the networked deployment, Kate reaches the daemon over the websocket bridge. Copy `kate-lspclient.ws.json`
into `~/.config/kate/lspclient/` (create the directory if needed) and replace the placeholder host `VM_HOST`
in the `ws://VM_HOST:8082/` URL with the daemon's reachable address:

    "command": ["websocat", "--binary", "--ping-interval", "30", "-", "ws://selsp.dgsd.ph:8082/"]

`command[0]` is a local `websocat`: Kate launches it to bridge its stdio LSP stream to the remote ws endpoint,
so `websocat` must be installed on the client. A host left as the literal `VM_HOST` resolves to nothing, and
Kate then shows the server as launched but never connected. The daemon host runs `sep-bridge`
(`websocat ws-listen:0.0.0.0:8082 tcp:127.0.0.1:2087`), which fronts the loopback daemon.

For a purely local, same-machine setup with no bridge, point `command` at the venv interpreter in stdio mode
instead — e.g. `["<abs>/.venvs/sep-lsp/bin/python", "<abs>/sepolicy_lsp.py", "--rom-root", "<abs>/super/lp_images"]`.
Kate spawns the server with its own environment rather than the shell's, so a bare `python3` can resolve to a
different interpreter than a terminal finds; use the absolute venv path, or the server exits at import time
with its diagnostic going only to Kate's LSP client log.

Kate does not natively recognize `.te` or `.cil` as a filetype. Install the bundled highlighting definitions so a mode is assigned and the server attaches:

```bash
mkdir -p ~/.local/share/org.kde.syntax-highlighting/syntax/
cp te.xml secil.xml ~/.local/share/org.kde.syntax-highlighting/syntax/
```

The `.te` definition is named `SELinux TE`; the `.cil` definition (`secil.xml`, the
upstream CIL syntax shipped with secilc) is named `secil`. Both names are matched by
the `highlightingModeRegex` in `kate-lspclient.ws.json`, so one server serves both
filetypes. `.te` previously required overriding Kate's built-in SELinux mode; no
built-in CIL mode is known, so `.cil` picks up `secil` directly. Should a future Kate
ship one, raise the priority in `secil.xml` to win assignment.

## Architecture

- `policy_universe.py` — Parses CIL files into an in-memory model of all types, attributes, classes, permissions, and neverallow rules.
- `te_parser.py` — Analyzes `.te` file text at a cursor position to determine statement kind and cursor context (source, target, class, permission, etc.).
- `session.py` — Mirrors edited files into the dedicated gitomic-backed history repo.
- `freeze.py` — PyInstaller awareness: bundle-relative resource paths, and restoration of the dynamic loader's search path for child processes. No policy logic; vendored per tool rather than shared, so each frozen binary is self-contained.
- `sepolicy_lsp.py` — The LSP server itself, wiring `pygls` features to the parser, universe, sepinject, secilc, and the session.

## Tests

```bash
python3 -m pytest lsp/tests
```

The neverallow integration test requires `sepinject.py` at the repository root (or `SEPINJECT_PATH`); it skips otherwise.

## Frozen builds

The suite is installed by building with PyInstaller, so two things follow for anything added here.

Bundled data — `bin/secilc`, `te.xml` — is located through `freeze.resource_path`, which resolves inside the
bundle's extraction directory when frozen and beside the source file otherwise. Any such file must also be
declared in the PyInstaller spec; omitted, it is absent from the bundle and the lookup fails at runtime
while continuing to succeed in a source checkout.

External binaries are spawned with `freeze.clean_env`, which restores the dynamic loader's original search
path. A frozen build prepends its own bundle directory, and a child inheriting that can resolve a system
library against the bundle's copies and fail to load. `git`, `gitomic` and `secilc` are all affected.

`lsprotocol` reaches `cattrs` through runtime type introspection, which PyInstaller's static analysis does
not follow, so a build needs `--collect-all lsprotocol --collect-all cattrs --collect-all attrs`. The import
guard reports this case separately from an environment fault, since in a frozen build the dependency can
only be missing from the bundle.

`sepinject.py` is deliberately not bundled: a second copy of the neverallow matcher that could diverge from
the one the injection path uses is worse than none. It is located at runtime instead. This is settled
differently once the suite ships as one package, where a copy built from the same commit carries no risk of
skew.

## Remaining Work

- Direct editing of `.cil` files: compile-check diagnostics and syntax-highlighting routing are in place — a
  `.cil` buffer is compiled against the base CIL set (no rule-to-CIL transform, so `secilc`'s reported line
  numbers are the buffer's own), and Kate routes `.cil` to the server via the `secil` mode. When the buffer is
  itself one of the base CILs (matched by basename, since a networked client's path differs from the server's
  mirror), it substitutes for that file in the base set rather than being compiled on top of it — otherwise
  editing `plat_sepolicy.cil` in place would collide on every declaration. A newly authored supplemental `.cil`
  has no basename match and is compiled alongside the full base. Remaining: a fault-tolerant s-expression
  reader with position tracking for CIL-aware completions and hover, which are currently suppressed on `.cil`
  buffers rather than emitting `.te`-oriented suggestions.
- Inline neverallow conflict diagnostics (currently a code action, not a live squiggle), evaluated once a
  line has settled rather than on every keystroke, and routed through `sepinject.find_neverallow_conflicts`
  so the editor's verdict cannot disagree with the injection path's.
- Duplicate-declaration diagnostics for a type or rule already declared in another partition's CIL — the
  `SEPsani` class of compile failure, caught at edit time.
- An author-facing history view: diffs rather than commit subjects (the recorded commits carry gitomic's
  empty placeholder message by design), with per-commit labels derived from each diff, and restoration of an
  earlier version of a file into the buffer.
- Reaching sepinject's neverallow matcher from a frozen build. `_import_sepinject` imports `sepinject.py`
  as a module, which is impossible from a frozen `SEPinject` binary and leaves an install with no matcher.
  Resolved by shipping the suite as one package, where a bundled copy is built from the same commit.
- Map `secilc` compile errors back to specific `.te` lines (the rule-to-CIL transform does not preserve source lines one-to-one; errors are currently reported at file level). Does not apply to `.cil` buffers.
