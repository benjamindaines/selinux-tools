#!/usr/bin/env python3
"""
sepolicy_lsp.py -- SELinux .te file Language Server Protocol implementation.

Provides context-aware completions, diagnostics, and code actions for
Android SELinux .te policy files. Backed by a PolicyUniverse loaded from
the device's CIL policy files and sepinject's neverallow/mlsconstrain
resolution logic.

Usage:
    python sepolicy_lsp.py --rom-root /path/to/extracted/rom
    python sepolicy_lsp.py --cil /path/to/plat_sepolicy.cil [...]
    python sepolicy_lsp.py  # (configure via LSP initializationOptions)

Kate configuration (~/.config/kate/lspclient/settings.json):
    {
        "servers": {
            "te": {
                "command": ["python3", "/path/to/sepolicy_lsp.py", "--cil", "/path/to/plat_sepolicy.cil"],
                "highlightingModeRegex": "^(SELinux|te)$"
            }
        }
    }
"""

import argparse
import contextlib
import io
import logging
import os
import re
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Optional

# Imported ahead of the guard below, which needs is_frozen. The module is stdlib-only, so it cannot itself
# be the import that fails.
from freeze import clean_env, is_frozen, resource_path

# An editor spawns the server as a subprocess, so an import failure here surfaces only as a dead language
# server plus a traceback in the editor's LSP log. The guard reports the interpreter in use, since in a
# source checkout the usual cause is not a missing installation but a launch under an interpreter that
# cannot see one: distribution packages install into a single versioned site-packages directory, and a
# Python upgrade leaves them behind in the previous version's directory.
try:
    from lsprotocol import types as lsp
    from pygls.lsp.server import LanguageServer
except ImportError as exc:   # pragma: no cover - import-time environment guard
    if is_frozen():
        # A frozen build carries its own interpreter and its own copies of both packages, so this cannot be
        # an environment fault: the bundle was built without them. lsprotocol reaches cattrs through runtime
        # type introspection, which PyInstaller's static analysis does not follow.
        sys.stderr.write(
            f'sepolicy-lsp: {exc}\n'
            f'  This is a frozen build, so the dependency is missing from the bundle rather than from the\n'
            f'  system. Rebuild with the dynamically imported packages collected explicitly:\n'
            f'      --collect-all lsprotocol --collect-all cattrs --collect-all attrs\n')
    else:
        sys.stderr.write(
            f'sepolicy-lsp: {exc}\n'
            f'  interpreter: {sys.executable}\n'
            f'  required:    pygls 2.x (module pygls.lsp.server) and lsprotocol\n'
            f'\n'
            f'  A distribution package is visible only to the interpreter it was built for. Where the\n'
            f'  system interpreter has moved on, install into a virtual environment and launch the server\n'
            f'  with that environment\'s interpreter:\n'
            f'      python3 -m venv ~/.venvs/sep-lsp\n'
            f'      ~/.venvs/sep-lsp/bin/pip install -r '
            f'{resource_path("requirements.txt", source_file=__file__)}\n'
            f'\n'
            f'  An editor spawns the server with its own environment rather than the shell\'s, so the\n'
            f'  launch command must name the interpreter by absolute path, not as "python3".\n')
    raise SystemExit(1)

from policy_universe import PolicyUniverse, load_from_cil_paths, load_from_rom
from policy_fetch import PolicyFetcher, build_ssl_context, uri_to_path, derive_rom_root
from session import HistoryConfig, HistoryRecorder
from te_parser import (
    CursorPos,
    StmtKind,
    analyze_cursor,
    check_te_syntax,
)

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------
logging.basicConfig(
    filename='/tmp/sepolicy-lsp.log',
    level=logging.DEBUG,
    format='%(asctime)s [%(levelname)s] %(message)s',
)
log = logging.getLogger('sepolicy-lsp')

# ---------------------------------------------------------------------------
# Server
# ---------------------------------------------------------------------------

server = LanguageServer('sepolicy-lsp', 'v0.1.0',
                        text_document_sync_kind=lsp.TextDocumentSyncKind.Full)

# The loaded policy universe. Populated before server start or via initializationOptions.
_universe: Optional[PolicyUniverse] = None

# Path to sepinject.py for neverallow/mlsconstrain resolution.
_sepinject_path: Optional[Path] = None

# secilc binary path for compilation checks.
_secilc_path: Optional[str] = None

# Policy version passed to secilc (-c). Defaults to 33, matching the device's /sys/fs/selinux/policyvers (the
# kernel's supported policydb format). This is distinct from the vendor's platform-sepolicy compatibility
# version (the 31.0 mapping) and does not change which resolution/syntax errors a check reports; it only bounds
# which policydb-format features secilc will accept. A value below a feature the policy uses would reject a
# device-valid construct, so the default tracks the device ceiling. Overridable via --secilc-policyvers.
_secilc_policyvers: int = 33

# Set in --policy-fetch-base mode: pulls the base CILs from the editing client's own tree, keyed off the path
# of the .cil buffer being edited. None in --rom-root / --cil mode, where the base is local and static.
_policy_fetcher: Optional[PolicyFetcher] = None

# CIL file paths loaded into the universe (for secilc and sepinject). Populated from --cil, or from the
# files discovered under --rom-root so neverallow/secilc features work in either launch mode.
_cil_paths: list[str] = []

# Fetch mode serves more than one source tree from a single daemon (e.g. an old and a current build under a
# common parent). The base CIL set is therefore kept PER TREE, keyed by the rom-root the fetcher derives from a
# buffer's path, so a buffer is always compiled against its own tree's bases. A single shared base list is
# wrong here: the save-time compile runs off the handler thread, so a global mutated per buffer gets clobbered
# between one buffer's fetch and its compile, and the buffer from the other tree is rejected against the wrong
# base set -- the "whichever file opens second gets rejected" symptom.
_cil_paths_by_tree: dict[str, list[str]] = {}

# Edit-history recorder writing to a dedicated repo. Configured in main().
_session: Optional[HistoryRecorder] = None

# Carried from main() so the LSP initialize handshake can build a PolicyFetcher or retarget the history repo
# after startup: the client's sep-serve base and the per-branch history key arrive as initializationOptions,
# not on the command line (the daemon is launched once, by boot-time OpenRC, with no client knowledge). The
# ssl context and cache dir reuse the launch-time fetch settings when a fetcher is created on first handshake.
_policy_fetch_ssl_ctx = None
_policy_fetch_cache: Optional[str] = None
# Base directory under which an initializationOptions historyRepo key resolves to a per-branch history repo
# (root / <key>). Keyed repos are kept separate from the unkeyed default so they do not nest.
_history_root_base: Optional[Path] = None
# Template HistoryConfig from main(); a retarget clones it with a new history_root via dataclasses.replace.
_history_cfg: Optional[HistoryConfig] = None
# The history key currently in effect, so a reconnect with the same key resumes rather than re-targeting.
_current_history_key: Optional[str] = None

# Hover: when False, a type's generated attributes (base_typeattr_*, sepinject_aux_*) are collapsed to a count
# rather than listed -- their generated names carry no meaning, the value is their members (seen by hovering the
# attribute itself). --hover-all-attrs lists every attribute name instead. Configured in main().
_hover_all_attrs: bool = False

# Document-symbol outline: when False (--symbols-no-stock), symbols above the BEGIN_MODS marker (stock AOSP) are
# summarized as a count rather than enumerated, keeping the outline to the user's own mods. Configured in main().
_symbols_include_stock: bool = True

# Last document-symbol result per URI as (buffer-hash, tree, build-monotonic-time). An unchanged buffer returns
# the exact tree for free; during a typing burst the last tree is reused and the parse is skipped until the
# debounce window since the last build elapses (see _symbols_debounce_ms). The stock half can be large, so this
# keeps the outline off the keystroke path.
_symbol_cache: dict[str, tuple[int, list, float]] = {}

# Minimum interval between document-symbol rebuilds for one buffer, in ms. Within it a request returns the last
# built tree (slightly stale) instead of re-parsing, so the outline does not rebuild on every keystroke. The
# response is still immediate; only the parse is throttled. Configured in main().
_symbols_debounce_ms: int = 400

# A section with more than this many symbols is reduced to childless count nodes instead of being enumerated
# leaf-by-leaf. A client's outline/tree widget can exhaust its stack rendering a very large symbol set -- a full
# stock base CIL is tens of thousands of symbols -- so the node count handed over is bounded regardless of file
# size. Configured in main().
_symbols_max_nodes: int = 2000

# How an oversized section is reduced. 'declarations': enumerate declaration leaves (navigable) and collapse the
# per-domain rules, which are what explode the count. 'counts': childless count nodes only (the stricter cap, a
# fallback if declaration enumeration still stresses the client). Configured in main().
_symbols_stock_mode: str = 'declarations'

# Per-URI save generation counter. Each save bumps it; a background compile publishes and records only while its
# generation is still current, so a slow compile that a newer save has superseded drops its stale results rather
# than overwriting the fresh ones.
_compile_gen: dict[str, int] = {}


def _notify(message: Optional[str], kind: lsp.MessageType = lsp.MessageType.Info) -> None:
    """Send a window/showMessage, tolerating a None/empty message."""
    if message:
        server.window_show_message(lsp.ShowMessageParams(type=kind, message=message))


def _find_secilc() -> Optional[str]:
    """Locate a secilc binary, preferring a bundled static build over the system one.

    Order: the SEPOLICY_LSP_SECILC environment variable, the bundled lsp/bin/secilc (a version-pinned static
    binary, immune to system libsepol drift), then PATH and standard locations. An explicit --secilc on the
    command line is honored earlier in main() and takes precedence over all of these.
    """
    import shutil
    env = os.environ.get('SEPOLICY_LSP_SECILC')
    if env and Path(env).is_file():
        return env
    # resource_path resolves inside the bundle's extraction directory in a frozen build and beside this
    # file in a source checkout. The bundled binary must be declared in the PyInstaller spec, or it is
    # absent from the bundle and resolution falls through to PATH -- losing the libsepol drift immunity the
    # bundled build exists to provide.
    bundled = resource_path('bin', 'secilc', source_file=__file__)
    if bundled.is_file() and os.access(bundled, os.X_OK):
        return str(bundled)
    found = shutil.which('secilc')
    if found:
        return found
    for candidate in ('/usr/bin/secilc', '/usr/local/bin/secilc'):
        if Path(candidate).is_file():
            return candidate
    return None


def _find_sepinject() -> Optional[Path]:
    """Locate sepinject.py by checking common paths.

    The installed location is bin/sepinject.py beside the server (symmetric with the bundled secilc, and on the
    PATH serve-lan roots there); the installer places it. The remaining candidates keep a source checkout and a
    home-directory copy working. SEPINJECT_PATH, inserted below, overrides all of them.
    """
    candidates = [
        resource_path('bin', 'sepinject.py', source_file=__file__),
        resource_path('sepinject.py', source_file=__file__),
        resource_path('..', 'sepinject.py', source_file=__file__),
        resource_path('..', 'sepinject', 'sepinject.py', source_file=__file__),
        Path.home() / 'sepinject' / 'sepinject.py',
        Path.home() / 'sepinject-checkout' / 'sepinject.py',
    ]
    env_path = os.environ.get('SEPINJECT_PATH')
    if env_path:
        candidates.insert(0, Path(env_path))
    for p in candidates:
        if p.is_file():
            return p
    return None


# Cached sepinject module handle. None before first attempt; False if an attempt failed.
_sepinject_mod = None


def _import_sepinject():
    """Import sepinject.py as a module and return it, or None if unavailable.

    sepinject is imported in-process (rather than shelled out to) because its neverallow logic is exposed as
    functions, not a CLI subcommand. Its module-level code is guarded by `if __name__ == '__main__'`, so the
    import has no side effects beyond defining functions and constants. Callers that invoke sepinject
    functions must still capture stdout/stderr: several parsing helpers print progress, which would corrupt
    the JSON-RPC stream in stdio mode.
    """
    global _sepinject_mod
    if _sepinject_mod is not None:
        return _sepinject_mod or None
    if _sepinject_path is None or not Path(_sepinject_path).is_file():
        _sepinject_mod = False
        return None
    import importlib.util
    try:
        sep_dir = str(Path(_sepinject_path).parent)
        if sep_dir not in sys.path:
            sys.path.insert(0, sep_dir)
        spec = importlib.util.spec_from_file_location('sepinject', str(_sepinject_path))
        mod = importlib.util.module_from_spec(spec)
        # Register before executing: sepinject defines dataclasses with string forward-reference annotations
        # (e.g. `rule: 'TeRule'`), and dataclass field-type resolution looks the module up in sys.modules by
        # name. Executing an unregistered module raises AttributeError from dataclasses._is_type.
        sys.modules['sepinject'] = mod
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
            spec.loader.exec_module(mod)
        _sepinject_mod = mod
        return mod
    except Exception:
        log.exception('sepinject import failed')
        _sepinject_mod = False
        return None


# ---------------------------------------------------------------------------
# Initialization callback
# ---------------------------------------------------------------------------

@server.feature(lsp.INITIALIZED)
def on_initialized(params: lsp.InitializedParams):
    """Post-initialization setup: locate tools, load universe if not already loaded."""
    global _sepinject_path, _secilc_path

    # Autodetect only what was not already provided on the command line.
    if _secilc_path is None:
        _secilc_path = _find_secilc()
    if _sepinject_path is None:
        _sepinject_path = _find_sepinject()

    log.info('secilc: %s', _secilc_path)
    log.info('sepinject: %s', _sepinject_path)

    if _universe:
        log.info(
            'Universe loaded: %d types, %d attributes, %d classes',
            len(_universe.types), len(_universe.attributes), len(_universe.classes))
    else:
        log.warning('No policy universe loaded — completions will be limited')


def _apply_init_options(options) -> None:
    """Apply the initializationOptions an editing client sends at connect.

    Recognized keys, all optional:
      policyFetchBase  the client's sep-serve URL. Repoints the fetcher, or creates one when the daemon was
                       launched without --policy-fetch-base, so the base travels with the client over the
                       handshake instead of being frozen in /etc/conf.d (which could not know a client address
                       at boot time).
      historyRepo      a per-branch key naming the local edit-history repo. Selects <history-root>/<key> and
                       retargets the gitomic session when the key changes, so a client switching its
                       checked-out branch -- which carries its own tracked sep-edit.env -- routes edit-history
                       to that branch's own local repo. No remote is involved.

    Absent or malformed options leave the launch-time configuration in place, so an un-provisioned client
    behaves as before. Called from the INITIALIZE feature on every (re)connect.
    """
    import re
    from dataclasses import replace
    global _policy_fetcher, _session, _current_history_key
    if not isinstance(options, dict):
        return

    base = options.get('policyFetchBase')
    if isinstance(base, str) and base.strip():
        base = base.strip()
        if _policy_fetcher is None:
            _policy_fetcher = PolicyFetcher(base, ssl_context=_policy_fetch_ssl_ctx,
                                            cache_root=_policy_fetch_cache)
            log.info('init: policy fetch base set from handshake: %s', base)
        elif _policy_fetcher.set_base(base):
            log.info('init: policy fetch base repointed from handshake: %s', base)

    key = options.get('historyRepo')
    if isinstance(key, str) and key.strip():
        key = key.strip()
        # The key crosses from the client, so it is constrained to one safe path segment before being joined
        # under the server's history root: no separators, no parent reference, no absolute path, no leading dot.
        if '..' in key or not re.match(r'^[A-Za-z0-9][A-Za-z0-9._-]*$', key):
            log.warning('init: ignoring unsafe historyRepo key %r', key)
        elif key != _current_history_key and _history_cfg is not None and _history_root_base is not None:
            # Seal the session now in effect before recording is pointed at the branch's repo. Finalizing a
            # pristine (never-recorded) session is a no-op, so the first handshake just selects the repo.
            if _session is not None:
                try:
                    _session.shutdown()
                except Exception:
                    log.exception('init: finalizing prior history session failed')
            root = _history_root_base / key
            _session = HistoryRecorder(replace(_history_cfg, history_root=root))
            _current_history_key = key
            log.info('init: history repo keyed to %s (%s)', key, root)


@server.feature(lsp.INITIALIZE)
def on_initialize(params: lsp.InitializeParams):
    """Read the client's initializationOptions (fetch base, per-branch history key) at connect.

    pygls 2.x invokes a user INITIALIZE feature as a hook partway through its own lsp_initialize and still
    computes the server capabilities afterward, so this configures the session without overriding capability
    negotiation. It returns nothing; pygls builds the InitializeResult.
    """
    try:
        _apply_init_options(getattr(params, 'initialization_options', None))
    except Exception:
        log.exception('init: applying initializationOptions failed')
    return None


# ---------------------------------------------------------------------------
# Document tracking
# ---------------------------------------------------------------------------

_documents: dict[str, str] = {}
# Neverallow crossings from the most recent scan, per buffer: uri -> {zero-based line: [(na_text, src), ...]}.
# The carve code action reads this by the request's line rather than trusting the client to echo the custom
# `data` field on diagnostics back in the code-action context (Kate/KTextEditor does not round-trip it).
_na_crossings: dict[str, dict] = {}


@server.feature(lsp.TEXT_DOCUMENT_DID_OPEN)
def on_did_open(params: lsp.DidOpenTextDocumentParams):
    uri = params.text_document.uri
    _documents[uri] = params.text_document.text
    if _session is not None:
        # The opened buffer is the baseline; record it as a complete state.
        _notify(_session.record(uri, params.text_document.text, complete=True))
    # In fetch mode the base is otherwise pulled only on save (see _fetch_refresh), so a persistent daemon
    # serves the base cached by the last save until the next one. Refreshing on open re-pulls for the buffer's
    # tree at (re)connect time -- didOpen fires whenever the client reattaches and carries the uri to key the
    # fetch -- so hover, definition, document/workspace symbols, and the neverallow pass reflect the client's
    # current tree rather than a last-saved snapshot. The conditional GET is cheap (ETag/If-None-Match yields
    # 304 when unchanged) and best-effort: a fetch fault leaves the prior base in place and never blocks open.
    if _policy_fetcher is not None:
        _fetch_refresh(uri)
    _publish_diagnostics(uri, params.text_document.text)


@server.feature(lsp.TEXT_DOCUMENT_DID_CHANGE)
def on_did_change(params: lsp.DidChangeTextDocumentParams):
    uri = params.text_document.uri
    for change in params.content_changes:
        _documents[uri] = change.text
    # Mirror each change into the history repo; gitomic debounces the FS events into one commit per burst. A
    # mid-edit change is uncompiled, so it is recorded as incomplete; a later clean save raises the flag.
    if _session is not None:
        _notify(_session.record(uri, _documents.get(uri, ''), complete=False))
    _publish_diagnostics(uri, _documents.get(uri, ''))


@server.feature(lsp.TEXT_DOCUMENT_DID_SAVE)
def on_did_save(params: lsp.DidSaveTextDocumentParams):
    uri = params.text_document.uri
    text = params.text if params.text else _documents.get(uri, '')
    if params.text:
        _documents[uri] = text
    # A save is the point at which a real compilation check is worthwhile; keystroke-time checks stay lexical to
    # keep editing responsive. The compile can take a while on a large policy, so it runs off the handler thread:
    # the handler returns at once and the server stays free to answer other requests -- notably the
    # documentSymbol refresh the editor issues right after a save, which would otherwise wait on the compile and
    # freeze the symbol outline. See _compile_and_record.
    gen = _compile_gen.get(uri, 0) + 1
    _compile_gen[uri] = gen
    threading.Thread(target=_compile_and_record, args=(uri, text, gen), daemon=True).start()


def _compile_and_record(uri: str, text: str, gen: int):
    """Compile the saved buffer off the handler thread, then publish diagnostics and record the mirror with the
    compile result. A per-URI generation guard drops the results if a newer save has superseded this one by the
    time the (possibly slow) compile finishes, so stale diagnostics never overwrite fresh ones and the history is
    recorded against the latest saved state. The compile runs before recording so the edit-history completeness
    flag reflects its result: a clean compile records the saved state complete, a failed one records it
    incomplete."""
    try:
        diagnostics = _collect_diagnostics(uri, text, run_compile=True)
        if _compile_gen.get(uri) != gen:
            return                                   # superseded by a newer save; drop these stale results
        clean = _publish(uri, diagnostics)
        if _session is not None:
            _notify(_session.record(uri, text, complete=clean))
    except Exception:
        log.exception('background save-compile failed')


@server.feature(lsp.TEXT_DOCUMENT_DID_CLOSE)
def on_did_close(params: lsp.DidCloseTextDocumentParams):
    uri = params.text_document.uri
    _documents.pop(uri, None)
    _na_crossings.pop(uri, None)
    # Closing the file explicitly ends its edit-history session: seal it (gitomic finish). The recorder resets
    # its ready flags, so a later reopen starts a fresh session. A connection drop (editor closed or crashed)
    # does NOT reach here, so it leaves the session open to resume -- only an explicit file close seals.
    if _session is not None:
        _notify(_session.shutdown())
    server.text_document_publish_diagnostics(lsp.PublishDiagnosticsParams(
        uri=uri, diagnostics=[]))


@server.feature(lsp.SHUTDOWN)
def on_shutdown(*_args):
    """Connection-agnostic: an LSP shutdown is the client going idle, not end-of-session.

    The edit-history session is sealed per file by didClose and finalized on daemon SIGTERM -- never by a
    client disconnecting -- so a dropped or restarted editor resumes the same session on reconnect. The daemon
    does not tear down here; it stays up and re-accepts. Intentionally a no-op.
    """
    return None


@server.feature(lsp.EXIT)
def on_exit(*_args):
    """A client's `exit` is a clean editor shutdown: seal the edit-history session, but do NOT terminate the
    daemon.

    Overriding EXIT is still required to stop pygls' builtin handler from calling sys.exit() -- a SystemExit
    (BaseException) that crashed the whole persistent daemon on every disconnect. Rather than a bare no-op, the
    session is finalized here so a clean quit runs the finishing condition (gitomic finish), matching the
    per-file didClose seal; the daemon itself stays up to re-accept the next connection, and only SIGTERM/SIGINT
    ends it (see _serve_persistent). A bare connection drop with no `exit` still reaches neither this nor
    didClose, so a crash/idle leaves the session open to resume -- the connection-agnostic property is
    preserved. Finalizing an already-sealed or never-recorded session is a safe no-op, and a later reconnect's
    first record() re-establishes the session.
    """
    if _session is not None:
        try:
            _session.shutdown()
        except Exception:
            log.exception('on_exit: finalizing history session failed')
    return None


# ---------------------------------------------------------------------------
# Completions
# ---------------------------------------------------------------------------

_KEYWORDS = [
    ('allow', 'Access vector allow rule'),
    ('auditallow', 'Audit matching access attempts'),
    ('dontaudit', 'Suppress audit for matching access'),
    ('neverallow', 'Compile-time policy constraint'),
    ('type', 'Declare a new type'),
    ('attribute', 'Declare a new attribute'),
    ('typeattribute', 'Assign a type to attributes'),
    ('type_transition', 'Automatic type transition'),
    ('permissive', 'Make a domain permissive'),
    ('genfscon', 'Filesystem context label'),
    ('mlstrustedsubject', 'MLS trusted subject'),
    ('mlstrustedobject', 'MLS trusted object'),
]


def _filter(items: list[lsp.CompletionItem], prefix: str) -> list[lsp.CompletionItem]:
    """Filter completion items by prefix, case-insensitive."""
    if not prefix:
        return items
    lower = prefix.lower()
    return [i for i in items if i.label.lower().startswith(lower)]


@server.feature(
    lsp.TEXT_DOCUMENT_COMPLETION,
    lsp.CompletionOptions(trigger_characters=[' ', ':', '{', '(', ','])
)
def on_completion(params: lsp.CompletionParams) -> lsp.CompletionList:
    uri = params.text_document.uri
    text = _documents.get(uri, '')
    line = params.position.line
    char = params.position.character

    if _is_cil_uri(uri):
        # CIL completions are a later phase; suppress .te-oriented suggestions rather than
        # emit wrong ones for a CIL buffer.
        return lsp.CompletionList(is_incomplete=False, items=[])

    ctx = analyze_cursor(text, line, char)
    items: list[lsp.CompletionItem] = []

    if ctx.stmt_kind == StmtKind.COMMENT:
        return lsp.CompletionList(is_incomplete=False, items=[])

    # --- Keyword position ---
    if ctx.cursor_pos == CursorPos.KEYWORD:
        for kw, doc in _KEYWORDS:
            items.append(lsp.CompletionItem(
                label=kw,
                kind=lsp.CompletionItemKind.Keyword,
                detail=doc,
                insert_text=kw + ' ',
            ))
        if _universe:
            for macro in _universe.te_macros:
                items.append(lsp.CompletionItem(
                    label=macro,
                    kind=lsp.CompletionItemKind.Function,
                    detail='TE macro',
                    insert_text=macro + '(',
                ))
        return lsp.CompletionList(is_incomplete=False, items=_filter(items, ctx.prefix))

    if not _universe:
        return lsp.CompletionList(is_incomplete=False, items=[])

    # --- Source / Target type position ---
    if ctx.cursor_pos in (CursorPos.SOURCE, CursorPos.TARGET):
        for name in sorted(_universe.types):
            attrs = _universe.attributes_for_type(name)
            detail = ', '.join(sorted(attrs)[:3])
            if len(attrs) > 3:
                detail += f' (+{len(attrs) - 3})'
            items.append(lsp.CompletionItem(
                label=name,
                kind=lsp.CompletionItemKind.Class,
                detail=detail or 'type',
                sort_text=f'0_{name}',
            ))
        for name in sorted(_universe.attributes):
            count = len(_universe.types_in_attribute(name))
            items.append(lsp.CompletionItem(
                label=name,
                kind=lsp.CompletionItemKind.Interface,
                detail=f'attribute ({count} types)',
                sort_text=f'1_{name}',
            ))
        if ctx.cursor_pos == CursorPos.TARGET:
            items.insert(0, lsp.CompletionItem(
                label='self',
                kind=lsp.CompletionItemKind.Keyword,
                detail='same as source type',
                sort_text='0__self',
            ))
        return lsp.CompletionList(is_incomplete=True, items=_filter(items, ctx.prefix))

    # --- Class position (after colon) ---
    if ctx.cursor_pos == CursorPos.CLASS:
        for name in sorted(_universe.classes):
            perms = _universe.permissions_for_class(name)
            items.append(lsp.CompletionItem(
                label=name,
                kind=lsp.CompletionItemKind.Enum,
                detail=f'{len(perms)} permissions',
            ))
        for macro, expansion in _universe.class_macros.items():
            items.append(lsp.CompletionItem(
                label=macro,
                kind=lsp.CompletionItemKind.Reference,
                detail=f'-> {expansion}',
            ))
        return lsp.CompletionList(is_incomplete=False, items=_filter(items, ctx.prefix))

    # --- Permission position (inside braces) ---
    if ctx.cursor_pos == CursorPos.PERMISSION:
        if ctx.current_class:
            perms = _universe.permissions_for_class(ctx.current_class)
            for p in sorted(perms):
                items.append(lsp.CompletionItem(
                    label=p,
                    kind=lsp.CompletionItemKind.Value,
                    detail=f'{ctx.current_class} permission',
                    sort_text=f'0_{p}',
                ))
        else:
            for p in sorted(_universe.all_permissions()):
                items.append(lsp.CompletionItem(
                    label=p,
                    kind=lsp.CompletionItemKind.Value,
                    sort_text=f'1_{p}',
                ))

        for macro, expansion in _universe.perm_macros.items():
            items.append(lsp.CompletionItem(
                label=macro,
                kind=lsp.CompletionItemKind.Reference,
                detail=f'-> {expansion}',
                sort_text=f'2_{macro}',
            ))
        return lsp.CompletionList(is_incomplete=False, items=_filter(items, ctx.prefix))

    # --- Type name in declarations ---
    if ctx.cursor_pos == CursorPos.TYPE_NAME:
        if ctx.stmt_kind in (StmtKind.TYPEATTRIBUTE, StmtKind.PERMISSIVE,
                             StmtKind.MLSTRUSTEDSUBJECT, StmtKind.MLSTRUSTEDOBJECT,
                             StmtKind.MACRO_CALL):
            for name in sorted(_universe.types):
                items.append(lsp.CompletionItem(
                    label=name,
                    kind=lsp.CompletionItemKind.Class,
                ))
        return lsp.CompletionList(is_incomplete=True, items=_filter(items, ctx.prefix))

    # --- Attribute list (in type or typeattribute declarations) ---
    if ctx.cursor_pos == CursorPos.ATTR_LIST:
        for name in sorted(_universe.attributes):
            count = len(_universe.types_in_attribute(name))
            items.append(lsp.CompletionItem(
                label=name,
                kind=lsp.CompletionItemKind.Interface,
                detail=f'attribute ({count} types)',
            ))
        return lsp.CompletionList(is_incomplete=False, items=_filter(items, ctx.prefix))

    # --- Macro arguments ---
    if ctx.cursor_pos == CursorPos.MACRO_ARGS:
        for name in sorted(_universe.types):
            items.append(lsp.CompletionItem(
                label=name,
                kind=lsp.CompletionItemKind.Class,
            ))
        return lsp.CompletionList(is_incomplete=True, items=_filter(items, ctx.prefix))

    # --- Default type in type_transition ---
    if ctx.cursor_pos == CursorPos.DEFAULT_TYPE:
        for name in sorted(_universe.types):
            items.append(lsp.CompletionItem(
                label=name,
                kind=lsp.CompletionItemKind.Class,
            ))
        return lsp.CompletionList(is_incomplete=True, items=_filter(items, ctx.prefix))

    # --- Filesystem type in genfscon ---
    if ctx.cursor_pos == CursorPos.FS_TYPE:
        seen_fs = set()
        for fs_type, _, _ in _universe.genfscons:
            seen_fs.add(fs_type)
        for fs in sorted(seen_fs):
            items.append(lsp.CompletionItem(
                label=fs,
                kind=lsp.CompletionItemKind.Module,
                detail='filesystem type',
            ))
        return lsp.CompletionList(is_incomplete=False, items=_filter(items, ctx.prefix))

    return lsp.CompletionList(is_incomplete=False, items=items)


# ---------------------------------------------------------------------------
# Diagnostics
# ---------------------------------------------------------------------------

def _publish(uri: str, diagnostics: list[lsp.Diagnostic]) -> bool:
    """Publish the diagnostics for a document and report whether the state is clean.

    Clean means no error-severity diagnostic was published; warning, information and hint entries (neverallow
    crossings among them) do not make a state unclean. The save handler uses the result to set the edit-history
    completeness flag.
    """
    server.text_document_publish_diagnostics(lsp.PublishDiagnosticsParams(uri=uri, diagnostics=diagnostics))
    return not any(d.severity == lsp.DiagnosticSeverity.Error for d in diagnostics)


def _publish_diagnostics(uri: str, text: str, run_compile: bool = False) -> bool:
    """Collect diagnostics and publish them, returning whether the state is clean (no error-severity
    diagnostic). The synchronous open/change paths use this; the save path collects and publishes separately so
    the compile can run off the handler thread (see _compile_and_record)."""
    return _publish(uri, _collect_diagnostics(uri, text, run_compile))


def _collect_diagnostics(uri: str, text: str, run_compile: bool = False) -> list[lsp.Diagnostic]:
    """Run syntax checks and return the diagnostics without publishing. When `run_compile` is set and secilc is
    configured, also run a real compilation check (see `_secilc_check`). Separated from publishing so a slow
    save-time compile can run on a background thread and have its results published only if still current."""
    diagnostics: list[lsp.Diagnostic] = []

    if _is_cil_uri(uri):
        # CIL buffer: the .te syntax and semantic passes do not apply. secilc is the
        # authoritative check -- compile the CIL directly against the base policy on save.
        if run_compile and _secilc_path:
            if _policy_fetcher is not None:
                _fetch_refresh(uri)                      # pull the base from the client's tree, keyed off this buffer
            if _bases_for(uri):
                error_diags = _secilc_check_cil(uri, text)
                diagnostics.extend(error_diags)
                if not error_diags:
                    # The -N compile passed. Run the neverallow pass (secilc without -N) to surface crossings as
                    # non-error diagnostics, then confirm success -- a clean compile otherwise shows nothing,
                    # leaving "passed" and "still running" indistinguishable. Crossings are not failures: the
                    # policy compiles; they are informational (blue) or scoped to the user's mods (orange). The
                    # pass is skipped when the compile failed, because secilc aborts at resolution before
                    # neverallow checking, so no crossing output would exist.
                    crossings = _neverallow_scan_cil(uri, text)
                    diagnostics.extend(crossings)
                    extra = f'; {len(crossings)} neverallow crossing(s) flagged' if crossings else ''
                    _notify(f'sepolicy-lsp: policy compiles cleanly '
                            f'(secilc -c {_secilc_policyvers}, {len(_bases_for(uri))} base files){extra}',
                            lsp.MessageType.Info)
        return diagnostics

    issues = check_te_syntax(text)
    for issue in issues:
        severity_map = {
            'error': lsp.DiagnosticSeverity.Error,
            'warning': lsp.DiagnosticSeverity.Warning,
            'info': lsp.DiagnosticSeverity.Information,
            'hint': lsp.DiagnosticSeverity.Hint,
        }
        diagnostics.append(lsp.Diagnostic(
            range=lsp.Range(
                start=lsp.Position(line=issue.line, character=issue.col),
                end=lsp.Position(line=issue.line, character=issue.end_col),
            ),
            severity=severity_map.get(issue.severity, lsp.DiagnosticSeverity.Error),
            source='sepolicy-lsp',
            message=issue.message,
        ))

    if _universe:
        diagnostics.extend(_check_semantics(text))

    if run_compile and _secilc_path and _cil_paths:
        diagnostics.extend(_secilc_check(text))

    return diagnostics


def _is_cil_uri(uri: str) -> bool:
    """Treat a document as CIL when its path ends in .cil; everything else is handled as a .te buffer."""
    path = uri.split('?', 1)[0].split('#', 1)[0]
    return path.rstrip('/').lower().endswith('.cil')


def _tree_key(uri: str) -> Optional[str]:
    """The source-tree key for a buffer, in fetch mode: the rom-root the fetcher derives from the buffer's path
    and caches its base set under. None outside fetch mode, or when the path matches no known CIL layout."""
    if _policy_fetcher is None:
        return None
    try:
        return derive_rom_root(uri_to_path(uri))
    except Exception:
        return None


def _bases_for(uri: str) -> list[str]:
    """The base CIL set a buffer must be compiled/scanned against. In fetch mode this is the set cached for the
    buffer's own tree (so two trees served by one daemon never cross-contaminate); otherwise the single startup
    set in _cil_paths. Falls back to _cil_paths before a tree's first fetch has populated the map."""
    key = _tree_key(uri)
    if key is not None:
        bases = _cil_paths_by_tree.get(key)
        if bases:
            return bases
    return _cil_paths


def _fetch_refresh(uri: str) -> None:
    """In --policy-fetch-base mode, refresh the cached base CILs for the tree the buffer belongs to and reload
    the universe if anything changed. Best-effort: any fault leaves the existing base in place so a save is
    never blocked. The edited file itself is handled by buffer substitution in _secilc_check_cil, so a stale
    cached copy of it is harmless. The fetched set is stored PER TREE (keyed by rom-root) so the compile/scan
    read their buffer's own tree via _bases_for and are never affected by another tree's buffer."""
    global _cil_paths, _universe
    try:
        fetched, changed = _policy_fetcher.ensure_fresh(uri)
    except Exception as e:
        log.debug('policy fetch skipped: %s', e)
        return
    if fetched:
        key = _tree_key(uri)
        if key is not None:
            _cil_paths_by_tree[key] = fetched
        _cil_paths = fetched                 # kept for the universe and the non-uri consumers (nav/hover)
        if changed or _universe is None:
            _universe = load_from_cil_paths(fetched)


def _compile_cil_fragment(fragment: str, replace_basename: str | None = None,
                          buffer_is_fragment: bool = False,
                          bases: Optional[list[str]] = None) -> list[lsp.Diagnostic]:
    """Compile a CIL fragment against the loaded base policy with secilc; return any error as one diagnostic.

    Shared by the .te path (which converts to CIL via sepinject first) and the .cil path (where the buffer is
    already a fragment). The invocation mirrors the project's sepcheck.sh Pass 1:

        secilc -M true -G -N -c <policyvers> <base CILs...> <fragment.cil> -o <tmp> -f /dev/null

    `-N` disables neverallow checking so intentional carve-outs in the base policy do not abort the syntax and
    resolution check; neverallow conflicts are handled separately by sepolicy.checkNeverallow. secilc reports
    errors against the CIL inputs with CIL line numbers, which do not map one-to-one onto the editor buffer, so
    the result is reported as one file-level diagnostic carrying the compiler output.

    When `replace_basename` names a file already in the base set (matched by basename -- a networked client's
    path does not equal the server's mirror path), that file is dropped from the base and the fragment stands in
    for it. This is the case where the open buffer is itself one of the base CILs -- editing plat_sepolicy.cil
    in place -- which would otherwise be compiled twice and collide on every declaration. With no match (a .te
    fragment, or a newly authored supplemental .cil), the fragment is compiled alongside the full base.

    Resolution requires the full CIL set (plat + system_ext + vendor + plat_pub_versioned); run the server with
    --rom-root or all four --cil files, or this check will report resolution noise. Strictly best-effort: any
    missing tool or conversion failure yields no diagnostics, so a save is never blocked.
    """
    if not fragment.strip():
        return []
    tmp = None
    try:
        tmp = tempfile.mkdtemp(prefix='sepolicy_lsp_secilc_')
        fragment_cil = Path(tmp) / 'buffer.cil'
        fragment_cil.write_text(fragment)
        out_bin = Path(tmp) / 'out.bin'

        src = bases if bases is not None else _cil_paths
        base_cils = [c for c in src if Path(c).exists()
                     and not (replace_basename and Path(c).name == replace_basename)]
        cmd = [_secilc_path, '-M', 'true', '-G', '-N', '-c', str(_secilc_policyvers),
               *base_cils, str(fragment_cil), '-o', str(out_bin), '-f', '/dev/null']
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=120,
                                stdin=subprocess.DEVNULL, env=clean_env())
        if result.returncode == 0:
            return []
        msg = (result.stderr or result.stdout).strip()

        # Anchor the diagnostic at the offending line when the buffer was compiled as itself (the .cil path,
        # where the fragment file is the editor buffer verbatim). secilc names that file two ways --
        # "<path>:<n>" and "at line <n> of <path>" -- so a line it reports maps 1:1 onto the buffer. For the
        # .te path the fragment is generated CIL, so no line maps back and the diagnostic stays file-level.
        line = 0
        end_char = 1
        if buffer_is_fragment:
            frag = re.escape(str(fragment_cil))
            m = re.search(frag + r':(\d+)', msg) or re.search(r'at line (\d+) of ' + frag, msg)
            if m:
                line = max(0, int(m.group(1)) - 1)
                buf_lines = fragment.splitlines()
                end_char = max(1, len(buf_lines[line])) if line < len(buf_lines) else 1
        # The fragment's temp path is noise in the editor; show it as the buffer instead.
        display = msg.replace(str(fragment_cil), '<buffer>')
        return [lsp.Diagnostic(
            range=lsp.Range(start=lsp.Position(line=line, character=0),
                            end=lsp.Position(line=line, character=end_char)),
            severity=lsp.DiagnosticSeverity.Error,
            source='sepolicy-lsp/secilc',
            message=f'secilc rejected the buffer compiled against the base policy '
                    f'(policyvers {_secilc_policyvers}):\n{display[:1500]}',
        )]
    except Exception as e:
        log.debug('secilc check skipped: %s', e)
        return []
    finally:
        if tmp:
            import shutil as _shutil
            _shutil.rmtree(tmp, ignore_errors=True)


def _secilc_check_cil(uri: str, text: str) -> list[lsp.Diagnostic]:
    """Compile-check a .cil buffer directly. The buffer is already a CIL fragment, so no conversion is needed.
    If the buffer is one of the base CILs (matched by basename), it substitutes for that file in the base set
    rather than being compiled on top of it; otherwise it compiles as an additional fragment."""
    basename = uri.split('?', 1)[0].split('#', 1)[0].rstrip('/').rsplit('/', 1)[-1]
    return _compile_cil_fragment(text, replace_basename=basename, buffer_is_fragment=True,
                                 bases=_bases_for(uri))


# The sepinject BEGIN_MODS marker separates stock AOSP policy (above) from the user's injected mods (below).
# It is authored by sepinject's marker mode; this module only reads it to scope neverallow crossings and never
# writes one.
_MODS_MARKER = '~~~:BEGIN_MODS:~~~'
# secilc (run without -N) prints a block per crossing: a header `neverallow[x] check failed at <cil>:<line>`
# optionally followed by one or more ` from <hll>:<line>` clauses; the rule on the next line; then, per matching
# allow, a parent chain whose own node line reads `allow[x] at <path>:<line>` with the same optional ` from`
# tail, followed by the `(allow[x] ...)` rule. The header group captures the whole location tail; the source is
# taken as the last ` from` clause when present (the high-level .te origin), else the CIL location. Both the
# optional header `from` and the allow-at `from`/`allowx` forms must be tolerated: missing them dropped headers
# (mis-pairing the rule to a later block) and dropped extended-perm and derivation-chain allows.
_NA_HEADER_RE = re.compile(r'^neverallowx? check failed at (.+?)\s*$')
_NA_ALLOW_AT_RE = re.compile(r'^\s*allowx? at (\S+?):(\d+)(?: from \S.*)?\s*$')
# Subject of the violating allow rule printed on the line below an 'allow at' line: `(allow[x] SRC ...)`.
_NA_ALLOW_RULE_RE = re.compile(r'^\s*\(allowx?\s+(\S+)\s')
# A bare CIL identifier (type or attribute name). Rejects the `<file>.te:<line>` origin tokens that the old
# derivation produced -- those carry `/`, `.` and `:`.
_IDENT_RE = re.compile(r'^[A-Za-z_][A-Za-z0-9_]*$')


def _is_declared_symbol(src: str) -> bool:
    """True when `src` is a single CIL identifier the loaded universe knows as a type or attribute.

    Rejects the empty string and non-identifier tokens (a `<file>.te:<line>` origin that slipped through), and,
    when the universe is loaded, anything not declared in it. With no universe, the shape check alone still
    stops the carve layer from ever emitting `(not (<non-type>))`. The universe is the combined plat+vendor set
    (CIL_CANDIDATES), so legitimate plat->vendor references are NOT rejected."""
    if not src or not _IDENT_RE.match(src):
        return False
    if _universe is not None:
        return src in _universe.types or src in _universe.attributes
    return True


def _marker_line(text: str) -> int | None:
    """One-based line of the BEGIN_MODS marker in the buffer, or None if absent."""
    for idx, raw in enumerate(text.splitlines(), 1):
        if _MODS_MARKER in raw:
            return idx
    return None


def _parse_neverallow_output(output: str, buffer_path: str) -> list[tuple[int, str, str]]:
    """Extract (buffer_line, neverallow_text, source) for neverallow crossings whose triggering allow is in the
    buffer. secilc run without -N prints a block per violation:

        neverallow[x] check failed at <cil>:<line>[ from <hll>:<line>]*
          (neverallow[x] ...)
            <root>
            allow[x] at <file>:<line>[ from <hll>:<line>]*
              (allow[x] ...)

    Each header resets the current rule, so a block with no matching allow (secilc found the assertion failed but
    no CIL allow matched) contributes nothing and cannot bleed its rule into a later block. The source is the
    subject of the violating allow rule (the line below the 'allow at' line), NOT the header's ` from` chain
    (which is the assertion's .te origin, e.g. domain.te:571 -- a source location, not a declarable type).
    Only allow-at lines naming buffer_path are kept, so
    pre-existing crossings elsewhere in the base policy are ignored. A derivation chain may carry several
    allow-at lines; each one in the buffer is reported."""
    results: list[tuple[int, str, str]] = []
    cur_na: str | None = None
    lines = output.splitlines()
    for i, raw in enumerate(lines):
        header = _NA_HEADER_RE.match(raw)
        if header:
            cur_na = lines[i + 1].strip() if i + 1 < len(lines) else ''
            continue
        at = _NA_ALLOW_AT_RE.match(raw)
        if at and cur_na and at.group(1) == buffer_path:
            # Source = the subject of the violating allow rule, printed on the line BELOW the 'allow at' line.
            # NOT the neverallow header's ` from` chain: that is the assertion's .te origin (e.g.
            # system/sepolicy/public/domain.te:571), a source location, not a declarable type -- using it
            # emitted unresolvable carves like (not (.../domain.te:571)). An empty src (rule line unparsed) is
            # left for the carve layer to reject rather than emitting (not ()).
            src = ''
            if i + 1 < len(lines):
                m = _NA_ALLOW_RULE_RE.match(lines[i + 1])
                if m:
                    src = m.group(1)
            results.append((int(at.group(2)), cur_na, src))
    return results


def _neverallow_scan_cil(uri: str, text: str) -> list[lsp.Diagnostic]:
    """Second secilc pass, WITHOUT -N, surfacing neverallow crossings as non-error diagnostics.

    Severity follows scope, per the design: a crossing from a rule below the sepinject BEGIN_MODS marker (the
    user's mods) is a Warning; one above it, or anywhere in a base file that carries no marker, is Information;
    a novel fragment that is not one of the base CILs is wholly the user's intention, so all its crossings are
    Warnings. The invocation matches the compile check but drops -N, so secilc runs neverallow checking; the
    build "fails" by design when crossings exist and the output is parsed regardless. Strictly best-effort."""
    if not text.strip():
        return []
    basename = uri.split('?', 1)[0].split('#', 1)[0].rstrip('/').rsplit('/', 1)[-1]
    bases = _bases_for(uri)
    is_base = basename in {Path(c).name for c in bases}
    marker = _marker_line(text) if is_base else None
    tmp = None
    try:
        tmp = tempfile.mkdtemp(prefix='sepolicy_lsp_nacheck_')
        buffer_cil = Path(tmp) / 'buffer.cil'
        buffer_cil.write_text(text)
        out_bin = Path(tmp) / 'out.bin'
        base_cils = [c for c in bases if Path(c).exists()
                     and not (is_base and Path(c).name == basename)]
        cmd = [_secilc_path, '-M', 'true', '-G', '-c', str(_secilc_policyvers),
               *base_cils, str(buffer_cil), '-o', str(out_bin), '-f', '/dev/null']
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=120,
                                stdin=subprocess.DEVNULL, env=clean_env())
        output = (result.stderr or '') + '\n' + (result.stdout or '')
        hits = _parse_neverallow_output(output, str(buffer_cil))

        diagnostics: list[lsp.Diagnostic] = []
        buf_lines = text.splitlines()
        _na_crossings[uri] = {}                           # replace this buffer's cached crossings for the fix
        seen: set[tuple[int, str]] = set()
        for fline, na_text, src in hits:
            key = (fline, na_text)                        # one allow may reach a neverallow by several chains
            if key in seen:
                continue
            seen.add(key)
            line = max(0, fline - 1)
            _na_crossings[uri].setdefault(line, []).append((na_text, src))
            end_char = max(1, len(buf_lines[line])) if line < len(buf_lines) else 1
            below_marker = marker is not None and fline > marker
            user_scope = below_marker or not is_base          # a novel fragment is wholly the user's intention
            if user_scope:
                severity = lsp.DiagnosticSeverity.Warning
                label = 'This mod crosses a neverallow'
            else:
                severity = lsp.DiagnosticSeverity.Information
                label = 'Crosses a neverallow (stock / in-place rewrite)'
            src_note = f'\n(from {src})' if src else ''
            diagnostics.append(lsp.Diagnostic(
                range=lsp.Range(start=lsp.Position(line=line, character=0),
                                end=lsp.Position(line=line, character=end_char)),
                severity=severity,
                source='sepolicy-lsp/neverallow',
                message=f'{label}:\n{na_text}{src_note}',
                # Structured crossing payload for the carve quick-fix: the crossed rule and the source that
                # triggered it, so the code action rebuilds the carve-out without re-parsing the message prose.
                data={'kind': 'neverallow-crossing', 'na_text': na_text, 'src': src},
            ))
        return diagnostics
    except Exception as e:
        log.debug('neverallow scan skipped: %s', e)
        return []
    finally:
        if tmp:
            import shutil as _shutil
            _shutil.rmtree(tmp, ignore_errors=True)


def _secilc_check(text: str) -> list[lsp.Diagnostic]:
    """Compile-check a .te buffer. sepinject converts the parsed rules to a CIL fragment, which is then compiled
    against the loaded base policy by `_compile_cil_fragment`."""
    sep = _import_sepinject()
    if sep is None:
        return []

    te_path = None
    try:
        with tempfile.NamedTemporaryFile(mode='w', suffix='.te', delete=False, prefix='sepolicy_lsp_') as f:
            f.write(text)
            te_path = f.name

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
            rules = sep.parse_te_file(te_path)
            fragment = sep.rules_to_cil(rules)
        return _compile_cil_fragment(fragment)
    except Exception as e:
        log.debug('secilc check skipped: %s', e)
        return []
    finally:
        if te_path:
            Path(te_path).unlink(missing_ok=True)


def _check_semantics(text: str) -> list[lsp.Diagnostic]:
    """Check for unknown types, classes, and permissions in .te rules."""
    diagnostics = []
    lines = text.splitlines()

    av_pattern = re.compile(
        r'^\s*(allow|auditallow|dontaudit|neverallow)\s+'
        r'(\S+)\s+'
        r'(\S+):(\S+)\s+'
        r'\{([^}]*)\}'
    )

    for i, line in enumerate(lines):
        stripped = line.strip()
        if not stripped or stripped.startswith('#'):
            continue

        m = av_pattern.match(stripped)
        if not m:
            continue

        source = m.group(2)
        target = m.group(3)
        cls = m.group(4)
        perms_str = m.group(5)

        # Check source type/attribute.
        if source != 'self' and source not in _universe.all_names:
            col = line.index(source)
            diagnostics.append(lsp.Diagnostic(
                range=lsp.Range(
                    start=lsp.Position(line=i, character=col),
                    end=lsp.Position(line=i, character=col + len(source)),
                ),
                severity=lsp.DiagnosticSeverity.Warning,
                source='sepolicy-lsp',
                message=f'Unknown type or attribute: {source}',
            ))

        # Check target type/attribute.
        if target != 'self' and target not in _universe.all_names:
            try:
                col = line.index(target, line.index(source) + len(source))
            except ValueError:
                col = 0
            diagnostics.append(lsp.Diagnostic(
                range=lsp.Range(
                    start=lsp.Position(line=i, character=col),
                    end=lsp.Position(line=i, character=col + len(target)),
                ),
                severity=lsp.DiagnosticSeverity.Warning,
                source='sepolicy-lsp',
                message=f'Unknown type or attribute: {target}',
            ))

        # Check class (with macro expansion).
        valid_classes = _universe.class_names()
        expanded_classes = set()
        if cls in _universe.class_macros:
            for c in _universe.class_macros[cls].split():
                if c in _universe.class_macros:
                    expanded_classes.update(_universe.class_macros[c].split())
                else:
                    expanded_classes.add(c)
        else:
            expanded_classes.add(cls)

        for ec in expanded_classes:
            if ec not in valid_classes and ec not in _universe.class_macros:
                try:
                    col = line.index(cls)
                except ValueError:
                    col = 0
                diagnostics.append(lsp.Diagnostic(
                    range=lsp.Range(
                        start=lsp.Position(line=i, character=col),
                        end=lsp.Position(line=i, character=col + len(cls)),
                    ),
                    severity=lsp.DiagnosticSeverity.Warning,
                    source='sepolicy-lsp',
                    message=f'Unknown class: {ec}',
                ))
                break

        # Check permissions.
        all_valid_perms = set()
        for ec in expanded_classes:
            all_valid_perms |= _universe.permissions_for_class(ec)
        all_perm_macros = set(_universe.perm_macros.keys())

        perms = perms_str.split()
        try:
            perm_start = line.index('{') + 1
        except ValueError:
            perm_start = 0
        for perm in perms:
            if perm in all_perm_macros:
                continue
            if perm not in all_valid_perms:
                try:
                    perm_col = line.index(perm, perm_start)
                except ValueError:
                    continue
                diagnostics.append(lsp.Diagnostic(
                    range=lsp.Range(
                        start=lsp.Position(line=i, character=perm_col),
                        end=lsp.Position(line=i, character=perm_col + len(perm)),
                    ),
                    severity=lsp.DiagnosticSeverity.Warning,
                    source='sepolicy-lsp',
                    message=f'Unknown permission "{perm}" for class {cls}',
                ))

    return diagnostics


# ---------------------------------------------------------------------------
# Code Actions
# ---------------------------------------------------------------------------

@server.feature(
    lsp.TEXT_DOCUMENT_CODE_ACTION,
    lsp.CodeActionOptions(code_action_kinds=[lsp.CodeActionKind.QuickFix])
)
def on_code_action(params: lsp.CodeActionParams) -> list[lsp.CodeAction]:
    """Offer quick-fix code actions for diagnostics."""
    actions: list[lsp.CodeAction] = []
    uri = params.text_document.uri
    text = _documents.get(uri, '')

    for diag in params.context.diagnostics:
        if diag.source != 'sepolicy-lsp':
            continue

        if 'Missing semicolon' in diag.message:
            line = diag.range.end.line
            col = diag.range.end.character
            actions.append(lsp.CodeAction(
                title='Add missing semicolon',
                kind=lsp.CodeActionKind.QuickFix,
                diagnostics=[diag],
                edit=lsp.WorkspaceEdit(
                    changes={
                        uri: [lsp.TextEdit(
                            range=lsp.Range(
                                start=lsp.Position(line=line, character=col),
                                end=lsp.Position(line=line, character=col),
                            ),
                            new_text=';',
                        )]
                    }
                ),
            ))

        if diag.message.startswith('Unknown type or attribute:'):
            unknown_name = diag.message.split(': ', 1)[1]
            actions.append(lsp.CodeAction(
                title=f'Declare type {unknown_name}',
                kind=lsp.CodeActionKind.QuickFix,
                diagnostics=[diag],
                edit=lsp.WorkspaceEdit(
                    changes={
                        uri: [lsp.TextEdit(
                            range=lsp.Range(
                                start=lsp.Position(line=0, character=0),
                                end=lsp.Position(line=0, character=0),
                            ),
                            new_text=f'type {unknown_name};\n',
                        )]
                    }
                ),
            ))

    actions.extend(_carve_neverallow_code_actions(uri, text, params.range, params.context.diagnostics))
    actions.extend(_create_app_domain_code_actions(uri, text, params.range))

    if _sepinject_path and _universe and _cil_paths:
        actions.extend(_neverallow_code_actions(uri, text, params))

    return actions
# (gating uses _sepinject_path as a cheap presence check; the command itself imports sepinject lazily.)


def _carve_neverallow_code_actions(uri: str, text: str, rng, diagnostics=None) -> list:
    """Quick-fix: carve out the source(s) of every neverallow crossing on the triggering allow.

    Crossings are read from the server-side cache the neverallow scan populated (keyed by buffer line), for the
    lines the code-action request covers -- not from the diagnostics the client echoes back, because the custom
    `data` field is not reliably round-tripped (Kate/KTextEditor drops it). Any echoed diagnostics that DO carry
    data are merged in as a bonus. Offers a minimal carve (subtract the crossing type) and a broad carve
    (subtract the domain attribute -- the neutering hammer, labelled as such); both resolve every crossing on
    the allow in one flat pass. Returns an empty list when no crossing covers the request or the engine is
    unavailable. na_autofix is imported from the repo root relative to this server, independent of sepinject.
    """
    cached = _na_crossings.get(uri, {})
    lo, hi = sorted((rng.start.line, rng.end.line))
    seen: set = set()
    crossings: list = []
    gate_skipped = 0
    gated_srcs: list = []                                  # rejected sources, surfaced when every crossing is gated
    diags: list = []

    def _add(na_text, src):
        nonlocal gate_skipped
        if (na_text, src) in seen:
            return
        seen.add((na_text, src))
        if _is_declared_symbol(src):                       # gate: never carve against an undeclared symbol
            crossings.append((na_text, src))
        else:
            gate_skipped += 1                              # e.g. a stale (not (<file>:<line>)) or empty src
            gated_srcs.append(src or '<empty>')

    for ln in range(lo, hi + 1):
        for na_text, src in cached.get(ln, []):
            _add(na_text, src)
    for d in (diagnostics or []):                         # bonus for clients that do round-trip data
        if getattr(d, 'source', None) != 'sepolicy-lsp/neverallow':
            continue
        data = getattr(d, 'data', None)
        if isinstance(data, dict) and 'na_text' in data:
            _add(data['na_text'], data.get('src') or '')
            diags.append(d)
    if not crossings:
        # Every crossing on these lines was gated. Surface it rather than returning silence: the per-action
        # "N unresolved sources" note is built only alongside a surviving carve, so a fully gated line would
        # otherwise show nothing and read as "no crossing here". The log records the full set for diagnosis; the
        # informational action makes the absence visible in the menu beside the clone action.
        if gate_skipped:
            uniq = sorted(set(gated_srcs))
            log.info('carve: %d crossing(s) on buffer lines %d-%d have no carveable source '
                     '(not declared in the loaded universe): %s', gate_skipped, lo, hi, ', '.join(uniq))
            shown = ', '.join(uniq[:5]) + ('…' if len(uniq) > 5 else '')
            return [lsp.CodeAction(
                title=f'No safe carve here: {gate_skipped} crossing source(s) unresolvable ({shown})',
                kind=lsp.CodeActionKind.QuickFix,
                diagnostics=diags or None,
            )]
        return []

    try:
        root = str(Path(__file__).resolve().parents[1] / 'sepinject')   # na_autofix / domain_clone now live under sepinject/
        if root not in sys.path:
            sys.path.insert(0, root)
        import na_autofix
    except Exception as e:
        log.debug('na_autofix unavailable: %s', e)
        return []

    lines = text.split('\n')
    full = lsp.Range(start=lsp.Position(line=0, character=0),
                     end=lsp.Position(line=max(0, len(lines) - 1), character=len(lines[-1]) if lines else 0))
    actions = []
    for mode in ('minimal', 'broad'):
        res = na_autofix.carve(text, crossings, mode=mode)
        if res.text == text or not res.applied:
            continue
        n = len(res.applied)
        plural = 's' if n != 1 else ''
        if mode == 'minimal':
            title = f'Carve out crossing source ({n} carve{plural}, minimal)'
        else:
            title = f'Carve out all of domain ({n} carve{plural}, broad — neuters the neverallow)'
        extra = []
        if res.skipped:
            extra.append(f'{len(res.skipped)} skipped')
        if gate_skipped:
            extra.append(f'{gate_skipped} unresolved source{"s" if gate_skipped != 1 else ""}')
        if extra:
            title += '; ' + ', '.join(extra)
        actions.append(lsp.CodeAction(
            title=title,
            kind=lsp.CodeActionKind.QuickFix,
            diagnostics=diags,
            edit=lsp.WorkspaceEdit(changes={uri: [lsp.TextEdit(range=full, new_text=res.text)]}),
        ))
    return actions


def _domain_under_cursor(text: str, rng) -> Optional[str]:
    """The domain-like identifier at the request position, or None.

    Returns the token under the cursor only when it is a flat member of `domain` or `appdomain` -- a domain
    whose app-attribute memberships can be mirrored -- so the create-domain action does not surface on
    arbitrary words. A selection is honored when it is a single identifier.
    """
    lines = text.split('\n')
    line_no = rng.start.line
    if line_no < 0 or line_no >= len(lines):
        return None
    line = lines[line_no]
    word = None
    if rng.end.line == line_no and rng.end.character > rng.start.character:
        sel = line[rng.start.character:rng.end.character].strip()
        if re.fullmatch(r'\w+', sel or ''):
            word = sel
    if word is None:
        col = min(rng.start.character, len(line))
        left = col
        while left > 0 and (line[left - 1].isalnum() or line[left - 1] == '_'):
            left -= 1
        right = col
        while right < len(line) and (line[right].isalnum() or line[right] == '_'):
            right += 1
        word = line[left:right]
    if not word or not re.fullmatch(r'\w+', word):
        return None
    tok = r'(?<![\w])' + re.escape(word) + r'(?![\w])'
    for attr in ('domain', 'appdomain'):
        if re.search(r'\(typeattributeset ' + attr + r' \([^()]*' + tok + r'[^()]*\)\)', text):
            return word
    return None


def _create_app_domain_code_actions(uri: str, text: str, rng) -> list:
    """Quick action: scaffold a new app domain cloned from the domain under the cursor.

    Appends, at the file tail, a placeholder `<src>_clone` type with the source's named attribute memberships
    mirrored (so attribute-scoped allows apply to the clone), the source's type-direct rules as a commented
    delta, and a commented cross-file wiring block. The operator renames the placeholder and fills the wiring.
    domain_clone is imported from the repo root, independent of sepinject.
    """
    src = _domain_under_cursor(text, rng)
    if not src:
        return []
    try:
        root = str(Path(__file__).resolve().parents[1] / 'sepinject')
        if root not in sys.path:
            sys.path.insert(0, root)
        import domain_clone
    except Exception as e:
        log.debug('domain_clone unavailable: %s', e)
        return []
    placeholder = 'NEW_APP_DOMAIN'
    hint = f'rename {placeholder} below to your domain name (unique token; a find-replace is safe)'
    res = domain_clone.clone_app_domain(text, src, placeholder, rename_hint=hint)
    if res.error or not res.block:
        return []
    lines = text.split('\n')
    eof = lsp.Position(line=max(0, len(lines) - 1), character=len(lines[-1]) if lines else 0)
    rng = lsp.Range(start=eof, end=eof)
    n = len(res.mirrored_attrs)
    title = f'Create app domain from {src} ({n} attribute{"s" if n != 1 else ""} mirrored)'

    if _client_supports_snippet_edits():
        # One mirrored tabstop at every placeholder occurrence: the operator types the name once and the
        # type decl, memberships, and commented delta all fill together -- no find-replace, no collision.
        # The block contains no $, }, or backslash, so no snippet escaping is needed beyond the tabstops.
        snippet = re.sub(r'(?<![\w])' + placeholder + r'(?![\w])',
                         '${1:' + placeholder + '}', res.block)
        edit = lsp.WorkspaceEdit(document_changes=[lsp.TextDocumentEdit(
            text_document=lsp.OptionalVersionedTextDocumentIdentifier(uri=uri, version=None),
            edits=[lsp.SnippetTextEdit(range=rng, snippet=lsp.StringValue(value=snippet))])])
    else:
        edit = lsp.WorkspaceEdit(changes={uri: [lsp.TextEdit(range=rng, new_text=res.block)]})

    return [lsp.CodeAction(title=title, kind=lsp.CodeActionKind.QuickFix, edit=edit)]


def _client_supports_snippet_edits() -> bool:
    """True when the client advertised workspace.workspaceEdit.snippetEditSupport, so a SnippetTextEdit with a
    mirrored tabstop can be returned. Defaults to False (literal placeholder) when capabilities are absent."""
    try:
        we = server.client_capabilities.workspace.workspace_edit
        return bool(we.snippet_edit_support)
    except Exception:
        return False


def _neverallow_code_actions(
    uri: str, text: str, params: lsp.CodeActionParams
) -> list[lsp.CodeAction]:
    """Offer neverallow conflict check for allow rules under the cursor."""
    actions = []

    start_line = params.range.start.line
    end_line = params.range.end.line
    lines = text.splitlines()

    for i in range(start_line, min(end_line + 1, len(lines))):
        line = lines[i].strip()
        if not line.startswith('allow '):
            continue
        actions.append(lsp.CodeAction(
            title=f'Check neverallow conflicts (line {i + 1})',
            kind=lsp.CodeActionKind.QuickFix,
            command=lsp.Command(
                title='Check neverallow conflicts',
                command='sepolicy.checkNeverallow',
                arguments=[uri, i],
            ),
        ))

    return actions


# ---------------------------------------------------------------------------
# Custom commands
# ---------------------------------------------------------------------------

@server.command('sepolicy.checkNeverallow')
def cmd_check_neverallow(params: list):
    """Check whether the allow rule on a given line conflicts with any neverallow in the loaded CIL.

    sepinject's neverallow logic is invoked in-process: the rule text is parsed with `parse_te_file`, then
    `find_neverallow_conflicts` scans the CIL files. Both helpers print progress, so their output is captured
    to keep the JSON-RPC channel clean in stdio mode.
    """
    if len(params) < 2:
        return
    uri = params[0]
    line_num = params[1]
    text = _documents.get(uri, '')
    lines = text.splitlines()

    if line_num >= len(lines):
        return

    rule_line = lines[line_num].strip()
    sep = _import_sepinject()
    if sep is None or not _bases_for(uri):
        _notify('sepolicy-lsp: sepinject or CIL files not configured for neverallow checks.',
                lsp.MessageType.Warning)
        return

    with tempfile.NamedTemporaryFile(
        mode='w', suffix='.te', delete=False, prefix='sepolicy_lsp_'
    ) as f:
        f.write(rule_line + '\n')
        te_path = f.name

    try:
        cil_paths = [(f'cil{i}', Path(p)) for i, p in enumerate(_bases_for(uri))]
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
            rules = sep.parse_te_file(te_path)
            allow_rules = [r for r in rules if getattr(r, 'op', '') == 'allow']
            conflicts, _attr_map, _all_types = sep.find_neverallow_conflicts(allow_rules, cil_paths)

        if not allow_rules:
            _notify(f'Line {line_num + 1} is not an allow rule; nothing to check.')
            return
        if not conflicts:
            _notify(f'No neverallow conflicts for line {line_num + 1}.')
            return

        report_lines = [f'{len(conflicts)} neverallow conflict(s) for line {line_num + 1}:']
        for c in conflicts[:10]:
            na = c.neverallow
            where = f'{Path(na.cil_path).name}:{na.line_no}'
            perms = ' '.join(sorted(c.matched_perms)) or '(class-wide)'
            report_lines.append(f'  • {c.rule.src} {c.rule.tgt}:{c.rule.cls} {{ {perms} }} vs {where}')
        _notify('\n'.join(report_lines), lsp.MessageType.Warning)
    except Exception as e:
        log.exception('neverallow check failed')
        _notify(f'sepolicy-lsp: neverallow check failed: {e}', lsp.MessageType.Error)
    finally:
        Path(te_path).unlink(missing_ok=True)


# --- edit-history commands -------------------------------------------------

@server.command('sepolicy.history.status')
def cmd_history_status(params: list):
    if _session is not None:
        _notify(_session.status())


@server.command('sepolicy.history.diff')
def cmd_history_diff(params: list):
    # Optional first argument: a document URI to scope the log to one file.
    uri = params[0] if params else None
    if _session is not None:
        _notify(_session.diff(uri))


@server.command('sepolicy.history.path')
def cmd_history_path(params: list):
    if _session is not None:
        _notify(f'Edit history repo: {_session.history_path()}')


@server.command('sepolicy.reloadUniverse')
def cmd_reload_universe(params: list):
    """Reload the policy universe from CIL files."""
    global _universe
    if _cil_paths:
        _universe = load_from_cil_paths(_cil_paths)
        server.window_show_message(lsp.ShowMessageParams(
            type=lsp.MessageType.Info,
            message=(
                f'Reloaded: {len(_universe.types)} types, '
                f'{len(_universe.attributes)} attributes, '
                f'{len(_universe.classes)} classes')))
    else:
        server.window_show_message(lsp.ShowMessageParams(
            type=lsp.MessageType.Warning,
            message='No CIL paths configured'))


# ---------------------------------------------------------------------------
# Hover
# ---------------------------------------------------------------------------

@server.feature(lsp.TEXT_DOCUMENT_HOVER)
def on_hover(params: lsp.HoverParams) -> Optional[lsp.Hover]:
    """Show type/attribute/class info on hover."""
    if not _universe:
        return None

    uri = params.text_document.uri
    text = _documents.get(uri, '')
    lines = text.splitlines()
    line = params.position.line
    char = params.position.character

    if line >= len(lines):
        return None

    current_line = lines[line]

    # Extract the word under the cursor.
    word_start = char
    word_end = char
    while word_start > 0 and re.match(r'[\w]', current_line[word_start - 1]):
        word_start -= 1
    while word_end < len(current_line) and re.match(r'[\w]', current_line[word_end]):
        word_end += 1
    word = current_line[word_start:word_end]

    if not word:
        return None

    parts = []

    if word in _universe.types:
        ti = _universe.types[word]
        attrs = sorted(ti.attributes)
        parts.append(f'**Type**: `{word}`')
        if _hover_all_attrs:
            shown, generated = attrs, []
        else:
            # Generated attributes (base_typeattr_*, sepinject_aux_*) are collapsed to a count: their names are
            # meaningless, and their value -- the member types -- is read by hovering the attribute itself.
            shown = [a for a in attrs if not _is_generated_attr(a)]
            generated = [a for a in attrs if _is_generated_attr(a)]
        if shown:
            parts.append(f'Attributes: {", ".join(f"`{a}`" for a in shown)}')
        if generated:
            parts.append(f'_+{len(generated)} generated (base_typeattr_*, sepinject_aux_*)_')

    if word in _universe.attributes:
        ai = _universe.attributes[word]
        members = sorted(ai.members)
        parts.append(f'**Attribute**: `{word}` ({len(members)} types)')
        if members:
            parts.append(f'Members: {", ".join(f"`{m}`" for m in members)}')

    if word in _universe.classes:
        perms = sorted(_universe.permissions_for_class(word))
        parts.append(f'**Class**: `{word}` ({len(perms)} permissions)')
        if perms:
            parts.append(f'Permissions: {", ".join(f"`{p}`" for p in perms)}')

    if word in _universe.perm_macros:
        exp = _universe.perm_macros[word]
        parts.append(f'**Permission macro**: `{word}`')
        parts.append(f'Expands to: `{exp}`')

    if word in _universe.class_macros:
        exp = _universe.class_macros[word]
        parts.append(f'**Class macro**: `{word}`')
        parts.append(f'Expands to: `{exp}`')

    if word in _universe.te_macros:
        parts.append(f'**TE macro**: `{word}(domain)`')

    if not parts:
        return None

    return lsp.Hover(
        contents=lsp.MarkupContent(
            kind=lsp.MarkupKind.Markdown,
            value='\n\n'.join(parts),
        ),
        range=lsp.Range(
            start=lsp.Position(line=line, character=word_start),
            end=lsp.Position(line=line, character=word_end),
        ),
    )


# ---------------------------------------------------------------------------
# Document symbols (outline)
# ---------------------------------------------------------------------------

_GENERATED_ATTR_RE = re.compile(r'base_typeattr_\d')


def _is_generated_attr(name: str) -> bool:
    """A compiler- or sepinject-generated attribute whose name carries no meaning.

    secilc emits base_typeattr_<n> for every anonymous attribute expression; sepinject emits sepinject_aux_*
    wrappers around them. Both are noise in a type's attribute list (the value is the member set, read by
    hovering the attribute), so hover collapses them to a count.
    """
    return name.startswith('sepinject_aux_') or bool(_GENERATED_ATTR_RE.match(name))


# A CIL declaration (type/typeattribute/typealias/macro/block). typeattributeset is intentionally excluded: it
# assigns members rather than declaring a symbol. Alternation backtracks, so typeattributeset does not match.
_SYM_DECL_RE = re.compile(r'^\s*\((type|typeattribute|typealias|macro|block)\s+([^\s()]+)')
# A CIL access-vector rule; group 2 is the subject domain, group 3 the target type.
_SYM_RULE_RE = re.compile(
    r'^\s*\((allow|allowx|dontaudit|dontauditx|auditallow|neverallow|neverallowx)\s+([^\s()]+)\s+([^\s()]+)')

_SYM_KIND = {
    'type': lsp.SymbolKind.Class,
    'typeattribute': lsp.SymbolKind.Interface,
    'typealias': lsp.SymbolKind.Variable,
    'macro': lsp.SymbolKind.Function,
    'block': lsp.SymbolKind.Namespace,
}
_SYM_GROUP_LABEL = {
    'type': 'Types', 'typeattribute': 'Attributes', 'typealias': 'Aliases',
    'macro': 'Macros', 'block': 'Blocks',
}


def _ds_leaf(name: str, kind, line0: int, line_text: str, detail: str = '') -> 'lsp.DocumentSymbol':
    """A leaf symbol anchored at one line. The full-line range makes the whole line the clickable target; the
    selection range is the name token."""
    end = max(1, len(line_text))
    col = line_text.find(name)
    if col < 0:
        col = 0
    return lsp.DocumentSymbol(
        name=name, kind=kind, detail=detail,
        range=lsp.Range(lsp.Position(line0, 0), lsp.Position(line0, end)),
        selection_range=lsp.Range(lsp.Position(line0, col), lsp.Position(line0, col + len(name))),
        children=[])


def _span_of(nodes: list) -> Optional['lsp.Range']:
    """Smallest range enclosing every node, so a parent range contains its children as the protocol requires."""
    if not nodes:
        return None
    first = min(n.range.start.line for n in nodes)
    last_line = max(n.range.end.line for n in nodes)
    last_char = max((n.range.end.character for n in nodes if n.range.end.line == last_line), default=1)
    return lsp.Range(lsp.Position(first, 0), lsp.Position(last_line, last_char))


def _ds_group(label: str, kind, children: list) -> Optional['lsp.DocumentSymbol']:
    """A grouping node (e.g. "Types (12)") whose range encloses its children. None when empty."""
    span = _span_of(children)
    if span is None:
        return None
    return lsp.DocumentSymbol(
        name=f'{label} ({len(children)})', kind=kind, range=span,
        selection_range=lsp.Range(span.start, lsp.Position(span.start.line, span.start.character + 1)),
        children=children)


def _parse_cil_symbols(text: str):
    """Scan the buffer once, bucketing declarations and rule-subjects by section (above/below BEGIN_MODS)."""
    lines = text.splitlines()
    m = _marker_line(text)
    marker0 = (m - 1) if m is not None else None

    def empty():
        return {'type': [], 'typeattribute': [], 'typealias': [], 'macro': [], 'block': [], 'domains': {}}

    buckets = {'all': empty(), 'work': empty(), 'stock': empty()}

    def which(i0: int) -> str:
        if marker0 is None:
            return 'all'
        return 'work' if i0 > marker0 else 'stock'

    for i0, raw in enumerate(lines):
        md = _SYM_DECL_RE.match(raw)
        if md:
            kw, name = md.group(1), md.group(2)
            buckets[which(i0)][kw].append(_ds_leaf(name, _SYM_KIND[kw], i0, raw))
            continue
        mr = _SYM_RULE_RE.match(raw)
        if mr:
            subject, target = mr.group(2), mr.group(3)
            after = raw.find(target, raw.find(subject) + len(subject))
            detail = raw[after + len(target):].strip().rstrip(')').strip()[:60] if after >= 0 else ''
            buckets[which(i0)]['domains'].setdefault(subject, []).append(
                _ds_leaf(target, lsp.SymbolKind.Field, i0, raw, detail=detail))
    return buckets, marker0


def _build_section_nodes(bucket) -> list:
    """Kind-grouped nodes for one section: Types/Attributes/Aliases/Macros/Blocks, then Domains (rule subjects,
    each expanding to its rules). Grouping keeps the outline compact even when a client auto-expands it."""
    nodes = []
    for kw in ('type', 'typeattribute', 'typealias', 'macro', 'block'):
        g = _ds_group(_SYM_GROUP_LABEL[kw], _SYM_KIND[kw], bucket[kw])
        if g:
            nodes.append(g)
    domain_nodes = []
    for subject in sorted(bucket['domains']):
        rules = bucket['domains'][subject]
        span = _span_of(rules)
        domain_nodes.append(lsp.DocumentSymbol(
            name=f'{subject} ({len(rules)})', kind=lsp.SymbolKind.Namespace, range=span,
            selection_range=lsp.Range(span.start, lsp.Position(span.start.line, span.start.character + 1)),
            children=rules))
    dg = _ds_group('Domains', lsp.SymbolKind.Namespace, domain_nodes)
    if dg:
        nodes.append(dg)
    return nodes


def _bucket_total(bucket) -> int:
    """Total symbol count in one section: declarations of every kind plus the rules under every domain subject."""
    return (sum(len(bucket[k]) for k in ('type', 'typeattribute', 'typealias', 'macro', 'block'))
            + sum(len(v) for v in bucket['domains'].values()))


def _count_only_nodes(bucket) -> list:
    """Childless count nodes for a section too large to enumerate safely: one per declaration kind, then Domains,
    each labelled with its count. Keeps the outline informative while bounding the nodes handed to the client,
    whose tree widget can exhaust its stack on a very large symbol set. The leaves are already built, so the span
    is exact; only the children are withheld."""
    nodes = []
    for kw in ('type', 'typeattribute', 'typealias', 'macro', 'block'):
        leaves = bucket[kw]
        span = _span_of(leaves)
        if span is not None:
            nodes.append(lsp.DocumentSymbol(
                name=f'{_SYM_GROUP_LABEL[kw]} ({len(leaves)})', kind=_SYM_KIND[kw], range=span,
                selection_range=lsp.Range(span.start, lsp.Position(span.start.line, span.start.character + 1)),
                children=[]))
    dom = bucket['domains']
    if dom:
        span = _span_of([r for rules in dom.values() for r in rules])
        if span is not None:
            nodes.append(lsp.DocumentSymbol(
                name=f'Domains ({len(dom)})', kind=lsp.SymbolKind.Namespace, range=span,
                selection_range=lsp.Range(span.start, lsp.Position(span.start.line, span.start.character + 1)),
                children=[]))
    return nodes


def _decls_only_nodes(bucket) -> list:
    """Declaration leaves enumerated and navigable (Types/Attributes/Aliases/Macros/Blocks), with the
    Domains/rules subtree collapsed to one childless count node. The per-domain rules are what explode the node
    count, so only they are withheld; the declarations -- the useful jump targets, mostly in the stock section --
    stay reachable. A larger node budget than counts-only, chosen deliberately via --symbols-stock-mode."""
    nodes = []
    for kw in ('type', 'typeattribute', 'typealias', 'macro', 'block'):
        g = _ds_group(_SYM_GROUP_LABEL[kw], _SYM_KIND[kw], bucket[kw])
        if g:
            nodes.append(g)
    dom = bucket['domains']
    if dom:
        span = _span_of([r for rules in dom.values() for r in rules])
        if span is not None:
            nodes.append(lsp.DocumentSymbol(
                name=f'Domains ({len(dom)})', kind=lsp.SymbolKind.Namespace, range=span,
                selection_range=lsp.Range(span.start, lsp.Position(span.start.line, span.start.character + 1)),
                children=[]))
    return nodes


def _reduced_section_nodes(bucket) -> list:
    """The size-reduced outline for an oversized section, per --symbols-stock-mode: enumerated declarations with
    rules collapsed ('declarations'), or childless counts only ('counts')."""
    if _symbols_stock_mode == 'counts':
        return _count_only_nodes(bucket)
    return _decls_only_nodes(bucket)


def _document_symbols(text: str) -> list:
    """Build the outline. Without a BEGIN_MODS marker the buffer is one section. With one, the user's mods (below
    the marker) come first and expanded-friendly, then a stock section (above) that --symbols-no-stock reduces to
    a count. Fold state is the client's to decide; working-first keeps the mods reachable regardless."""
    buckets, marker0 = _parse_cil_symbols(text)
    if marker0 is None:
        if _bucket_total(buckets['all']) > _symbols_max_nodes:
            return _reduced_section_nodes(buckets['all'])        # oversized: reduce per --symbols-stock-mode
        return _build_section_nodes(buckets['all'])

    out = []
    # The working section is bounded by the same budget as stock: a large mods region (hundreds of carve-out
    # attributes and their rules) otherwise serializes into a multi-megabyte documentSymbol reply that can crash
    # the client's tree widget. Over budget, rules collapse (per --symbols-stock-mode) while declarations stay
    # navigable.
    work_total = _bucket_total(buckets['work'])
    if work_total > _symbols_max_nodes:
        work_nodes = _reduced_section_nodes(buckets['work'])
        work_label = (f'Working mods: {work_total} symbols, rules collapsed'
                      if _symbols_stock_mode == 'declarations'
                      else f'Working mods: {work_total} symbols, collapsed')
    else:
        work_nodes = _build_section_nodes(buckets['work'])
        work_label = 'Working mods'
    work_span = _span_of(work_nodes) or lsp.Range(lsp.Position(marker0, 0), lsp.Position(marker0, 1))
    out.append(lsp.DocumentSymbol(
        name=work_label, kind=lsp.SymbolKind.Module, range=work_span,
        selection_range=lsp.Range(work_span.start, work_span.start), children=work_nodes))

    if _symbols_include_stock:
        stock_total = _bucket_total(buckets['stock'])
        if stock_total > _symbols_max_nodes:
            stock_nodes = _reduced_section_nodes(buckets['stock'])   # oversized: reduce per --symbols-stock-mode
            label = (f'Stock (above BEGIN_MODS): {stock_total} symbols, rules collapsed'
                     if _symbols_stock_mode == 'declarations'
                     else f'Stock (above BEGIN_MODS): {stock_total} symbols, collapsed')
        else:
            stock_nodes = _build_section_nodes(buckets['stock'])
            label = 'Stock (above BEGIN_MODS)'
        stock_span = _span_of(stock_nodes)
        if stock_span is not None:
            out.append(lsp.DocumentSymbol(
                name=label, kind=lsp.SymbolKind.Module, range=stock_span,
                selection_range=lsp.Range(stock_span.start, stock_span.start), children=stock_nodes))
    else:
        total = (sum(len(buckets['stock'][k]) for k in ('type', 'typeattribute', 'typealias', 'macro', 'block'))
                 + sum(len(v) for v in buckets['stock']['domains'].values()))
        if total:
            top = lsp.Range(lsp.Position(0, 0), lsp.Position(max(0, marker0), 1))
            out.append(lsp.DocumentSymbol(
                name=f'Stock (above BEGIN_MODS): {total} symbols', kind=lsp.SymbolKind.Module, range=top,
                selection_range=lsp.Range(lsp.Position(0, 0), lsp.Position(0, 1)), children=[]))
    return out


@server.feature(lsp.TEXT_DOCUMENT_DOCUMENT_SYMBOL)
def on_document_symbol(params: lsp.DocumentSymbolParams):
    """Outline for a CIL buffer.

    Two layers keep the parse off the keystroke path: an unchanged buffer returns the exact cached tree, and a
    changed buffer within _symbols_debounce_ms of the last build returns that last (slightly stale) tree rather
    than re-parsing. A rebuild happens only once typing settles past the window. The response itself is always
    immediate; only the parse is throttled. The client drives request cadence; this bounds the work per request.
    """
    uri = params.text_document.uri
    if not _is_cil_uri(uri):
        return None
    text = _documents.get(uri, '')
    if not text.strip():
        return None
    key = hash(text)
    cached = _symbol_cache.get(uri)
    if cached and cached[0] == key:
        return cached[1]                                      # content unchanged -> exact result, no parse
    now = time.monotonic()
    if cached and (now - cached[2]) * 1000 < _symbols_debounce_ms:
        return cached[1]                                      # mid-burst -> last tree, defer the reparse
    syms = _document_symbols(text)
    _symbol_cache[uri] = (key, syms, now)
    return syms


# Go-to-definition and workspace symbol search operate over the open CIL buffers. Under the networked fetch the
# base policy is mirrored into a server-side cache whose paths the editing client cannot open, so the only
# client-resolvable locations are the documents the editor currently holds; a symbol declared only in a base file
# that is not open is therefore out of range.
_WORD_RE = re.compile(r'[A-Za-z_]\w*')
_WS_SYMBOL_CAP = 500


def _word_at(text: str, line0: int, char: int) -> Optional[str]:
    """The CIL identifier token spanning a cursor position, or None when the cursor is not on one."""
    lines = text.splitlines()
    if line0 < 0 or line0 >= len(lines):
        return None
    row = lines[line0]
    for m in _WORD_RE.finditer(row):
        if m.start() <= char <= m.end():
            return m.group(0)
    return None


def _decl_locations(text: str, uri: str, word: str) -> list['lsp.Location']:
    """Locations of every declaration of `word` (type/typeattribute/typealias/macro/block) in one buffer."""
    out: list[lsp.Location] = []
    for i, raw in enumerate(text.splitlines()):
        m = _SYM_DECL_RE.match(raw)
        if m and m.group(2) == word:
            col = max(0, raw.find(word))
            out.append(lsp.Location(
                uri=uri,
                range=lsp.Range(lsp.Position(i, col), lsp.Position(i, col + len(word)))))
    return out


@server.feature(lsp.TEXT_DOCUMENT_DEFINITION)
def on_definition(params: lsp.DefinitionParams):
    """Jump to a symbol's declaration. The active buffer is searched first; a declaration there wins, otherwise
    the other open CIL buffers are searched."""
    uri = params.text_document.uri
    if not _is_cil_uri(uri):
        return None
    text = _documents.get(uri, '')
    word = _word_at(text, params.position.line, params.position.character)
    if not word:
        return None
    here = _decl_locations(text, uri, word)
    if here:
        return here
    others: list[lsp.Location] = []
    for duri, dtext in _documents.items():
        if duri == uri or not _is_cil_uri(duri):
            continue
        others.extend(_decl_locations(dtext, duri, word))
    return others or None


@server.feature(lsp.WORKSPACE_SYMBOL)
def on_workspace_symbol(params: lsp.WorkspaceSymbolParams) -> list['lsp.SymbolInformation']:
    """Declarations across the open CIL buffers whose name contains the query (case-insensitive). An empty query
    lists declarations up to the result cap. Capped to bound the response on a large policy."""
    query = (params.query or '').lower()
    results: list[lsp.SymbolInformation] = []
    for duri, dtext in _documents.items():
        if not _is_cil_uri(duri):
            continue
        for i, raw in enumerate(dtext.splitlines()):
            m = _SYM_DECL_RE.match(raw)
            if not m:
                continue
            kw, name = m.group(1), m.group(2)
            if query and query not in name.lower():
                continue
            col = max(0, raw.find(name))
            results.append(lsp.SymbolInformation(
                name=name,
                kind=_SYM_KIND.get(kw, lsp.SymbolKind.Variable),
                location=lsp.Location(
                    uri=duri,
                    range=lsp.Range(lsp.Position(i, col), lsp.Position(i, col + len(name)))),
            ))
            if len(results) >= _WS_SYMBOL_CAP:
                return results
    return results


_IMPL_CAP = 1000


@server.feature(lsp.TEXT_DOCUMENT_IMPLEMENTATION)
def on_implementation(params: lsp.ImplementationParams):
    """On an attribute, the concrete types that bear it -- its resolved members -- located by their declarations
    in the open CIL buffers. Most results fall in the stock section. Returns nothing for a word that is not an
    attribute. Capped to bound the response on a broad attribute such as domain."""
    uri = params.text_document.uri
    if not _is_cil_uri(uri):
        return None
    text = _documents.get(uri, '')
    word = _word_at(text, params.position.line, params.position.character)
    if not word or _universe is None or word not in _universe.attributes:
        return None
    members = _universe.types_in_attribute(word)
    if not members:
        return None
    docs = [uri] + [u for u in _documents if u != uri and _is_cil_uri(u)]
    locations: list[lsp.Location] = []
    for member in sorted(members):
        if len(locations) >= _IMPL_CAP:
            break
        for duri in docs:
            locs = _decl_locations(_documents.get(duri, ''), duri, member)
            if locs:
                locations.extend(locs)
                break
    return locations or None


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def _serve_persistent(host: str, port: int) -> None:
    """Serve LSP over TCP without tearing down when a client disconnects.

    pygls' start_tcp ends the whole server the first time a client disconnects -- its per-connection handler
    calls self.shutdown(), which also shuts the thread pool, so it cannot be re-served. This daemon is instead
    connection-agnostic: a dropped connection is a non-event. Document-keyed state (the gitomic session, the
    loaded universe, the diagnostics and crossings caches) lives as process state, so a reconnect on the same
    port continues as the same client. The edit-history session is sealed per file by didClose, not by the
    connection; only SIGTERM/SIGINT ends the daemon, finalizing any still-open session first.
    """
    import asyncio
    import signal
    from pygls.server import run_async

    async def _run():
        loop = asyncio.get_running_loop()
        done = asyncio.Event()

        async def handle(reader, writer):
            log.info('client connected')
            server.protocol.set_writer(writer)
            # Fresh per-connection stop event: a client's own shutdown/exit must not latch a shared flag that
            # would then end every later connection.
            stop = asyncio.Event()
            server._stop_event = stop
            try:
                await run_async(stop_event=stop, reader=reader, protocol=server.protocol,
                                logger=log, error_handler=server.report_server_error)
            except (Exception, SystemExit):
                # SystemExit (not an Exception) is what a client `exit` raises via pygls' builtin handler; catching
                # it here, alongside ordinary errors, guarantees one connection's teardown never ends the daemon.
                # CancelledError/KeyboardInterrupt are intentionally left to propagate for normal shutdown.
                log.exception('lsp connection handler error')
            # Disconnect is a non-event: no shutdown, no finalize. The daemon stays up and re-accepts; the
            # session and caches persist for the next connection on this port.
            log.info('client disconnected; daemon persists, awaiting reconnect')
            try:
                writer.close()
            except Exception:
                pass

        srv = await asyncio.start_server(handle, host, port, reuse_address=True)
        log.info('persistent LSP serving on %s:%s (connection-agnostic)', host, port)

        def _finalize_and_stop():
            log.info('signal received; finalizing open session and stopping daemon')
            if _session is not None:
                try:
                    _session.shutdown()
                except Exception:
                    log.exception('session finalize on signal failed')
            done.set()

        for sig in (signal.SIGTERM, signal.SIGINT):
            try:
                loop.add_signal_handler(sig, _finalize_and_stop)
            except (NotImplementedError, RuntimeError):
                pass

        async with srv:
            serve_task = asyncio.ensure_future(srv.serve_forever())
            await done.wait()
            serve_task.cancel()
            try:
                await serve_task
            except asyncio.CancelledError:
                pass

    asyncio.run(_run())


def main():
    global _universe, _cil_paths, _sepinject_path, _secilc_path, _secilc_policyvers, _session, _policy_fetcher
    global _hover_all_attrs, _symbols_include_stock, _symbols_debounce_ms, _symbols_max_nodes, _symbols_stock_mode
    global _policy_fetch_ssl_ctx, _policy_fetch_cache, _history_root_base, _history_cfg, _current_history_key

    parser = argparse.ArgumentParser(
        description='SEPolicy LSP server for .te files')
    parser.add_argument(
        '--rom-root', type=str,
        help='Path to extracted Android ROM root for CIL discovery')
    parser.add_argument(
        '--cil', type=str, nargs='+', dest='cil_files',
        help='Explicit CIL file paths to load')
    parser.add_argument(
        '--policy-fetch-base', type=str,
        help='Base URL of the editing client\'s sep-serve endpoint. In this mode the base CILs are pulled from '
             'the client\'s own tree, derived from the path of the .cil buffer being edited, so no local ROM '
             'mirror, per-repo setup, or per-switch action is needed. Mutually exclusive with --rom-root/--cil.')
    parser.add_argument('--policy-fetch-cert', type=str, help='Client certificate for mTLS to sep-serve (HTTPS)')
    parser.add_argument('--policy-fetch-key', type=str, help='Client private key for mTLS to sep-serve')
    parser.add_argument('--policy-fetch-ca', type=str, help='CA that signed the sep-serve server certificate')
    parser.add_argument('--policy-fetch-cache', type=str,
                        help='Directory for the fetched-policy cache (default: a temp dir)')
    parser.add_argument(
        '--sepinject', type=str,
        help='Path to sepinject.py')
    parser.add_argument(
        '--secilc', type=str, default=None,
        help='Path to the secilc binary (default: bundled static build, then PATH)')
    parser.add_argument(
        '--secilc-policyvers', type=int, default=33,
        help='Policy version passed to secilc -c (default: 33, matching the device /sys/fs/selinux/policyvers; '
             'the value does not affect which resolution/syntax errors are reported)')
    parser.add_argument(
        '--stdio', action='store_true', default=True,
        help='Use stdio transport (default)')
    parser.add_argument(
        '--tcp', type=int, default=None,
        help='Use TCP transport on given port')
    # Edit-history options. The LSP records edited files into its OWN dedicated repo; it never touches the
    # repositories the files live in.
    parser.add_argument(
        '--no-git-session', action='store_true',
        help='Disable edit-history recording')
    parser.add_argument(
        '--gitomic', type=str, default=os.environ.get('SEP_GITOMIC') or 'gitomic',
        help='Path to the gitomic binary used on the history repo. A bare name resolves first beside the '
             'daemon interpreter (the venv bin), then on PATH; override with an absolute path here or via the '
             'SEP_GITOMIC environment variable (default: gitomic)')
    parser.add_argument(
        '--history-repo', type=str, default=None,
        help='Path to the edit-history repo (default: $XDG_DATA_HOME/sepolicy-lsp/history)')
    parser.add_argument(
        '--history-root', type=str, default=None,
        help='Base directory under which an initializationOptions historyRepo key resolves to a per-branch '
             'repo (<history-root>/<key>). Lets a client select its branch\'s own local history repo over the '
             'LSP handshake. Default: $XDG_DATA_HOME/sepolicy-lsp/repos')
    parser.add_argument(
        '--finish-script', type=str, default=None,
        help='Write a self-contained session-finalize script to this path once the gitomic session is '
             'established, for a teardown step to run (seals the session unattended with the correct env baked '
             'in). serve-lan.sh sets this automatically.')
    parser.add_argument(
        '--session-debounce-ms', type=int, default=5000,
        help='Quiescence window per atomic commit, in ms (default: 5000)')
    parser.add_argument(
        '--session-max-commit-ms', type=int, default=60000,
        help='Wall-clock cap per atomic commit, in ms; seals a commit during sustained typing even with no '
             'pause. 0 disables the cap (default: 60000)')
    parser.add_argument(
        '--keep-session-on-exit', action='store_true',
        help='Leave the history repo\'s gitomic watcher running when the server exits. The watcher then '
             'remains listed by "gitomic active" between sessions')
    parser.add_argument(
        '--session-on-foreign', choices=('adopt', 'branch'), default='adopt',
        help='What to do when gitomic finds a session owned by another instance on the history repo. adopt '
             '(default) reclaims a stranded prior session of this host, so restarts never strand the repo; '
             'branch forks a separate session, for a history repo shared across hosts')
    parser.add_argument(
        '--session-stop-only', action='store_true',
        help='On exit, only stop the history watcher (leaving the session open to resume) instead of sealing '
             'it with a dated gitomic finish. By default the session is finished so its commits are not left '
             'in an open session that gitomic abort could discard')
    parser.add_argument(
        '--no-completeness-flag', action='store_true',
        help='Do not maintain the edit-history completeness flag that gitomic reads at commit time to mark '
             'which commits compile cleanly. Without the flag gitomic treats every commit as complete')
    parser.add_argument(
        '--hover-all-attrs', action='store_true',
        help='In type hover, list every attribute including generated ones (base_typeattr_*, sepinject_aux_*) '
             'instead of collapsing them to a count')
    parser.add_argument(
        '--symbols-no-stock', action='store_true',
        help='In the document-symbol outline, do not enumerate stock symbols above the BEGIN_MODS marker; show '
             'a count only, keeping the outline to the user\'s own mods')
    parser.add_argument(
        '--symbols-debounce-ms', type=int, default=400,
        help='Minimum interval between document-symbol rebuilds for one buffer, in ms. Within it the outline '
             'returns the last built tree instead of re-parsing, so it does not rebuild on every keystroke '
             '(default: 400). 0 rebuilds on every change')
    parser.add_argument(
        '--symbols-max-nodes', type=int, default=2000,
        help='In the document-symbol outline, a section with more than this many symbols is reduced (see '
             '--symbols-stock-mode) rather than enumerated in full, bounding the tree a client must render (a '
             'full stock base CIL can exhaust the client outline widget stack otherwise). Default 2000; 0 '
             'disables the cap')
    parser.add_argument(
        '--symbols-stock-mode', choices=('declarations', 'counts'), default='declarations',
        help='How an oversized section is reduced. declarations (default): enumerate declaration leaves '
             '(navigable) and collapse the per-domain rules. counts: childless count nodes only (stricter, a '
             'fallback if declaration enumeration still stresses the client)')
    args = parser.parse_args()

    _hover_all_attrs = args.hover_all_attrs
    _symbols_include_stock = not args.symbols_no_stock
    _symbols_debounce_ms = args.symbols_debounce_ms
    _symbols_max_nodes = args.symbols_max_nodes if args.symbols_max_nodes > 0 else sys.maxsize
    _symbols_stock_mode = args.symbols_stock_mode

    if args.sepinject:
        _sepinject_path = Path(args.sepinject)

    if args.secilc:
        _secilc_path = args.secilc
    _secilc_policyvers = args.secilc_policyvers

    # Fetch TLS/cache settings are stashed so the LSP initialize handshake can build a fetcher later when the
    # daemon was launched without a base (the boot-time OpenRC case); a handshake-created fetcher reuses them.
    _policy_fetch_ssl_ctx = build_ssl_context(args.policy_fetch_cert, args.policy_fetch_key, args.policy_fetch_ca)
    _policy_fetch_cache = args.policy_fetch_cache
    if args.policy_fetch_base:
        # Fetch mode: the base CILs live on the editing client and are pulled per-buffer. _cil_paths and
        # _universe are populated lazily on the first .cil save (see _fetch_refresh), not here. With no base on
        # the command line, it is supplied over the initialize handshake instead (_apply_init_options).
        _policy_fetcher = PolicyFetcher(args.policy_fetch_base, ssl_context=_policy_fetch_ssl_ctx,
                                        cache_root=_policy_fetch_cache)
        log.info('Policy fetch mode: base=%s (%s)', args.policy_fetch_base,
                 'mTLS' if _policy_fetch_ssl_ctx else 'plain HTTP')
    elif args.rom_root:
        log.info('Loading universe from ROM root: %s', args.rom_root)
        _universe = load_from_rom(args.rom_root)
        # Populate the CIL path list from what was discovered so neverallow/secilc features are available in
        # --rom-root mode, not only when --cil is passed explicitly.
        _cil_paths = list(_universe.cil_files)
    elif args.cil_files:
        log.info('Loading universe from CIL files: %s', args.cil_files)
        _cil_paths = list(args.cil_files)
        _universe = load_from_cil_paths(args.cil_files)

    if _universe:
        log.info(
            'Universe ready: %d types, %d attrs, %d classes',
            len(_universe.types), len(_universe.attributes), len(_universe.classes))

    # Kept as a template so the initialize handshake can clone it with a per-branch history_root (replace(...))
    # when a historyRepo key arrives, without re-deriving the other session tunables.
    _history_cfg = HistoryConfig(
        enabled=not args.no_git_session,
        gitomic_bin=args.gitomic,
        history_root=Path(args.history_repo) if args.history_repo else None,
        debounce_ms=args.session_debounce_ms,
        max_commit_ms=args.session_max_commit_ms,
        stop_on_shutdown=not args.keep_session_on_exit,
        on_foreign_session=args.session_on_foreign,
        finish_on_shutdown=not args.session_stop_only,
        write_completeness=not args.no_completeness_flag,
        finish_script_path=Path(args.finish_script) if args.finish_script else None,
    )
    # Base dir for per-branch keyed history repos selected over the handshake: a keyed repo is <root>/<key>,
    # kept separate from the unkeyed default (.../sepolicy-lsp/history) so the two never nest.
    if args.history_root:
        _history_root_base = Path(args.history_root)
    else:
        _xdg = os.environ.get('XDG_DATA_HOME') or os.path.join(os.path.expanduser('~'), '.local', 'share')
        _history_root_base = Path(_xdg) / 'sepolicy-lsp' / 'repos'
    _session = HistoryRecorder(_history_cfg)

    if args.tcp:
        _serve_persistent('127.0.0.1', args.tcp)
    else:
        server.start_io()


if __name__ == '__main__':
    main()
