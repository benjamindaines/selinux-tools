#!/usr/bin/env python3
"""
session.py -- dedicated edit-history recorder for the SEPolicy LSP server.

The LSP keeps a diffable, revertable history of the .te files edited through it WITHOUT touching the
repositories those files live in. It owns a single dedicated git repository (the "history repo", default under
$XDG_DATA_HOME/sepolicy-lsp/history) and mirrors each edited file into it by source path. One long-running
gitomic session on that history repo records every settled edit burst as its own commit.

Rationale for this shape rather than running gitomic inside the user's working tree:
  - The user's policy/ROM repositories, and any gitomic session already running in them, are never disturbed.
    The earlier design cut a branch and started a watcher in whatever repo an opened .te resolved to, which
    could switch the user off an active branch and collide with a live session.
  - Only files actually opened/edited are recorded; the rest of the working tree is irrelevant.
  - Edit history is captured independently of whether the author saves to the real file, so any intermediate
    state is preserved.

The mirror is one-way. The real file is written by the editor on save, never by this module, so the repository
a source file lives in observes nothing but an ordinary file save at whatever granularity its own gitomic
session is configured for.

Division of writes: this module writes FILES; gitomic writes COMMITS and REFS. The sole exception is the
one-time creation of the history repo itself (git init plus an initial commit), which brings the repository
into existence rather than mutating tracked state. Every subsequent commit and ref move is performed by
gitomic's watcher and is therefore already subject to gitomic's write gate.

gitomic configuration is isolated from the author's global config via a private XDG_CONFIG_HOME, carrying
debounce_ms (burst window), coalesce_same_file=false (every settled burst is its own immutable commit) and
stage=observed. The wall-clock commit cap is not a configuration key; it is passed to `gitomic init` as
--max-commit-ms.

gitomic is required rather than optional. An earlier revision committed directly when gitomic was absent,
which left the server with a write path of its own that bypassed gitomic's write gate -- the one guarantee
this design exists to provide. Recording is now disabled when gitomic is unavailable, and the author is told
once. git itself is still invoked, but only to create the history repo and to read it back.
"""

import hashlib
import logging
import os
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Optional
from urllib.parse import unquote, urlparse

from freeze import clean_env

log = logging.getLogger('sepolicy-lsp.session')

# Exit codes of `gitomic build-safe`, the documented machine-readable session gate: 0 when no session is open,
# 1 when one is, 2 when gitomic could not answer (for instance, outside a repository). Used in place of
# scraping `gitomic status` prose, whose wording is not a stable interface.
BUILD_SAFE_NO_SESSION = 0
BUILD_SAFE_SESSION_OPEN = 1
BUILD_SAFE_ERROR = 2


def _default_history_root() -> Path:
    base = os.environ.get('XDG_DATA_HOME') or os.path.join(os.path.expanduser('~'), '.local', 'share')
    return Path(base) / 'sepolicy-lsp' / 'history'


def _resolve_gitomic(name: str) -> Optional[str]:
    """Absolute path of the gitomic binary to use, or None when a bare name cannot be found.

    Resolution order, matching the deployment model (venv built at lsp/server, gitomic built into its bin
    beside the interpreter):
      1. An explicit path (a value containing a path separator -- from --gitomic or the SEP_GITOMIC env var)
         is honored as given, so a wrong path fails loudly at the first gitomic call rather than silently
         disabling recording.
      2. A bare name is sought first beside the running interpreter (`sys.executable`'s directory -- the venv
         bin that holds the built binary), so no PATH entry or venv activation is required.
      3. Then on PATH via shutil.which.
    The resolved absolute path is used for every gitomic invocation and baked into the teardown finalize
    script, so resolution never depends on the caller's PATH after startup.
    """
    if os.sep in name or (os.altsep and os.altsep in name):
        return str(Path(name).expanduser())
    beside = Path(sys.executable).resolve().parent / name
    if beside.is_file() and os.access(beside, os.X_OK):
        return str(beside)
    return _which(name)


@dataclass
class HistoryConfig:
    """Tunables for the edit-history recorder. Supplied via CLI flags or initializationOptions."""
    enabled: bool = True
    gitomic_bin: str = 'gitomic'
    git_bin: str = 'git'
    history_root: Optional[Path] = None   # None -> _default_history_root()
    # Burst window handed to gitomic as debounce_ms. A burst collapses into one commit once no further change
    # has arrived for this long.
    debounce_ms: int = 5000
    # Wall-clock cap on a single burst, handed to `gitomic init --max-commit-ms`. A burst is sealed into a
    # commit after this long even while edits keep arriving, bounding the amount of work one commit can hold
    # during sustained typing. 0 disables the cap, leaving commits bounded only by debounce_ms.
    max_commit_ms: int = 60000
    # Stop the history repo's watcher when the LSP process exits. The base marker and every recorded commit
    # survive a stop, and the next `init` resumes the same session, so nothing is lost. Keeping the watcher
    # alive instead would leave the history repo listed by `gitomic active` and numbered by `gitomic switch`
    # indefinitely, since nothing else writes to that repository.
    # Threshold before warning that the history index is wedged. gitomic refuses to commit against a locked
    # index (correctly -- committing against a held lock corrupts it), so a stale .git/index.lock left by a
    # killed git process stalls recording silently. A lock held longer than this is treated as stuck and
    # surfaced to the editor. Comfortably above a normal commit (sub-second) and the debounce window.
    lock_warn_ms: int = 20000

    stop_on_shutdown: bool = True
    # Action for `gitomic init` when it finds a session owned by another instance (a "foreign" session).
    # gitomic accepts only branch|adopt|abort (src/main.rs rejects any other value): adopt takes a stranded
    # session over on this host and resumes recording onto it; branch forks a separate session, for a history
    # repo on a filesystem shared by several hosts; abort changes nothing and exits non-zero. This history repo
    # is local and single-host, so a foreign (HeldElsewhere) session does not arise in practice and this value is
    # not exercised; a dead prior watcher on the same host is handled by gitomic's ordinary resume path, which is
    # not a foreign action.
    #
    # History: a prior revision (commit 4ee8fbf) set this to 'reclaim' on the theory that adopt stranded the
    # session after 2026-12-16 (session open, "0 pending", no new commits). The root cause was later identified
    # as a stale .git/index.lock left by a git process killed during the exit-crash daemon churn, not the
    # foreign-session action; both are since fixed (the index-lock warning, and the _serve_persistent SystemExit
    # guard). 'reclaim' is not a gitomic action and would be rejected, so the value is 'adopt' -- the value the
    # running daemon already passes via --session-on-foreign (sepolicy_lsp.py main()).
    on_foreign_session: str = 'adopt'
    # On shutdown, seal the session with `gitomic finish -m "<timestamp>"` rather than only stopping its
    # watcher. finish keeps the individual burst commits (no --squash) and stamps the dated message across
    # them, so each edit stays browsable via `gitomic history`; it also closes the session, so the commits are
    # no longer an open session that `gitomic abort` could discard. Disable to keep the stop-and-resume
    # behavior (the watcher stops, the session stays open for the next init to resume).
    finish_on_shutdown: bool = True
    # Maintain the edit-history completeness flag that gitomic reads at commit time to stamp its
    # Gitomic-Complete trailer. The flag is a single '1'/'0' at <git_dir>/gitomic/<branch>/completeness (the
    # path reported by `gitomic completeness-path`), reflecting whether the mirrored state compiles cleanly:
    # only clean-compiling saved states are 1, so gitomic's checkpoint view surfaces exactly those. Disable to
    # leave the flag absent, which gitomic treats as complete (every commit marked complete).
    write_completeness: bool = True
    # When set, a self-contained finalize script is written to this path once the gitomic session is
    # established. Running it seals the session unattended (`gitomic finish -m "<msg>"`) with the correct cwd,
    # XDG_CONFIG_HOME and absolute gitomic path baked in, so a teardown step (serve-lan, or a client over ssh)
    # can finalize without reproducing the session's isolated environment. None leaves no script.
    finish_script_path: Optional[Path] = None


def _run(cmd: list[str], cwd: Optional[Path] = None, env: Optional[dict] = None,
         timeout: int = 30) -> subprocess.CompletedProcess:
    """Run a command with captured output. Never raises on non-zero exit; callers inspect returncode.

    stdin is redirected from os.devnull rather than inherited. In stdio mode the server's own stdin is the
    editor's JSON-RPC stream, and a child that read from it would consume protocol bytes.

    The environment passes through clean_env so that git, gitomic and any other external binary resolve
    system libraries normally. A frozen build otherwise hands children its own bundle directory on the
    dynamic loader's search path, where a system binary can pick up the bundle's libraries and fail to load.
    """
    log.debug('run: %s (cwd=%s)', ' '.join(cmd), cwd)
    return subprocess.run(cmd, cwd=str(cwd) if cwd else None, env=clean_env(env),
                          stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout)


def uri_to_path(uri: str) -> Optional[Path]:
    """Convert a file:// document URI to a local filesystem path, or None for a non-file URI."""
    parsed = urlparse(uri)
    if parsed.scheme != 'file':
        return None
    return Path(unquote(parsed.path))


class HistoryRecorder:
    """Records edited .te files into a dedicated, gitomic-backed history repository."""

    def __init__(self, cfg: HistoryConfig):
        self.cfg = cfg
        self.root = (cfg.history_root or _default_history_root()).resolve()
        self.config_home = self.root / '.git' / 'sepolicy-lsp' / 'xdg'
        # Absolute gitomic path resolved once (see _resolve_gitomic); used for every gitomic call and baked
        # into the finalize script, so no invocation depends on PATH after startup. None -> gitomic absent.
        self._gitomic = _resolve_gitomic(cfg.gitomic_bin)
        self._ready = False
        self._use_gitomic = False
        self._last_hash: dict[str, str] = {}
        # Latched once the history index has been seen locked past the warn threshold, cleared when it unlocks,
        # so the stall warning fires on the transition into the wedged state rather than on every edit.
        self._lock_warned = False
        # Resolved path of the completeness flag for the active session branch, cached once the gitomic session
        # is established and cleared on shutdown. None when recording is off or the flag is disabled.
        self._completeness_path: Optional[Path] = None
        # First non-empty line of the most recent `gitomic init` output, surfaced once to the author. It
        # carries the cases worth knowing about, such as a session adopted from another host or a separate
        # branch started beside one.
        self._gitomic_note: Optional[str] = None

    # -- availability ------------------------------------------------------

    def available(self) -> bool:
        """Report whether recording can run at all. gitomic is required: without it there is no gated write
        path, and recording is declined rather than performed through one that is not gated."""
        return bool(self.cfg.enabled and _which(self.cfg.git_bin) and self._gitomic)

    # -- mirror-path mapping ----------------------------------------------

    def _mirror_path(self, src: Path) -> Path:
        """Map a source file's absolute path to a path inside the history repo.

        The absolute path is reproduced under the repo (leading separator and any drive colon stripped), so
        the history tree is self-describing and two files with the same basename in different directories do
        not collide. The layout also makes the history scopable by origin: a log restricted to the mirror of
        one source directory yields the edits belonging to that repository alone.
        """
        abs_src = src.resolve()
        rel = abs_src.as_posix().lstrip('/').replace(':', '')
        return self.root / rel

    # -- repo / session setup ---------------------------------------------

    def _ensure_repo(self) -> bool:
        if self._ready:
            return True
        try:
            self.root.mkdir(parents=True, exist_ok=True)
            if not (self.root / '.git').exists():
                if _run([self.cfg.git_bin, 'init'], cwd=self.root).returncode != 0:
                    return False
                # Repo-local identity so commits work regardless of global git config.
                _run([self.cfg.git_bin, 'config', 'user.email', 'sepolicy-lsp@localhost'], cwd=self.root)
                _run([self.cfg.git_bin, 'config', 'user.name', 'sepolicy-lsp'], cwd=self.root)
                _run([self.cfg.git_bin, 'commit', '-q', '--allow-empty', '-m',
                      'sepolicy-lsp history repo'], cwd=self.root)
            self._use_gitomic = self._ensure_gitomic_session()
            self._ready = True
            return True
        except Exception:
            log.exception('history repo setup failed')
            return False

    def _write_gitomic_config(self) -> None:
        """Write the private gitomic config for the history repo.

        max_commit_ms is deliberately absent: it is a per-session option supplied on the `init` command line,
        and a line for it in gitomic.cfg is ignored and warned about.
        """
        (self.config_home / 'gitomic').mkdir(parents=True, exist_ok=True)
        (self.config_home / 'gitomic' / 'gitomic.cfg').write_text(
            '# Written by sepolicy-lsp for its history repo. Not the author\'s global gitomic config.\n'
            f'debounce_ms = {int(self.cfg.debounce_ms)}\n'
            'coalesce_same_file = false\n'
            'stage = observed\n')

    def _env(self) -> dict:
        env = clean_env()
        env['XDG_CONFIG_HOME'] = str(self.config_home)
        return env

    def _log_gitomic_version(self) -> None:
        """Record gitomic's version in the log.

        Reported rather than enforced. The features relied on (build-safe's exit codes, init's
        --max-commit-ms and --on-foreign-session) are detected by use: a gitomic lacking them fails the
        corresponding call and recording is declined with the reason logged. A version range checked here
        would instead go stale and reject working builds, so the version is recorded only to make a later
        "why did recording stop" answerable.
        """
        cp = _run([self._gitomic, '--version'], cwd=self.root, env=self._env())
        version = _first_line(cp.stdout) or _first_line(cp.stderr) or 'unknown'
        log.info('gitomic: %s', version)

    def _build_safe(self) -> int:
        """Return the exit code of `gitomic build-safe` in the history repo.

        Reports whether gitomic can operate on the repository at all, distinguishing a usable repository with
        no session (0) or with one already open (1) from gitomic being unable to answer (2).
        """
        cp = _run([self._gitomic, 'build-safe', '-q'], cwd=self.root, env=self._env())
        return cp.returncode

    def _ensure_gitomic_session(self) -> bool:
        """Start or resume the single persistent gitomic session on the history repo.

        Returns True when gitomic will be recording, False when it cannot be used and recording is off.

        `init` is idempotent by design -- it plants the base and forks a watcher when no session is open,
        resumes a session whose watcher is not live, and reports and exits successfully when one already is --
        so it is invoked unconditionally rather than guarded by a liveness probe. build-safe is consulted only
        to detect that gitomic cannot operate on the repository, in which case recording is disabled.
        """
        if not self._gitomic:
            return False
        self._log_gitomic_version()
        self._write_gitomic_config()
        env = self._env()
        if self._build_safe() == BUILD_SAFE_ERROR:
            log.warning('gitomic cannot operate on %s; recording disabled', self.root)
            return False
        cmd = [self._gitomic, 'init',
               # An explicit action is required for a foreign session: without it `init` prompts, and a prompt
               # with no terminal -- the server's situation -- is an error that silently disables recording.
               # adopt reclaims a stranded prior session of this same host (the single-writer default, so
               # restarts never strand master); branch forks a separate session, for a history repo shared
               # across hosts. See HistoryConfig.on_foreign_session.
               '--on-foreign-session', self.cfg.on_foreign_session,
               '--max-commit-ms', str(int(self.cfg.max_commit_ms))]
        init = _run(cmd, cwd=self.root, env=env)
        if init.returncode != 0:
            log.warning('gitomic init failed (%s): %s', init.returncode,
                        (init.stderr or init.stdout).strip())
            return False
        self._gitomic_note = _first_line(init.stdout)
        if self.cfg.write_completeness:
            self._completeness_path = self._resolve_completeness_path()
            log.info('completeness flag: %s', self._completeness_path)
        self._write_finish_script()
        return True

    def _write_finish_script(self) -> None:
        """Write a self-contained script that seals this session unattended, if a path was configured.

        The script bakes the session's cwd, isolated XDG_CONFIG_HOME and absolute gitomic path, so a teardown
        step can finalize without reproducing the environment or relying on PATH. It is safe to run after the
        daemon exits: `gitomic finish` stops a live watcher, flushes the final burst, and closes the session.
        A message may be passed as $1; the default is a timestamp, matching the on-shutdown behaviour. Writing
        is best-effort -- a failure is logged and leaves recording otherwise unaffected.
        """
        path = self.cfg.finish_script_path
        if path is None or not self._gitomic:
            return

        def q(s: str) -> str:
            return "'" + str(s).replace("'", "'\\''") + "'"

        script = (
            '#!/bin/sh\n'
            '# Auto-generated by sepolicy-lsp. Seals the gitomic edit-history session unattended.\n'
            '# Safe after the daemon exits: gitomic finish stops a live watcher, flushes, closes the session.\n'
            f'cd {q(self.root)} || exit 1\n'
            'msg="${1:-sepolicy-lsp session $(date \'+%Y-%m-%d %H:%M:%S\')}"\n'
            f'XDG_CONFIG_HOME={q(self.config_home)} exec {q(self._gitomic)} finish -m "$msg"\n'
        )
        try:
            p = Path(path)
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(script)
            p.chmod(0o755)
            log.info('finalize script written: %s', p)
        except OSError as e:
            log.warning('could not write finalize script %s: %s', path, e)

    # -- completeness flag -------------------------------------------------

    def _resolve_completeness_path(self) -> Optional[Path]:
        """Resolve the edit-history completeness flag's path for the active session branch.

        gitomic owns the history repo's per-branch session layout, so its `completeness-path` subcommand is the
        authority on where the flag belongs, and its output is used verbatim. When that subcommand is absent (an
        older gitomic) or fails, the path is re-derived as <git_dir>/gitomic/<branch>/completeness from the
        repo's current branch, matching gitomic's documented layout.
        """
        cp = _run([self._gitomic, 'completeness-path'], cwd=self.root, env=self._env())
        if cp.returncode == 0:
            reported = _first_line(cp.stdout)
            if reported:
                return Path(reported)
        gitdir = _first_line(_run([self.cfg.git_bin, 'rev-parse', '--absolute-git-dir'], cwd=self.root).stdout)
        branch = _first_line(_run([self.cfg.git_bin, 'rev-parse', '--abbrev-ref', 'HEAD'], cwd=self.root).stdout)
        base = Path(gitdir) if gitdir else (self.root / '.git')
        return base / 'gitomic' / (branch or 'master') / 'completeness'

    def _write_completeness(self, complete: bool) -> None:
        """Set the completeness flag to reflect the on-disk state about to be mirrored.

        The flag is a level, not an event: it always holds the current completeness of the mirror, as a single
        character ('1' complete, '0' incomplete). gitomic reads it at commit time and stamps its
        Gitomic-Complete trailer from it. Written atomically (temp file plus os.replace, same directory so the
        rename does not cross filesystems) so the watcher never reads a half-written value. Failures are
        swallowed: a missing or stale flag costs at most one commit's trailer accuracy and must never block
        recording.
        """
        if not self.cfg.write_completeness or self._completeness_path is None:
            return
        try:
            path = self._completeness_path
            path.parent.mkdir(parents=True, exist_ok=True)
            tmp = path.with_name(path.name + '.tmp')
            tmp.write_text('1' if complete else '0')
            os.replace(tmp, path)
        except Exception:
            log.exception('completeness flag write failed')

    # -- recording ---------------------------------------------------------

    def _recording_off_note(self) -> str:
        """Message issued once when gitomic is present but could not take the history repo.

        Recording requires gitomic so that every commit passes its write gate. No commit is made without it,
        and the author is told rather than left to assume history is being kept.
        """
        return ('sepolicy-lsp: edit history is off -- gitomic could not start a session on '
                f'{self.root}. Every commit must pass gitomic\'s write gate, so none are made without it. '
                'The server log records why.')

    def _index_lock_note(self) -> Optional[str]:
        """Warn once when the history index has been locked long enough that gitomic is skipping every commit.

        gitomic refuses to commit against a locked index, so a stale `.git/index.lock` (left by a git process
        killed mid-commit) stalls all recording silently -- the watcher keeps logging "index locked; skipping
        commit" to a file nobody reads. A lock younger than lock_warn_ms is a commit in flight and is ignored;
        a persistently held one warns, once, on the transition into that state, and re-arms when it clears.
        """
        lock = self.root / '.git' / 'index.lock'
        try:
            held_s = time.time() - lock.stat().st_mtime
        except OSError:
            self._lock_warned = False                      # lock gone: re-arm for a future stall
            return None
        if held_s * 1000 < self.cfg.lock_warn_ms or self._lock_warned:
            return None
        self._lock_warned = True
        return (f'sepolicy-lsp: history commits are STALLED -- {self.root}/.git has been index-locked for '
                f'{int(held_s)}s, so every edit-history commit is being skipped. If no git process is running, '
                f'remove {lock} and recording resumes.')

    def record(self, uri: str, text: str, complete: bool = False) -> Optional[str]:
        """Mirror an edited document into the history repo. Called on open/change/save. Returns a one-time
        user-facing note on first setup, otherwise None. All failures are swallowed so editing is never
        blocked.

        complete marks whether the mirrored state is a validated, clean-compiling one: open passes True (the
        baseline is complete), change passes False (mid-edit, uncompiled), save passes its compile result. The
        flag is written immediately before the mirror write it describes, and also on a save that changes no
        text, so a clean save raises the flag for a burst commit still pending in gitomic's debounce window.
        """
        if not self.available():
            return None
        src = uri_to_path(uri)
        if src is None:
            return None
        first = not self._ready
        try:
            if not self._ensure_repo():
                return 'sepolicy-lsp: history recording unavailable (git init failed).'
            if not self._use_gitomic:
                # Nothing records the mirror, so nothing is written. Writing anyway would leave files in the
                # history repo's work tree that no commit ever captures.
                return self._recording_off_note() if first else None
            # Set the completeness flag to reflect this state before the mirror write, and regardless of whether
            # the text changed. gitomic reads the flag at commit time, so a save that compiles clean must raise
            # it even when it adds no new text: the mirror from the preceding edit burst is the state gitomic
            # will commit, and its trailer is taken from the flag as it stands then.
            self._write_completeness(complete)
            digest = hashlib.sha256(text.encode('utf-8', 'replace')).hexdigest()
            if self._last_hash.get(uri) != digest:
                # Content changed since the last write; mirror it. No commit is issued here -- the mirror write
                # is a file write that gitomic's watcher observes and commits, which keeps every commit behind
                # gitomic's write gate. An unchanged write is skipped so the watcher is not thrashed.
                dest = self._mirror_path(src)
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_text(text)
                self._last_hash[uri] = digest
        except Exception as e:
            log.exception('record failed')
            return f'sepolicy-lsp: history record failed ({e})'

        lock_note = self._index_lock_note()                # loud-warn a wedged index over the quiet setup note
        if lock_note:
            return lock_note

        if first:
            note = (f'sepolicy-lsp: recording edit history to {self.root}. '
                    f'Your working repositories are not touched.')
            if self._gitomic_note:
                note = f'{note} gitomic: {self._gitomic_note}'
            return note
        return None

    # -- introspection commands -------------------------------------------

    def status(self) -> str:
        if not self._ready:
            return f'sepolicy-lsp: history repo not yet initialized ({self.root}).'
        if not self._use_gitomic:
            return self._recording_off_note()
        cp = _run([self._gitomic, 'status'], cwd=self.root, env=self._env())
        return f'History repo {self.root} (gitomic):\n{(cp.stdout or cp.stderr).strip()}'

    def diff(self, uri: Optional[str] = None) -> str:
        if not self._ready:
            return 'sepolicy-lsp: no history recorded yet.'
        args = [self.cfg.git_bin, 'log', '--oneline', '-n', '20']
        if uri:
            src = uri_to_path(uri)
            if src is not None:
                args += ['--', str(self._mirror_path(src))]
        cp = _run(args, cwd=self.root)
        return (cp.stdout or cp.stderr).strip() or '(no history yet)'

    def history_path(self) -> str:
        return str(self.root)

    def shutdown(self) -> Optional[str]:
        """Finalize the session on exit (default), or only stop its watcher.

        By default `gitomic finish -m "<timestamp>"` seals the session: the individual burst commits are kept
        (no --squash) and stay browsable via `gitomic history`, and the session is closed so its commits are no
        longer the open session a `gitomic abort` could discard. With finish_on_shutdown off, only `gitomic stop`
        runs -- the watcher ends but the session stays open for the next `init` to resume (the prior behavior).
        --keep-session-on-exit (stop_on_shutdown False) leaves the watcher running and does neither.
        """
        if not (self._ready and self._use_gitomic and self.cfg.stop_on_shutdown):
            return None
        if self.cfg.finish_on_shutdown:
            msg = f'sepolicy-lsp session {time.strftime("%Y-%m-%d %H:%M:%S")}'
            cp = _run([self._gitomic, 'finish', '-m', msg], cwd=self.root, env=self._env())
            verb = 'finalize'
        else:
            cp = _run([self._gitomic, 'stop'], cwd=self.root, env=self._env())
            verb = 'stop'
        # A later record() in this process must set the session up again rather than assume a live watcher.
        self._ready = False
        self._use_gitomic = False
        self._completeness_path = None
        if cp.returncode != 0:
            return f'sepolicy-lsp: could not {verb} the history session ({(cp.stderr or cp.stdout).strip()}).'
        return None


def _first_line(text: Optional[str]) -> Optional[str]:
    """First non-empty, stripped line of a command's output, or None."""
    for line in (text or '').splitlines():
        if line.strip():
            return line.strip()
    return None


def _which(name: str) -> Optional[str]:
    import shutil
    return shutil.which(name)
