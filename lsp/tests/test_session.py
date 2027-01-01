"""Tests for the edit-history recorder.

The recorder owns a dedicated history repo and mirrors edited files into it; it must never touch the
repository a source file actually lives in. A fake `gitomic` records invocations; the direct-commit fallback
is exercised by pointing at a nonexistent gitomic binary.
"""

import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import freeze  # noqa: E402
import session as session_mod  # noqa: E402
from session import HistoryConfig, HistoryRecorder  # noqa: E402

# The shim mirrors the real CLI's contract rather than its prose: `build-safe` answers through its exit code
# (0 no session, 1 session open, 2 cannot answer) and `status` prints the wording current gitomic actually
# uses. GITOMIC_SHIM_BUILD_SAFE lets a test choose the gate's answer.
FAKE_GITOMIC = """\
#!/usr/bin/env bash
echo "$@" >> "$GITOMIC_SHIM_LOG"
case "$1" in
  build-safe) exit "${GITOMIC_SHIM_BUILD_SAFE:-0}" ;;
  init)       echo "gitomic: session started for $PWD [main]"; exit 0 ;;
  stop)       echo "gitomic: watcher stopped; session preserved"; exit 0 ;;
  status)     echo "watcher:         running (pid 4242)"; exit 0 ;;
  completeness-path) echo "$PWD/.git/gitomic/testbranch/completeness"; exit 0 ;;
  *) exit 0 ;;
esac
"""


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(['git', *args], cwd=repo, capture_output=True, text=True)


@pytest.fixture
def shim(tmp_path) -> Path:
    s = tmp_path / 'gitomic'
    s.write_text(FAKE_GITOMIC)
    s.chmod(0o755)
    return s


def _recorder(tmp_path, gitomic_bin: str, log: Path | None = None, **over) -> HistoryRecorder:
    if log is not None:
        os.environ['GITOMIC_SHIM_LOG'] = str(log)
    cfg = HistoryConfig(gitomic_bin=gitomic_bin, history_root=tmp_path / 'hist', debounce_ms=5000, **over)
    return HistoryRecorder(cfg)


def _uri(p: Path) -> str:
    return 'file://' + str(p)


def test_history_repo_created_and_file_mirrored(tmp_path, shim):
    log = tmp_path / 'calls.log'
    rec = _recorder(tmp_path, str(shim), log)
    src = tmp_path / 'work' / 'foo.te'
    src.parent.mkdir(parents=True)
    note = rec.record(_uri(src), 'allow a b:file { read };\n')
    assert note and 'recording edit history' in note
    assert (rec.root / '.git').is_dir()
    mirror = rec._mirror_path(src)
    assert mirror.is_file() and 'allow a b:file' in mirror.read_text()
    # gitomic was consulted and a session started.
    assert 'init' in log.read_text()


def test_does_not_touch_source_repo(tmp_path, shim):
    """The source file's own repository must be left completely alone: same branch, no new commits."""
    log = tmp_path / 'calls.log'
    user_repo = tmp_path / 'user_repo'
    user_repo.mkdir()
    _git(user_repo, 'init', '-b', 'main')
    _git(user_repo, 'config', 'user.email', 't@e.invalid')
    _git(user_repo, 'config', 'user.name', 't')
    src = user_repo / 'policy.te'
    src.write_text('type t;\n')
    _git(user_repo, 'add', '.')
    _git(user_repo, 'commit', '-m', 'init')
    head_before = _git(user_repo, 'rev-parse', 'HEAD').stdout.strip()

    rec = _recorder(tmp_path, str(shim), log)
    rec.record(_uri(src), 'type t;\ntype u;\n')

    assert _git(user_repo, 'rev-parse', '--abbrev-ref', 'HEAD').stdout.strip() == 'main'
    assert _git(user_repo, 'rev-parse', 'HEAD').stdout.strip() == head_before
    # The source file on disk is untouched, and no sepolicy-lsp branch leaked into the user's repo.
    assert src.read_text() == 'type t;\n'
    assert 'sepolicy-lsp' not in _git(user_repo, 'branch', '--list').stdout


def test_absent_gitomic_declines_to_record(tmp_path):
    """Recording requires gitomic so that every commit passes its write gate. Without it the recorder does
    nothing at all -- no repository, no commits, and in particular no un-gated write path of its own."""
    rec = _recorder(tmp_path, gitomic_bin='definitely-not-a-real-binary-xyz')
    src = tmp_path / 'a' / 'x.te'
    src.parent.mkdir(parents=True)
    assert rec.record(_uri(src), 'type t;\n') is None
    assert not (rec.root / '.git').exists()


def test_unchanged_content_is_skipped(tmp_path, shim):
    rec = _recorder(tmp_path, str(shim), tmp_path / 'calls.log')
    src = tmp_path / 'x.te'
    text = 'type t;\n'
    assert rec.record(_uri(src), text) is not None   # first write sets the session up
    assert rec.record(_uri(src), text) is None        # identical content -> no-op
    mirrors = [q for q in rec.root.rglob('x.te')]
    assert len(mirrors) == 1 and mirrors[0].read_text() == text


def test_mirror_paths_distinct_for_same_basename(tmp_path, shim):
    rec = _recorder(tmp_path, str(shim), tmp_path / 'calls.log')
    a = tmp_path / 'dir_a' / 'foo.te'
    b = tmp_path / 'dir_b' / 'foo.te'
    assert rec._mirror_path(a) != rec._mirror_path(b)
    assert str(rec._mirror_path(a)).startswith(str(rec.root))


def test_disabled_recorder_is_noop(tmp_path):
    rec = _recorder(tmp_path, gitomic_bin='definitely-not-a-real-binary-xyz', enabled=False)
    assert rec.record(_uri(tmp_path / 'x.te'), 'type t;\n') is None
    assert not (rec.root / '.git').exists()


# -- gitomic handshake ------------------------------------------------------


def _write(rec: HistoryRecorder, tmp_path: Path, name: str = 'foo.te', text: str = 'type t;\n'):
    src = tmp_path / 'work' / name
    src.parent.mkdir(parents=True, exist_ok=True)
    return rec.record(_uri(src), text)


def test_init_passes_foreign_session_action_and_commit_cap(tmp_path, shim):
    """A prompt has no terminal here, so the foreign-session action must be explicit; the wall-clock cap is a
    command-line option, not a config key."""
    log = tmp_path / 'calls.log'
    rec = _recorder(tmp_path, str(shim), log, max_commit_ms=45000)
    _write(rec, tmp_path)
    init_lines = [ln for ln in log.read_text().splitlines() if ln.startswith('init')]
    assert len(init_lines) == 1, log.read_text()
    # The default is adopt (take over a dead prior instance's session on this host); branch is the shared-repo
    # opt-in. gitomic accepts only branch|adopt|abort, so 'adopt' is the value the daemon actually passes.
    assert '--on-foreign-session adopt' in init_lines[0]
    assert '--max-commit-ms 45000' in init_lines[0]


def test_liveness_is_not_inferred_from_status_prose(tmp_path, shim):
    """Session state is taken from build-safe's exit code. `status` is reserved for the author-facing command,
    so it must not be consulted during setup -- its wording is not an interface."""
    log = tmp_path / 'calls.log'
    rec = _recorder(tmp_path, str(shim), log)
    _write(rec, tmp_path)
    calls = log.read_text().splitlines()
    assert any(c.startswith('build-safe') for c in calls), calls
    assert not any(c.startswith('status') for c in calls), calls


def test_session_open_still_resumes_through_init(tmp_path, shim, monkeypatch):
    """build-safe reports 1 when a session is already open. `init` resumes it, so it is still invoked."""
    monkeypatch.setenv('GITOMIC_SHIM_BUILD_SAFE', '1')
    log = tmp_path / 'calls.log'
    rec = _recorder(tmp_path, str(shim), log)
    _write(rec, tmp_path)
    assert rec._use_gitomic
    assert any(ln.startswith('init') for ln in log.read_text().splitlines())


def test_build_safe_error_declines_without_initialising(tmp_path, shim, monkeypatch):
    """Exit 2 means gitomic cannot answer for this repository. No session is started, no mirror is written,
    and the note says recording is off rather than implying history is being kept."""
    monkeypatch.setenv('GITOMIC_SHIM_BUILD_SAFE', '2')
    log = tmp_path / 'calls.log'
    rec = _recorder(tmp_path, str(shim), log)
    note = _write(rec, tmp_path, 'bar.te')
    assert not rec._use_gitomic
    assert not any(ln.startswith('init') for ln in log.read_text().splitlines())
    assert note and 'edit history is off' in note
    # No mirror file is left behind for a commit that will never come.
    assert not list(rec.root.rglob('bar.te'))
    assert rec.status() and 'edit history is off' in rec.status()


def test_private_config_contents(tmp_path, shim):
    """Every burst is its own commit, staging follows what the watcher observed, and the cap is absent --
    a max_commit_ms line in gitomic.cfg is ignored by gitomic and warned about."""
    rec = _recorder(tmp_path, str(shim), tmp_path / 'calls.log')
    _write(rec, tmp_path)
    cfg = (rec.config_home / 'gitomic' / 'gitomic.cfg').read_text()
    assert 'coalesce_same_file = false' in cfg
    assert 'stage = observed' in cfg
    assert 'debounce_ms = 5000' in cfg
    assert 'max_commit_ms' not in cfg


def test_shutdown_finishes_the_session_by_default(tmp_path, shim):
    """By default shutdown seals the session with a dated `gitomic finish` so its commits are not left in an
    open session that `gitomic abort` could discard. finish keeps the individual commits (no --squash)."""
    log = tmp_path / 'calls.log'
    rec = _recorder(tmp_path, str(shim), log)
    _write(rec, tmp_path)
    assert rec.shutdown() is None
    calls = log.read_text().splitlines()
    finish = [c for c in calls if c.startswith('finish')]
    assert finish, calls
    assert '-m' in finish[0] and 'sepolicy-lsp session' in finish[0]
    assert '--squash' not in finish[0]
    assert not any(c.strip() == 'stop' for c in calls), calls


def test_shutdown_stop_only_keeps_the_session(tmp_path, shim):
    """With finish_on_shutdown off, only the watcher is stopped; the session stays open for the next init to
    resume, and nothing finalizes or aborts it."""
    log = tmp_path / 'calls.log'
    rec = _recorder(tmp_path, str(shim), log, finish_on_shutdown=False)
    _write(rec, tmp_path)
    assert rec.shutdown() is None
    calls = log.read_text().splitlines()
    assert any(c.strip() == 'stop' for c in calls), calls
    assert not any(c.startswith('finish') or c.startswith('abort') for c in calls), calls


def test_shutdown_can_be_disabled(tmp_path, shim):
    log = tmp_path / 'calls.log'
    rec = _recorder(tmp_path, str(shim), log, stop_on_shutdown=False)
    _write(rec, tmp_path)
    rec.shutdown()
    assert not any(c.strip() == 'stop' for c in log.read_text().splitlines())


def test_record_after_shutdown_sets_the_session_up_again(tmp_path, shim):
    log = tmp_path / 'calls.log'
    rec = _recorder(tmp_path, str(shim), log)
    _write(rec, tmp_path, 'a.te', 'type a;\n')
    rec.shutdown()
    _write(rec, tmp_path, 'b.te', 'type b;\n')
    init_count = len([ln for ln in log.read_text().splitlines() if ln.startswith('init')])
    assert init_count == 2, log.read_text()


def test_first_note_carries_the_gitomic_notice(tmp_path, shim):
    """The init notice reports cases the author should see, such as a session forked beside another host's."""
    note = _write(_recorder(tmp_path, str(shim), tmp_path / 'calls.log'), tmp_path)
    assert note and 'gitomic: session started' in note


def test_children_never_inherit_the_servers_stdin(monkeypatch):
    """In stdio mode the server's stdin is the editor's JSON-RPC stream; a child that read from it would
    consume protocol bytes."""
    seen = {}

    def fake_run(cmd, **kw):
        seen.update(kw)
        return subprocess.CompletedProcess(cmd, 0, '', '')

    monkeypatch.setattr(session_mod.subprocess, 'run', fake_run)
    session_mod._run(['true'])
    assert seen.get('stdin') is subprocess.DEVNULL


def test_gitomic_version_is_recorded_not_enforced(tmp_path, shim):
    """The version is logged for diagnosis. A version range checked here would go stale and reject working
    builds, so capability is detected by use instead."""
    log = tmp_path / 'calls.log'
    rec = _recorder(tmp_path, str(shim), log)
    _write(rec, tmp_path)
    assert any(ln.strip() == '--version' for ln in log.read_text().splitlines())
    assert rec._use_gitomic   # an unrecognised version must not block recording


def test_no_commit_is_issued_by_the_recorder(tmp_path, shim):
    """gitomic's watcher performs every commit. The recorder writes files only, which is what keeps commits
    behind the write gate; a `git commit` here would be an un-gated write."""
    log = tmp_path / 'calls.log'
    rec = _recorder(tmp_path, str(shim), log)
    calls = []
    real_run = session_mod.subprocess.run

    def spy(cmd, **kw):
        calls.append(list(cmd))
        return real_run(cmd, **kw)

    session_mod.subprocess.run = spy
    try:
        _write(rec, tmp_path, 'gate.te')
        _write(rec, tmp_path, 'gate.te', 'type t2;\n')
    finally:
        session_mod.subprocess.run = real_run
    git_verbs = [c[1] for c in calls if c and c[0].endswith('git') and len(c) > 1]
    # `init`, `config` and the initial `commit` create the repository; nothing commits after that.
    assert git_verbs.count('commit') <= 1, git_verbs
    assert 'add' not in git_verbs, git_verbs


# -- completeness flag ------------------------------------------------------


def test_completeness_flag_tracks_the_recorded_state(tmp_path, shim):
    """The flag reflects the mirrored state so gitomic can stamp its trailer at commit time: an opened baseline
    and a clean save are complete (1), a mid-edit change is not (0). The path comes from gitomic verbatim."""
    log = tmp_path / 'calls.log'
    rec = _recorder(tmp_path, str(shim), log)
    src = tmp_path / 'work' / 'p.cil'
    src.parent.mkdir(parents=True)
    uri = _uri(src)

    rec.record(uri, '(allow a b (file (read)))\n', complete=True)        # open: baseline
    flag = rec._completeness_path
    assert flag is not None and flag.read_text().rstrip('\n') == '1'
    assert flag == rec.root / '.git' / 'gitomic' / 'testbranch' / 'completeness'   # gitomic's path, verbatim

    rec.record(uri, '(allow a b (file (read w\n', complete=False)        # mid-edit: uncompiled
    assert flag.read_text().rstrip('\n') == '0'

    rec.record(uri, '(allow a b (file (read write)))\n', complete=True)  # clean save
    assert flag.read_text().rstrip('\n') == '1'

    assert any(ln.strip() == 'completeness-path' for ln in log.read_text().splitlines())


def test_clean_save_raises_flag_without_a_text_change(tmp_path, shim):
    """A save that compiles clean raises the flag even when it changes no text, so a burst commit still pending
    in gitomic's debounce window is stamped complete. The unchanged mirror write is still skipped."""
    log = tmp_path / 'calls.log'
    rec = _recorder(tmp_path, str(shim), log)
    src = tmp_path / 'work' / 'q.cil'
    src.parent.mkdir(parents=True)
    uri = _uri(src)
    text = '(allow a b (file (read)))\n'

    rec.record(uri, text, complete=False)   # mid-edit
    flag = rec._completeness_path
    assert flag.read_text().rstrip('\n') == '0'
    rec.record(uri, text, complete=True)    # save, same text, clean
    assert flag.read_text().rstrip('\n') == '1'

    assert len(list(rec.root.rglob('q.cil'))) == 1   # unchanged save did not rewrite the mirror


def test_completeness_flag_written_atomically(tmp_path, shim):
    """The flag is renamed into place from a temp file so the watcher never reads a half-written value, and no
    temp artifact is left beside it."""
    rec = _recorder(tmp_path, str(shim), tmp_path / 'calls.log')
    _write(rec, tmp_path, 'r.cil', '(allow a b (file (read)))\n')
    flag = rec._completeness_path
    assert flag.is_file()
    assert not flag.with_name(flag.name + '.tmp').exists()


def test_completeness_flag_can_be_disabled(tmp_path, shim):
    """--no-completeness-flag leaves the flag absent, which gitomic treats as complete. The path is not even
    resolved, so gitomic is not asked for it."""
    log = tmp_path / 'calls.log'
    rec = _recorder(tmp_path, str(shim), log, write_completeness=False)
    _write(rec, tmp_path, 's.cil', '(allow a b (file (read)))\n')
    assert rec._completeness_path is None
    assert not any(ln.strip() == 'completeness-path' for ln in log.read_text().splitlines())


def test_completeness_path_falls_back_when_gitomic_cannot_report_it(tmp_path):
    """An older gitomic without `completeness-path` returns non-zero; the path is then re-derived from the
    repo's git dir and branch, matching gitomic's documented layout."""
    # A shim whose completeness-path fails, forcing the derivation branch.
    s = tmp_path / 'gitomic'
    s.write_text('#!/usr/bin/env bash\n'
                 'echo "$@" >> "$GITOMIC_SHIM_LOG"\n'
                 'case "$1" in\n'
                 '  build-safe) exit 0 ;;\n'
                 '  init) echo "gitomic: session started [main]"; exit 0 ;;\n'
                 '  completeness-path) exit 2 ;;\n'
                 '  *) exit 0 ;;\n'
                 'esac\n')
    s.chmod(0o755)
    log = tmp_path / 'calls.log'
    rec = _recorder(tmp_path, str(s), log)
    _write(rec, tmp_path, 't.cil', '(allow a b (file (read)))\n')
    flag = rec._completeness_path
    assert flag is not None
    git_dir = _git(rec.root, 'rev-parse', '--absolute-git-dir').stdout.strip()
    branch = _git(rec.root, 'rev-parse', '--abbrev-ref', 'HEAD').stdout.strip()
    assert flag == Path(git_dir) / 'gitomic' / branch / 'completeness'
    assert flag.read_text().rstrip('\n') == '0'   # _write defaults to complete=False


# -- PyInstaller helpers ----------------------------------------------------


def test_clean_env_is_a_passthrough_when_not_frozen(monkeypatch):
    monkeypatch.setenv('LD_LIBRARY_PATH', '/bundle/dir')
    monkeypatch.setenv('LD_LIBRARY_PATH_ORIG', '/system/dir')
    out = freeze.clean_env()
    assert out['LD_LIBRARY_PATH'] == '/bundle/dir'
    assert out['LD_LIBRARY_PATH_ORIG'] == '/system/dir'


def test_clean_env_restores_the_original_loader_path_when_frozen(monkeypatch, tmp_path):
    """A frozen build puts its own bundle directory on the loader's search path. A child inheriting it can
    resolve a system library against the bundle's copies and fail to load."""
    monkeypatch.setattr(freeze.sys, 'frozen', True, raising=False)
    monkeypatch.setattr(freeze.sys, '_MEIPASS', str(tmp_path), raising=False)
    monkeypatch.setenv('LD_LIBRARY_PATH', str(tmp_path))
    monkeypatch.setenv('LD_LIBRARY_PATH_ORIG', '/system/dir')
    out = freeze.clean_env()
    assert out['LD_LIBRARY_PATH'] == '/system/dir'
    assert 'LD_LIBRARY_PATH_ORIG' not in out


def test_clean_env_drops_the_loader_path_when_there_was_none(monkeypatch, tmp_path):
    """PyInstaller sets no *_ORIG when the variable was unset, so the variable is removed rather than left
    pointing at the bundle."""
    monkeypatch.setattr(freeze.sys, 'frozen', True, raising=False)
    monkeypatch.setattr(freeze.sys, '_MEIPASS', str(tmp_path), raising=False)
    monkeypatch.setenv('LD_LIBRARY_PATH', str(tmp_path))
    monkeypatch.delenv('LD_LIBRARY_PATH_ORIG', raising=False)
    assert 'LD_LIBRARY_PATH' not in freeze.clean_env()


def test_resource_path_follows_the_bundle_when_frozen(monkeypatch, tmp_path):
    assert freeze.resource_path('bin', 'secilc', source_file=__file__) == \
        Path(__file__).resolve().parent / 'bin' / 'secilc'
    monkeypatch.setattr(freeze.sys, 'frozen', True, raising=False)
    monkeypatch.setattr(freeze.sys, '_MEIPASS', str(tmp_path), raising=False)
    assert freeze.resource_path('bin', 'secilc', source_file=__file__) == tmp_path / 'bin' / 'secilc'


def test_wedged_index_lock_warns_loudly(tmp_path, shim):
    # gitomic refuses to commit against a locked index, so a stale .git/index.lock stalls recording silently.
    # The recorder must surface that to the editor: warn once on a lock held past the threshold, re-arm on clear.
    rec = _recorder(tmp_path, str(shim), tmp_path / 'calls.log', lock_warn_ms=20000)
    src = tmp_path / 'work' / 'p.cil'
    src.parent.mkdir(parents=True)
    rec.record(_uri(src), '(allow a b (file (read)))\n')              # first record establishes repo + session
    lock = rec.root / '.git' / 'index.lock'
    old = time.time() - 60                                            # 60s > 20s threshold

    # A fresh lock is a commit in flight -- no warning.
    lock.write_text('')
    assert rec.record(_uri(src), '(allow a b (file (read getattr)))\n') is None

    # Aged past the threshold: a stall, warned once.
    os.utime(lock, (old, old))
    note = rec.record(_uri(src), '(allow a b (file (read getattr open)))\n')
    assert note and 'STALLED' in note and 'index-locked' in note
    # Latched: a second edit under the same lock does not repeat it.
    assert rec.record(_uri(src), '(allow a b (file (read getattr open map)))\n') is None

    # Cleared: re-arms, and a fresh stale lock warns again.
    lock.unlink()
    assert rec.record(_uri(src), '(allow a b (file (read getattr open map ioctl)))\n') is None
    lock.write_text('')
    os.utime(lock, (old, old))
    assert 'STALLED' in (rec.record(_uri(src), '(allow a b (file (read getattr open map lock)))\n') or '')
