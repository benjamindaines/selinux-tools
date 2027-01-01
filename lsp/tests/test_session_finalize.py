"""Tests for gitomic resolution and the teardown finalize script (session.py).

Covers the absolute-path resolution order (explicit path, beside the interpreter, PATH) and the
self-contained finalize script: that it bakes the session's cwd, isolated XDG_CONFIG_HOME and absolute
gitomic path, and that running it invokes `gitomic finish -m <msg>` in that environment.
"""

import os
import stat
import subprocess
import sys
from pathlib import Path

import session as S


def _make_exe(path: Path, body: str = '#!/bin/sh\n') -> Path:
    path.write_text(body)
    path.chmod(path.stat().st_mode | stat.S_IEXEC | stat.S_IXGRP | stat.S_IXOTH)
    return path


def test_resolve_explicit_path_honored(tmp_path):
    p = tmp_path / 'custom' / 'gitomic'
    assert S._resolve_gitomic(str(p)) == str(p)                 # honored as-is, existence not required


def test_resolve_beside_interpreter(tmp_path, monkeypatch):
    bindir = tmp_path / 'venv' / 'bin'
    bindir.mkdir(parents=True)
    _make_exe(bindir / 'python')
    gitomic = _make_exe(bindir / 'gitomic')
    monkeypatch.setattr(S.sys, 'executable', str(bindir / 'python'))
    assert S._resolve_gitomic('gitomic') == str(gitomic)        # found beside the interpreter, no PATH needed


def test_resolve_missing_bare_name_is_none(tmp_path, monkeypatch):
    bindir = tmp_path / 'venv' / 'bin'
    bindir.mkdir(parents=True)
    _make_exe(bindir / 'python')
    monkeypatch.setattr(S.sys, 'executable', str(bindir / 'python'))
    monkeypatch.setenv('PATH', str(tmp_path / 'nowhere'))       # not beside interpreter, not on PATH
    assert S._resolve_gitomic('gitomic-does-not-exist') is None


def test_finalize_script_bakes_env_and_runs(tmp_path):
    history = tmp_path / 'history'
    history.mkdir()
    script_path = tmp_path / 'sep-finish.sh'
    record = tmp_path / 'record.txt'

    # Fake gitomic: records cwd, XDG_CONFIG_HOME and args when invoked.
    fake = _make_exe(tmp_path / 'gitomic', body=(
        '#!/bin/sh\n'
        f'{{ echo "cwd=$PWD"; echo "xdg=$XDG_CONFIG_HOME"; echo "args=$*"; }} > {record}\n'
    ))

    rec = S.HistoryRecorder(S.HistoryConfig(
        history_root=history,
        finish_script_path=script_path,
    ))
    rec._gitomic = str(fake)                                    # pin resolution for the test
    rec._write_finish_script()

    assert script_path.is_file()
    assert os.access(script_path, os.X_OK)
    text = script_path.read_text()
    assert f"cd '{history.resolve()}'" in text
    assert f"XDG_CONFIG_HOME='{rec.config_home}'" in text
    assert f"exec '{fake}' finish -m" in text

    subprocess.run(['sh', str(script_path), 'sronk the session'], check=True)
    out = record.read_text()
    assert f'cwd={history.resolve()}' in out
    assert f'xdg={rec.config_home}' in out
    assert 'args=finish -m sronk the session' in out           # finish invoked unattended with the message


def test_no_script_when_path_unset(tmp_path):
    rec = S.HistoryRecorder(S.HistoryConfig(history_root=tmp_path / 'h', finish_script_path=None))
    rec._gitomic = '/bin/true'
    rec._write_finish_script()                                  # no path configured -> no-op, no raise
