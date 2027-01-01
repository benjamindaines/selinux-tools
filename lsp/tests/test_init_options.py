"""Tests for the initialize-handshake options channel.

The client supplies its sep-serve base and a per-branch history key as initializationOptions at connect;
_apply_init_options repoints the fetcher and retargets the local history repo. on_exit seals the session on a
clean quit without terminating the daemon. These drive the server module directly (no transport), as
test_fetch_on_open does. Module-level state is snapshotted and restored per test.
"""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'server'))

import sepolicy_lsp as srv  # noqa: E402
from session import HistoryConfig, HistoryRecorder  # noqa: E402
from policy_fetch import PolicyFetcher  # noqa: E402

_GLOBALS = ('_policy_fetcher', '_policy_fetch_ssl_ctx', '_policy_fetch_cache',
            '_history_root_base', '_history_cfg', '_current_history_key', '_session')


@pytest.fixture(autouse=True)
def _isolate_globals():
    saved = {n: getattr(srv, n) for n in _GLOBALS}
    try:
        yield
    finally:
        for n, v in saved.items():
            setattr(srv, n, v)


# -- fetch base --------------------------------------------------------------

def test_non_dict_options_are_ignored():
    srv._policy_fetcher = None
    srv._apply_init_options(None)
    srv._apply_init_options('nonsense')
    assert srv._policy_fetcher is None


def test_fetch_base_creates_fetcher_when_none():
    srv._policy_fetcher = None
    srv._policy_fetch_ssl_ctx = None
    srv._policy_fetch_cache = None
    srv._apply_init_options({'policyFetchBase': 'http://host.example:8003/'})
    assert isinstance(srv._policy_fetcher, PolicyFetcher)
    assert srv._policy_fetcher.base_url == 'http://host.example:8003'   # trailing slash stripped


def test_fetch_base_repoints_existing_fetcher():
    srv._policy_fetcher = PolicyFetcher('http://old:8003')
    srv._apply_init_options({'policyFetchBase': 'http://new:9000'})
    assert srv._policy_fetcher.base_url == 'http://new:9000'


# -- per-branch history key --------------------------------------------------

def test_history_key_selects_keyed_repo(tmp_path):
    srv._history_cfg = HistoryConfig(gitomic_bin='gitomic')
    srv._history_root_base = tmp_path / 'repos'
    srv._current_history_key = None
    srv._session = HistoryRecorder(srv._history_cfg)
    first = srv._session
    srv._apply_init_options({'historyRepo': 'u2-rc'})
    assert srv._current_history_key == 'u2-rc'
    assert srv._session is not first
    assert srv._session.root == (tmp_path / 'repos' / 'u2-rc').resolve()


def test_history_same_key_does_not_retarget(tmp_path):
    srv._history_cfg = HistoryConfig(gitomic_bin='gitomic')
    srv._history_root_base = tmp_path / 'repos'
    srv._current_history_key = 'u2-rc'
    srv._session = HistoryRecorder(srv._history_cfg)
    same = srv._session
    srv._apply_init_options({'historyRepo': 'u2-rc'})
    assert srv._session is same            # unchanged key -> resume, not retarget
    assert srv._current_history_key == 'u2-rc'


@pytest.mark.parametrize('bad', ['../etc', 'a/b', '/abs', '..', '.hidden', 'x/../y'])
def test_history_unsafe_key_rejected(tmp_path, bad):
    srv._history_cfg = HistoryConfig(gitomic_bin='gitomic')
    srv._history_root_base = tmp_path / 'repos'
    srv._current_history_key = None
    srv._session = HistoryRecorder(srv._history_cfg)
    keep = srv._session
    srv._apply_init_options({'historyRepo': bad})
    assert srv._session is keep             # traversal/separator keys never retarget
    assert srv._current_history_key is None


def test_history_key_without_template_is_noop(tmp_path):
    # Without a template cfg/root (e.g. recording disabled), a key must not crash or retarget.
    srv._history_cfg = None
    srv._history_root_base = None
    srv._current_history_key = None
    srv._session = None
    srv._apply_init_options({'historyRepo': 'u2-rc'})
    assert srv._current_history_key is None
    assert srv._session is None


# -- clean-exit finalize -----------------------------------------------------

def test_on_exit_finalizes_without_terminating():
    class _Stub:
        def __init__(self):
            self.calls = 0

        def shutdown(self):
            self.calls += 1
            return None

    stub = _Stub()
    srv._session = stub
    result = srv.on_exit()          # must not raise SystemExit and must keep the process alive
    assert result is None
    assert stub.calls == 1


def test_on_exit_safe_without_session():
    srv._session = None
    assert srv.on_exit() is None
