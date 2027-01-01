"""Regression: in fetch mode, opening a buffer refreshes that buffer's tree base.

The base is otherwise pulled only on save (see _fetch_refresh), so a persistent daemon would serve the base
cached by the last save until the next one -- stale read-only features (hover/definition/symbols/neverallow)
across a reconnect. on_did_open fires whenever the client (re)attaches and carries the uri, so it must trigger
a fetch when a fetcher is configured, and must not in rom-root/cil mode where there is nothing to fetch.
"""

import sys
import types
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'server'))

import sepolicy_lsp as s  # noqa: E402

URI = 'file:///builds/_dev_BenOS-U2_RC/system/etc/selinux/plat_sepolicy.cil'


def _params(uri, text=''):
    return types.SimpleNamespace(text_document=types.SimpleNamespace(uri=uri, text=text))


def _neutralize(monkeypatch):
    """Stub every side effect of on_did_open except the fetch under test; return the fetch-call log."""
    calls = []
    monkeypatch.setattr(s, '_session', None)                        # skip the history-record branch
    monkeypatch.setattr(s, '_publish_diagnostics', lambda *a, **k: False)
    monkeypatch.setattr(s, '_fetch_refresh', lambda uri: calls.append(uri))
    monkeypatch.setattr(s, '_documents', {})
    return calls


def test_open_refreshes_base_in_fetch_mode(monkeypatch):
    calls = _neutralize(monkeypatch)
    monkeypatch.setattr(s, '_policy_fetcher', object())             # truthy: fetch mode active
    s.on_did_open(_params(URI))
    assert calls == [URI]                                          # fetch triggered for the opened buffer


def test_open_does_not_fetch_without_fetcher(monkeypatch):
    calls = _neutralize(monkeypatch)
    monkeypatch.setattr(s, '_policy_fetcher', None)                 # rom-root / cil mode: no fetcher
    s.on_did_open(_params(URI))
    assert calls == []                                             # nothing to fetch, so no attempt
