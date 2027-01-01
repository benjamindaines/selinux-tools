"""Tests for the LSP carve quick-fix wiring (_carve_neverallow_code_actions).

The action reads crossings from the server-side cache (_na_crossings) keyed by buffer line, for the lines the
request covers -- not from client-echoed diagnostics, which do not reliably carry the custom data field. A
diagnostic that does carry data is still honored as a bonus path.
"""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'lsp' / 'server'))

import lsprotocol.types as lsp          # noqa: E402
import sepolicy_lsp as S                # noqa: E402

URI = 'file:///x.cil'
NA_DOMAIN = '(neverallow domain shell_data_file (file (open)))'
NA_APPDOMAIN = '(neverallow appdomain shell_data_file (file (read)))'


def _rng(a, b=None):
    b = a if b is None else b
    return lsp.Range(start=lsp.Position(line=a, character=0), end=lsp.Position(line=b, character=1))


def _diag(na_text, src, line=0):
    return lsp.Diagnostic(range=_rng(line), severity=lsp.DiagnosticSeverity.Warning,
                          source='sepolicy-lsp/neverallow', message='crosses a neverallow',
                          data={'kind': 'neverallow-crossing', 'na_text': na_text, 'src': src})


def _reset():
    S._na_crossings.clear()


def test_cache_drives_minimal_and_broad():
    _reset()
    S._na_crossings[URI] = {0: [(NA_DOMAIN, 'su')]}
    actions = S._carve_neverallow_code_actions(URI, NA_DOMAIN + '\n', _rng(0), diagnostics=[])
    titles = [a.title for a in actions]
    assert any('minimal' in t for t in titles)
    assert any('broad' in t for t in titles)
    nt = next(a for a in actions if 'minimal' in a.title).edit.changes[URI][0].new_text
    assert '(and (domain) (not (su)))' in nt and 'sepinject_aux_domain_na' in nt


def test_resolve_all_from_cache():
    _reset()
    text = NA_DOMAIN + '\n' + NA_APPDOMAIN + '\n'
    S._na_crossings[URI] = {0: [(NA_DOMAIN, 'su')], 1: [(NA_APPDOMAIN, 'su')]}
    minimal = next(a for a in S._carve_neverallow_code_actions(URI, text, _rng(0, 1), diagnostics=[])
                   if 'minimal' in a.title)
    assert '2 carves' in minimal.title


def test_diag_data_roundtrip_is_a_bonus_path():
    _reset()                                                # cache empty; only the echoed diagnostic carries it
    actions = S._carve_neverallow_code_actions(URI, NA_DOMAIN + '\n', _rng(0),
                                               diagnostics=[_diag(NA_DOMAIN, 'su', line=0)])
    assert any('minimal' in a.title for a in actions)


def test_no_actions_off_the_crossing_line():
    _reset()
    S._na_crossings[URI] = {0: [(NA_DOMAIN, 'su')]}
    assert S._carve_neverallow_code_actions(URI, NA_DOMAIN + '\n\n', _rng(1), diagnostics=[]) == []


def test_no_actions_without_any_crossing():
    _reset()
    assert S._carve_neverallow_code_actions(URI, 'x', _rng(0), diagnostics=[]) == []
