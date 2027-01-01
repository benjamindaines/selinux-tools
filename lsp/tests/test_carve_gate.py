"""The carve code action gates undeclared crossing sources.

A `src` that is not a CIL identifier (e.g. a stale `<file>.te:<line>` origin, or an empty string from an
unparseable allow rule) is dropped before na_autofix, so the action can never emit `(not (<non-type>))`.
With no universe loaded (as in tests) the gate falls back to a shape check, which already catches the poison.

When every crossing on the requested lines is gated, the result is not an empty list but a single
informational action naming the rejected sources (and carrying no edit), so a wholly suppressed carve is
visible in the menu rather than silently absent.
"""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'lsp' / 'server'))

import lsprotocol.types as lsp          # noqa: E402
import sepolicy_lsp as S                # noqa: E402

URI = 'file:///x.cil'
NA = '(neverallow domain shell_data_file (file (open)))'


def _rng(a, b=None):
    b = a if b is None else b
    return lsp.Range(start=lsp.Position(line=a, character=0), end=lsp.Position(line=b, character=1))


def test_poison_src_is_gated():
    S._na_crossings.clear()
    S._na_crossings[URI] = {0: [(NA, 'system/sepolicy/public/domain.te:571')]}
    actions = S._carve_neverallow_code_actions(URI, NA + '\n', _rng(0), diagnostics=[])
    # Sole crossing was poison: no carve, but the absence is surfaced as one informational action that names
    # the rejected source and carries no edit (so it can never emit the poison token as a fix).
    assert len(actions) == 1
    assert 'No safe carve' in actions[0].title
    assert 'domain.te:571' in actions[0].title
    assert actions[0].edit is None


def test_empty_src_is_gated():
    S._na_crossings.clear()
    S._na_crossings[URI] = {0: [(NA, '')]}
    actions = S._carve_neverallow_code_actions(URI, NA + '\n', _rng(0), diagnostics=[])
    assert len(actions) == 1 and 'No safe carve' in actions[0].title


def test_valid_src_still_carves():
    S._na_crossings.clear()
    S._na_crossings[URI] = {0: [(NA, 'su')]}
    actions = S._carve_neverallow_code_actions(URI, NA + '\n', _rng(0), diagnostics=[])
    assert actions, 'a declared src should still produce a carve'
    nt = next(a for a in actions if 'minimal' in a.title).edit.changes[URI][0].new_text
    assert '(not (su))' in nt


def test_mixed_valid_and_poison_reports_unresolved():
    S._na_crossings.clear()
    na2 = '(neverallow appdomain shell_data_file (file (read)))'
    S._na_crossings[URI] = {0: [(NA, 'su')], 1: [(na2, 'x.te:9')]}
    text = NA + '\n' + na2 + '\n'
    minimal = next(a for a in S._carve_neverallow_code_actions(URI, text, _rng(0, 1), diagnostics=[])
                   if 'minimal' in a.title)
    nt = minimal.edit.changes[URI][0].new_text
    assert '(not (su))' in nt and 'x.te:9' not in nt
    assert 'unresolved source' in minimal.title
