"""secilc-gated equivalence tests for the carve engine (the batch-edit safety net).

Unlike the text-shape unit tests, these compile the edited policy with the real secilc and assert the two
properties that make a batch edit safe: it still compiles, and it introduces no neverallow crossing that was
not already present. The targeted crossings are additionally asserted to be gone. Skipped when the bundled
secilc is absent.
"""

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).parent))

import na_autofix as na          # noqa: E402
import _secilc as sx             # noqa: E402

pytestmark = pytest.mark.skipif(not sx.secilc_available(), reason='bundled secilc not present')

FX = Path(__file__).parent / 'fixtures'


def _offending(text):
    return sx.offending_allows(sx.compile_cil(text, check_neverallow=True))


def test_fresh_carve_clears_crossing_and_compiles():
    base = (FX / 'fresh_crossing.cil').read_text()
    before = _offending(base)
    assert before == ['(allow t_su t_tgt (CLASS (PERM)))']        # a crossing exists to clear

    res = na.carve(base, [('(neverallow dom t_tgt (CLASS (PERM)))', 't_su')], mode='minimal')
    after = _offending(res.text)

    assert sx.compiles_clean(res.text)                            # still compiles, no crossing left
    assert after == []                                            # the targeted crossing is gone
    assert set(after) <= set(before)                              # and no new crossing was introduced


def test_resolve_all_clears_every_crossing_in_one_pass():
    base = (FX / 'multi_crossing.cil').read_text()
    assert len(_offending(base)) >= 1
    crossings = [('(neverallow dom t_tgt (CLASS (PERM)))', 't_su'),
                 ('(neverallow dom2 t_tgt (CLASS (PERM2)))', 't_su')]

    res = na.carve(base, crossings, mode='minimal')
    assert len(res.applied) == 2
    assert sx.compiles_clean(res.text)
    assert _offending(res.text) == []


def test_extend_stays_flat_and_clears():
    base = (FX / 'already_carved.cil').read_text()
    aux = 'sepinject_aux_dom_na00000000'
    assert _offending(base) == ['(allow t_other t_tgt (CLASS (PERM)))']

    res = na.carve(base, [(f'(neverallow {aux} t_tgt (CLASS (PERM)))', 't_other')], mode='minimal')

    assert sx.compiles_clean(res.text)
    assert _offending(res.text) == []
    assert 'sepinject_aux_sepinject_aux_' not in res.text         # extended in place, not nested
    assert f'(typeattributeset {aux} (and (dom) (not (t_other t_su))))' in res.text


def test_carve_is_idempotent_on_the_original_crossing():
    # Re-feeding the original crossing after it is carved must not re-carve: the live (neverallow dom ...) is
    # gone (now aux-sourced + audit comment), so it is located nowhere and the buffer is unchanged.
    base = (FX / 'fresh_crossing.cil').read_text()
    once = na.carve(base, [('(neverallow dom t_tgt (CLASS (PERM)))', 't_su')], mode='minimal').text
    twice = na.carve(once, [('(neverallow dom t_tgt (CLASS (PERM)))', 't_su')], mode='minimal')
    assert twice.text == once                                     # no-op second pass
    assert 'sepinject_aux_sepinject_aux_' not in twice.text


def test_no_op_on_clean_policy():
    # A policy with no crossing yields no crossings to feed; carve with an empty set changes nothing.
    base = (FX / 'fresh_crossing.cil').read_text()
    carved = na.carve(base, [('(neverallow dom t_tgt (CLASS (PERM)))', 't_su')], mode='minimal').text
    assert sx.compiles_clean(carved)
    res = na.carve(carved, [], mode='minimal')
    assert res.text == carved and not res.applied


def test_one_secilc_run_reports_all_crossings_of_an_allow():
    # Pins the behaviour resolve-all relies on: a single -N-less run surfaces every neverallow a given allow
    # crosses (here two), so the quick-fix never has to recompile-and-rescan to find the rest.
    base = (FX / 'multi_crossing.cil').read_text()
    out = sx.compile_cil(base, check_neverallow=True)
    assert out.count('neverallow check failed') == 2
