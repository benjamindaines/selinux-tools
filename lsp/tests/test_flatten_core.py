"""Tests for flatten_core: collapsing over-nested sepinject carve-out chains to a
canonical single-layer (base, excluded) form.

Unit tests use a small synthetic attr_map with the REAL resolver
(sepinject._na_resolve_set), so the set algebra is exercised exactly as in
production. A guarded integration test re-proves set-equivalence against the real
napol policy when it is present in the sandbox.
"""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'lsp' / 'server'))

import sepinject as s          # noqa: E402
import flatten_core as fc      # noqa: E402

# Synthetic world: domain = {da, db, dc}; auxes carve exclusions off it.
ALL_TYPES = {'da', 'db', 'dc', 'x', 'y'}
ATTR_MAP = {
    'domain': ['da', 'db', 'dc'],
    'sepinject_aux_a': ['and', ['domain'], ['not', ['da']]],            # domain - {da}
    'sepinject_aux_c': ['and', ['domain'], ['not', ['da']]],            # same set as a
    'sepinject_aux_b': ['and', ['sepinject_aux_a'], ['not', ['db']]],   # nested: domain - {da, db}
    'sepinject_aux_baseonly': 'domain',                                 # no exclusion
    'sepinject_aux_orform': ['or', ['domain'], ['x']],                  # not a carve-out chain
}


def _resolve(node):
    return s._na_resolve_set(node, ATTR_MAP, ALL_TYPES)


def test_flat_form_simple():
    assert fc.flat_form('sepinject_aux_a', ATTR_MAP, _resolve) == ('domain', frozenset({'da'}))


def test_flat_form_nested_collapses_to_flat_exclusion():
    base, excl = fc.flat_form('sepinject_aux_b', ATTR_MAP, _resolve)
    assert base == 'domain'
    assert excl == frozenset({'da', 'db'})          # both layers unioned, not nested


def test_flat_form_base_only_has_empty_exclusion():
    assert fc.flat_form('sepinject_aux_baseonly', ATTR_MAP, _resolve) == ('domain', frozenset())


def test_flat_form_non_aux_atom_is_its_own_base():
    assert fc.flat_form('domain', ATTR_MAP, _resolve) == ('domain', frozenset())


def test_flat_form_bails_on_unrecognized_shape():
    assert fc.flat_form('sepinject_aux_orform', ATTR_MAP, _resolve) is None


def test_flat_form_is_semantics_preserving():
    # The whole point: base-and-not-excluded resolves to the same set as the original aux.
    for name in ('sepinject_aux_a', 'sepinject_aux_b'):
        base, excl = fc.flat_form(name, ATTR_MAP, _resolve)
        assert (_resolve(base) - set(excl)) == _resolve(name)


def test_build_plan_groups_and_does_not_over_merge():
    na_refs = [
        ('na1', 'sepinject_aux_a'),         # domain-{da}
        ('na2', 'sepinject_aux_c'),         # domain-{da}  -> SAME flat aux as na1
        ('na3', 'sepinject_aux_b'),         # domain-{da,db} -> DIFFERENT flat aux
        ('na4', 'sepinject_aux_baseonly'),  # domain-{} -> repoint to base
        ('na5', 'sepinject_aux_orform'),    # unrecognized -> keep as-is
    ]
    plan = fc.build_flatten_plan(na_refs, ATTR_MAP, _resolve)
    # na1 and na2 require the identical exclusion -> one shared flat aux.
    assert plan['repoint']['na1'] == plan['repoint']['na2']
    # na3 requires a different exclusion -> distinct flat aux (no over-merge).
    assert plan['repoint']['na3'] != plan['repoint']['na1']
    # Two distinct flat auxes emitted (one per distinct excluded-set).
    assert len(plan['flat_defs']) == 2
    assert plan['flat_defs'][plan['repoint']['na1']] == ('domain', ['da'])
    assert plan['flat_defs'][plan['repoint']['na3']] == ('domain', ['da', 'db'])
    # Empty exclusion repoints straight to the base attribute, no aux emitted.
    assert plan['repoint']['na4'] == 'domain'
    # Unrecognized aux is kept and its neverallow is not repointed.
    assert 'sepinject_aux_orform' in plan['keep_auxes']
    assert 'na5' not in plan['repoint']


def test_verify_equivalent_catches_good_and_bad():
    plan = fc.build_flatten_plan([('na3', 'sepinject_aux_b')], ATTR_MAP, _resolve)
    target = plan['repoint']['na3']
    assert fc.verify_equivalent('sepinject_aux_b', target, ATTR_MAP, _resolve, plan['flat_defs'])
    # a deliberately wrong target (excludes only da, not da+db) must fail the check
    bad_defs = {'bad': ('domain', ['da'])}
    assert not fc.verify_equivalent('sepinject_aux_b', 'bad', ATTR_MAP, _resolve, bad_defs)


def test_flat_aux_name_is_stable_and_order_independent():
    n1 = fc.flat_aux_name('domain', ['db', 'da'])
    n2 = fc.flat_aux_name('domain', ['da', 'db'])
    assert n1 == n2 and n1.startswith('sepinject_aux_domain_minus_')


_NAPOL = Path('/home/claude/napol')


import pytest  # noqa: E402


@pytest.mark.skipif(not (_NAPOL / 'plat_sepolicy.cil').exists(),
                    reason='real napol policy not present in this environment')
def test_real_napol_every_aux_flattens_equivalently():
    cil_paths = [('plat', _NAPOL / 'plat_sepolicy.cil'),
                 ('se', _NAPOL / 'system_ext_sepolicy.cil'),
                 ('ven', _NAPOL / 'vendor_sepolicy.cil'),
                 ('pub', _NAPOL / 'plat_pub_versioned.cil')]
    attr_map, all_types = s._build_na_attrmap_and_types(cil_paths, [])

    def resolve(node):
        return s._na_resolve_set(node, attr_map, all_types)

    tested = 0
    for name in attr_map:
        if not fc.is_sepinject_aux(name):
            continue
        form = fc.flat_form(name, attr_map, resolve)
        if form is None:
            continue
        tested += 1
        base, excl = form
        assert (resolve(base) - set(excl)) == resolve(name), f'{name} not equivalent'
    assert tested > 50          # the real policy has well over 50 auxes
