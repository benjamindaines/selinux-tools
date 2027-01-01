"""Surgery tests for flatten_mode: build_plan + apply_plan on synthetic CIL, with no
secilc dependency (the secilc gate is exercised separately against real policy).

Scenario: a single-layer aux A (domain - pit) used by one neverallow, and a nested
aux B = (and (A) (not su)) used by another. Flattening must repoint B's neverallow
to a flat `domain - {pit, su}` aux, emit that aux, drop B (unreferenced after
repoint), and KEEP A (still a live neverallow source).
"""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'lsp' / 'server'))

import sepinject as si        # noqa: E402
import flatten_mode as fm     # noqa: E402

_CIL = """\
(type d1)
(type d2)
(type pit)
(type su)
(type tgt_t)
(type other_t)
(typeattribute domain)
(typeattributeset domain (d1 d2 pit su))
(typeattribute sepinject_aux_A)
(typeattributeset sepinject_aux_A (and (domain) (not (pit))))
(typeattribute sepinject_aux_B)
(typeattributeset sepinject_aux_B (and (sepinject_aux_A) (not (su))))
(neverallow sepinject_aux_B tgt_t (file (read)))
(neverallow sepinject_aux_A other_t (file (write)))
"""


def _setup(tmp_path):
    f = tmp_path / 'plat_sepolicy.cil'
    f.write_text(_CIL)
    cil_paths = [('plat', f)]
    attr_map, all_types = si._build_na_attrmap_and_types(cil_paths, [])
    return f, cil_paths, attr_map, all_types


def test_build_plan_targets_only_the_nested_one(tmp_path):
    f, cil_paths, attr_map, all_types = _setup(tmp_path)
    plan = fm.build_plan(cil_paths, attr_map, all_types)
    assert len(plan['targets']) == 1
    t = plan['targets'][0]
    assert t['old_aux'] == 'sepinject_aux_B'
    # flat aux = domain minus {pit, su}
    flat = si._make_aux_attr_name('domain', ['pit', 'su'])
    assert t['flat_name'] == flat
    assert plan['flat_defs'][flat] == ('domain', ['pit', 'su'])
    # both chain links are GC candidates; A is kept later because it is still a root
    assert plan['gc_candidates'] == {'sepinject_aux_A', 'sepinject_aux_B'}


def test_apply_repoints_emits_and_gcs_correctly(tmp_path):
    f, cil_paths, attr_map, all_types = _setup(tmp_path)
    plan = fm.build_plan(cil_paths, attr_map, all_types)
    fm.apply_plan(plan, cil_paths, attr_map, si.RollbackSession())
    text = f.read_text()
    flat = si._make_aux_attr_name('domain', ['pit', 'su'])

    # B's neverallow now sources from the flat aux; B's source is gone from live lines.
    assert f'(neverallow {flat} tgt_t' in text
    assert '(neverallow sepinject_aux_B ' not in text

    # flat aux declared + defined.
    assert f'(typeattribute {flat})' in text
    assert f'(typeattributeset {flat} (and (domain) (not (pit su))))' in text

    # B (nested, now unreferenced) is commented out; A (still a live neverallow
    # source) is NOT.
    for line in text.split('\n'):
        if line.strip().startswith(';'):
            continue
        assert '(typeattributeset sepinject_aux_B ' not in line, 'B def should be commented'
        assert '(typeattribute sepinject_aux_B)' not in line, 'B decl should be commented'
    assert '(typeattributeset sepinject_aux_A (and (domain) (not (pit))))' in text
    assert '(neverallow sepinject_aux_A other_t' in text   # A's own neverallow untouched


def test_flatten_is_idempotent(tmp_path):
    f, cil_paths, attr_map, all_types = _setup(tmp_path)
    plan = fm.build_plan(cil_paths, attr_map, all_types)
    fm.apply_plan(plan, cil_paths, attr_map, si.RollbackSession())
    # Re-scan the flattened file: nothing nested remains to flatten.
    attr_map2, all_types2 = si._build_na_attrmap_and_types(cil_paths, [])
    plan2 = fm.build_plan(cil_paths, attr_map2, all_types2)
    assert plan2['targets'] == []
