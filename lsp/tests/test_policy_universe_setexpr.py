"""Tests for set-expression resolution in policy_universe.

A typeattributeset body is a CIL set expression, not a flat member list: `(and (A) (not (X)))` means A excluding
X, `(all)` means every type, and a nested attribute expands to its own members. Membership resolution must honor
those operators rather than harvest the atoms, so the excluded operand of a `not` is asserted absent directly --
that inversion was the original defect.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'server'))

import policy_universe as pu  # noqa: E402

_CIL = """\
(type ta)
(type tb)
(type tc)
(type su)
(typeattribute attr_list)
(typeattributeset attr_list (ta tb tc su))
(typeattribute attr_minus)
(typeattributeset attr_minus (and (attr_list) (not (tb))))
(typeattribute attr_nested)
(typeattributeset attr_nested (and (attr_minus) (not (su))))
(typeattribute attr_all)
(typeattributeset attr_all (all))
"""


def _load(tmp_path):
    p = tmp_path / 'plat_sepolicy.cil'
    p.write_text(_CIL)
    return pu.load_from_cil_paths([p])


def test_plain_membership_list(tmp_path):
    u = _load(tmp_path)
    assert u.types_in_attribute('attr_list') == {'ta', 'tb', 'tc', 'su'}


def test_not_excludes_rather_than_includes(tmp_path):
    # The defect: `not X` listed X as a member. attr_minus is attr_list minus tb.
    u = _load(tmp_path)
    assert u.types_in_attribute('attr_minus') == {'ta', 'tc', 'su'}
    assert 'tb' not in u.types_in_attribute('attr_minus')


def test_nested_attribute_and_chained_exclusion(tmp_path):
    # attr_nested is attr_minus minus su, so both tb and su are gone and the nested attr expands to its types.
    u = _load(tmp_path)
    assert u.types_in_attribute('attr_nested') == {'ta', 'tc'}


def test_all_keyword_expands_to_every_type(tmp_path):
    u = _load(tmp_path)
    assert u.types_in_attribute('attr_all') == {'ta', 'tb', 'tc', 'su'}


def test_reverse_map_follows_resolved_membership(tmp_path):
    u = _load(tmp_path)
    assert {'attr_list', 'attr_minus', 'attr_nested', 'attr_all'} <= u.attributes_for_type('ta')
    # tb is excluded from attr_minus/attr_nested, so the reverse map must not claim those.
    assert 'attr_list' in u.attributes_for_type('tb')
    assert 'attr_minus' not in u.attributes_for_type('tb')
    assert 'attr_nested' not in u.attributes_for_type('tb')
