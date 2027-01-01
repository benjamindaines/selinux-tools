"""Tests for the secilc-authoritative neverallow detection in sepinject (branch: secilc-detection).

Coverage:
  - parse_secilc_neverallow_crossings against a verified real-secilc no-N report: one record per
    (neverallow, offending-allow) pair, an assertion-only block (the 0x0 neverallowx) yielding none,
    and the allowx block parsed.
  - _extract_allow_atoms for allow and allowx rule texts.
  - find_neverallow_conflicts_via_secilc end-to-end with an injected secilc_output and a synthetic CIL:
      * the `allow dmesg_print property_type` -> property neverallow crossing the heuristic resolver
        missed is now detected (the motivating bug);
      * content-matching scopes to the supplied below-marker rules (a non-mod allow is ignored);
      * the over-broad-grant guard suppresses a mod crossing more neverallows than the threshold;
      * the empty-rules caller short-circuits without invoking secilc;
      * a missing secilc binary makes the dispatcher fall back to the heuristic body rather than raise.

The secilc invocation is injected (secilc_output=/run_secilc=), so no secilc build is required.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))

import sepinject as m  # noqa: E402


# Verified real-secilc output (same sample as test_neverallow_parse.py): block 1 has three matching
# allows, block 2 is a 0x0 assertion failure with no allow, block 3 carries an allowx.
_OUTPUT = """\
neverallow check failed at seltest/vendor_sepolicy.cil:11905
  (neverallow base_typeattr_493_31_0 vendor_mtk_ctl_volte_ua_prop (file (ioctl read)))
    <root>
    allow at seltest/plat_sepolicy.cil:9219
      (allow dumpstate property_type (file (read getattr map open)))
    <root>
    allow at seltest/vendor_sepolicy.cil:4805
      (allow base_typeattr_535_31_0 sysfs_devinfo (file (read)))
    <root>
    allow at seltest/plat_sepolicy.cil:32479 from system/sepolicy/private/gmscore_app.te:6
      (allow dmesg_print property_type (file (getattr map open read)))

neverallowx check failed at seltest/plat_sepolicy.cil:7853 from system/sepolicy/public/domain.te:343
  (neverallowx base_typeattr_209 base_typeattr_209 (ioctl file (0x0)))

neverallowx check failed at seltest/plat_pub_versioned.cil:11175
  (neverallowx base_typeattr_292_31_0 data_file_type (ioctl dir (0x6613)))
    <root>
    allowx at seltest/plat_sepolicy.cil:12777
      (allowx init data_file_type (ioctl dir (0x6613 0x6615)))
"""


def test_crossings_one_record_per_allow_and_assertion_block_emits_none():
    cx = m.parse_secilc_neverallow_crossings(_OUTPUT)
    # Block 1 -> 3 records, block 2 (0x0, no allow) -> 0, block 3 -> 1.  Total 4.
    assert len(cx) == 4
    # Every block-1 record carries block 1's neverallow location (vendor_sepolicy.cil:11905).
    b1 = [c for c in cx if c['allow_line'] in (9219, 4805, 32479)]
    assert len(b1) == 3
    for c in b1:
        assert c['na_cil'] == 'vendor_sepolicy.cil' and c['na_line'] == 11905
    # The 0x0 assertion block produced nothing (no allow to attribute to).
    assert all('(ioctl file (0x0))' not in c['na_text'] for c in cx)
    assert all(c['allow_text'] for c in cx)       # no record without an offending allow


def test_crossings_capture_offending_allow_text_and_allowx():
    cx = m.parse_secilc_neverallow_crossings(_OUTPUT)
    dmesg = [c for c in cx if c['allow_line'] == 32479][0]
    assert dmesg['allow_text'] == '(allow dmesg_print property_type (file (getattr map open read)))'
    assert dmesg['allow_cil'] == 'plat_sepolicy.cil'
    assert dmesg['allowx'] is False
    ax = [c for c in cx if c['allow_line'] == 12777][0]
    assert ax['allowx'] is True
    assert ax['na_cil'] == 'plat_pub_versioned.cil' and ax['na_line'] == 11175


def test_extract_allow_atoms():
    op, src, tgt, cls, perms = m._extract_allow_atoms(
        '(allow dmesg_print property_type (file (getattr map open read)))')
    assert (op, src, tgt, cls) == ('allow', 'dmesg_print', 'property_type', 'file')
    assert perms == {'getattr', 'map', 'open', 'read'}
    op, src, tgt, cls, perms = m._extract_allow_atoms(
        '(allowx init data_file_type (ioctl dir (0x6613 0x6615)))')
    assert (op, src, tgt, cls) == ('allowx', 'init', 'data_file_type', 'dir')
    assert perms == {'0x6613', '0x6615'}
    assert m._extract_allow_atoms('(typeattributeset foo (bar))') is None
    assert m._extract_allow_atoms('not an sexpr') is None


# ---- full-detector fixtures -------------------------------------------------

_MIN_CIL = """\
(type dmesg_print)
(type other_dom)
(type foo_prop)
(typeattribute property_type)
(typeattributeset property_type (foo_prop))
(neverallow domain property_type (file (read getattr open map)))
"""
# The neverallow is on line 6.


def _write_cil(tmp_path, text=_MIN_CIL, name='plat_sepolicy.cil'):
    p = tmp_path / name
    p.write_text(text)
    return [('plat', p)]


def _allow(src, tgt, cls, perms):
    return m.TeRule(op='allow', src=src, tgt=tgt, cls=cls, perms=list(perms))


_DMESG_OUTPUT = """\
neverallow check failed at plat_sepolicy.cil:6
  (neverallow domain property_type (file (read getattr open map)))
    <root>
    allow at plat_sepolicy.cil:99 from x.te:1
      (allow dmesg_print property_type (file (getattr map open read)))
"""


def test_dmesg_print_property_crossing_is_detected(tmp_path):
    # The heuristic resolver missed this (allow target is the broad attribute property_type);
    # secilc reports it and the detector must surface it.
    cil_paths = _write_cil(tmp_path)
    rules = [_allow('dmesg_print', 'property_type', 'file', ['getattr', 'map', 'open', 'read'])]
    conflicts, attr_map, all_types = m.find_neverallow_conflicts_via_secilc(
        rules, cil_paths, secilc_output=_DMESG_OUTPUT)
    assert len(conflicts) == 1
    c = conflicts[0]
    assert c.rule is rules[0]
    assert c.neverallow.line_no == 6 and c.neverallow.cls == 'file'
    assert set(c.matched_perms) == {'getattr', 'map', 'open', 'read'}
    assert c.structural is True


def test_non_mod_allow_in_output_is_ignored(tmp_path):
    # secilc reports a crossing for an allow that is NOT one of the supplied below-marker mods;
    # content-matching must scope it out.
    cil_paths = _write_cil(tmp_path)
    rules = [_allow('other_dom', 'foo_prop', 'file', ['read'])]   # unrelated mod
    conflicts, _, _ = m.find_neverallow_conflicts_via_secilc(
        rules, cil_paths, secilc_output=_DMESG_OUTPUT)
    assert conflicts == []


def test_empty_rules_short_circuits_without_running_secilc(tmp_path):
    cil_paths = _write_cil(tmp_path)

    def _boom(_paths):
        raise AssertionError('secilc must not be invoked for an attr_map-only call')

    conflicts, attr_map, all_types = m.find_neverallow_conflicts_via_secilc(
        [], cil_paths, run_secilc=_boom)
    assert conflicts == []
    assert 'property_type' in attr_map          # map still built for the rewrite side


def test_broad_grant_guard_suppresses_wide_crossing(tmp_path, monkeypatch):
    # One mod crossing more neverallows than the threshold is left un-carved.
    monkeypatch.setattr(m, '_NA_BROAD_CROSSING_COUNT', 1)
    cil = ("(type dmesg_print)\n"
           "(typeattribute property_type)\n"
           "(neverallow domain property_type (file (read)))\n"      # line 3
           "(neverallow domain property_type (file (getattr)))\n")  # line 4
    (tmp_path / 'plat_sepolicy.cil').write_text(cil)
    cil_paths = [('plat', tmp_path / 'plat_sepolicy.cil')]
    out = ("neverallow check failed at plat_sepolicy.cil:3\n"
           "  (neverallow domain property_type (file (read)))\n"
           "    allow at plat_sepolicy.cil:50\n"
           "      (allow dmesg_print property_type (file (read)))\n"
           "neverallow check failed at plat_sepolicy.cil:4\n"
           "  (neverallow domain property_type (file (getattr)))\n"
           "    allow at plat_sepolicy.cil:50\n"
           "      (allow dmesg_print property_type (file (getattr)))\n")
    rules = [_allow('dmesg_print', 'property_type', 'file', ['read', 'getattr'])]
    conflicts, _, _ = m.find_neverallow_conflicts_via_secilc(rules, cil_paths, secilc_output=out)
    assert conflicts == []          # crosses 2 > threshold 1 -> suppressed, not carved


def test_dispatcher_falls_back_to_heuristic_when_no_secilc(tmp_path, monkeypatch):
    # With the secilc path enabled but no binary available, find_neverallow_conflicts must fall back
    # to the heuristic body (and not raise).
    monkeypatch.setattr(m, '_USE_SECILC_DETECTION', True)
    monkeypatch.setattr(m, '_locate_secilc', lambda: None)
    cil_paths = _write_cil(tmp_path)
    rules = [_allow('dmesg_print', 'property_type', 'file', ['read'])]
    conflicts, attr_map, all_types = m.find_neverallow_conflicts(rules, cil_paths)
    assert isinstance(conflicts, list)          # heuristic result returned, no exception
    assert 'property_type' in attr_map


# Verbatim slice of a real `secilc -M true -G -c 33 <4 napol cils>` (no -N) run on the BenOS policy.
# Exercises forms the synthetic fixtures lack: the nested extended-perm range '(((range ...)))' in the
# neverallowx text and '(range ...)' inside an allowx perm list, a multi-allow block, and a
# previously-rewritten 'sepinject_aux_*' neverallow carrying a plain allow.
_REAL_SLICE = """\
neverallowx check failed at plat_pub_versioned.cil:11176
  (neverallowx base_typeattr_310_31_0 data_file_type (ioctl dir (((range 0x6617 0x6618)))))
    <root>
    allowx at plat_sepolicy.cil:16620
      (allowx vold data_file_type (ioctl dir (0x6613 0x6615 (range 0x6617 0x6618) 0x661a)))

neverallowx check failed at plat_pub_versioned.cil:11175
  (neverallowx base_typeattr_292_31_0 data_file_type (ioctl dir (0x6613)))
    <root>
    allowx at plat_sepolicy.cil:12778
      (allowx init data_file_type (ioctl dir (0x6613 0x6615)))
    <root>
    allowx at plat_sepolicy.cil:16193
      (allowx vendor_init data_file_type (ioctl dir (0x6613 0x6615)))
    <root>
    allowx at plat_sepolicy.cil:16620
      (allowx vold data_file_type (ioctl dir (0x6613 0x6615 (range 0x6617 0x6618) 0x661a)))

neverallow check failed at plat_pub_versioned.cil:9620
  (neverallow sepinject_aux_base_typeattr_491_31_0_minus_benbackupd_7da838 pdx_performance_client_endpoint_socket_type (unix_stream_socket (listen accept)))
    <root>
    allow at plat_sepolicy.cil:13976
      (allow performanced pdx_performance_client_endpoint_socket_type (unix_stream_socket (read write getattr setattr lock append listen accept getopt setopt shutdown)))
"""


def test_real_secilc_output_slice_parses():
    cx = m.parse_secilc_neverallow_crossings(_REAL_SLICE)
    # block1 -> 1 (vold@16620), block2 -> 3 (init@12778, vendor_init@16193, vold@16620), block3 -> 1.
    assert len(cx) == 5
    # The nested-range neverallowx text is carried intact and its allows map to it.
    b1 = [c for c in cx if c['na_line'] == 11176]
    assert len(b1) == 1 and b1[0]['allowx'] and b1[0]['allow_line'] == 16620
    assert '(((range 0x6617 0x6618)))' in b1[0]['na_text']
    assert {c['allow_line'] for c in cx if c['na_line'] == 11175} == {12778, 16193, 16620}
    # The previously-rewritten sepinject_aux neverallow (plain allow) maps correctly.
    b3 = [c for c in cx if c['na_line'] == 9620]
    assert len(b3) == 1
    assert b3[0]['na_text'].startswith('(neverallow sepinject_aux_base_typeattr_491_31_0_minus_benbackupd')
    assert b3[0]['allow_text'].startswith('(allow performanced pdx_performance')
    # Every allow_text (allowx range forms included) parses to atoms without error.
    for c in cx:
        atoms = m._extract_allow_atoms(c['allow_text'])
        assert atoms is not None
        op, src, tgt, cls, _perms = atoms
        assert op in ('allow', 'allowx') and src and tgt and cls


def test_real_slice_allowx_class_and_plain_allow_perms():
    cx = m.parse_secilc_neverallow_crossings(_REAL_SLICE)
    vold = [c for c in cx if c['allow_line'] == 16620][0]
    op, src, tgt, cls, perms = m._extract_allow_atoms(vold['allow_text'])
    assert (op, src, tgt, cls) == ('allowx', 'vold', 'data_file_type', 'dir')
    assert {'0x6613', '0x6615', '0x661a'} <= perms      # the nested (range ...) sublist is skipped, not fatal
    perf = [c for c in cx if c['allow_line'] == 13976][0]
    op, src, tgt, cls, perms = m._extract_allow_atoms(perf['allow_text'])
    assert (op, src, tgt, cls) == ('allow', 'performanced',
                                   'pdx_performance_client_endpoint_socket_type', 'unix_stream_socket')
    assert {'listen', 'accept', 'read', 'write', 'shutdown'} <= perms
