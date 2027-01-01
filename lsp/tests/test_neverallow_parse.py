"""Regression tests for `_parse_neverallow_output` source derivation.

The carve-poison bug: `src` was taken from the neverallow header's ` from` chain (the assertion's `.te`
origin, e.g. `system/sepolicy/public/domain.te:571`) -- a source location, not a declarable type -- which
produced unresolvable carves like `(not (.../domain.te:571))`. The source must instead be the subject of the
violating `allow` rule, printed on the line below the `allow at` line.
"""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'lsp' / 'server'))

import sepolicy_lsp as S          # noqa: E402

BUF = '/tmp/buffer.cil'


def test_src_is_allow_subject_not_header_origin():
    out = (
        "neverallow check failed at out.bin:0 from system/sepolicy/public/domain.te:571\n"
        "  (neverallow base_typeattr_252 serialno_prop (file (read)))\n"
        "    <root>\n"
        f"    allow at {BUF}:4120 from system/sepolicy/private/dmesg.te:12\n"
        "      (allow dmesg_print serialno_prop (file (read)))\n"
    )
    hits = S._parse_neverallow_output(out, BUF)
    assert hits == [(4120, "(neverallow base_typeattr_252 serialno_prop (file (read)))", "dmesg_print")]
    # the bug would have put a '<file>.te:<line>' token as src
    assert all('.te:' not in src for _l, _n, src in hits)


def test_allowx_and_deeper_indent():
    out = (
        "neverallowx check failed at out.bin:0 from x.te:1\n"
        "  (neverallowx ...)\n"
        f"    allowx at {BUF}:9 from y.te:2\n"
        "        (allowx foo_domain bar (ioctl file (0x1)))\n"
    )
    assert S._parse_neverallow_output(out, BUF) == [(9, "(neverallowx ...)", "foo_domain")]


def test_allow_at_outside_buffer_ignored():
    out = (
        "neverallow check failed at out.bin:0 from z.te:1\n"
        "  (neverallow A b (file (read)))\n"
        "    allow at /other/base.cil:5 from z.te:2\n"
        "      (allow other_dom b (file (read)))\n"
    )
    assert S._parse_neverallow_output(out, BUF) == []


def test_unparseable_rule_yields_empty_src_not_crash():
    # rule line missing/garbled -> src '' (carve layer rejects), never the header origin
    out = (
        "neverallow check failed at out.bin:0 from w.te:1\n"
        "  (neverallow A b (file (read)))\n"
        f"    allow at {BUF}:3 from w.te:2\n"
        "    <no rule line here>\n"
    )
    hits = S._parse_neverallow_output(out, BUF)
    assert hits == [(3, "(neverallow A b (file (read)))", "")]
