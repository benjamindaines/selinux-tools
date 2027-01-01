"""Tests for the editor-side neverallow carve-out engine (na_autofix).

Coverage: fresh carve shape, resolve-all across several neverallows, flat
extend-in-place (no nesting, no rename), fingerprint stability, and the
skip paths (neverallowx, cross-file, source disambiguation).
"""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

import na_autofix as na          # noqa: E402


def _lines(text):
    return [l for l in text.splitlines()]


def test_fresh_minimal_shape():
    buf = "(neverallow domain shell_data_file (file (open)))\n"
    r = na.carve(buf, [("(neverallow domain shell_data_file (file (open)))", "su")], mode="minimal")
    assert not r.skipped
    out = r.text
    aux = na.aux_name("domain", na.na_fingerprint("domain", "shell_data_file", "file", ["open"]))
    assert f"(typeattribute {aux})" in out
    assert f"(typeattributeset {aux} (and (domain) (not (su))))" in out
    assert ";; sepinject: commented (neverallow rewritten below)" in out
    assert ";; (neverallow domain shell_data_file (file (open)))" in out          # original preserved verbatim
    assert f"(neverallow {aux} shell_data_file (file (open)))" in out             # repointed, same tgt/cls/perms
    live = [l for l in out.splitlines() if not l.lstrip().startswith(";")]
    assert not any(l.lstrip().startswith("(neverallow domain shell_data_file") for l in live)  # original only in audit


def test_resolve_all_distinct_neverallows():
    buf = ("(neverallow domain shell_data_file (file (open)))\n"
           "(neverallow appdomain shell_data_file (file (read)))\n")
    cx = [("(neverallow domain shell_data_file (file (open)))", "su"),
          ("(neverallow appdomain shell_data_file (file (read)))", "su")]
    r = na.carve(buf, cx, mode="minimal")
    assert len(r.applied) == 2 and not r.skipped
    assert "(and (domain) (not (su)))" in r.text
    assert "(and (appdomain) (not (su)))" in r.text


def test_extend_is_flat_and_stable():
    aux = na.aux_name("domain", na.na_fingerprint("domain", "shell_data_file", "file", ["open"]))
    buf = (f"(typeattribute {aux})\n"
           f"(typeattributeset {aux} (and (domain) (not (su))))\n"
           f"(neverallow {aux} shell_data_file (file (open)))\n")
    # secilc reports the already-repointed rule with the aux as its source.
    r = na.carve(buf, [(f"(neverallow {aux} shell_data_file (file (open)))", "pit_installer")], mode="minimal")
    assert not r.skipped
    # One flat not-list, sorted; no second aux layer; name unchanged.
    assert f"(typeattributeset {aux} (and (domain) (not (pit_installer su))))" in r.text
    assert "sepinject_aux_sepinject_aux_" not in r.text
    assert r.text.count("(typeattribute ") == 1


def test_cross_file_distinct_source_is_skipped_not_mislocated():
    # Same tgt/cls/perms as an in-buffer rule, different source: must not be carved.
    buf = "(neverallow domain shell_data_file (file (open)))\n"
    r = na.carve(buf, [("(neverallow base_typeattr_209 shell_data_file (file (open)))", "su")], mode="minimal")
    assert not r.applied
    assert r.skipped and "not in buffer" in r.skipped[0][0]
    assert r.text.strip() == buf.strip()                                          # buffer untouched


def test_neverallowx_skipped():
    buf = "(neverallow domain shell_data_file (file (open)))\n"
    r = na.carve(buf, [("(neverallowx gmscore_app domain (ioctl tcp_socket (0x6900)))", "gmscore_app")],
                 mode="minimal")
    assert any("neverallowx" in reason for reason, _na in r.skipped)


def test_fingerprint_identity():
    a = na.na_fingerprint("domain", "shell_data_file", "file", ["open"])
    b = na.na_fingerprint("domain", "shell_data_file", "file", ["open"])
    c = na.na_fingerprint("domain", "shell_data_file", "file", ["open", "read"])
    assert a == b                                                                 # same neverallow -> same tail
    assert a != c                                                                 # different perms -> different tail
    assert len(a) == 8


def test_broad_subtracts_the_attribute():
    buf = "(neverallow base_typeattr_209 shell_data_file (file (open)))\n"
    r = na.carve(buf, [("(neverallow base_typeattr_209 shell_data_file (file (open)))", "su")],
                 mode="broad", broad_attr="domain")
    assert "(not (domain))" in r.text                                             # the broad hammer
