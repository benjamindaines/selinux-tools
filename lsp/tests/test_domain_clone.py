"""Tests for the app-domain clone scaffold engine (domain_clone).

Coverage: attribute mirroring (named only, base_typeattr_N excluded), the type-direct delta with subject
rename, token-boundary safety against look-alike attribute names, collision and not-a-domain guards, the
cross-file scaffold, append-only output, and a secilc gate proving a clone compiles and introduces no new
neverallow crossing (skipped when the bundled binary is absent).
"""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

import pytest

import domain_clone as dc          # noqa: E402
import _secilc as sx               # noqa: E402

_POLICY = """\
(typeattribute domain)
(typeattribute appdomain)
(typeattribute untrusted_app_all)
(typeattributeset appdomain (untrusted_app untrusted_app_25))
(typeattributeset domain (TYPE untrusted_app untrusted_app_25 app_data_file))
(typeattributeset untrusted_app_all (untrusted_app untrusted_app_25))
(typeattribute base_typeattr_7)
(typeattributeset base_typeattr_7 (and (domain) (not (shell))))
(allow appdomain app_data_file (file (read)))
(allow untrusted_app TYPE (file (write)))
(allowx untrusted_app TYPE (ioctl file (0x1)))
(dontaudit untrusted_app TYPE (file (getattr)))
(allow untrusted_app_all app_data_file (dir (search)))
"""


def _clone(src="untrusted_app", new="bost", **kw):
    return dc.clone_app_domain(_POLICY, src, new, **kw)


def test_mirrors_named_attrs_excludes_base_typeattr():
    r = _clone()
    assert r.error is None
    assert set(r.mirrored_attrs) == {"appdomain", "domain", "untrusted_app_all"}
    assert all(not a.startswith("base_typeattr_") for a in r.mirrored_attrs)
    for attr in r.mirrored_attrs:
        assert f"(typeattributeset {attr} (bost))" in r.block
    assert "(type bost)" in r.block


def test_delta_lists_and_renames_type_direct():
    r = _clone()
    verbs = {v for v, _o, _n in r.delta_rules}
    assert verbs == {"allow", "allowx"}                       # dontaudit is not in the needs delta
    renamed = [n for _v, _o, n in r.delta_rules]
    assert any(line == "(allow bost TYPE (file (write)))" for line in renamed)
    # the delta appears commented in the block, never active
    assert ";(allow bost TYPE (file (write)))" in r.block
    assert "\n(allow bost TYPE" not in r.block


def test_token_boundary_does_not_catch_lookalikes():
    r = _clone()
    # untrusted_app_all rules must not be collected as untrusted_app rules
    assert all("untrusted_app_all" not in orig for _v, orig, _n in r.delta_rules)
    # and the rename must not have rewritten untrusted_app_all anywhere in the block
    assert "bost_all" not in r.block


def test_collision_guard():
    policy = _POLICY + "(type bost)\n"
    r = dc.clone_app_domain(policy, "untrusted_app", "bost")
    assert r.error and "already declared" in r.error
    assert r.block == ""


def test_not_a_domain_guard():
    r = dc.clone_app_domain(_POLICY, "nonexistent_type", "bost")
    assert r.error and "no mirrorable" in r.error


def test_cross_file_scaffold_present():
    r = _clone(package="com.tidal.drift", seinfo="tidal")
    assert "seapp_contexts" in r.block
    assert "domain=bost type=app_data_file" in r.block
    assert "name=com.tidal.drift" in r.block
    assert "seinfo=tidal" in r.block
    assert "mac_permissions.xml" in r.block
    assert "file_contexts" in r.block


def test_rename_hint_emitted_when_given():
    r = dc.clone_app_domain(_POLICY, "untrusted_app", "NEW_APP_DOMAIN",
                            rename_hint="rename NEW_APP_DOMAIN below to your domain name")
    assert "; rename NEW_APP_DOMAIN below to your domain name" in r.block
    # absent by default
    assert "rename " not in _clone().block


def test_output_is_append_only():
    r = _clone()
    assert r.full_text.startswith(_POLICY)                    # nothing above the append is touched
    assert r.full_text.endswith(r.block)


@pytest.mark.skipif(not sx.secilc_available(), reason="bundled secilc unavailable")
def test_clone_compiles_and_adds_no_crossing():
    base = """\
(class file (read write))
(classorder (file))
(sid kernel)
(sidorder (kernel))
(user u)
(role object_r)
(type TYPE)
(type app_data_file)
(type untrusted_app)
(type excluded)
(typeattribute domain)
(typeattribute appdomain)
(typeattributeset appdomain (untrusted_app))
(typeattributeset domain (TYPE app_data_file untrusted_app excluded))
(roletype object_r TYPE)
(roletype object_r app_data_file)
(roletype object_r untrusted_app)
(roletype object_r excluded)
(category c)
(categoryorder (c))
(sensitivity s)
(sensitivityorder (s))
(sensitivitycategory s (c))
(allow appdomain app_data_file (file (read)))
(allow untrusted_app TYPE (file (write)))
(userrole u object_r)
(userlevel u (s))
(userrange u ((s)(s (c))))
(sidcontext kernel (u object_r TYPE ((s)(s))))
"""
    # Baseline resolves and compiles (syntax/resolution pass).
    base_syntax = sx.compile_cil(base, check_neverallow=False, policyvers=30)
    assert "Failed to resolve" not in base_syntax, base_syntax

    r = dc.clone_app_domain(base, "untrusted_app", "bost")
    assert r.error is None, r.error

    cloned_syntax = sx.compile_cil(r.full_text, check_neverallow=False, policyvers=30)
    assert "Failed to resolve" not in cloned_syntax, cloned_syntax

    # The clone adds bost to attributes and no active allow (the delta is commented), so the set of
    # offending allows a neverallow pass reports is unchanged by the clone.
    base_cross = set(sx.offending_allows(sx.compile_cil(base, policyvers=30)))
    cloned_cross = set(sx.offending_allows(sx.compile_cil(r.full_text, policyvers=30)))
    assert cloned_cross == base_cross
