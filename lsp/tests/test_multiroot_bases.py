"""Tests for per-tree base-set resolution in fetch mode (multi-root reject fix).

The daemon can serve more than one source tree (e.g. an old and a current build under a common parent).
The base CIL set is kept per tree, keyed by the rom-root derived from a buffer's path, and resolved at
point-of-use by `_bases_for(uri)`. The invariant: a buffer is always compiled/scanned against its OWN
tree's bases, regardless of which tree another buffer touched last (the save-time compile runs off the
handler thread, so a single shared global was being clobbered between a buffer's fetch and its compile).
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'server'))

import sepolicy_lsp as s  # noqa: E402

# Two trees under a common parent, same layout suffix, distinct roots.
SUFFIX = 'system/etc/selinux/plat_sepolicy.cil'
URI_A = f'file:///builds/Uma2RCb/{SUFFIX}'
URI_B = f'file:///builds/_dev_BenOS-U2_RC/{SUFFIX}'
BASES_A = ['/cache/A/plat_sepolicy.cil', '/cache/A/vendor_sepolicy.cil']
BASES_B = ['/cache/B/plat_sepolicy.cil', '/cache/B/vendor_sepolicy.cil']


def _fetch_mode(monkeypatch, by_tree, global_paths):
    monkeypatch.setattr(s, '_policy_fetcher', object())      # truthy: fetch mode active
    monkeypatch.setattr(s, '_cil_paths_by_tree', dict(by_tree))
    monkeypatch.setattr(s, '_cil_paths', list(global_paths))


def test_tree_key_derives_distinct_roots(monkeypatch):
    monkeypatch.setattr(s, '_policy_fetcher', object())      # fetch mode active
    assert s._tree_key(URI_A) == '/builds/Uma2RCb'
    assert s._tree_key(URI_B) == '/builds/_dev_BenOS-U2_RC'
    assert s._tree_key(URI_A) != s._tree_key(URI_B)


def test_bases_resolve_per_tree_no_cross_contamination(monkeypatch):
    # Global holds tree B's set (as if B's buffer refreshed last); A must still resolve to A's bases.
    _fetch_mode(monkeypatch,
                {'/builds/Uma2RCb': BASES_A, '/builds/_dev_BenOS-U2_RC': BASES_B},
                global_paths=BASES_B)
    assert s._bases_for(URI_A) == BASES_A      # NOT BASES_B, despite the global being B
    assert s._bases_for(URI_B) == BASES_B
    # ...and the reverse, to show it is symmetric and not order-dependent.
    monkeypatch.setattr(s, '_cil_paths', list(BASES_A))
    assert s._bases_for(URI_B) == BASES_B      # NOT BASES_A


def test_bases_fall_back_before_first_fetch(monkeypatch):
    # A tree not yet in the map falls back to the current global set (pre-fetch), not empty/wrong.
    _fetch_mode(monkeypatch, {'/builds/Uma2RCb': BASES_A}, global_paths=BASES_A)
    assert s._bases_for(URI_B) == BASES_A      # B not fetched yet -> fallback to global


def test_non_fetch_mode_uses_single_global(monkeypatch):
    # --rom-root / --cil mode: no fetcher, one tree; _bases_for is just the startup set.
    monkeypatch.setattr(s, '_policy_fetcher', None)
    monkeypatch.setattr(s, '_cil_paths', list(BASES_A))
    monkeypatch.setattr(s, '_cil_paths_by_tree', {})
    assert s._tree_key(URI_A) is None
    assert s._bases_for(URI_A) == BASES_A


def test_unknown_layout_uri_falls_back(monkeypatch):
    # A path matching no known CIL layout yields no tree key and falls back to the global.
    _fetch_mode(monkeypatch, {'/builds/Uma2RCb': BASES_A}, global_paths=BASES_B)
    assert s._tree_key('file:///tmp/scratch/notes.cil') is None
    assert s._bases_for('file:///tmp/scratch/notes.cil') == BASES_B
