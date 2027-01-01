"""Tests for the document-symbol outline and the hover generated-attribute classifier.

The outline parses a CIL buffer into a two-section tree (the user's mods below the BEGIN_MODS marker, stock AOSP
above), grouped by kind. The LSP protocol requires a parent symbol's range to enclose its children's ranges, so
that invariant is asserted directly.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'server'))

import sepolicy_lsp as s  # noqa: E402

_MARKED = """\
(type stock_t)
(typeattribute base_typeattr_8)
(allow stock_t stock_file (file (read)))
; ~~~:BEGIN_MODS:~~~
(type my_app_t)
(typeattribute my_attr)
(macro my_macro ((type ARG1)) (allow ARG1 self (process (fork))))
(allow my_app_t app_data_file (dir (read open search)))
(allow my_app_t app_data_file (file (read open)))
(allow my_app_t gpu_device (chr_file (ioctl read)))
(neverallow my_app_t init (process (ptrace)))
"""

_UNMARKED = "(type a)\n(allow a b (file (read)))\n(macro m ((type X)) (allow X X (process (fork))))\n"


def _pos_le(a, b) -> bool:
    return (a.line, a.character) <= (b.line, b.character)


def _contains(outer, inner) -> bool:
    return _pos_le(outer.start, inner.start) and _pos_le(inner.end, outer.end)


def _assert_ranges(nodes, parent=None):
    for n in nodes:
        assert _pos_le(n.range.start, n.range.end), f'{n.name}: start after end'
        assert _contains(n.range, n.selection_range), f'{n.name}: selection outside range'
        if parent is not None:
            assert _contains(parent.range, n.range), f'{n.name} not inside {parent.name}'
        _assert_ranges(n.children, n)


def _by_name(nodes):
    return {n.name: n for n in nodes}


def test_generated_attr_classifier():
    assert not s._is_generated_attr('domain')
    assert not s._is_generated_attr('hal_audio')
    assert not s._is_generated_attr('su')
    assert s._is_generated_attr('base_typeattr_8')
    assert s._is_generated_attr('base_typeattr_572')
    assert s._is_generated_attr('sepinject_aux_base_typeattr_251_31_0_minus_su_c62f9f')


def test_marked_buffer_splits_working_first_then_stock():
    syms = s._document_symbols(_MARKED)
    assert [n.name for n in syms] == ['Working mods', 'Stock (above BEGIN_MODS)']  # working first
    _assert_ranges(syms)

    work = _by_name(syms)['Working mods']
    groups = _by_name(work.children)
    assert 'Types (1)' in groups and 'Attributes (1)' in groups and 'Macros (1)' in groups
    assert groups['Types (1)'].children[0].name == 'my_app_t'

    domains = _by_name(work.children)['Domains (1)']
    my_app = domains.children[0]
    assert my_app.name == 'my_app_t (4)'          # four rules attributed to the subject
    assert {c.name for c in my_app.children} == {'app_data_file', 'gpu_device', 'init'}


def test_stock_section_enumerated_by_default():
    syms = s._document_symbols(_MARKED)
    stock = _by_name(syms)['Stock (above BEGIN_MODS)']
    groups = _by_name(stock.children)
    assert groups['Types (1)'].children[0].name == 'stock_t'


def test_symbols_no_stock_collapses_to_count(monkeypatch):
    monkeypatch.setattr(s, '_symbols_include_stock', False)
    syms = s._document_symbols(_MARKED)
    names = [n.name for n in syms]
    assert names[0] == 'Working mods'
    assert names[1] == 'Stock (above BEGIN_MODS): 3 symbols'   # 2 decls + 1 domain, no children
    assert _by_name(syms)['Stock (above BEGIN_MODS): 3 symbols'].children == []
    _assert_ranges(syms)


def test_unmarked_buffer_is_one_section():
    syms = s._document_symbols(_UNMARKED)
    # No Working/Stock wrapper -- kind groups sit at the top level.
    assert {n.name for n in syms} == {'Types (1)', 'Macros (1)', 'Domains (1)'}
    _assert_ranges(syms)


def test_outline_build_is_throttled(monkeypatch):
    """Within the debounce window a changed buffer returns the last built tree (no reparse); past it, it
    rebuilds. An unchanged buffer always returns the exact cached tree."""
    uri = 'file:///x/policy.cil'
    clock = {'t': 1000.0}
    monkeypatch.setattr(s.time, 'monotonic', lambda: clock['t'])
    monkeypatch.setattr(s, '_symbols_debounce_ms', 400)
    s._symbol_cache.pop(uri, None)
    s._documents[uri] = '(type a)\n(allow a b (file (read)))\n'
    params = s.lsp.DocumentSymbolParams(text_document=s.lsp.TextDocumentIdentifier(uri=uri))

    first = s.on_document_symbol(params)
    assert first is not None
    assert s.on_document_symbol(params) is first                 # unchanged content -> exact cache hit

    clock['t'] += 0.1                                            # 100ms later, edit within the window
    s._documents[uri] = '(type a)\n(type c)\n(allow a b (file (read)))\n'
    assert s.on_document_symbol(params) is first                 # stale tree reused, not rebuilt

    clock['t'] += 0.5                                            # past the window since the last build
    fresh = s.on_document_symbol(params)
    assert fresh is not first
    assert 'Types (2)' in {n.name for n in fresh}                # rebuilt, reflects the added type

    s._documents.pop(uri, None)
    s._symbol_cache.pop(uri, None)


def test_macro_declaration_not_double_counted_as_a_rule():
    # The macro line contains an inner (allow ARG1 ...), but the line is a declaration, so it is not also
    # recorded as a domain rule.
    syms = s._document_symbols(_MARKED)
    work = _by_name(s._document_symbols(_MARKED))['Working mods']
    domains = _by_name(work.children)['Domains (1)']
    assert {d.name.split(' ')[0] for d in domains.children} == {'my_app_t'}
    assert syms  # sanity


def test_oversized_stock_counts_mode_collapses_to_counts(monkeypatch):
    # counts mode: a section over the cap is reduced to childless count nodes so the client is not handed a
    # leaf-per-symbol tree. BOTH halves honor the cap -- a large mods region below the marker is what produced
    # the multi-megabyte reply that crashed the client, so the working section is bounded too.
    monkeypatch.setattr(s, '_symbols_max_nodes', 2)
    monkeypatch.setattr(s, '_symbols_stock_mode', 'counts')
    syms = s._document_symbols(_MARKED)
    stock = _by_name(syms)['Stock (above BEGIN_MODS): 3 symbols, collapsed']
    assert all(child.children == [] for child in stock.children)   # counts only, no leaves
    assert {c.name for c in stock.children} == {'Types (1)', 'Attributes (1)', 'Domains (1)'}
    work = next(n for n in syms if n.name.startswith('Working mods'))   # mods are bounded by the cap too
    assert 'collapsed' in work.name
    assert all(child.children == [] for child in work.children)
    _assert_ranges(syms)


def test_oversized_unmarked_counts_mode_collapses_to_counts(monkeypatch):
    monkeypatch.setattr(s, '_symbols_max_nodes', 1)
    monkeypatch.setattr(s, '_symbols_stock_mode', 'counts')
    syms = s._document_symbols(_UNMARKED)
    assert {n.name for n in syms} == {'Types (1)', 'Macros (1)', 'Domains (1)'}
    assert all(n.children == [] for n in syms)
    _assert_ranges(syms)


def test_oversized_stock_declarations_mode_keeps_decls_collapses_rules(monkeypatch):
    # declarations mode (default): declaration leaves stay navigable; only the per-domain rules collapse.
    monkeypatch.setattr(s, '_symbols_max_nodes', 2)                 # default _symbols_stock_mode == 'declarations'
    syms = s._document_symbols(_MARKED)
    stock = _by_name(syms)['Stock (above BEGIN_MODS): 3 symbols, rules collapsed']
    groups = _by_name(stock.children)
    assert groups['Types (1)'].children[0].name == 'stock_t'       # declarations enumerated, with leaves
    assert groups['Attributes (1)'].children[0].name == 'base_typeattr_8'
    assert groups['Domains (1)'].children == []                    # only the rules are collapsed
    _assert_ranges(syms)


def test_oversized_unmarked_declarations_mode_keeps_decls(monkeypatch):
    monkeypatch.setattr(s, '_symbols_max_nodes', 1)
    syms = s._document_symbols(_UNMARKED)
    groups = _by_name(syms)
    assert groups['Types (1)'].children[0].name == 'a'
    assert groups['Macros (1)'].children[0].name == 'm'
    assert groups['Domains (1)'].children == []
    _assert_ranges(syms)
