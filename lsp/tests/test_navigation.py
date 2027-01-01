"""Tests for go-to-definition and workspace symbol search over the open CIL buffers."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'server'))

import sepolicy_lsp as s  # noqa: E402
from lsprotocol import types as lsp  # noqa: E402

_URI = "file:///build/plat_sepolicy.cil"
_OTHER = "file:///build/system_ext_sepolicy.cil"
_TEXT = """\
(type su)
(typeattribute domain)
(typeattributeset domain (su))
(macro my_macro ((type ARG1)) (allow ARG1 self (process (fork))))
(allow su domain (process (fork)))
"""
_OTHER_TEXT = "(type other_only_t)\n"


def _docs(monkeypatch, docs):
    monkeypatch.setattr(s, '_documents', dict(docs))


def test_definition_jumps_to_declaration_in_active_buffer(monkeypatch):
    _docs(monkeypatch, {_URI: _TEXT})
    params = lsp.DefinitionParams(
        text_document=lsp.TextDocumentIdentifier(uri=_URI),
        position=lsp.Position(line=4, character=8))          # on 'su' in the allow rule
    locs = s.on_definition(params)
    assert locs and locs[0].uri == _URI
    assert locs[0].range.start.line == 0                     # (type su)


def test_definition_falls_through_to_another_open_buffer(monkeypatch):
    _docs(monkeypatch, {_URI: _TEXT, _OTHER: _OTHER_TEXT})
    # A buffer referencing other_only_t, whose declaration lives only in the other open file.
    ref = "file:///build/vendor_sepolicy.cil"
    _docs(monkeypatch, {ref: "(allow su other_only_t (file (read)))\n",
                        _OTHER: _OTHER_TEXT})
    params = lsp.DefinitionParams(
        text_document=lsp.TextDocumentIdentifier(uri=ref),
        position=lsp.Position(line=0, character=11))         # on 'other_only_t'
    locs = s.on_definition(params)
    assert locs and locs[0].uri == _OTHER
    assert locs[0].range.start.line == 0


def test_definition_returns_none_off_a_symbol(monkeypatch):
    _docs(monkeypatch, {_URI: _TEXT})
    params = lsp.DefinitionParams(
        text_document=lsp.TextDocumentIdentifier(uri=_URI),
        position=lsp.Position(line=4, character=0))          # on '(' -- no identifier
    assert s.on_definition(params) is None


def test_workspace_symbol_query_filters_by_name(monkeypatch):
    _docs(monkeypatch, {_URI: _TEXT})
    syms = s.on_workspace_symbol(lsp.WorkspaceSymbolParams(query="mac"))
    names = {x.name for x in syms}
    assert 'my_macro' in names
    assert 'su' not in names


def test_workspace_symbol_empty_query_lists_declarations(monkeypatch):
    _docs(monkeypatch, {_URI: _TEXT})
    syms = s.on_workspace_symbol(lsp.WorkspaceSymbolParams(query=""))
    # Declarations only: type/typeattribute/macro -- the typeattributeset line is not a declaration.
    assert {x.name for x in syms} == {'su', 'domain', 'my_macro'}


class _FakeUniverse:
    """Minimal stand-in: an attribute set and a member-resolver, the only surface on_implementation touches."""
    attributes = {'my_attr': None}

    def types_in_attribute(self, name):
        return {'ta', 'tb'} if name == 'my_attr' else set()


_IMPL_TEXT = "(typeattribute my_attr)\n(type ta)\n(type tb)\n(allow my_attr self (process (fork)))\n"


def test_implementation_lists_member_type_declarations(monkeypatch):
    _docs(monkeypatch, {_URI: _IMPL_TEXT})
    monkeypatch.setattr(s, '_universe', _FakeUniverse())
    params = lsp.ImplementationParams(
        text_document=lsp.TextDocumentIdentifier(uri=_URI),
        position=lsp.Position(line=3, character=9))               # on 'my_attr' in the allow rule
    locs = s.on_implementation(params)
    assert locs and {loc.range.start.line for loc in locs} == {1, 2}   # (type ta), (type tb)
    assert all(loc.uri == _URI for loc in locs)


def test_implementation_returns_none_on_non_attribute(monkeypatch):
    _docs(monkeypatch, {_URI: _IMPL_TEXT})
    monkeypatch.setattr(s, '_universe', _FakeUniverse())
    params = lsp.ImplementationParams(
        text_document=lsp.TextDocumentIdentifier(uri=_URI),
        position=lsp.Position(line=1, character=7))               # on 'ta' -- a type, not an attribute
    assert s.on_implementation(params) is None
