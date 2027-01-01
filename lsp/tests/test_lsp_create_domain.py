"""Tests for the create-app-domain code action wiring (_create_app_domain_code_actions).

The action surfaces only when the cursor sits on a token that is a flat member of `domain` or `appdomain`,
and scaffolds a clone under the collision-proof placeholder NEW_APP_DOMAIN. When the client advertises
snippetEditSupport the edit is a SnippetTextEdit carrying one mirrored tabstop (type the name once, every
occurrence fills); otherwise a plain append-only TextEdit with the literal placeholder.
"""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'lsp' / 'server'))

import lsprotocol.types as lsp          # noqa: E402
import sepolicy_lsp as S                # noqa: E402

URI = 'file:///x.cil'

_POLICY = (
    "(typeattribute domain)\n"
    "(typeattribute appdomain)\n"
    "(typeattributeset appdomain (untrusted_app))\n"
    "(typeattributeset domain (untrusted_app shell))\n"
    "(allow untrusted_app foo (file (read)))\n"
)


def _cursor(line, char):
    return lsp.Range(start=lsp.Position(line=line, character=char),
                     end=lsp.Position(line=line, character=char))


def _no_snippet(monkeypatch):
    monkeypatch.setattr(S, '_client_supports_snippet_edits', lambda: False)


def _with_snippet(monkeypatch):
    monkeypatch.setattr(S, '_client_supports_snippet_edits', lambda: True)


def test_action_offered_on_domain_token(monkeypatch):
    _no_snippet(monkeypatch)
    actions = S._create_app_domain_code_actions(URI, _POLICY, _cursor(4, 10))
    assert len(actions) == 1
    a = actions[0]
    assert a.title.startswith('Create app domain from untrusted_app')
    nt = a.edit.changes[URI][0].new_text
    assert '(type NEW_APP_DOMAIN)' in nt
    assert '(typeattributeset appdomain (NEW_APP_DOMAIN))' in nt
    assert '(typeattributeset domain (NEW_APP_DOMAIN))' in nt
    assert 'rename NEW_APP_DOMAIN' in nt                       # safe-rename hint present
    assert ';(allow NEW_APP_DOMAIN foo (file (read)))' in nt   # delta commented, renamed


def test_not_offered_on_nondomain_token(monkeypatch):
    _no_snippet(monkeypatch)
    assert S._create_app_domain_code_actions(URI, _POLICY, _cursor(4, 22)) == []


def test_token_boundary_rejects_lookalike(monkeypatch):
    _no_snippet(monkeypatch)
    policy = (
        "(typeattribute domain)\n"
        "(typeattributeset domain (untrusted_app_all shell))\n"   # only the _all name is a member
        "(allow untrusted_app foo (file (read)))\n"
    )
    assert S._create_app_domain_code_actions(URI, policy, _cursor(2, 10)) == []


def test_literal_edit_is_append_only(monkeypatch):
    _no_snippet(monkeypatch)
    a = S._create_app_domain_code_actions(URI, _POLICY, _cursor(4, 10))[0]
    edit = a.edit.changes[URI][0]
    assert edit.range.start == edit.range.end                  # zero-width insert at EOF


def test_snippet_edit_when_client_supports_it(monkeypatch):
    _with_snippet(monkeypatch)
    a = S._create_app_domain_code_actions(URI, _POLICY, _cursor(4, 10))[0]
    assert a.edit.changes is None
    ste = a.edit.document_changes[0].edits[0]
    assert isinstance(ste, lsp.SnippetTextEdit)
    assert '${1:NEW_APP_DOMAIN}' in ste.snippet.value           # one mirrored tabstop
    assert ste.range.start == ste.range.end                     # still an append
