"""The save-time compile runs off the handler thread and publishes under a per-URI generation guard, so a
compile superseded by a newer save drops its (stale) results instead of overwriting the fresher ones.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'server'))

import sepolicy_lsp as s  # noqa: E402


def _capture(monkeypatch):
    """Capture published URIs, disable recording, and skip the real secilc run (so _collect returns fast)."""
    published = []
    monkeypatch.setattr(s.server, 'text_document_publish_diagnostics',
                        lambda params: published.append(params.uri))
    monkeypatch.setattr(s, '_session', None)
    monkeypatch.setattr(s, '_secilc_path', None)
    return published


def test_save_compile_publishes_for_current_generation(monkeypatch):
    published = _capture(monkeypatch)
    uri = 'file:///x/p.cil'
    s._documents[uri] = '(allow a b (file (read)))\n'
    s._compile_gen[uri] = 7
    s._compile_and_record(uri, s._documents[uri], gen=7)
    assert published == [uri]
    s._documents.pop(uri, None)
    s._compile_gen.pop(uri, None)


def test_superseded_save_compile_is_dropped(monkeypatch):
    published = _capture(monkeypatch)
    uri = 'file:///x/p.cil'
    s._documents[uri] = '(allow a b (file (read)))\n'
    s._compile_gen[uri] = 8                                 # a newer save already bumped the generation
    s._compile_and_record(uri, s._documents[uri], gen=7)    # this stale compile must not publish
    assert published == []
    s._documents.pop(uri, None)
    s._compile_gen.pop(uri, None)
