"""Tests for fetch-mode: ROM-root derivation, the sep-serve safety envelope, and ETag caching."""

import importlib.util
import os
import sys
import threading
import time
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'server'))

from policy_fetch import PolicyFetcher, derive_rom_root, uri_to_path  # noqa: E402


def _load_sep_serve():
    p = Path(__file__).resolve().parent.parent / 'client' / 'sep-serve.py'
    spec = importlib.util.spec_from_file_location('sep_serve', p)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_derive_rom_root_layouts():
    base = '/home/x/ROM'
    assert derive_rom_root(base + '/system/fs_tree/system/etc/selinux/plat_sepolicy.cil') == base
    assert derive_rom_root(base + '/vendor/fs_tree/etc/selinux/plat_pub_versioned.cil') == base
    assert derive_rom_root(base + '/vendor/fs_tree/etc/selinux/vendor_sepolicy.cil') == base
    assert derive_rom_root(base + '/system_ext/fs_tree/etc/selinux/system_ext_sepolicy.cil') == base
    assert derive_rom_root('/home/x/notpolicy/foo.cil') is None


def test_uri_to_path_decodes():
    assert uri_to_path('file:///a/b%20c/plat_sepolicy.cil') == '/a/b c/plat_sepolicy.cil'


@pytest.fixture
def served(tmp_path):
    layout = {
        'system/fs_tree/system/etc/selinux/plat_sepolicy.cil': '(type t)\n',
        'system_ext/fs_tree/etc/selinux/system_ext_sepolicy.cil': '(type se)\n',
        'vendor/fs_tree/etc/selinux/vendor_sepolicy.cil': '(type v)\n',
        'vendor/fs_tree/etc/selinux/plat_pub_versioned.cil': '(type ppv)\n',
    }
    rom = tmp_path / 'ROM'
    for rel, content in layout.items():
        p = rom / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content)
    mod = _load_sep_serve()
    mod.Handler.allowed_root = str(rom)
    httpd = ThreadingHTTPServer(('127.0.0.1', 0), mod.Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    base_url = f'http://127.0.0.1:{httpd.server_address[1]}'
    yield rom, base_url
    httpd.shutdown()


def test_fetch_resolves_all_four_then_caches_then_detects_change(served, tmp_path):
    rom, base_url = served
    fetcher = PolicyFetcher(base_url, cache_root=str(tmp_path / 'cache'))
    uri = f'file://{rom}/system/fs_tree/system/etc/selinux/plat_sepolicy.cil'

    paths, changed = fetcher.ensure_fresh(uri)
    assert changed
    assert sorted(Path(p).name for p in paths) == [
        'plat_pub_versioned.cil', 'plat_sepolicy.cil', 'system_ext_sepolicy.cil', 'vendor_sepolicy.cil']

    paths2, changed2 = fetcher.ensure_fresh(uri)
    assert not changed2 and len(paths2) == 4          # all 304, nothing re-fetched

    time.sleep(0.01)
    os.utime(rom / 'vendor/fs_tree/etc/selinux/vendor_sepolicy.cil', None)
    _, changed3 = fetcher.ensure_fresh(uri)
    assert changed3                                    # a touched base file is re-fetched


def test_sep_serve_refuses_disallowed_basename_and_outside_prefix(served):
    rom, base_url = served

    def get(path):
        url = base_url + '/?path=' + urllib.request.quote(path)
        try:
            with urllib.request.urlopen(url, timeout=5) as r:
                return r.status
        except urllib.error.HTTPError as e:
            return e.code

    # outside the allowlist (basename not a core CIL)
    assert get('/etc/passwd') == 404
    # a core basename but outside the allowed root prefix
    assert get('/tmp/plat_sepolicy.cil') == 404
    # traversal attempt out of the prefix
    assert get(str(rom) + '/../../etc/plat_sepolicy.cil') == 404
