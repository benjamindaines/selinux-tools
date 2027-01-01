"""Pull the base CIL set from the editing client's own tree over HTTP, with ETag caching.

In fetch mode the daemon keeps no local ROM mirror. The base policy is served by a small HTTP endpoint on the
editing client (client/sep-serve.py), and the set to fetch is derived from the path of the .cil buffer the user
is editing: that path locates the super-root, from which the four core CILs resolve via the shared
CIL_CANDIDATES table. No per-repo or per-switch setup is required of the user -- the save that triggers a
compile also refreshes the base, and a branch switch or worktree change is reflected because the derived paths
and their ETags change with the tree.

The transport mirrors the websocket layer: plain HTTP for LAN/VPN testing, or HTTPS with a client certificate
(mTLS) for the secured path. The module is stdlib-only (urllib, ssl) so it freezes with PyInstaller like the
rest of the suite. Every operation is best-effort: an unreachable client or any transport fault falls back to
the last cached copy and never blocks a save.
"""

import hashlib
import json
import logging
import ssl
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from policy_universe import CIL_CANDIDATES

log = logging.getLogger('sepolicy-lsp.fetch')


def uri_to_path(uri: str) -> str:
    """Return the local filesystem path of a file:// URI (percent-decoding, dropping any query/fragment)."""
    parsed = urllib.parse.urlparse(uri)
    return urllib.parse.unquote(parsed.path)


def derive_rom_root(client_path: str) -> str | None:
    """Strip a known CIL relative suffix from a client-side .cil path to recover the super-root.

    `client_path` is the absolute path of the edited file on the client, taken from its LSP URI. The longest
    matching suffix is used so that nested layouts (system-as-root's doubled `system/`) are not truncated early.
    Returns None when the path matches no known layout.
    """
    client_path = client_path.rstrip('/')
    best = None
    for suffix in CIL_CANDIDATES:
        if client_path == suffix or client_path.endswith('/' + suffix):
            if best is None or len(suffix) > len(best):
                best = suffix
    if best is None:
        return None
    root = client_path[: len(client_path) - len(best)]
    return root.rstrip('/')


class PolicyFetcher:
    """Fetches and caches the four core CILs for the tree a .cil buffer belongs to.

    One cache subdirectory per super-root (keyed by a hash of the root path) keeps separate projects from
    colliding. Per file, the last ETag is remembered and sent as `If-None-Match`, so an unchanged file costs a
    single 304 and no transfer.
    """

    def __init__(self, base_url: str, ssl_context: ssl.SSLContext | None = None,
                 cache_root: str | None = None, timeout: float = 10.0):
        self.base_url = base_url.rstrip('/')
        self.ssl_context = ssl_context
        self.timeout = timeout
        self.cache_root = Path(cache_root or (Path(tempfile.gettempdir()) / 'sepolicy-lsp-fetch'))

    def set_base(self, base_url: str) -> bool:
        """Repoint the fetcher at a new sep-serve base URL. Returns True when the value changed.

        The base is per-editing-client and is delivered over the LSP initialize handshake rather than fixed at
        launch, so a persistent daemon can serve successive clients (or a client whose address changes) without
        a restart. The per-tree ETag cache under cache_root is keyed by rom-root, not by base, so it carries
        across a base change; a stale entry is corrected by the conditional GET against the new base.
        """
        new = (base_url or '').rstrip('/')
        if new == self.base_url:
            return False
        self.base_url = new
        return True

    def _cache_dir(self, rom_root: str) -> Path:
        key = hashlib.sha256(rom_root.encode('utf-8', 'replace')).hexdigest()[:16]
        d = self.cache_root / key
        d.mkdir(parents=True, exist_ok=True)
        return d

    def _request(self, client_path: str, etag: str | None) -> tuple[int, bytes, str | None]:
        """Conditional GET of one file by its client-side path. Returns (status, body, etag)."""
        url = self.base_url + '?path=' + urllib.parse.quote(client_path)
        req = urllib.request.Request(url, method='GET')
        if etag:
            req.add_header('If-None-Match', etag)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout, context=self.ssl_context) as resp:
                return resp.status, resp.read(), resp.headers.get('ETag')
        except urllib.error.HTTPError as e:
            if e.code == 304:
                return 304, b'', etag
            return e.code, b'', None

    def ensure_fresh(self, uri: str) -> tuple[list[str] | None, bool]:
        """Refresh the cached base for the tree the edited buffer belongs to.

        Returns (cil_paths, changed): the cached file paths to use as the secilc base and whether any file was
        re-fetched this call. On a derivation or transport failure, returns (None, False) so the caller keeps
        whatever base it already had -- a save is never blocked by a fetch problem.
        """
        client_path = uri_to_path(uri)
        rom_root = derive_rom_root(client_path)
        if rom_root is None:
            log.debug('fetch: could not derive a ROM root from %s', client_path)
            return None, False

        cache_dir = self._cache_dir(rom_root)
        etags_file = cache_dir / '.etags.json'
        try:
            etags = json.loads(etags_file.read_text()) if etags_file.exists() else {}
        except Exception:
            etags = {}

        resolved: dict[str, str] = {}   # basename -> cached file path
        changed = False
        for suffix in CIL_CANDIDATES:
            basename = suffix.rsplit('/', 1)[-1]
            if basename in resolved:
                continue                                  # first layout match per basename wins
            candidate_client_path = rom_root + '/' + suffix
            dest = cache_dir / basename
            status, body, new_etag = self._request(candidate_client_path, etags.get(basename))
            if status == 200:
                dest.write_bytes(body)
                etags[basename] = new_etag or ''
                resolved[basename] = str(dest)
                changed = True
            elif status == 304 and dest.exists():
                resolved[basename] = str(dest)
            # 404/other: this layout variant absent; try the next candidate for the basename.

        if not resolved:
            log.debug('fetch: no base CILs resolved under %s', rom_root)
            return None, False

        try:
            etags_file.write_text(json.dumps(etags))
        except Exception:
            pass

        return list(resolved.values()), changed


def build_ssl_context(cert: str | None, key: str | None, ca: str | None) -> ssl.SSLContext | None:
    """Build a client SSL context for mTLS, or None for plain HTTP (LAN/VPN testing).

    A client certificate (cert+key) and the CA that signed the server are supplied for the secured path; the
    context verifies the server and presents the client certificate. Omitting them selects plain HTTP, mirroring
    the plain-ws LAN bridge.
    """
    if not (cert and key and ca):
        return None
    ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=ca)
    ctx.load_cert_chain(certfile=cert, keyfile=key)
    return ctx
