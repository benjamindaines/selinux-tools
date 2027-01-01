#!/usr/bin/env python3
"""sep-serve -- read-only policy-file endpoint for the SEPolicy LSP fetch mode.

The daemon derives the base CILs from the path of the .cil buffer being edited and fetches them from this
endpoint (see server/policy_fetch.py). This server runs on the editing client, exposes the policy folders, and
is otherwise idle: it holds no state, starts once (a user service), and serves whatever path the daemon asks
for within a safety envelope. There is no per-repo or per-switch configuration -- the daemon's request names
the tree, which follows the file the user opened.

Safety envelope: a request is answered only when the resolved real path lies under an allowed root prefix
(default: the invoking user's home) AND inside an etc/selinux directory. That exposes the full policy folders
across every partition under the root -- the sepolicy CILs, mapping files, and *_contexts -- without opening
the rest of the ROM tree. Everything else is a 404. The server is read-only; no method other than GET is handled.

Transport mirrors the websocket layer: plain HTTP for LAN/VPN, or HTTPS with mutual TLS (--cert/--key/--ca) for
the secured path. Stdlib only, so it freezes with PyInstaller alongside the rest of the suite.

Usage:
    sep-serve.py --host 0.0.0.0 --port 8003 [--root /home/ben]
    sep-serve.py --host 0.0.0.0 --port 8443 --cert server.pem --key server.key --ca client-ca.pem
"""

import argparse
import os
import ssl
import sys
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# A request is served only when its resolved path stays under --root AND lies inside an etc/selinux directory.
# That scopes exposure to the policy folders across every partition under the root (plat, system_ext, vendor,
# and product/odm if present), including mapping files and the various *_contexts, without opening the rest of
# the ROM tree. Matching is on this path segment.
SELINUX_DIR_SEGMENT = '/etc/selinux/'


def _etag(st: os.stat_result) -> str:
    # Strong enough to detect any edit or branch switch: size plus nanosecond mtime. No content hash needed, and
    # the nanosecond field sidesteps the one-second granularity of a plain Last-Modified comparison.
    return f'"{st.st_size:x}-{st.st_mtime_ns:x}"'


class Handler(BaseHTTPRequestHandler):
    allowed_root = os.path.expanduser('~')
    server_version = 'sep-serve/1'

    def log_message(self, fmt, *args):
        sys.stderr.write('sep-serve: ' + (fmt % args) + '\n')

    def _deny(self, code: int = 404):
        self.send_response(code)
        self.end_headers()

    def do_GET(self):
        query = urllib.parse.urlparse(self.path).query
        params = urllib.parse.parse_qs(query)
        requested = params.get('path', [None])[0]
        if not requested:
            return self._deny(400)

        requested = urllib.parse.unquote(requested)
        real = os.path.realpath(requested)
        root = os.path.realpath(self.allowed_root)
        if not (real == root or real.startswith(root + os.sep)):
            return self._deny(404)                      # outside the allowed prefix
        if SELINUX_DIR_SEGMENT not in real.replace(os.sep, '/'):
            return self._deny(404)                      # not inside an etc/selinux directory
        if not os.path.isfile(real):
            return self._deny(404)

        try:
            st = os.stat(real)
        except OSError:
            return self._deny(404)
        etag = _etag(st)

        if self.headers.get('If-None-Match') == etag:
            self.send_response(304)
            self.send_header('ETag', etag)
            self.end_headers()
            return

        try:
            with open(real, 'rb') as f:
                body = f.read()
        except OSError:
            return self._deny(404)
        self.send_response(200)
        self.send_header('Content-Type', 'text/plain; charset=utf-8')
        self.send_header('Content-Length', str(len(body)))
        self.send_header('ETag', etag)
        self.end_headers()
        self.wfile.write(body)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--host', default='127.0.0.1', help='bind address (default 127.0.0.1)')
    ap.add_argument('--port', type=int, default=8003, help='bind port (default 8003)')
    ap.add_argument('--root', default=os.path.expanduser('~'),
                    help='allowed root prefix; requests resolving outside it are refused (default: $HOME)')
    ap.add_argument('--cert', help='server certificate (enables HTTPS/mTLS)')
    ap.add_argument('--key', help='server private key')
    ap.add_argument('--ca', help='CA that signs permitted client certificates (mutual TLS)')
    args = ap.parse_args()

    Handler.allowed_root = os.path.realpath(args.root)
    httpd = ThreadingHTTPServer((args.host, args.port), Handler)

    scheme = 'http'
    if args.cert and args.key:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile=args.cert, keyfile=args.key)
        if args.ca:
            ctx.load_verify_locations(cafile=args.ca)
            ctx.verify_mode = ssl.CERT_REQUIRED          # mutual TLS: the daemon must present a client cert
        httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
        scheme = 'https'

    sys.stderr.write(f'sep-serve: {scheme}://{args.host}:{args.port} root={Handler.allowed_root} '
                     f'serving {SELINUX_DIR_SEGMENT.strip("/")} files under root\n')
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == '__main__':
    sys.exit(main())
