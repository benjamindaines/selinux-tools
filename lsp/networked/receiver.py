#!/usr/bin/env python3
"""
receiver.py -- accept a policy bundle over HTTP, verify, stage, and atomically swap it in.

A client POSTs a zstd-compressed tar of the SELinux policy set as the raw request body. The
receiver writes it to a staging directory and, once the full tree is present, atomically
replaces the active policy directory the LSP daemon reads from. The swap is all-or-nothing:
the daemon never observes a partially written tree.

Signature verification is optional and controlled by REQUIRE_SIG. When enabled, the detached
ssh signature travels in the X-Signature header (base64 of the armored blob produced by
`ssh-keygen -Y sign`) and is checked against ALLOWED_SIGNERS before the archive is unpacked.
This allows a credential-free LAN bring-up (REQUIRE_SIG=0) now and authenticated operation
(REQUIRE_SIG=1, behind an mTLS front door) later without code changes.

Configuration (environment):
    BIND_ADDR        interface to bind                      (default 127.0.0.1)
    PORT             listen port                            (default 8081)
    ACTIVE_DIR       policy tree the daemon reads           (default /srv/sep-lsp/active)
    WORK_DIR         parent for staging/retired trees       (default dirname(ACTIVE_DIR))
    REQUIRE_SIG      "1" to require a valid signature       (default 1)
    ALLOWED_SIGNERS  allowed_signers file for verification  (default /etc/sep-lsp/allowed_signers)
    SIGNER_ID        principal expected in allowed_signers  (default policy-push)
    MAX_BYTES        reject bodies larger than this         (default 67108864 == 64 MiB)
    TAR              GNU tar binary                          (default tar)

Endpoints:
    POST /push   body: bundle.tar.zst ; header X-Signature (when REQUIRE_SIG)
    GET  /health liveness probe
"""

import base64
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BIND_ADDR = os.environ.get("BIND_ADDR", "127.0.0.1")
PORT = int(os.environ.get("PORT", "8081"))
ACTIVE_DIR = os.path.abspath(os.environ.get("ACTIVE_DIR", "/srv/sep-lsp/active"))
WORK_DIR = os.path.abspath(os.environ.get("WORK_DIR", os.path.dirname(ACTIVE_DIR)))
REQUIRE_SIG = os.environ.get("REQUIRE_SIG", "1") == "1"
ALLOWED_SIGNERS = os.environ.get("ALLOWED_SIGNERS", "/etc/sep-lsp/allowed_signers")
SIGNER_ID = os.environ.get("SIGNER_ID", "policy-push")
MAX_BYTES = int(os.environ.get("MAX_BYTES", str(64 * 1024 * 1024)))
TAR = os.environ.get("TAR", "tar")

# Serialize swaps so two overlapping pushes cannot interleave their rename sequences.
_swap_lock = threading.Lock()


def _log(msg):
    sys.stderr.write(f"{time.strftime('%Y-%m-%dT%H:%M:%S')} receiver: {msg}\n")
    sys.stderr.flush()


def _verify_signature(bundle_path, sig_b64):
    """Return None on success or a reason string on failure. Checks a detached ssh signature."""
    if not sig_b64:
        return "missing X-Signature header"
    try:
        sig_bytes = base64.b64decode(sig_b64, validate=True)
    except Exception:
        return "X-Signature is not valid base64"
    with tempfile.NamedTemporaryFile(suffix=".sig", delete=False) as sf:
        sf.write(sig_bytes)
        sig_path = sf.name
    try:
        with open(bundle_path, "rb") as body:
            # ssh-keygen reads the signed message on stdin and the signature from -s.
            proc = subprocess.run(
                ["ssh-keygen", "-Y", "verify", "-f", ALLOWED_SIGNERS,
                 "-I", SIGNER_ID, "-n", "file", "-s", sig_path],
                stdin=body, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
        if proc.returncode != 0:
            return (proc.stderr or proc.stdout).decode(errors="replace").strip() or "signature rejected"
        return None
    finally:
        os.unlink(sig_path)


def _swap_in(staging_dir):
    """Atomically move staging_dir into place as ACTIVE_DIR. Same filesystem required."""
    retired = None
    with _swap_lock:
        if os.path.exists(ACTIVE_DIR):
            retired = f"{ACTIVE_DIR}.retired.{os.getpid()}.{int(time.time())}"
            os.rename(ACTIVE_DIR, retired)          # atomic; active momentarily absent
        try:
            os.rename(staging_dir, ACTIVE_DIR)      # atomic; new tree live
        except Exception:
            if retired is not None:                 # restore on failure
                os.rename(retired, ACTIVE_DIR)
            raise
    if retired is not None:
        shutil.rmtree(retired, ignore_errors=True)


class Handler(BaseHTTPRequestHandler):
    server_version = "sep-lsp-receiver/1"

    def log_message(self, fmt, *args):  # route access logs through _log
        _log(f"{self.address_string()} {fmt % args}")

    def _reply(self, code, text):
        body = (text + "\n").encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.rstrip("/") == "/health":
            self._reply(200, "ok")
        else:
            self._reply(404, "not found")

    def do_POST(self):
        if self.path.rstrip("/") != "/push":
            self._reply(404, "not found")
            return

        length = self.headers.get("Content-Length")
        if length is None:
            self._reply(411, "Content-Length required")
            return
        try:
            length = int(length)
        except ValueError:
            self._reply(400, "bad Content-Length")
            return
        if length <= 0 or length > MAX_BYTES:
            self._reply(413, f"body must be 1..{MAX_BYTES} bytes")
            return

        os.makedirs(WORK_DIR, exist_ok=True)
        bundle_fd, bundle_path = tempfile.mkstemp(prefix="bundle.", suffix=".tar.zst", dir=WORK_DIR)
        staging_dir = None
        try:
            # Read exactly Content-Length bytes so a slow or truncated upload cannot hang the swap.
            remaining = length
            with os.fdopen(bundle_fd, "wb") as out:
                while remaining > 0:
                    chunk = self.rfile.read(min(65536, remaining))
                    if not chunk:
                        self._reply(400, "body shorter than Content-Length")
                        return
                    out.write(chunk)
                    remaining -= len(chunk)

            if REQUIRE_SIG:
                reason = _verify_signature(bundle_path, self.headers.get("X-Signature"))
                if reason is not None:
                    _log(f"signature verification failed: {reason}")
                    self._reply(403, f"signature verification failed: {reason}")
                    return

            staging_dir = tempfile.mkdtemp(prefix=".staging.", dir=WORK_DIR)
            # GNU tar; --zstd both decompresses and validates the frame checksums.
            proc = subprocess.run(
                [TAR, "--zstd", "-xf", bundle_path, "-C", staging_dir],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            if proc.returncode != 0:
                msg = (proc.stderr or proc.stdout).decode(errors="replace").strip()
                self._reply(422, f"archive did not unpack: {msg}")
                return
            if not os.listdir(staging_dir):
                self._reply(422, "archive unpacked to an empty tree")
                return

            _swap_in(staging_dir)
            staging_dir = None  # consumed by the swap
            _log(f"active policy tree replaced ({length} bytes)")
            self._reply(200, "ok: active policy tree updated")
        except Exception as exc:  # noqa: BLE001 -- report any failure to the client, keep serving
            _log(f"push failed: {exc!r}")
            self._reply(500, f"push failed: {exc}")
        finally:
            try:
                os.unlink(bundle_path)
            except FileNotFoundError:
                pass
            if staging_dir is not None:
                shutil.rmtree(staging_dir, ignore_errors=True)


def main():
    if REQUIRE_SIG and not os.path.exists(ALLOWED_SIGNERS):
        _log(f"REQUIRE_SIG is set but {ALLOWED_SIGNERS} is absent; every push will be rejected")
    srv = ThreadingHTTPServer((BIND_ADDR, PORT), Handler)
    mode = "signature-required" if REQUIRE_SIG else "OPEN (no signature check)"
    _log(f"listening on {BIND_ADDR}:{PORT} -> {ACTIVE_DIR} [{mode}]")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
