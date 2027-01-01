"""Integration guard: the TCP daemon is connection-agnostic.

The old start_tcp exited the process the first time a client disconnected, so a second editor session got a dead
server (or connection refused). The persistent serve loop must survive a disconnect and answer a fresh
`initialize` on a reconnect. Spawns the real daemon on a loopback port; skipped if pygls' run_async is absent.
"""

import json
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SERVER = ROOT / 'lsp' / 'server' / 'sepolicy_lsp.py'

try:
    from pygls.server import run_async  # noqa: F401
    _HAVE = True
except Exception:
    _HAVE = False

pytestmark = pytest.mark.skipif(not _HAVE, reason='pygls run_async not available')

PORT = 12099
_INIT = {"jsonrpc": "2.0", "id": 1, "method": "initialize",
         "params": {"processId": None, "rootUri": None, "capabilities": {}}}


def _frame(obj):
    b = json.dumps(obj).encode()
    return f'Content-Length: {len(b)}\r\n\r\n'.encode() + b


def _read_msg(sock, timeout=6):
    sock.settimeout(timeout)
    data = b''
    while b'\r\n\r\n' not in data:
        chunk = sock.recv(4096)
        if not chunk:
            return None
        data += chunk
    header, _, rest = data.partition(b'\r\n\r\n')
    length = next((int(ln.split(b':')[1]) for ln in header.split(b'\r\n')
                   if ln.lower().startswith(b'content-length:')), 0)
    body = rest
    while len(body) < length:
        chunk = sock.recv(4096)
        if not chunk:
            break
        body += chunk
    return json.loads(body[:length])


def _connect_and_init():
    s = socket.create_connection(('127.0.0.1', PORT), timeout=6)
    try:
        s.sendall(_frame(_INIT))
        resp = _read_msg(s)
        return resp is not None and resp.get('id') == 1 and 'result' in resp
    finally:
        s.close()


def test_daemon_survives_disconnect_and_reconnect():
    proc = subprocess.Popen(
        [sys.executable, str(SERVER), '--tcp', str(PORT),
         '--policy-fetch-base', 'http://127.0.0.1:9999', '--no-git-session'],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, cwd=str(SERVER.parent))
    try:
        time.sleep(3)
        assert _connect_and_init(), 'first initialize failed'
        time.sleep(0.6)
        assert _connect_and_init(), 'reconnect after disconnect failed (daemon did not persist)'
        time.sleep(0.6)
        assert _connect_and_init(), 'third connect failed'
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
