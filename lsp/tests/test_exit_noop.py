"""A client `exit` (and `shutdown`) must not terminate the connection-agnostic daemon.

pygls' builtin `exit` handler calls sys.exit() -- SystemExit, a BaseException that slipped past the connection
handler's `except Exception` and crashed the whole daemon on every editor disconnect, wiping the in-memory
neverallow-crossings cache (which presented as an empty carve menu after a reconnect). The daemon overrides both
shutdown and exit to no-ops; only SIGTERM/SIGINT ends it.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'server'))

import sepolicy_lsp as s  # noqa: E402


def test_exit_and_shutdown_handlers_are_noops():
    # Both return None and raise nothing -- in particular not SystemExit, the crash this guards against.
    assert s.on_exit() is None
    assert s.on_shutdown() is None
