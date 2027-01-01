"""Shared secilc test harness for batch-edit equivalence checks.

Compiles a CIL buffer with the repo-bundled secilc and extracts the set of offending `(allow ...)` rules a
neverallow pass reports. This is the authoritative, name-independent check a text-shape assertion cannot make:
that an edit still compiles and does not introduce a crossing that was not there before. Skipped gracefully
when the bundled binary is absent, so a stripped CI stays green while a normal checkout runs the real gate.
"""

import os
import re
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SECILC = ROOT / 'lsp' / 'server' / 'bin' / 'secilc'

_ALLOW_AT_RE = re.compile(r'allowx? at [^\n]*\n\s*(\(allow[^\n]*\))')


def secilc_available() -> bool:
    return SECILC.is_file() and os.access(SECILC, os.X_OK)


def compile_cil(text: str, *, check_neverallow: bool = True, policyvers: int = 30) -> str:
    """Compile `text` and return secilc's combined stderr+stdout. check_neverallow=True runs the neverallow
    pass (no -N); False adds -N to check only syntax/resolution. secilc exits 0 even on a neverallow failure,
    so callers inspect the output, not the return code."""
    with tempfile.TemporaryDirectory() as d:
        cil = Path(d) / 'p.cil'
        cil.write_text(text)
        cmd = [str(SECILC), '-M', 'true', '-c', str(policyvers)]
        if not check_neverallow:
            cmd.append('-N')
        cmd += [str(cil), '-o', str(Path(d) / 'out'), '-f', '/dev/null']
        r = subprocess.run(cmd, capture_output=True, text=True)
        return (r.stderr or '') + (r.stdout or '')


def offending_allows(output: str) -> list:
    """Sorted set of `(allow ...)` texts secilc reported as crossing a neverallow."""
    return sorted(set(_ALLOW_AT_RE.findall(output)))


def compiles_clean(text: str) -> bool:
    """True when `text` compiles with neverallow checking on and no crossing is reported."""
    out = compile_cil(text, check_neverallow=True)
    return 'Failed to' not in out and 'neverallow check failed' not in out
