#!/usr/bin/env python3
"""
freeze.py -- PyInstaller-awareness helpers for the sep tool suite.

Boilerplate shared by every sep tool that reads a bundled data file or spawns a child process. The module is
deliberately self-contained and free of policy logic, so it can be vendored into each tool's tree unchanged;
each frozen binary then carries its own copy and acquires no load-order dependency on a shared location.

Divergence between copies of this module produces a wrong path or an unscrubbed environment -- failures that
are immediate and obvious. Divergence between copies of policy logic produces a verdict that is wrong and
looks right, which is why that logic is never duplicated.

Two problems are addressed, both introduced by freezing rather than present beforehand.

Resource location
    A frozen bundle unpacks its data files into a temporary directory recorded in `sys._MEIPASS`, so a path
    built from `__file__` resolves inside that directory in a frozen build and alongside the script in a
    source checkout. `resource_path` returns the correct base in both cases. Data read this way must be
    declared in the PyInstaller spec, or it is absent from the bundle and the lookup fails at runtime while
    continuing to succeed in a source checkout.

Child process environment
    PyInstaller prepends its bundle directory to the dynamic loader's search path and preserves the original
    value in a parallel `*_ORIG` variable. A child process inherits the modified value, so an external
    binary -- git, gitomic, secilc -- can resolve a system library against the bundle's copies and fail to
    load. `clean_env` restores the original search path for children.
"""

import os
import sys
from pathlib import Path
from typing import Optional

# Dynamic loader search-path variables PyInstaller rewrites, paired with the variable holding the original
# value. Linux uses the first; the others are carried so a copy of this module needs no edits elsewhere.
_LOADER_PATH_VARS = (
    'LD_LIBRARY_PATH',
    'DYLD_LIBRARY_PATH',
    'DYLD_FRAMEWORK_PATH',
    'LIBPATH',
)


def is_frozen() -> bool:
    """Report whether the interpreter is running from a PyInstaller bundle."""
    return getattr(sys, 'frozen', False) and hasattr(sys, '_MEIPASS')


def bundle_root(source_file: Optional[str] = None) -> Path:
    """Return the base directory for bundled resources.

    In a frozen build this is the bundle's extraction directory. In a source checkout it is the directory
    holding `source_file`, which callers pass as their own `__file__`; omitting it falls back to this
    module's directory, correct only while the vendored copy sits beside the resources.
    """
    if is_frozen():
        return Path(sys._MEIPASS)                      # type: ignore[attr-defined]
    return Path(source_file or __file__).resolve().parent


def resource_path(*parts: str, source_file: Optional[str] = None) -> Path:
    """Resolve a bundled resource, given its path components relative to the bundle root."""
    return bundle_root(source_file).joinpath(*parts)


def clean_env(env: Optional[dict] = None) -> dict:
    """Return a copy of `env` (default: the current environment) fit for a child process.

    Each loader search-path variable PyInstaller rewrote is restored from its `*_ORIG` counterpart, or
    removed when the original was unset. Outside a frozen build the environment is copied unchanged, so
    call sites need no conditional.
    """
    out = dict(os.environ if env is None else env)
    if not is_frozen():
        return out
    for var in _LOADER_PATH_VARS:
        original = out.pop(f'{var}_ORIG', None)
        if original is not None:
            out[var] = original
        else:
            out.pop(var, None)
    return out
