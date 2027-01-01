#!/usr/bin/env python3
"""
SEPtight.py — restriction audit for a sepinject-patched Android SELinux policy.

PURPOSE
-------
`neverallow` is a compile-time assertion.  It is evaluated by checkpolicy /
secilc against the accumulated allow set and then discarded; no representation
survives into the policydb.  Android's `init` compiles the split policy at boot
with neverallow checking disabled (`secilc -N`), so nothing evaluates it on
device either.  A neverallow statement in a shipped policy therefore restricts
nothing.

This tool implements the operation that was actually wanted: RESTRICTION.
Given a declaration of what a custom domain must not be permitted to do, it
locates every existing grant in the compiled-from CIL that contradicts the
declaration, classifies how each grant reaches the restricted type, and reports
the blast radius of each available remediation.

SCOPE OF THIS MODULE
--------------------
Analysis and non-destructive emission only.  No ROM file is modified.  The
three enforcement levers are described per violation with cost data, but none
are applied:

  Lever A  allow subtraction / rule splitting     reported, not applied
  Lever B  attribute pruning                      reported as REFUSED
  Lever C  constraint injection                   reported + emitted to a file

Lever B is refused rather than gated.  Removing a type from `domain` or
`coredomain` does not merely alter rules written against that attribute; it
removes the type from init's domain-transition handling, from the neverallows
that assume every subject is in `domain`, and from the `(allow domain self ...)`
baseline.  For `coredomain` it additionally inverts Treble plat-vs-vendor
neverallow evaluation.  The failure mode is an unbootable policy, and the
mechanism produces no compile-time diagnostic.

OUTPUTS
-------
  --restrict-report          human-readable violation report (default)
  --restrict-json FILE       machine-readable report
  --restrict-probe-out FILE  auditallow CIL fragment covering the would-be-
                             denied access set, for a non-destructive probe
                             build
  --restrict-constraints-out FILE
                             Lever C constraint block, for review
  --restrict-strip-dontaudit-out FILE
                             copy of the primary CIL with dontaudit/dontauditx
                             statements commented out, for probe builds

USAGE
-----
  SEPtight.py --restrict-file restrict.te --rom-root /path/to/rom
  SEPtight.py --restrict-file restrict.te --cil plat_sepolicy.cil
  SEPtight.py --restrict-file restrict.te --rom-root ROM \\
              --restrict-probe-out probe.cil --restrict-json report.json

The same flags are exposed through sepinject.py, which dispatches here.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

# ---------------------------------------------------------------------------
# Shared-helper import
# ---------------------------------------------------------------------------
# sepinject.py already carries an AOSP-accurate global_macros expansion table
# (_GLOBAL_PERM_MACROS / _GLOBAL_CLASS_MACROS / _resolve_macros) and the ROM
# path constants.  Reusing them removes the handoff's requirement to shell out
# to m4 with AOSP's global_macros, and eliminates a second copy that would
# drift from the first.  sepinject.py guards its entry point with
# `if __name__ == '__main__'`, so importing it has no side effects.
#
# The import is tolerated as optional so that SEPtight remains usable when
# vendored alone; the fallback tables below are a strict subset and their use
# is announced.

_SEPINJECT_AVAILABLE = False
try:
    import sepinject as _si
    _SEPINJECT_AVAILABLE = True
except ImportError:  # pragma: no cover - exercised only in vendored use
    _si = None


_FALLBACK_PERM_MACROS: dict[str, str] = {
    'x_file_perms':      'getattr execute execute_no_trans map',
    'r_file_perms':      'getattr open read ioctl lock map watch watch_reads',
    'w_file_perms':      'open append write lock map',
    'rx_file_perms':     'r_file_perms x_file_perms',
    'ra_file_perms':     'r_file_perms append',
    'rw_file_perms':     'r_file_perms w_file_perms',
    'rwx_file_perms':    'rw_file_perms x_file_perms',
    'create_file_perms': 'create rename setattr unlink rw_file_perms',
    'r_dir_perms':       'open getattr read search ioctl lock watch watch_reads',
    'w_dir_perms':       'open search write add_name remove_name lock',
    'ra_dir_perms':      'r_dir_perms add_name write',
    'rw_dir_perms':      'r_dir_perms w_dir_perms',
    'create_dir_perms':  'create reparent rename rmdir setattr rw_dir_perms',
}

_FALLBACK_CLASS_MACROS: dict[str, str] = {
    'capability_class_set':  'capability capability2 cap_userns cap2_userns',
    'devfile_class_set':     'chr_file blk_file',
    'notdevfile_class_set':  'file lnk_file sock_file fifo_file',
    'file_class_set':        'devfile_class_set notdevfile_class_set',
    'dir_file_class_set':    'dir file_class_set',
}


def _perm_macros() -> dict[str, str]:
    return _si._GLOBAL_PERM_MACROS if _SEPINJECT_AVAILABLE else _FALLBACK_PERM_MACROS


def _class_macros() -> dict[str, str]:
    return _si._GLOBAL_CLASS_MACROS if _SEPINJECT_AVAILABLE else _FALLBACK_CLASS_MACROS


def _resolve_macros(items: list[str], macros: dict[str, str]) -> list[str]:
    """Flatten a token list against a macro dictionary, recursively."""
    if _SEPINJECT_AVAILABLE:
        return _si._resolve_macros(items, macros)
    out: list[str] = []
    seen: set[str] = set()

    def walk(token: str, depth: int) -> None:
        if depth > 16:
            if token not in seen:
                seen.add(token)
                out.append(token)
            return
        expansion = macros.get(token)
        if expansion is None:
            if token not in seen:
                seen.add(token)
                out.append(token)
            return
        for inner in expansion.split():
            walk(inner, depth + 1)

    for it in items:
        walk(it, 0)
    return out


# ROM layout constants.  Mirrored from sepinject.py so that a vendored copy
# still resolves ROM paths identically.
ROM_SYSTEM_SELINUX = getattr(_si, 'ROM_SYSTEM_SELINUX', None) \
    if _SEPINJECT_AVAILABLE else 'system/fs_tree/system/etc/selinux'
ROM_SYSTEM_EXT_SELINUX = getattr(_si, 'ROM_SYSTEM_EXT_SELINUX', None) \
    if _SEPINJECT_AVAILABLE else 'system_ext/fs_tree/etc/selinux'
ROM_VENDOR_SELINUX = getattr(_si, 'ROM_VENDOR_SELINUX', None) \
    if _SEPINJECT_AVAILABLE else 'vendor/fs_tree/etc/selinux'


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

# Sentinel standing for the CIL `self` keyword in a target position.  `self`
# is not a type; it denotes the pair predicate target == source.  Contrary to
# a common assumption, `self` is NOT expanded away by the AOSP CIL generator:
# a shipped plat_sepolicy.cil carries hundreds of `(allow X self (...))`
# statements.  Treating the token as an opaque type name silently drops every
# one of them from the match set.
SELF = '__SELF__'

# Statement kinds that grant access and are therefore matched.
GRANTING_KINDS = frozenset({'allow', 'allowx'})

# Statement kinds that are parsed for context but never matched.  `dontaudit`
# in particular is a frequent source of false positives when matched naively:
# it suppresses auditing, it does not grant.
NON_GRANTING_KINDS = frozenset({
    'dontaudit', 'dontauditx', 'auditallow', 'auditallowx',
    'typetransition', 'typemember', 'typechange',
    'neverallow', 'neverallowx',
})

# Classes for which a constraint is evaluated on a hot path.  Constraint
# evaluation occurs on every access decision for the constrained class and
# permission; constraining `file` read/write globally has measurable cost.
HOT_CLASSES = frozenset({
    'file', 'dir', 'lnk_file', 'fd', 'process', 'capability', 'capability2',
    'fifo_file', 'chr_file', 'blk_file',
})

# Default warning threshold for the size of a resolved restriction source set.
# A restriction written against bare `domain` with no carve-outs resolves to
# every subject in the policy and, if applied by deletion, yields an
# unbootable image.
DEFAULT_SOURCE_SET_WARN = 32

# Marker prefixes for emitted artifacts.  Tagging is required so that a later
# sepinject run can distinguish SEPtight output from stock policy.
TIGHT_TAG = 'septight'
PROBE_ATTR_PREFIX = 'septight_probe_'
CONSTRAINT_MARKER = ';; septight: restriction constraint'
DONTAUDIT_COMMENT_PREFIX = ';;septight-dontaudit; '


# ---------------------------------------------------------------------------
# S-expression reader with provenance
# ---------------------------------------------------------------------------
#
# The shipped plat_sepolicy.cil places one statement per line, but that is a
# property of the AOSP CIL generator rather than of the language.  Statements
# injected by hand, by sepinject, or by a different ROM's build system may span
# lines.  The reader below is therefore a true streaming S-expression parser
# that records the 1-based line on which each top-level statement begins.

def _read_statements(text: str) -> list[tuple[int, list, str]]:
    """Read every top-level S-expression from CIL text.

    Returns a list of (start_line, parsed_node, raw_text) tuples.  Comments
    (`;` to end of line) are skipped.  CIL has no string literals in any
    construct this tool parses, so no quote handling is required.

    Malformed trailing input is reported by the caller via the returned
    statement count rather than raising, so that a partially corrupt file
    still yields usable analysis for the portion that parsed.
    """
    statements: list[tuple[int, list, str]] = []
    i = 0
    n = len(text)
    line = 1

    while i < n:
        c = text[i]
        if c == '\n':
            line += 1
            i += 1
            continue
        if c.isspace():
            i += 1
            continue
        if c == ';':
            # Comment to end of line.
            j = text.find('\n', i)
            i = n if j < 0 else j
            continue
        if c != '(':
            # Stray atom at top level; skip the token.
            j = i
            while j < n and not text[j].isspace() and text[j] not in '();':
                j += 1
            i = j
            continue

        # Top-level statement begins here.
        start_line = line
        start_off = i
        depth = 0
        stack: list[list] = []
        current: Optional[list] = None
        root: Optional[list] = None

        while i < n:
            ch = text[i]
            if ch == '\n':
                line += 1
                i += 1
                continue
            if ch.isspace():
                i += 1
                continue
            if ch == ';':
                j = text.find('\n', i)
                i = n if j < 0 else j
                continue
            if ch == '(':
                node: list = []
                if current is not None:
                    current.append(node)
                else:
                    root = node
                stack.append(node)
                current = node
                depth += 1
                i += 1
                continue
            if ch == ')':
                depth -= 1
                stack.pop()
                current = stack[-1] if stack else None
                i += 1
                if depth <= 0:
                    break
                continue
            # Atom.
            j = i
            while j < n and not text[j].isspace() and text[j] not in '();':
                j += 1
            atom = text[i:j]
            if current is not None:
                current.append(atom)
            i = j

        if root is not None:
            raw = text[start_off:i].strip()
            statements.append((start_line, root, raw))

    return statements


# ---------------------------------------------------------------------------
# Policy model
# ---------------------------------------------------------------------------

@dataclass
class AllowRule:
    """A single granting statement, with provenance.

    `src` and `tgt` hold the literal CIL identifiers, which may be concrete
    types, attributes, or (for `tgt`) the SELF sentinel.  Resolution to
    concrete type sets is deferred to the expander so that the raw identifier
    remains available for the remediation report and for rule identity.
    """
    kind: str                 # 'allow' or 'allowx'
    src: str
    tgt: str
    cls: str
    perms: list[str] = field(default_factory=list)
    xperm_kind: Optional[str] = None    # 'ioctl' for allowx
    xperms_raw: Optional[str] = None    # unparsed xperm expression text
    origin: str = ''          # file label, e.g. 'plat'
    origin_path: str = ''
    line: int = 0
    raw: str = ''
    conditional: Optional[str] = None   # booleanif expression text, if nested
    cond_branch: Optional[str] = None   # 'true' or 'false'

    def rule_id(self) -> str:
        """Stable identity independent of line number.

        Line numbers shift whenever additive injection runs, so a plan
        artifact keyed on them goes stale on every build.  The identity is
        therefore the content tuple plus the origin file's basename.
        """
        h = hashlib.sha256()
        h.update('\x1f'.join([
            self.kind, self.src, self.tgt, self.cls,
            ','.join(sorted(self.perms)),
            self.xperms_raw or '',
            Path(self.origin_path).name,
            self.conditional or '',
            self.cond_branch or '',
        ]).encode('utf-8'))
        return 'sha256:' + h.hexdigest()[:32]


@dataclass
class PolicyModel:
    """Type/attribute/class model built from the full CIL set."""
    # Concrete types, in declaration order.  Order fixes the bitset indices.
    types: list[str] = field(default_factory=list)
    type_index: dict[str, int] = field(default_factory=dict)
    attributes: set[str] = field(default_factory=set)
    # attribute name -> list of raw member expressions.  A typeattributeset is
    # ADDITIVE: CIL permits many statements for one attribute and unions them.
    # This file alone carries 11 `(typeattributeset domain ...)` statements and
    # 12 for `coredomain`.  A model that assigns rather than appends silently
    # discards members and produces false "no violations" results.
    attr_defs: dict[str, list] = field(default_factory=dict)
    aliases: dict[str, str] = field(default_factory=dict)   # alias -> actual

    class_perms: dict[str, set[str]] = field(default_factory=dict)
    common_perms: dict[str, set[str]] = field(default_factory=dict)
    class_common: dict[str, str] = field(default_factory=dict)
    classpermissions: dict[str, list] = field(default_factory=dict)

    allows: list[AllowRule] = field(default_factory=list)
    allowxs: list[AllowRule] = field(default_factory=list)
    non_granting: list[AllowRule] = field(default_factory=list)
    neverallows: list[AllowRule] = field(default_factory=list)
    constraints: list[tuple] = field(default_factory=list)  # (kind, cls, perms, expr, origin, line)
    expand_attrs: dict[str, bool] = field(default_factory=dict)

    files_read: list[tuple[str, str]] = field(default_factory=list)
    parse_warnings: list[str] = field(default_factory=list)
    permissive_types: set[str] = field(default_factory=set)

    # ---- bitset machinery -------------------------------------------------
    _expand_cache: dict = field(default_factory=dict, repr=False)
    _universe: int = 0

    # -- construction helpers ----------------------------------------------

    def add_type(self, name: str) -> None:
        if name not in self.type_index:
            self.type_index[name] = len(self.types)
            self.types.append(name)

    def finalize(self) -> None:
        """Seal the type universe and precompute the all-types bitmask."""
        # Any identifier that appears as an attribute member but was never
        # declared is admitted as a concrete type.  Valid CIL does not produce
        # this, but a hand-edited policy can, and dropping the name would
        # under-report.
        for attr, exprs in self.attr_defs.items():
            for expr in exprs:
                for name in _leaf_atoms(expr):
                    if name in ('and', 'or', 'not', 'xor', 'all', 'self'):
                        continue
                    if name not in self.attributes and name not in self.type_index:
                        self.add_type(name)
                        self.parse_warnings.append(
                            f"undeclared type {name!r} admitted from "
                            f"typeattributeset {attr!r}")
        self._universe = (1 << len(self.types)) - 1

    # -- resolution ---------------------------------------------------------

    def resolve_name(self, name: str) -> str:
        """Map a typealias to its actual type."""
        seen = set()
        while name in self.aliases and name not in seen:
            seen.add(name)
            name = self.aliases[name]
        return name

    def bits_for(self, name: str) -> int:
        """Resolve a single identifier to a concrete-type bitmask."""
        name = self.resolve_name(name)
        if name in self._expand_cache:
            return self._expand_cache[name]
        if name in self.type_index:
            b = 1 << self.type_index[name]
            self._expand_cache[name] = b
            return b
        if name in self.attr_defs:
            b = self._expand_expr(['or'] + self.attr_defs[name], {name})
            self._expand_cache[name] = b
            return b
        if name in self.attributes:
            # Declared attribute with no members.  Resolves to the empty set.
            self._expand_cache[name] = 0
            return 0
        # Unknown identifier.  Zero rather than universe: a restriction spec
        # naming a nonexistent type must produce a loud existence failure, not
        # a silent match-everything.
        return 0

    def _expand_expr(self, expr, visiting: set) -> int:
        """Resolve a CIL set expression to a concrete-type bitmask.

        Resolution is recursive with a visiting-set cycle guard, which is
        equivalent to fixpoint iteration for the acyclic attribute graphs CIL
        permits and terminates on the malformed cyclic ones.
        """
        if isinstance(expr, str):
            name = self.resolve_name(expr)
            if name == 'all':
                return self._universe
            if name in self.type_index:
                return 1 << self.type_index[name]
            if name in self.attr_defs:
                if name in visiting:
                    return 0
                visiting.add(name)
                b = self._expand_expr(['or'] + self.attr_defs[name], visiting)
                visiting.discard(name)
                return b
            if name in self.attributes:
                return 0
            return 0

        if not isinstance(expr, list) or not expr:
            return 0

        op = expr[0]
        if op == 'and':
            b = self._universe
            for a in expr[1:]:
                b &= self._expand_expr(a, visiting)
            return b
        if op == 'or':
            b = 0
            for a in expr[1:]:
                b |= self._expand_expr(a, visiting)
            return b
        if op == 'not':
            inner = 0
            for a in expr[1:]:
                inner |= self._expand_expr(a, visiting)
            return self._universe & ~inner
        if op == 'xor':
            if len(expr) < 3:
                return 0
            return (self._expand_expr(expr[1], visiting)
                    ^ self._expand_expr(expr[2], visiting))
        if op == 'all':
            return self._universe

        # Bare list with no operator head: implicit union.  This is the shape
        # CIL uses for ordinary membership, e.g. (typeattributeset domain (a b c)).
        b = 0
        for a in expr:
            b |= self._expand_expr(a, visiting)
        return b

    def names_from_bits(self, bits: int) -> list[str]:
        out = []
        idx = 0
        while bits:
            if bits & 1:
                out.append(self.types[idx])
            bits >>= 1
            idx += 1
        return out

    def popcount(self, bits: int) -> int:
        return bin(bits).count('1')

    def effective_perms(self, cls: str) -> set[str]:
        """Permissions valid for a class, including inherited common perms."""
        perms = set(self.class_perms.get(cls, set()))
        common = self.class_common.get(cls)
        if common:
            perms |= self.common_perms.get(common, set())
        return perms

    def is_attribute(self, name: str) -> bool:
        name = self.resolve_name(name)
        return name in self.attributes or name in self.attr_defs

    def exists(self, name: str) -> bool:
        name = self.resolve_name(name)
        return (name in self.type_index or name in self.attributes
                or name in self.attr_defs)


def _leaf_atoms(expr) -> list[str]:
    """Collect every atom in a parsed expression."""
    if isinstance(expr, str):
        return [expr]
    out: list[str] = []
    if isinstance(expr, list):
        for e in expr:
            out.extend(_leaf_atoms(e))
    return out


# ---------------------------------------------------------------------------
# CIL loading
# ---------------------------------------------------------------------------

def _classperm_pairs(node) -> list[tuple[str, list[str]]]:
    """Normalize the class/permission slot of a rule to (class, perms) pairs.

    Accepted shapes:
        (file (read write))     -> [('file', ['read','write'])]
        (file read)             -> [('file', ['read'])]
        ((file (read)) (dir (search)))
                                -> [('file',['read']), ('dir',['search'])]
    A named classpermission reference resolves through the model separately.
    """
    if not isinstance(node, list) or not node:
        return []
    # Single (class perms) pair.
    if isinstance(node[0], str) and len(node) == 2:
        cls = node[0]
        perms_node = node[1]
        if isinstance(perms_node, str):
            return [(cls, [perms_node])]
        if isinstance(perms_node, list) and all(isinstance(p, str) for p in perms_node):
            return [(cls, list(perms_node))]
        return []
    # List of pairs.
    out: list[tuple[str, list[str]]] = []
    for sub in node:
        out.extend(_classperm_pairs(sub))
    return out


def _walk_statements(stmts, model: PolicyModel, label: str, path: str,
                     conditional: Optional[str] = None,
                     cond_branch: Optional[str] = None) -> None:
    """Populate the model from a statement list, descending into booleanif."""
    for line, node, raw in stmts:
        if not isinstance(node, list) or not node:
            continue
        kind = node[0]
        if not isinstance(kind, str):
            continue

        # ---- macro / call ------------------------------------------------
        # Detected at the statement head only.  A substring search for
        # '(call ' matches the binder permission in
        # `(allow a b (binder (call transfer)))` and yields hundreds of false
        # positives on any real policy.
        if kind in ('macro', 'call'):
            raise SystemExit(
                f"[!] {path}:{line}: CIL `{kind}` construct encountered.\n"
                f"    This tool models a flattened policy.  Macro expansion is "
                f"not implemented, and silently ignoring the construct would "
                f"under-report grants.  Aborting rather than producing an "
                f"incomplete model.")

        # ---- conditionals -------------------------------------------------
        if kind == 'booleanif':
            cond_text = _node_to_text(node[1]) if len(node) > 1 else '?'
            for branch in node[2:]:
                if not isinstance(branch, list) or not branch:
                    continue
                bname = branch[0]
                if bname in ('true', 'false'):
                    inner = [(line, child, _node_to_text(child))
                             for child in branch[1:]
                             if isinstance(child, list)]
                    _walk_statements(inner, model, label, path,
                                     conditional=cond_text, cond_branch=bname)
            continue

        # ---- declarations -------------------------------------------------
        if kind == 'type' and len(node) >= 2 and isinstance(node[1], str):
            model.add_type(node[1])
            continue
        if kind == 'typeattribute' and len(node) >= 2 and isinstance(node[1], str):
            model.attributes.add(node[1])
            continue
        if kind == 'typeattributeset' and len(node) >= 3 and isinstance(node[1], str):
            model.attributes.add(node[1])
            model.attr_defs.setdefault(node[1], []).append(node[2])
            continue
        if kind == 'typealias' and len(node) >= 2 and isinstance(node[1], str):
            model.attributes.discard(node[1])
            continue
        if kind == 'typealiasactual' and len(node) >= 3:
            model.aliases[node[1]] = node[2]
            continue
        if kind == 'expandtypeattribute' and len(node) >= 3:
            names = node[1] if isinstance(node[1], list) else [node[1]]
            val = str(node[2]).lower() == 'true'
            for nm in names:
                if isinstance(nm, str):
                    model.expand_attrs[nm] = val
            continue
        if kind == 'typepermissive' and len(node) >= 2 and isinstance(node[1], str):
            model.permissive_types.add(node[1])
            continue

        # ---- classes ------------------------------------------------------
        if kind == 'class' and len(node) >= 2 and isinstance(node[1], str):
            perms = node[2] if len(node) > 2 else []
            model.class_perms[node[1]] = {p for p in _leaf_atoms(perms)}
            continue
        if kind == 'common' and len(node) >= 2 and isinstance(node[1], str):
            perms = node[2] if len(node) > 2 else []
            model.common_perms[node[1]] = {p for p in _leaf_atoms(perms)}
            continue
        if kind == 'classcommon' and len(node) >= 3:
            model.class_common[node[1]] = node[2]
            continue
        if kind == 'classpermission' and len(node) >= 2 and isinstance(node[1], str):
            model.classpermissions.setdefault(node[1], [])
            continue
        if kind == 'classpermissionset' and len(node) >= 3 and isinstance(node[1], str):
            model.classpermissions.setdefault(node[1], []).append(node[2])
            continue

        # ---- constraints --------------------------------------------------
        if kind in ('mlsconstrain', 'constrain'):
            if len(node) >= 3:
                for cls, perms in _classperm_pairs(node[1]):
                    model.constraints.append(
                        (kind, cls, perms, _node_to_text(node[2]), label, line))
            continue

        # ---- access vector rules -----------------------------------------
        if kind in ('allow', 'dontaudit', 'auditallow', 'neverallow'):
            if len(node) < 4:
                continue
            src, tgt = node[1], node[2]
            if not isinstance(src, str) or not isinstance(tgt, str):
                continue
            pairs = _classperm_pairs(node[3])
            if not pairs and isinstance(node[3], str):
                # Named classpermission reference.
                for expr in model.classpermissions.get(node[3], []):
                    pairs.extend(_classperm_pairs(expr))
            for cls, perms in pairs:
                r = AllowRule(kind=kind, src=src,
                              tgt=(SELF if tgt == 'self' else tgt),
                              cls=cls, perms=list(perms),
                              origin=label, origin_path=path, line=line,
                              raw=raw, conditional=conditional,
                              cond_branch=cond_branch)
                if kind == 'allow':
                    model.allows.append(r)
                elif kind == 'neverallow':
                    model.neverallows.append(r)
                else:
                    model.non_granting.append(r)
            continue

        if kind in ('allowx', 'dontauditx', 'auditallowx', 'neverallowx'):
            if len(node) < 4:
                continue
            src, tgt = node[1], node[2]
            if not isinstance(src, str) or not isinstance(tgt, str):
                continue
            xnode = node[3]
            if not isinstance(xnode, list) or len(xnode) < 3:
                continue
            r = AllowRule(kind=kind, src=src,
                          tgt=(SELF if tgt == 'self' else tgt),
                          cls=xnode[1] if isinstance(xnode[1], str) else '?',
                          perms=[xnode[0] if isinstance(xnode[0], str) else 'ioctl'],
                          xperm_kind=xnode[0] if isinstance(xnode[0], str) else 'ioctl',
                          xperms_raw=_node_to_text(xnode[2]),
                          origin=label, origin_path=path, line=line, raw=raw,
                          conditional=conditional, cond_branch=cond_branch)
            if kind == 'allowx':
                model.allowxs.append(r)
            else:
                model.non_granting.append(r)
            continue

        if kind in ('typetransition', 'typemember', 'typechange'):
            if len(node) >= 5 and isinstance(node[1], str):
                model.non_granting.append(AllowRule(
                    kind=kind, src=node[1],
                    tgt=(SELF if node[2] == 'self' else str(node[2])),
                    cls=str(node[3]),
                    perms=[str(node[-1])],
                    origin=label, origin_path=path, line=line, raw=raw))
            continue


def _node_to_text(node) -> str:
    """Render a parsed S-expression back to CIL text."""
    if isinstance(node, str):
        return node
    if isinstance(node, list):
        return '(' + ' '.join(_node_to_text(x) for x in node) + ')'
    return str(node)


def load_policy(cil_files: list[tuple[str, Path]], quiet: bool = False) -> PolicyModel:
    """Build a PolicyModel from an ordered list of (label, path) CIL files."""
    model = PolicyModel()
    for label, path in cil_files:
        if not path.exists():
            continue
        text = path.read_text(errors='replace')
        stmts = _read_statements(text)
        if not quiet:
            print(f"  [+] {label:<20s} {len(stmts):>6d} statements  {path}")
        model.files_read.append((label, str(path)))
        _walk_statements(stmts, model, label, str(path))
    model.finalize()
    return model


def discover_cil_files(rom_root: Optional[Path],
                       explicit: list[Path],
                       plat_only: bool = False) -> list[tuple[str, Path]]:
    """Resolve the CIL set to analyze.

    Load order follows init's secilc invocation in system/core/init/selinux.cpp:
      plat, plat mapping, system_ext, system_ext mapping, product,
      product mapping, vendor, plat_pub_versioned, odm.
    Note that plat_pub_versioned.cil resides on the VENDOR partition and is
    compiled near the end, not immediately after plat.  Order does not affect
    the set model, but it determines which file an emitted artifact belongs in.
    """
    out: list[tuple[str, Path]] = []
    if explicit:
        for p in explicit:
            out.append((p.stem, p))
        return out
    if rom_root is None:
        return out

    sysd = rom_root / ROM_SYSTEM_SELINUX
    sextd = rom_root / ROM_SYSTEM_EXT_SELINUX
    vndd = rom_root / ROM_VENDOR_SELINUX

    def add(label: str, p: Path) -> None:
        if p.exists():
            out.append((label, p))

    add('plat', sysd / 'plat_sepolicy.cil')
    # Highest non-compat versioned mapping file, matching what init hashes and
    # compiles.  Compat mapping files (e.g. 30.0.compat.cil) are excluded.
    mapping_dir = sysd / 'mapping'
    if mapping_dir.is_dir():
        cands = []
        for f in mapping_dir.glob('*.cil'):
            m = re.match(r'(\d+)\.0\.cil$', f.name)
            if m:
                cands.append((int(m.group(1)), f))
        if cands:
            cands.sort(reverse=True)
            add('plat_mapping', cands[0][1])

    if plat_only:
        return out

    add('system_ext', sextd / 'system_ext_sepolicy.cil')
    add('product', rom_root / 'product/fs_tree/etc/selinux/product_sepolicy.cil')
    add('vendor', vndd / 'vendor_sepolicy.cil')
    add('plat_pub_versioned', vndd / 'plat_pub_versioned.cil')
    add('odm', rom_root / 'odm/fs_tree/etc/selinux/odm_sepolicy.cil')
    return out


# ---------------------------------------------------------------------------
# Restriction spec parsing
# ---------------------------------------------------------------------------

@dataclass
class RestrictRule:
    """One restriction, already split per class."""
    src_raw: str
    tgt_raw: str
    cls: str
    perms: list[str]
    src_names: list[str] = field(default_factory=list)   # positive members
    src_excluded: list[str] = field(default_factory=list)
    src_complement: bool = False
    src_all: bool = False
    tgt_names: list[str] = field(default_factory=list)
    tgt_excluded: list[str] = field(default_factory=list)
    tgt_complement: bool = False
    tgt_all: bool = False
    tgt_self: bool = False
    src_self: bool = False
    line: int = 0
    spec_file: str = ''
    raw: str = ''

    # Resolved during binding.
    src_bits: int = 0        # types the restriction DENIES
    tgt_bits: int = 0
    # Types explicitly carved out of the source set, i.e. those that remain
    # permitted.  Held separately from `~src_bits` because the complement over
    # the full type universe includes every file, property, and service type in
    # the policy — none of which can ever be a subject — and emitting it as a
    # constraint clause list produces a statement with over a thousand
    # disjuncts in place of the two or three that carry meaning.
    src_allowed_bits: int = 0
    # The source set before exclusions were applied.  Determines which of the
    # two sound constraint forms may be emitted; see emit_constraints().
    src_base_bits: int = 0

    def label(self) -> str:
        return f"restrict {self.src_raw} {self.tgt_raw}:{self.cls} {{ {' '.join(self.perms)} }};"


class SpecError(Exception):
    pass


_SET_TOKEN_RE = re.compile(r'\{[^}]*\}|\S+')


def _parse_set(tok: str) -> tuple[list[str], list[str], bool, bool, bool]:
    """Parse a .te set expression.

    Returns (positive, excluded, complement, is_all, is_self).

    Supported forms:
        name                    single member
        self                    self predicate
        *                       all
        ~name / ~{ a b }        complement
        { a b -c }              set with exclusions
        { -a -b }               implicit all-minus-listed, matching m4 .te
                                convention where a set of only exclusions is
                                read as `*` minus those members
    """
    tok = tok.strip()
    complement = False
    if tok.startswith('~'):
        complement = True
        tok = tok[1:].strip()
    if tok == '*':
        return ([], [], complement, True, False)
    if tok == 'self':
        return ([], [], complement, False, True)
    if tok.startswith('{') and tok.endswith('}'):
        items = [x for x in re.split(r'[\s,]+', tok[1:-1].strip()) if x]
    else:
        items = [tok]

    positive: list[str] = []
    excluded: list[str] = []
    is_self = False
    for it in items:
        if it == '*':
            return ([], excluded, complement, True, False)
        if it.startswith('-'):
            excluded.append(it[1:])
        elif it == 'self':
            is_self = True
        else:
            positive.append(it)
    # A brace group containing only exclusions denotes all-minus-those.
    is_all = (not positive and not is_self and bool(excluded))
    return (positive, excluded, complement, is_all, is_self)


def parse_restrict_spec(path: Path) -> list[RestrictRule]:
    """Parse a restriction spec written in .te syntax.

    Both `restrict` and `neverallow` keywords are accepted and carry identical
    semantics here.  Reusing the neverallow syntax keeps the spec usable as
    input to an offline secilc or sepolicy-analyze verification pass.

    Permission-set and class-set macros (rw_file_perms, file_class_set, ...)
    are m4 constructs from AOSP's global_macros, not policy language.  They are
    expanded here through sepinject's table so that no m4 invocation is needed.
    Without expansion, `w_file_perms` is read as a literal permission name and
    the rule matches nothing.
    """
    text = path.read_text(errors='replace')
    # Strip comments: '#' to end of line, and C-style block comments.
    text = re.sub(r'/\*.*?\*/', ' ', text, flags=re.S)
    text = re.sub(r'#[^\n]*', '', text)

    rules: list[RestrictRule] = []
    offset = 0
    for chunk in text.split(';'):
        chunk_start = offset
        offset += len(chunk) + 1
        stmt = chunk.strip()
        if not stmt:
            continue
        # Attribute the statement to the line on which its first non-blank
        # character sits, not to the start of the inter-semicolon chunk.  The
        # chunk begins immediately after the previous terminator and therefore
        # carries any intervening blank lines and stripped comments, which
        # would otherwise shift every reported line number upward.
        lead = len(chunk) - len(chunk.lstrip())
        line_no = text.count('\n', 0, chunk_start + lead) + 1
        toks = _SET_TOKEN_RE.findall(stmt)
        if not toks:
            continue
        op = toks[0]
        if op not in ('restrict', 'neverallow'):
            raise SpecError(
                f"{path}:{line_no}: unsupported keyword {op!r} in restriction "
                f"spec (expected `restrict` or `neverallow`)")

        rest = stmt[len(op):].strip()
        m = re.match(
            r'(~?\{[^}]*\}|\S+)\s+'          # source set
            r'(~?\{[^}]*\}|[^\s:]+)\s*:\s*'  # target set
            r'(\{[^}]*\}|\S+)\s+'            # class set
            r'(\{[^}]*\}|\S+)\s*$',          # permission set
            rest)
        if not m:
            raise SpecError(
                f"{path}:{line_no}: cannot parse restriction: {stmt!r}\n"
                f"    expected: {op} SRC TGT:CLASS PERMS")

        raw_src, raw_tgt, raw_cls, raw_perms = m.groups()

        s_pos, s_exc, s_cmp, s_all, s_self = _parse_set(raw_src)
        t_pos, t_exc, t_cmp, t_all, t_self = _parse_set(raw_tgt)

        cls_items = ([x for x in re.split(r'[\s,]+', raw_cls.strip('{}')) if x]
                     if raw_cls.startswith('{') else [raw_cls])
        perm_items = ([x for x in re.split(r'[\s,]+', raw_perms.strip('{}')) if x]
                      if raw_perms.startswith('{') else [raw_perms])

        cls_items = _resolve_macros(cls_items, _class_macros())
        perm_items = _resolve_macros(perm_items, _perm_macros())

        for cls in cls_items:
            rules.append(RestrictRule(
                src_raw=raw_src, tgt_raw=raw_tgt, cls=cls,
                perms=list(perm_items),
                src_names=list(s_pos), src_excluded=list(s_exc),
                src_complement=s_cmp, src_all=s_all, src_self=s_self,
                tgt_names=list(t_pos), tgt_excluded=list(t_exc),
                tgt_complement=t_cmp, tgt_all=t_all, tgt_self=t_self,
                line=line_no, spec_file=str(path), raw=stmt))
    return rules


def bind_spec(rules: list[RestrictRule], model: PolicyModel,
              strict: bool = True) -> list[str]:
    """Resolve every restriction's set expressions against the policy model.

    Existence validation runs here and is deliberately fatal by default.  A
    misspelled custom type resolves to the empty set, which produces a clean
    "no violations" report — indistinguishable from a genuinely tight policy
    and far more dangerous than a crash.
    """
    errors: list[str] = []
    for r in rules:
        for name in (r.src_names + r.src_excluded
                     + r.tgt_names + r.tgt_excluded):
            if not model.exists(name):
                errors.append(
                    f"{r.spec_file}:{r.line}: unknown type or attribute "
                    f"{name!r} in `{r.raw}`")
        if r.cls not in model.class_perms:
            errors.append(
                f"{r.spec_file}:{r.line}: unknown class {r.cls!r} in `{r.raw}`")
        else:
            valid = model.effective_perms(r.cls)
            for p in r.perms:
                if p not in valid and p not in ('*', '~'):
                    errors.append(
                        f"{r.spec_file}:{r.line}: permission {p!r} is not "
                        f"defined for class {r.cls!r}")

        def resolve_side(names, excluded, complement, is_all) -> tuple[int, int]:
            """Return (denied_bits, base_bits).

            base_bits is the set before exclusions are applied.  The difference
            between the two is the carve-out set, which is what a constraint
            must enumerate as permitted sources.
            """
            base = model._universe if is_all else 0
            for n in names:
                base |= model.bits_for(n)
            bits = base
            for n in excluded:
                bits &= ~model.bits_for(n)
            if complement:
                bits = model._universe & ~bits
                base = model._universe
            return (bits, base)

        r.src_bits, src_base = resolve_side(
            r.src_names, r.src_excluded, r.src_complement, r.src_all)
        r.tgt_bits, _ = resolve_side(
            r.tgt_names, r.tgt_excluded, r.tgt_complement, r.tgt_all)
        r.src_base_bits = src_base
        r.src_allowed_bits = src_base & ~r.src_bits

    if errors and strict:
        for e in errors:
            print(f"[!] {e}")
        raise SpecError(f"{len(errors)} spec validation error(s); aborting. "
                        f"Re-run with --no-strict-existence to downgrade to "
                        f"warnings.")
    return errors


# ---------------------------------------------------------------------------
# Violation matching
# ---------------------------------------------------------------------------

@dataclass
class Violation:
    restrict: RestrictRule
    rule: AllowRule
    matched_src_bits: int
    matched_tgt_bits: int
    matched_perms: list[str]
    mediation: str          # 'direct' | 'attr-src' | 'attr-tgt' | 'attr-both' | 'self'
    rule_src_bits: int
    rule_tgt_bits: int


def match_violations(rules: list[RestrictRule], model: PolicyModel,
                     include_allowx: bool = True) -> list[Violation]:
    """Intersect every restriction against every granting rule.

    A violation exists when the source sets, target sets, and permission sets
    all intersect non-emptily for the same class.

    Set operations use integer bitmasks rather than Python sets.  With ~1700
    concrete types and ~11400 allow statements, set-object intersection across
    a full scan is measured in minutes; bitmask intersection is a single
    machine-word-chunked operation and completes in well under a second.

    The `self` keyword requires pairwise handling.  `(allow S self (C (P)))`
    denotes the pair set {(s, s) : s in S}, not a cross product.  The violating
    members are therefore S' AND S AND T — the types that are simultaneously in
    the rule's source set, the restriction's source set, and the restriction's
    target set.
    """
    violations: list[Violation] = []
    candidates = list(model.allows)
    if include_allowx:
        candidates += model.allowxs

    # Group restrictions by class to avoid rescanning for unrelated classes.
    by_class: dict[str, list[RestrictRule]] = {}
    for r in rules:
        by_class.setdefault(r.cls, []).append(r)

    unresolved: set = set()

    for a in candidates:
        rs = by_class.get(a.cls)
        if not rs:
            continue
        a_src_bits = model.bits_for(a.src)
        a_is_self = (a.tgt == SELF)
        a_tgt_bits = a_src_bits if a_is_self else model.bits_for(a.tgt)
        # An identifier that resolves to the empty set is either an attribute
        # with no members (legitimate, matches nothing) or a reference to a
        # type that was never declared in the loaded CIL set (a gap in the
        # model).  The two are indistinguishable at this point, so the second
        # is surfaced: skipping it silently would under-report exactly the way
        # a misspelled restriction spec does.
        if a_src_bits == 0:
            if not model.exists(a.src):
                unresolved.add(a.src)
            continue
        if a_tgt_bits == 0:
            if not a_is_self and not model.exists(a.tgt):
                unresolved.add(a.tgt)
            continue
        a_perms = set(a.perms)

        for r in rs:
            # allowx grants extended permissions beneath a base permission.
            # The base permission (`ioctl`) must itself be granted for the
            # extended grant to have effect, so an allowx is reported whenever
            # the restriction covers the base permission for that class.
            if a.kind == 'allowx':
                if a.xperm_kind not in r.perms and 'ioctl' not in r.perms:
                    continue
                matched_perms = [a.xperm_kind or 'ioctl']
            else:
                inter = a_perms & set(r.perms)
                if not inter:
                    continue
                matched_perms = sorted(inter)

            if a_is_self and r.tgt_self:
                m = a_src_bits & r.src_bits
                ms = mt = m
            elif a_is_self:
                m = a_src_bits & r.src_bits & r.tgt_bits
                ms = mt = m
            elif r.tgt_self:
                m = a_src_bits & a_tgt_bits & r.src_bits
                ms = mt = m
            else:
                ms = a_src_bits & r.src_bits
                mt = a_tgt_bits & r.tgt_bits

            if ms == 0 or mt == 0:
                continue

            if a_is_self:
                mediation = 'self'
            else:
                src_attr = model.is_attribute(a.src)
                tgt_attr = model.is_attribute(a.tgt)
                mediation = ('attr-both' if src_attr and tgt_attr else
                             'attr-src' if src_attr else
                             'attr-tgt' if tgt_attr else 'direct')

            violations.append(Violation(
                restrict=r, rule=a,
                matched_src_bits=ms, matched_tgt_bits=mt,
                matched_perms=matched_perms, mediation=mediation,
                rule_src_bits=a_src_bits, rule_tgt_bits=a_tgt_bits))

    for name in sorted(unresolved):
        model.parse_warnings.append(
            f"granting rule references undeclared identifier {name!r}; rules "
            f"naming it were skipped and may hide violations. Widen the CIL "
            f"set (--rom-root rather than a single --cil).")

    return violations


# ---------------------------------------------------------------------------
# Remediation classification
# ---------------------------------------------------------------------------

@dataclass
class Remediation:
    lever: str          # 'delete' | 'split' | 'constraint' | 'prune'
    available: bool
    blast_radius: str
    detail: str


def classify_remediations(v: Violation, model: PolicyModel,
                          constraint_keyword: str) -> list[Remediation]:
    """Compute the cost of each enforcement lever for one violation."""
    out: list[Remediation] = []
    n_src = model.popcount(v.rule_src_bits)
    n_tgt = model.popcount(v.rule_tgt_bits)
    n_msrc = model.popcount(v.matched_src_bits)
    n_mtgt = model.popcount(v.matched_tgt_bits)
    perms = ' '.join(v.matched_perms)

    # ---- Lever A: delete the rule outright -------------------------------
    collateral_src = n_src - n_msrc
    collateral_tgt = n_tgt - n_mtgt
    exact = (collateral_src == 0 and collateral_tgt == 0)
    out.append(Remediation(
        lever='delete',
        available=True,
        blast_radius=(f"{n_src} source type(s) x {n_tgt} target type(s) lose "
                      f"{{ {perms} }}"),
        detail=("exact: the rule grants nothing outside the restricted set"
                if exact else
                f"COLLATERAL: {collateral_src} unrestricted source(s) and "
                f"{collateral_tgt} unrestricted target(s) also lose access")))

    # ---- Lever A': split the rule ----------------------------------------
    if exact:
        split_detail = "unnecessary; deletion is already exact"
        split_avail = False
    else:
        parts = []
        if collateral_src:
            parts.append(f"new source attribute with {collateral_src} member(s)")
        if collateral_tgt:
            parts.append(f"new target attribute with {collateral_tgt} member(s)")
        split_detail = ('rewrite rule against ' + ' and '.join(parts)
                        + '; cost is policy size growth only')
        split_avail = True
    out.append(Remediation(
        lever='split', available=split_avail,
        blast_radius='none beyond intent', detail=split_detail))

    # ---- Lever B: attribute pruning --------------------------------------
    # Refused unconditionally.  See module docstring.
    prune_targets = []
    if model.is_attribute(v.rule.src):
        prune_targets.append(v.rule.src)
    if v.rule.tgt != SELF and model.is_attribute(v.rule.tgt):
        prune_targets.append(v.rule.tgt)
    out.append(Remediation(
        lever='prune', available=False,
        blast_radius='every rule referencing the attribute, policy-wide',
        detail=('REFUSED by policy of this tool'
                + (f" (would target {', '.join(prune_targets)})"
                   if prune_targets else ' (no attribute involved)'))))

    # ---- Lever C: constraint injection -----------------------------------
    if v.rule.tgt == SELF or v.restrict.tgt_self:
        c_detail = ("expressible as (eq t1 t2) but a self-restriction "
                    "constrains every domain's access to itself; review "
                    "manually")
        c_avail = True
    elif v.restrict.tgt_bits == 0 or model.popcount(v.restrict.tgt_bits) > 16:
        c_detail = (f"target set has "
                    f"{model.popcount(v.restrict.tgt_bits)} member(s); a "
                    f"constraint gated on t2 grows linearly and is better "
                    f"expressed per-target")
        c_avail = True
    else:
        c_detail = "leaves every allow rule intact; denies only where t2 matches"
        c_avail = True
    hot = v.restrict.cls in HOT_CLASSES
    out.append(Remediation(
        lever='constraint', available=c_avail,
        blast_radius=(f"{constraint_keyword} on {v.restrict.cls}:{{ "
                      f"{' '.join(v.restrict.perms)} }} evaluated on every "
                      f"access decision"
                      + ('  [HOT CLASS]' if hot else '')),
        detail=c_detail))

    return out


# ---------------------------------------------------------------------------
# Constraint emission (Lever C) — emitted to a file, never applied
# ---------------------------------------------------------------------------

def _nested_or(clauses: list[str]) -> str:
    """Build a right-nested binary `or` chain.

    CIL constraint expressions are prefix-form and the boolean operators are
    strictly binary, so an n-way disjunction requires n-1 nested `or` nodes.
    """
    if not clauses:
        return '(eq t1 t1)'
    if len(clauses) == 1:
        return clauses[0]
    expr = clauses[-1]
    for c in reversed(clauses[:-1]):
        expr = f"(or {c} {expr})"
    return expr


def _nested_and(clauses: list[str]) -> str:
    """Build a right-nested binary `and` chain.

    Used for the "target is none of these types" half of a constraint.  An
    and-chain of `neq` is preferred over `(not (or (eq ...) ...))` because it
    avoids relying on `not` applied to a compound expression, and because the
    resulting statement is readable in a diff.
    """
    if not clauses:
        return '(eq t1 t1)'
    if len(clauses) == 1:
        return clauses[0]
    expr = clauses[-1]
    for c in reversed(clauses[:-1]):
        expr = f"(and {c} {expr})"
    return expr


def emit_constraints(rules: list[RestrictRule], model: PolicyModel,
                     keyword: str = 'constrain') -> list[str]:
    """Render the Lever C constraint block for a restriction set.

    A restriction `restrict { domain -a -b } T:C P` becomes a constraint that
    permits the access only when t2 is not T, or t1 is one of the carve-outs.
    Constraints combine with AND and can only ever remove access, so the block
    is purely subtractive and cannot conflict semantically with existing
    constraints.

    `constrain` is emitted rather than `mlsconstrain` by default.  sepinject's
    --check-mlsconstrains / --recreate-mlsconstrains machinery matches on lines
    beginning `(mlsconstrain`, and widens any constraint that would deny a mod
    allow rule by appending an `(or ORIG (eq t1 sepinject_mlsaux_*))` exemption.
    A restriction emitted as `mlsconstrain` would therefore be silently punched
    through on the next such run, and the result would still compile and still
    look like a constraint.  `constrain` is invisible to that machinery, is
    stored in the same policydb constraint list, and is evaluated identically
    at runtime.
    """
    lines: list[str] = []
    lines.append(f"{CONSTRAINT_MARKER} block BEGIN")
    lines.append(f";; Generated by SEPtight.  Each statement is subtractive.")
    lines.append(f";; Do not widen these with an exemption disjunct; doing so "
                 f"defeats the restriction.")

    # Group by (class, frozenset(perms), target set) so that one constraint
    # covers all restrictions sharing a shape.
    grouped: dict[tuple, list[RestrictRule]] = {}
    for r in rules:
        key = (r.cls, tuple(sorted(r.perms)), r.tgt_bits, r.tgt_self)
        grouped.setdefault(key, []).append(r)

    for (cls, perms, tgt_bits, tgt_self), group in sorted(
            grouped.items(), key=lambda kv: (kv[0][0], kv[0][1])):
        # Two source clauses are semantically sound, and they differ only in
        # which set they enumerate:
        #
        #   carve-out form   (or (eq t1 A) (eq t1 B) ...)     permitted sources
        #   denied form      (and (neq t1 X) (neq t1 Y) ...)  restricted sources
        #
        # The denied form is unconditionally correct.  The carve-out form is
        # correct only when the restriction's base source set covers every
        # possible subject, because it denies everything outside the carve-out
        # — including types the restriction never named.  For a base of
        # `domain` or `*` that is the stated intent and the form is compact.
        # For a narrow base such as `restrict other_t T:C P` it is not: the
        # carve-out set is empty, and emitting it would deny the permission to
        # every subject in the policy rather than to other_t alone.
        base_bits = 0
        denied_bits = 0
        allowed_bits = None
        for r in group:
            base_bits |= r.src_base_bits
            denied_bits |= r.src_bits
            allowed_bits = (r.src_allowed_bits if allowed_bits is None
                            else allowed_bits & r.src_allowed_bits)
        allowed_bits = allowed_bits or 0

        domain_bits = model.bits_for('domain')
        base_covers_subjects = (
            base_bits == model._universe
            or (domain_bits != 0 and (base_bits & domain_bits) == domain_bits))

        targets = model.names_from_bits(tgt_bits)

        for r in group:
            lines.append(f";; from: {r.label()}")

        if tgt_self:
            not_target = '(neq t1 t2)'
        else:
            not_target = _nested_and([f"(neq t2 {t})" for t in targets])

        allowed = model.names_from_bits(allowed_bits)
        denied = model.names_from_bits(denied_bits)

        use_carveout = base_covers_subjects and (
            not allowed or len(allowed) <= len(denied))

        if use_carveout:
            if not allowed:
                lines.append(";; NOTE: the base source set covers every "
                             "subject and no carve-out was given; this denies "
                             "the listed permissions on the target to EVERY "
                             "subject, including init. Verify before applying.")
                src_clause = None
            else:
                if len(allowed) > 32:
                    lines.append(f";; NOTE: carve-out set has {len(allowed)} "
                                 f"members; an attribute would be more compact")
                src_clause = _nested_or([f"(eq t1 {s})" for s in allowed])
        else:
            if not denied:
                lines.append(";; NOTE: restriction denies no source; "
                             "constraint omitted")
                continue
            if len(denied) > 32:
                lines.append(f";; NOTE: restricted source set has "
                             f"{len(denied)} members; an attribute would be "
                             f"more compact")
            src_clause = _nested_and([f"(neq t1 {s})" for s in denied])

        expr = not_target if src_clause is None else f"(or {not_target} {src_clause})"
        perm_txt = ' '.join(perms)
        lines.append(f"({keyword} ({cls} ({perm_txt})) {expr})")
        lines.append('')

    lines.append(f"{CONSTRAINT_MARKER} block END")
    return lines


# ---------------------------------------------------------------------------
# Probe emission (auditallow) — emitted to a file, never applied
# ---------------------------------------------------------------------------

def emit_probe(violations: list[Violation], model: PolicyModel) -> list[str]:
    """Render auditallow rules covering exactly the would-be-denied access set.

    auditallow logs an `avc: granted` record when access is granted and the
    rule matches.  Applying this fragment to an otherwise unmodified build and
    exercising the device therefore identifies every real caller that a
    restriction would cut off, before any grant is removed.  An empty log
    across a full exercise cycle is positive evidence that the restriction is
    inert.

    Source sets are emitted as a synthetic attribute rather than as one rule
    per type: a restriction against `domain` intersects hundreds of sources,
    and per-type emission would add hundreds of statements per violation.
    """
    # Collapse to (target, class) -> {source bits, perms}
    agg: dict[tuple[str, str], tuple[int, set[str]]] = {}
    for v in violations:
        for tgt in model.names_from_bits(v.matched_tgt_bits):
            key = (tgt, v.restrict.cls)
            bits, perms = agg.get(key, (0, set()))
            agg[key] = (bits | v.matched_src_bits, perms | set(v.matched_perms))

    lines: list[str] = []
    lines.append(f";; septight: probe block BEGIN")
    lines.append(f";; auditallow over the access set the restriction spec "
                 f"would deny.")
    lines.append(f";; Non-destructive: adds auditing only, grants nothing, "
                 f"removes nothing.")
    lines.append('')

    emitted_attrs: dict[int, str] = {}
    attr_lines: list[str] = []
    rule_lines: list[str] = []

    for (tgt, cls), (bits, perms) in sorted(agg.items()):
        if bits == 0 or not perms:
            continue
        srcs = model.names_from_bits(bits)
        if len(srcs) == 1:
            src_ref = srcs[0]
        else:
            if bits not in emitted_attrs:
                digest = hashlib.sha256(
                    ' '.join(sorted(srcs)).encode()).hexdigest()[:10]
                name = f"{PROBE_ATTR_PREFIX}{digest}"
                emitted_attrs[bits] = name
                attr_lines.append(f"(typeattribute {name})")
                attr_lines.append(
                    f"(typeattributeset {name} ({' '.join(sorted(srcs))}))")
            src_ref = emitted_attrs[bits]
        rule_lines.append(
            f"(auditallow {src_ref} {tgt} ({cls} ({' '.join(sorted(perms))})))")

    lines.extend(attr_lines)
    if attr_lines:
        lines.append('')
    lines.extend(rule_lines)
    lines.append('')
    lines.append(f";; septight: probe block END")
    return lines


def strip_dontaudit(text: str) -> tuple[str, int]:
    """Comment out every dontaudit / dontauditx statement in CIL text.

    The dangerous failure mode of restriction work is silent: OEM policy
    carries a dontaudit covering the access just removed, so the resulting
    denial never reaches the log and the symptom is a malfunction with no AVC
    to trace.  A probe build without dontaudit stripping is blind in precisely
    the areas the OEM judged noisy, which correlates with the areas carrying
    undocumented access.

    Statements are commented rather than deleted so that the transform is
    reversible by removing the marker prefix.
    """
    out: list[str] = []
    count = 0
    for line in text.splitlines(keepends=True):
        stripped = line.lstrip()
        if stripped.startswith('(dontaudit') or stripped.startswith('(dontauditx'):
            out.append(DONTAUDIT_COMMENT_PREFIX + line)
            count += 1
        else:
            out.append(line)
    return (''.join(out), count)


# ---------------------------------------------------------------------------
# Pre-flight advisories
# ---------------------------------------------------------------------------

def collect_advisories(rules: list[RestrictRule], model: PolicyModel,
                       rom_root: Optional[Path],
                       source_set_warn: int) -> list[str]:
    """Conditions that alter the meaning or safety of the report."""
    adv: list[str] = []

    # Global permissive nullifies every restriction at runtime.
    if model.permissive_types:
        n = len(model.permissive_types)
        adv.append(
            f"{n} type(s) are marked permissive in the loaded policy. "
            f"A permissive domain bypasses denial entirely; restrictions are "
            f"ADVISORY ONLY for those domains in this build.")
        if n > 100:
            adv.append(
                "The permissive count suggests --global-permissive-policy is "
                "enabled. No restriction in this spec will be enforced.")

    for r in rules:
        n_src = model.popcount(r.src_bits)
        if n_src > source_set_warn:
            adv.append(
                f"{r.spec_file}:{r.line}: source set resolves to {n_src} "
                f"type(s). A restriction this broad produces a large violation "
                f"set and, if applied by deletion, risks an unbootable policy. "
                f"Consider carve-outs.  ({r.label()})")

        # An _exec type restriction that does not carve out init is a bootloop
        # risk: init requires execute and relabel access to those files during
        # early boot, before any logging surface exists.
        tgt_names = model.names_from_bits(r.tgt_bits)
        exec_targets = [t for t in tgt_names if t.endswith('_exec')]
        if exec_targets:
            init_bit = model.bits_for('init')
            if init_bit and (r.src_bits & init_bit):
                adv.append(
                    f"{r.spec_file}:{r.line}: BOOTLOOP RISK — restriction "
                    f"covers exec type(s) {', '.join(exec_targets)} and does "
                    f"NOT carve out `init`. init requires execute and relabel "
                    f"access to exec files during early boot. Add `-init` to "
                    f"the source set.  ({r.label()})")
            vold_bit = model.bits_for('vold')
            if vold_bit and (r.src_bits & vold_bit):
                adv.append(
                    f"{r.spec_file}:{r.line}: restriction covers exec type(s) "
                    f"and does not carve out `vold`, which writes exec files "
                    f"during install/update on some flows. Verify before "
                    f"applying.")

        # A restriction already covered by an existing neverallow is worth
        # surfacing: the assertion is not enforced, but its presence indicates
        # AOSP already considers the access prohibited.
        for na in model.neverallows:
            if na.cls != r.cls:
                continue
            if not (set(na.perms) & set(r.perms)):
                continue
            na_src = model.bits_for(na.src)
            na_tgt = na_src if na.tgt == SELF else model.bits_for(na.tgt)
            if (na_src & r.src_bits) and (na_tgt & r.tgt_bits):
                adv.append(
                    f"{r.spec_file}:{r.line}: overlaps existing neverallow at "
                    f"{na.origin}:{na.line}. The assertion is not enforced at "
                    f"runtime, but AOSP already treats this access as "
                    f"prohibited.")
                break

    # Type transitions touching restricted targets survive allow deletion.
    restricted_bits = 0
    for r in rules:
        restricted_bits |= r.tgt_bits
    for tr in model.non_granting:
        if tr.kind != 'typetransition':
            continue
        default = tr.perms[0] if tr.perms else ''
        if default and model.bits_for(default) & restricted_bits:
            adv.append(
                f"typetransition at {tr.origin}:{tr.line} produces a "
                f"restricted type ({default}). Removing an allow rule does not "
                f"remove the transition; file creation may fail in new ways.")

    # Load-path check: a precompiled_sepolicy hash that matches the patched CIL
    # causes the patched CIL to be ignored at boot.
    if rom_root is not None:
        adv.extend(_check_load_path(rom_root))
        adv.extend(_check_metadata_sepolicy(rom_root))

    return adv


def _check_load_path(rom_root: Path) -> list[str]:
    """Determine whether the patched CIL or a precompiled blob is authoritative."""
    out: list[str] = []
    sysd = rom_root / ROM_SYSTEM_SELINUX
    vndd = rom_root / ROM_VENDOR_SELINUX
    plat_cil = sysd / 'plat_sepolicy.cil'
    hash_file = vndd / 'precompiled_sepolicy.plat_sepolicy_and_mapping.sha256'
    if not plat_cil.exists() or not hash_file.exists():
        return out
    h = hashlib.sha256()
    h.update(plat_cil.read_bytes())
    mapping_dir = sysd / 'mapping'
    if mapping_dir.is_dir():
        cands = []
        for f in mapping_dir.glob('*.cil'):
            m = re.match(r'(\d+)\.0\.cil$', f.name)
            if m:
                cands.append((int(m.group(1)), f))
        if cands:
            cands.sort(reverse=True)
            h.update(cands[0][1].read_bytes())
    computed = h.hexdigest()
    recorded = hash_file.read_text(errors='replace').strip()
    if computed == recorded:
        out.append(
            "LOAD PATH: the recorded precompiled_sepolicy hash MATCHES the "
            "current CIL. init will load precompiled_sepolicy and IGNORE the "
            "CIL. Any restriction written into the CIL will not be enforced. "
            "Either patch the precompiled blob or invalidate the hash "
            "(sepinject --skip-sha256).")
    else:
        out.append(
            "LOAD PATH: the recorded precompiled_sepolicy hash does not match "
            "the current CIL. init will compile the split policy on device "
            "with secilc -N, so the patched CIL is authoritative.")
    return out


def _check_metadata_sepolicy(rom_root: Path) -> list[str]:
    """Report an APEX-staged policy directory if one is present in the tree."""
    p = rom_root / 'metadata' / 'sepolicy'
    if p.exists():
        return ["A /metadata/sepolicy directory is present. Android 12+ "
                "prefers APEX-staged policy over /system/etc/selinux when it "
                "is present and valid, and /metadata survives an OTA. Confirm "
                "which artifact the device actually loads."]
    return []


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------

def _fmt_types(model: PolicyModel, bits: int, limit: int = 8) -> str:
    names = model.names_from_bits(bits)
    if len(names) <= limit:
        return ', '.join(names) if names else '(none)'
    return ', '.join(names[:limit]) + f", ... (+{len(names) - limit} more)"


def print_report(rules: list[RestrictRule], violations: list[Violation],
                 model: PolicyModel, advisories: list[str],
                 constraint_keyword: str) -> None:
    print()
    print("=" * 78)
    print("SEPtight — restriction audit report")
    print("=" * 78)
    print(f"  policy files:      {len(model.files_read)}")
    for label, path in model.files_read:
        print(f"    {label:<20s} {path}")
    print(f"  concrete types:    {len(model.types)}")
    print(f"  attributes:        {len(model.attributes)}")
    print(f"  allow statements:  {len(model.allows)}")
    print(f"  allowx statements: {len(model.allowxs)}")
    print(f"  restrictions:      {len(rules)}")
    print(f"  violations:        {len(violations)}")

    if model.parse_warnings:
        print()
        print(f"--- parser warnings ({len(model.parse_warnings)}) ---")
        for w in model.parse_warnings[:20]:
            print(f"  [~] {w}")
        if len(model.parse_warnings) > 20:
            print(f"  ... (+{len(model.parse_warnings) - 20} more)")

    if advisories:
        print()
        print("-" * 78)
        print(f"ADVISORIES ({len(advisories)})")
        print("-" * 78)
        for a in advisories:
            print(f"  [!] {a}")

    by_restrict: dict[int, list[Violation]] = {}
    for v in violations:
        by_restrict.setdefault(id(v.restrict), []).append(v)

    for r in rules:
        vs = by_restrict.get(id(r), [])
        print()
        print("-" * 78)
        print(f"RESTRICTION  {r.spec_file}:{r.line}")
        print(f"  {r.label()}")
        print(f"  source set:  {model.popcount(r.src_bits)} type(s)"
              + ("  [self]" if r.src_self else ""))
        print(f"  target set:  {model.popcount(r.tgt_bits)} type(s)"
              + ("  [self]" if r.tgt_self else "")
              + f"  -> {_fmt_types(model, r.tgt_bits)}")
        print(f"  violations:  {len(vs)}")
        if not vs:
            print("  [OK] no existing grant contradicts this restriction")
            continue

        counts: dict[str, int] = {}
        for v in vs:
            counts[v.mediation] = counts.get(v.mediation, 0) + 1
        print("  mediation:   " + ', '.join(
            f"{k}={n}" for k, n in sorted(counts.items())))

        for i, v in enumerate(vs, 1):
            a = v.rule
            print()
            print(f"  [{i}/{len(vs)}] {a.kind} {a.src} "
                  f"{'self' if a.tgt == SELF else a.tgt} "
                  f"({a.cls} ({' '.join(a.perms)}))")
            print(f"        origin:    {a.origin}:{a.line}  ({a.rule_id()})")
            if a.xperms_raw:
                print(f"        xperms:    {a.xperm_kind} {a.xperms_raw[:70]}")
            if a.conditional:
                print(f"        CONDITIONAL: booleanif {a.conditional} "
                      f"[{a.cond_branch} branch] — deleting this rule changes "
                      f"behavior in one boolean state only")
            print(f"        mediation: {v.mediation}")
            print(f"        matched:   perms {{ {' '.join(v.matched_perms)} }}")
            print(f"        src hit:   {model.popcount(v.matched_src_bits)}"
                  f"/{model.popcount(v.rule_src_bits)}  "
                  f"-> {_fmt_types(model, v.matched_src_bits, 6)}")
            print(f"        tgt hit:   {model.popcount(v.matched_tgt_bits)}"
                  f"/{model.popcount(v.rule_tgt_bits)}  "
                  f"-> {_fmt_types(model, v.matched_tgt_bits, 6)}")
            for rem in classify_remediations(v, model, constraint_keyword):
                flag = ' ' if rem.available else 'x'
                print(f"        [{flag}] {rem.lever:<11s} {rem.blast_radius}")
                print(f"            {rem.detail}")

    print()
    print("=" * 78)
    print(f"TOTAL: {len(violations)} violation(s) across {len(rules)} "
          f"restriction(s)")
    print("=" * 78)


def build_json_report(rules: list[RestrictRule], violations: list[Violation],
                      model: PolicyModel, advisories: list[str],
                      constraint_keyword: str) -> dict:
    by_restrict: dict[int, list[Violation]] = {}
    for v in violations:
        by_restrict.setdefault(id(v.restrict), []).append(v)

    out = {
        'tool': 'SEPtight',
        'mode': 'restrict-report',
        'policy_files': [{'label': l, 'path': p} for l, p in model.files_read],
        'counts': {
            'types': len(model.types),
            'attributes': len(model.attributes),
            'allows': len(model.allows),
            'allowx': len(model.allowxs),
            'restrictions': len(rules),
            'violations': len(violations),
        },
        'advisories': advisories,
        'parse_warnings': model.parse_warnings,
        'restrictions': [],
    }
    for r in rules:
        vs = by_restrict.get(id(r), [])
        entry = {
            'spec_file': r.spec_file,
            'spec_line': r.line,
            'statement': r.label(),
            'source_set_size': model.popcount(r.src_bits),
            'target_set': model.names_from_bits(r.tgt_bits),
            'target_self': r.tgt_self,
            'violations': [],
        }
        for v in vs:
            a = v.rule
            entry['violations'].append({
                'rule_id': a.rule_id(),
                'kind': a.kind,
                'source': a.src,
                'target': 'self' if a.tgt == SELF else a.tgt,
                'class': a.cls,
                'perms': a.perms,
                'xperms': a.xperms_raw,
                'origin': a.origin,
                'origin_path': a.origin_path,
                'line': a.line,
                'conditional': a.conditional,
                'cond_branch': a.cond_branch,
                'mediation': v.mediation,
                'matched_perms': v.matched_perms,
                'matched_sources': model.names_from_bits(v.matched_src_bits),
                'matched_targets': model.names_from_bits(v.matched_tgt_bits),
                'rule_source_set_size': model.popcount(v.rule_src_bits),
                'rule_target_set_size': model.popcount(v.rule_tgt_bits),
                'remediations': [
                    {'lever': rm.lever, 'available': rm.available,
                     'blast_radius': rm.blast_radius, 'detail': rm.detail}
                    for rm in classify_remediations(v, model, constraint_keyword)
                ],
            })
        out['restrictions'].append(entry)
    return out


# ---------------------------------------------------------------------------
# Driver
# ---------------------------------------------------------------------------

def run(restrict_file: Path,
        rom_root: Optional[Path] = None,
        cil_files: Optional[list[Path]] = None,
        plat_only: bool = False,
        json_out: Optional[Path] = None,
        probe_out: Optional[Path] = None,
        constraints_out: Optional[Path] = None,
        strip_dontaudit_out: Optional[Path] = None,
        constraint_keyword: str = 'constrain',
        source_set_warn: int = DEFAULT_SOURCE_SET_WARN,
        strict_existence: bool = True,
        include_allowx: bool = True,
        quiet: bool = False) -> int:
    """Top-level driver.  Returns 0 when no violations were found, 3 otherwise.

    A non-zero exit on violations is deliberate: it makes the report usable as
    a build gate once a plan artifact exists.  Hard failures return 1.
    """
    files = discover_cil_files(rom_root, [Path(p) for p in (cil_files or [])],
                               plat_only=plat_only)
    if not files:
        print("[!] No CIL files resolved. Provide --rom-root or --cil.")
        return 1

    if not quiet:
        print("[*] Loading policy")
    try:
        model = load_policy(files, quiet=quiet)
    except SystemExit as e:
        print(str(e))
        return 1

    if not quiet:
        print(f"[*] Model: {len(model.types)} types, "
              f"{len(model.attributes)} attributes, "
              f"{len(model.allows)} allow, {len(model.allowxs)} allowx")

    if not quiet:
        print(f"[*] Parsing restriction spec: {restrict_file}")
    try:
        rules = parse_restrict_spec(restrict_file)
    except SpecError as e:
        print(f"[!] {e}")
        return 1
    if not rules:
        print("[!] Restriction spec contains no restrict/neverallow statements.")
        return 1
    if not quiet:
        print(f"[*] Parsed {len(rules)} restriction(s) after class expansion")

    try:
        soft_errors = bind_spec(rules, model, strict=strict_existence)
    except SpecError as e:
        print(f"[!] {e}")
        return 1
    if soft_errors and not strict_existence:
        for e in soft_errors:
            print(f"  [~] {e}")

    if not quiet:
        print("[*] Matching restrictions against granting rules")
    violations = match_violations(rules, model, include_allowx=include_allowx)

    advisories = collect_advisories(rules, model, rom_root, source_set_warn)
    print_report(rules, violations, model, advisories, constraint_keyword)

    if json_out:
        data = build_json_report(rules, violations, model, advisories,
                                 constraint_keyword)
        json_out.write_text(json.dumps(data, indent=2))
        print(f"\n[+] JSON report written: {json_out}")

    if probe_out:
        lines = emit_probe(violations, model)
        probe_out.write_text('\n'.join(lines) + '\n')
        n = sum(1 for l in lines if l.startswith('(auditallow'))
        print(f"[+] Probe fragment written: {probe_out}  ({n} auditallow rule(s))")
        print("    Inject below the BEGIN_MODS marker, build, and exercise the "
              "device.\n    Every `avc: granted` entry identifies a real caller "
              "the restriction would cut off.")

    if constraints_out:
        lines = emit_constraints(rules, model, keyword=constraint_keyword)
        constraints_out.write_text('\n'.join(lines) + '\n')
        n = sum(1 for l in lines if l.startswith(f'({constraint_keyword}'))
        print(f"[+] Constraint block written: {constraints_out}  "
              f"({n} {constraint_keyword} statement(s))")
        print("    NOT applied. Review before injecting.")

    if strip_dontaudit_out:
        primary = files[0][1]
        text, n = strip_dontaudit(primary.read_text(errors='replace'))
        strip_dontaudit_out.write_text(text)
        print(f"[+] dontaudit-stripped copy written: {strip_dontaudit_out}  "
              f"({n} statement(s) commented, source {primary})")
        print("    For probe and validation builds ONLY.")

    return 3 if violations else 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog='SEPtight',
        description='Restriction audit for a sepinject-patched Android '
                    'SELinux policy. Analysis only; no ROM file is modified.',
        formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('--restrict-file', metavar='SPEC.te', required=True,
                   help='Restriction spec in .te syntax. Accepts both '
                        '`restrict` and `neverallow` keywords with identical '
                        '(restriction) semantics.')
    p.add_argument('--rom-root', metavar='DIR',
                   help='Root of an unpacked ROM; resolves the CIL set in '
                        'init load order.')
    p.add_argument('--cil', metavar='FILE', nargs='+', default=[],
                   help='Explicit CIL file(s) to analyze instead of --rom-root.')
    p.add_argument('--plat-cil-only', action='store_true',
                   help='Restrict the scan to plat_sepolicy.cil and its '
                        'mapping file.')
    p.add_argument('--restrict-report', action='store_true',
                   help='Emit the violation report (default action).')
    p.add_argument('--restrict-json', metavar='FILE',
                   help='Write a machine-readable report.')
    p.add_argument('--restrict-probe-out', metavar='FILE',
                   help='Write an auditallow CIL fragment covering the '
                        'would-be-denied access set.')
    p.add_argument('--restrict-constraints-out', metavar='FILE',
                   help='Write the Lever C constraint block for review. Not '
                        'applied.')
    p.add_argument('--restrict-strip-dontaudit-out', metavar='FILE',
                   help='Write a copy of the primary CIL with dontaudit and '
                        'dontauditx statements commented out. Probe and '
                        'validation builds only.')
    p.add_argument('--restrict-constraint-keyword',
                   choices=('constrain', 'mlsconstrain'), default='constrain',
                   help='Keyword used for emitted constraints. Default '
                        '`constrain`, which is invisible to sepinject\'s '
                        'mlsconstrain widening machinery and therefore cannot '
                        'be silently exempted by a later '
                        '--recreate-mlsconstrains run.')
    p.add_argument('--restrict-source-set-warn', type=int,
                   default=DEFAULT_SOURCE_SET_WARN, metavar='N',
                   help=f'Warn when a restriction source set resolves to more '
                        f'than N types (default {DEFAULT_SOURCE_SET_WARN}).')
    p.add_argument('--no-strict-existence', action='store_true',
                   help='Downgrade unknown-type and unknown-permission errors '
                        'to warnings. Off by default: a misspelled type '
                        'resolves to the empty set and yields a false "no '
                        'violations" report.')
    p.add_argument('--no-allowx', action='store_true',
                   help='Exclude allowx (extended permission) statements from '
                        'matching.')
    p.add_argument('--quiet', action='store_true',
                   help='Suppress progress output.')
    return p


def main(argv: Optional[list[str]] = None) -> int:
    args = build_parser().parse_args(argv)

    spec = Path(args.restrict_file)
    if not spec.exists():
        print(f"[!] Restriction spec not found: {spec}")
        return 1

    rom_root = Path(args.rom_root) if args.rom_root else None
    if rom_root is not None and not rom_root.is_dir():
        print(f"[!] --rom-root is not a directory: {rom_root}")
        return 1
    if rom_root is None and not args.cil:
        print("[!] Provide --rom-root or --cil.")
        return 1

    if not _SEPINJECT_AVAILABLE:
        print("[~] sepinject module not importable; using the reduced internal "
              "macro table. Permission macros outside the fallback set will "
              "not expand.")

    return run(
        restrict_file=spec,
        rom_root=rom_root,
        cil_files=args.cil,
        plat_only=args.plat_cil_only,
        json_out=Path(args.restrict_json) if args.restrict_json else None,
        probe_out=(Path(args.restrict_probe_out)
                   if args.restrict_probe_out else None),
        constraints_out=(Path(args.restrict_constraints_out)
                         if args.restrict_constraints_out else None),
        strip_dontaudit_out=(Path(args.restrict_strip_dontaudit_out)
                             if args.restrict_strip_dontaudit_out else None),
        constraint_keyword=args.restrict_constraint_keyword,
        source_set_warn=args.restrict_source_set_warn,
        strict_existence=not args.no_strict_existence,
        include_allowx=not args.no_allowx,
        quiet=args.quiet,
    )


if __name__ == '__main__':
    sys.exit(main())
