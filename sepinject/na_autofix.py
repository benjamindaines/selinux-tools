"""Editor-side neverallow carve-out engine (phase 1: source-axis, in-buffer).

Turns a set of neverallow crossings for a single `allow` rule into a semantics-
preserving carve-out applied directly to a CIL buffer, in flat form. It is the
engine behind the LSP quick-fix; it is pure text-in/text-out so it unit-tests
without secilc or a live policy tree.

Scope of this phase, stated explicitly so the boundaries are inspectable:
  * Source-axis carve only. A crossing is resolved by subtracting a source
    (type for `minimal`, a broad attribute for `broad`) from the neverallow's
    source set -- never by splitting the permission set. Perm-axis is a later
    phase.
  * In-buffer only. The crossed neverallow must live in the edited buffer. A
    crossing whose neverallow is defined in a base CIL is reported as skipped,
    not edited (cross-file repoint is a later phase).
  * `neverallow` only. `neverallowx` (ioctl xperm) carries a different permission
    grammar and is reported as skipped.

Anti-cascade design: identity is the neverallow's live source pointer, not a
name or a set hash. A fresh crossing mints one flat aux; a subsequent crossing
whose neverallow already points at an aux extends that aux's single `(not ...)`
list in place (collapsing any pre-existing nesting via flatten_core when an
attribute map is supplied), so repeated fixes never wrap one aux in another.

Naming: the aux tail is a fingerprint of the ORIGINAL neverallow
(source+target+class+sorted perms), not of the excluded set. Two carve-outs of
the same neverallow therefore share a tail (matchable) and the tail is stable as
exclusions accrete (so extension needs no rename). The excluded set lives only in
the `(typeattributeset ...)` body; the original rule is preserved verbatim in the
`;;` audit comment, which remains the recoverable store. The existing batch namer
(`sepinject._make_aux_attr_name`) and `flatten_core.flat_aux_name` are left
unchanged here; unifying all three on this scheme is a separate migration-aware
pass, because changing them renames auxes already present in a live policy.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from typing import Callable, Optional

try:
    import flatten_core
except ImportError:                                   # pragma: no cover - import shim for test trees
    flatten_core = None

_AUX_PREFIX = 'sepinject_aux_'

# A live single-line neverallow. Source, target and class are bare tokens (a
# repointed rule names its aux by bare name; the set-expression lives in the
# typeattributeset body). Permissions are a parenthesized list. Leading `;` marks
# a commented/audit line and is deliberately excluded by the `[^;\s]` first char.
_NA_RE = re.compile(
    r'^(?P<indent>\s*)\(\s*(?P<kw>neverallow)\s+'
    r'(?P<src>[^;\s()]+)\s+'
    r'(?P<tgt>[^\s()]+)\s+'
    r'\(\s*(?P<cls>[^\s()]+)\s+\(\s*(?P<perms>[^)]*?)\s*\)\s*\)\s*\)\s*$'
)
# neverallowx is detected only to skip it cleanly.
_NAX_RE = re.compile(r'^\s*\(\s*neverallowx\s')

# A typeattributeset definition for an aux: `(typeattributeset NAME (and (BASE) (not (E...))))`.
# BASE may itself be an aux (a nested/cascaded carve-out), which is why extension
# prefers flatten_core when an attribute map is available.
_TAS_RE = re.compile(
    r'^(?P<indent>\s*)\(\s*typeattributeset\s+(?P<name>\S+)\s+'
    r'\(\s*and\s+\(\s*(?P<base>[^()]+?)\s*\)\s+'
    r'\(\s*not\s+\(\s*(?P<excl>[^()]*?)\s*\)\s*\)\s*\)\s*\)\s*$'
)


def na_fingerprint(base: str, tgt: str, cls: str, perms) -> str:
    """Eight-hex fingerprint of a neverallow's invariant identity.

    Keyed on the original source attribute, target, class and sorted permission
    set -- the substance the batch emitter already records as its collision
    fingerprint -- so the same neverallow always yields the same tail regardless
    of which or how many sources have been carved out of it. Eight hex digits
    (32 bits) keeps collisions negligible across the few thousand neverallows in a
    platform policy.
    """
    perm_list = sorted(perms) if not isinstance(perms, str) else sorted(perms.split())
    canon = f'{base}|{tgt}|{cls}|{"|".join(perm_list)}'
    return hashlib.sha256(canon.encode()).hexdigest()[:8]


def aux_name(base: str, fingerprint: str) -> str:
    """Stable aux name: base attribute plus the neverallow fingerprint tail. The
    excluded set is intentionally absent from the name so accreting exclusions
    does not force a rename."""
    safe_base = re.sub(r'[^a-zA-Z0-9_]+', '_', base)[:40]
    return f'{_AUX_PREFIX}{safe_base}_na{fingerprint}'


@dataclass
class _Parsed:
    indent: str
    src: str
    tgt: str
    cls: str
    perms: list
    line_no: int                                      # zero-based index into the buffer's line list


@dataclass
class CarveResult:
    text: str
    applied: list = field(default_factory=list)       # human-readable summaries of carves performed
    skipped: list = field(default_factory=list)       # (reason, na_text) for crossings left untouched


def _norm(s: str) -> str:
    """Whitespace-collapsed form for matching a neverallow text against buffer lines."""
    return re.sub(r'\s+', ' ', s).strip()


def _parse_na(na_text: str):
    """Parse a single neverallow line, or None if it is not a plain neverallow."""
    m = _NA_RE.match(na_text.strip())
    if not m:
        return None
    return {
        'src': m.group('src'),
        'tgt': m.group('tgt'),
        'cls': m.group('cls'),
        'perms': m.group('perms').split(),
    }


def _locate_live_na(lines: list, parsed: dict) -> Optional[_Parsed]:
    """Find the live (non-commented) neverallow line in the buffer matching the
    crossing's full identity -- source, target, class and perms. Source is part of
    the key: secilc reports the rule as written, so an already-repointed rule is
    reported (and located) by its aux source, while a distinct neverallow that
    merely shares target/class/perms is not mistaken for it. A crossing whose
    source is absent from the buffer is a cross-file rule and yields None."""
    want = (parsed['src'], parsed['tgt'], parsed['cls'], sorted(parsed['perms']))
    for idx, raw in enumerate(lines):
        if raw.lstrip().startswith(';'):
            continue
        m = _NA_RE.match(raw)
        if not m:
            continue
        if (m.group('src'), m.group('tgt'), m.group('cls'), sorted(m.group('perms').split())) == want:
            return _Parsed(m.group('indent'), m.group('src'), m.group('tgt'),
                           m.group('cls'), m.group('perms').split(), idx)
    return None


def _find_tas(lines: list, name: str):
    """Return (line_no, base, excl_list) for an aux's typeattributeset, or None."""
    for idx, raw in enumerate(lines):
        m = _TAS_RE.match(raw)
        if m and m.group('name') == name:
            return idx, m.group('base').strip(), m.group('excl').split()
    return None


def _exclude_symbol(crossing_src: str, mode: str, broad_attr: str) -> str:
    """The symbol subtracted from the neverallow's source set for this crossing."""
    return broad_attr if mode == 'broad' else crossing_src.strip()


def _emit_fresh(p: _Parsed, exclude: str, allow_sig: str) -> list:
    """Lines replacing a fresh (never-carved) neverallow: aux decl + flat def, the
    original preserved as a `;;` audit, and the repointed rule."""
    fp = na_fingerprint(p.src, p.tgt, p.cls, p.perms)
    aux = aux_name(p.src, fp)
    perms = ' '.join(p.perms)
    original = f'({{neverallow}} {p.src} {p.tgt} ({p.cls} ({perms})))'.replace('{neverallow}', 'neverallow')
    return aux, [
        f'{p.indent}(typeattribute {aux})',
        f'{p.indent}(typeattributeset {aux} (and ({p.src}) (not ({exclude}))))',
        f'{p.indent};; sepinject: commented (neverallow rewritten below)',
        f'{p.indent};; {original}',
        f'{p.indent};; sepinject: triggered by: {allow_sig}',
        f'{p.indent}(neverallow {aux} {p.tgt} ({p.cls} ({perms})))',
    ]


def _flatten_existing(aux: str, base: str, excl: list, exclude: str,
                      attr_map, resolve) -> Optional[tuple]:
    """Collapse a possibly-nested existing aux to (root_base, excluded_set) and add
    the new exclusion. Returns (root_base, sorted_excluded) or None when the chain
    is not understood (caller then falls back to a flat text-level extend)."""
    if flatten_core is None or attr_map is None or resolve is None:
        return None
    flat = flatten_core.flat_form(aux, attr_map, resolve)
    if flat is None:
        return None
    root_base, excluded = flat
    return root_base, sorted(set(excluded) | {exclude})


def carve(text: str, crossings: list, *, mode: str = 'minimal',
          broad_attr: str = 'domain', attr_map=None, resolve=None) -> CarveResult:
    """Apply flat source-axis carve-outs for every crossing of one allow.

      text       the CIL buffer.
      crossings  list of (na_text, crossing_src): the neverallow crossed and the
                 source that triggered it (typically the allow's own source).
      mode       'minimal' subtracts the crossing source (a type); 'broad'
                 subtracts broad_attr (an attribute -- the large hammer, gated by
                 the caller's broad-grant guard).
      attr_map/resolve  optional, as in flatten_core: when supplied, an extend onto
                 an already-nested aux is collapsed to flat form; without them the
                 extend is a flat text-level append and a nested base is skipped.

    Returns a CarveResult with the rewritten text and per-crossing accounting.
    Crossings resolving to the same neverallow are coalesced so one rule is edited
    once even when reached by several derivation chains.
    """
    lines = text.splitlines()
    result = CarveResult(text=text)

    # Coalesce by invariant neverallow identity; union the sources to exclude.
    by_na: dict = {}
    for na_text, src in crossings:
        if _NAX_RE.match(na_text):
            result.skipped.append(('neverallowx not handled in this phase', na_text))
            continue
        parsed = _parse_na(na_text)
        if parsed is None:
            result.skipped.append(('unparsed neverallow', na_text))
            continue
        key = (parsed['tgt'], parsed['cls'], tuple(sorted(parsed['perms'])))
        by_na.setdefault(key, {'parsed': parsed, 'excludes': set()})
        by_na[key]['excludes'].add(_exclude_symbol(src, mode, broad_attr))

    # Apply bottom-up so earlier line numbers stay valid as lines are inserted.
    located = []
    for entry in by_na.values():
        p = _locate_live_na(lines, entry['parsed'])
        if p is None:
            na = entry['parsed']
            text_form = f"(neverallow {na['src']} {na['tgt']} ({na['cls']} ({' '.join(na['perms'])})))"
            result.skipped.append(('neverallow not in buffer (cross-file is a later phase)', text_form))
            continue
        located.append((p, sorted(entry['excludes'])))
    located.sort(key=lambda t: t[0].line_no, reverse=True)

    for p, excludes in located:
        if p.src.startswith(_AUX_PREFIX):
            # Extend: the rule already points at an aux. Collapse to flat and add.
            tas = _find_tas(lines, p.src)
            if tas is None:
                result.skipped.append(('aux def not found in buffer', p.src))
                continue
            tas_line, base, cur_excl = tas
            flat = _flatten_existing(p.src, base, cur_excl, excludes[0], attr_map, resolve)
            if flat is not None:
                root_base, new_excl = flat
            elif flatten_core and flatten_core.is_sepinject_aux(base):
                result.skipped.append(('nested aux; run --flatten-neverallows first or supply attr_map', p.src))
                continue
            else:
                root_base, new_excl = base, sorted(set(cur_excl) | set(excludes))
            lines[tas_line] = (f'{lines[tas_line][:len(lines[tas_line]) - len(lines[tas_line].lstrip())]}'
                               f'(typeattributeset {p.src} (and ({root_base}) (not ({" ".join(new_excl)}))))')
            result.applied.append(f'extended {p.src}: +{",".join(excludes)}')
        else:
            # Fresh: one exclusion token (the union is a single source for one allow).
            exclude = ' '.join(excludes)
            allow_sig = f'allow crossing {p.tgt}:{p.cls}'
            aux, block = _emit_fresh(p, exclude, allow_sig)
            lines[p.line_no:p.line_no + 1] = block
            result.applied.append(f'carved {aux}: not {{{exclude}}}')

    result.text = '\n'.join(lines) + ('\n' if text.endswith('\n') else '')
    return result
