"""`--flatten-neverallows`: collapse over-nested sepinject carve-out chains to a
canonical single-layer form, in place, semantics-preserving.

This is a sibling to `--validate`, NOT a change to it. `--validate` repairs by
rebuilding a carve-out from its `;;` audit baseline + triggers; this mode instead
normalizes the LIVE set algebra: it rewrites `neverallow sepinject_aux_B ...`
(where B is a nested chain `(and (A) (not su))`, `A = (and (domain) (not pit))`)
to source from a single flat aux `domain and not {pit, su}`, drops the now-unused
nested auxes, and proves the result unchanged.

Safety model (two independent gates):
  1. Pre-apply, per aux: flatten_core.verify_equivalent -- the flat target resolves
     to the identical type set as the original aux. A failure aborts before any write.
  2. Post-apply, whole policy, via the bundled secilc: the modified set must still
     compile, and -- because this mode only ever RENAMES a neverallow's source
     attribute and never touches an `allow` -- the set of offending `(allow ...)`
     texts in the no-N crossing report must be byte-identical before and after.
     Any difference reverts the whole session (RollbackSession).

Reuses sepinject's gold fittings: _make_aux_attr_name (naming), _na_resolve_set /
_build_na_attrmap_and_types (resolution), make_validate_backup + RollbackSession
(backup/rollback), _run_secilc_neverallow_check + parse_secilc_neverallow_crossings
(the gate).
"""

from __future__ import annotations

import re
from pathlib import Path

import sepinject as si
import flatten_core as fc

# Source token of a live (uncommented) neverallow / neverallowx statement.
_NA_SRC_RE = re.compile(r'^(\s*\(neverallowx?\s+)(\S+)(\s)')
# An aux declaration / typeattributeset line, for GC commenting.
_AUX_DECL_RE = re.compile(r'^\s*\(typeattribute\s+(sepinject_aux_\S+?)\)\s*$')
_AUX_SET_RE = re.compile(r'^\s*\(typeattributeset\s+(sepinject_aux_\S+?)\s')

_FLATTEN_BANNER = '; --- sepinject flattened auxiliary attributes (--flatten-neverallows) ---'
_GC_PREFIX = ';; sepinject: FLATTEN -- superseded by flat aux; '


def _refs_auxes(node, out: set) -> None:
    """Collect every sepinject_aux_* name referenced anywhere in a parsed node."""
    if isinstance(node, str):
        if fc.is_sepinject_aux(node):
            out.add(node)
    elif isinstance(node, list):
        for c in node:
            _refs_auxes(c, out)


def _chain_auxes(aux: str, attr_map: dict, seen: set) -> None:
    """Collect `aux` plus every sepinject_aux reachable through its definition."""
    if aux in seen:
        return
    seen.add(aux)
    body = attr_map.get(aux)
    if body is None:
        return
    refs: set = set()
    _refs_auxes(body, refs)
    for r in refs:
        if r != aux:
            _chain_auxes(r, attr_map, seen)


def _is_nested(aux: str, attr_map: dict) -> bool:
    """True when `aux`'s own definition references another sepinject_aux -- i.e. it
    is a cascade link, not an already-flat single-layer carve-out."""
    body = attr_map.get(aux)
    if body is None:
        return False
    refs: set = set()
    _refs_auxes(body, refs)
    return any(r != aux for r in refs)


def build_plan(cil_paths, attr_map: dict, all_types: set) -> dict:
    """Scan for live neverallows sourced from a NESTED sepinject aux and compute the
    flattening. Returns a plan dict (see keys below). Raises nothing; an aux whose
    flat form cannot be derived or cannot be proven equivalent is left untouched and
    recorded in `skipped`."""
    def resolve(node):
        return si._na_resolve_set(node, attr_map, all_types)

    targets: list = []          # one per live neverallow to repoint
    flat_defs: dict = {}        # flat_name -> (base, sorted(excluded))
    gc_candidates: set = set()  # every aux in a flattened chain (GC'd if unreferenced after)
    skipped: list = []

    for _label, p in cil_paths:
        if not p or not p.exists():
            continue
        lines = p.read_text().split('\n')
        for idx, line in enumerate(lines):
            if line.lstrip().startswith(';'):
                continue
            m = _NA_SRC_RE.match(line)
            if not m:
                continue
            src = m.group(2)
            if not fc.is_sepinject_aux(src) or not _is_nested(src, attr_map):
                continue
            form = fc.flat_form(src, attr_map, resolve)
            if form is None:
                skipped.append((str(p), idx + 1, src, 'not a recognizable carve-out chain'))
                continue
            base, excluded = form
            if excluded:
                flat_name = si._make_aux_attr_name(base, sorted(excluded))
            else:
                flat_name = base            # base and not {} == base: repoint straight to it
            if flat_name == src:
                continue                    # already canonical
            # Gate 1 (pre-apply): the flat target must resolve to the same set as src.
            tmp_defs = {flat_name: (base, sorted(excluded))} if excluded else {}
            if not fc.verify_equivalent(src, flat_name, attr_map, resolve, tmp_defs):
                skipped.append((str(p), idx + 1, src, 'flat form not set-equivalent (kept)'))
                continue
            # Emit a def only when the canonical flat aux does not already exist in
            # the policy; a deterministic name means an existing one was built from
            # the identical (base, excluded), so repoint to it and do not re-declare.
            if excluded and flat_name not in attr_map:
                flat_defs[flat_name] = (base, sorted(excluded))
            targets.append({'cil_path': p, 'line_idx': idx, 'old_aux': src,
                            'flat_name': flat_name})
            _chain_auxes(src, attr_map, gc_candidates)

    return {'targets': targets, 'flat_defs': flat_defs,
            'gc_candidates': gc_candidates, 'skipped': skipped}


def print_report(plan: dict) -> None:
    targets = plan['targets']
    print("\n" + "=" * 70)
    print(f"[*] --flatten-neverallows: {len(targets)} nested carve-out(s) to flatten")
    print("=" * 70)
    by_file: dict = {}
    for t in targets:
        by_file.setdefault(t['cil_path'], []).append(t)
    for p, ts in by_file.items():
        print(f"\n  {p}:")
        for t in ts:
            fd = plan['flat_defs'].get(t['flat_name'])
            if fd:
                base, excl = fd
                print(f"    line {t['line_idx']+1}: {t['old_aux']}")
                print(f"              -> {t['flat_name']}  = {base} \\ {{{', '.join(excl)}}}")
            else:
                print(f"    line {t['line_idx']+1}: {t['old_aux']} -> {t['flat_name']} (base, no exclusion)")
    print(f"\n  Flat auxes to emit: {len(plan['flat_defs'])}")
    print(f"  Chain auxes considered for removal: {len(plan['gc_candidates'])}")
    if plan['skipped']:
        print(f"  Left untouched ({len(plan['skipped'])}):")
        for path, ln, aux, why in plan['skipped']:
            print(f"    {Path(path).name}:{ln} {aux} -- {why}")


def _emit_flat_def(base: str, excluded) -> list:
    """The two CIL lines declaring + defining a flat aux, matching build_rewrite's
    `(and (INNER) (not (D ...)))` format."""
    name = si._make_aux_attr_name(base, sorted(excluded))
    excl_str = ' '.join(sorted(excluded))
    return [f'(typeattribute {name})',
            f'(typeattributeset {name} (and ({base}) (not ({excl_str}))))']


def apply_plan(plan: dict, cil_paths, attr_map: dict, rollback) -> None:
    """Repoint each target neverallow to its flat aux, emit the flat aux defs, and
    comment out chain auxes left unreferenced. Edits each file once; snapshots via
    `rollback` first."""
    targets_by_file: dict = {}
    for t in plan['targets']:
        targets_by_file.setdefault(t['cil_path'], []).append(t)

    # Which flat auxes need emitting, and in which file (the first that uses one).
    emit_in_file: dict = {}         # cil_path -> list of flat_name
    emitted: set = set()
    for t in plan['targets']:
        fn = t['flat_name']
        if fn in plan['flat_defs'] and fn not in emitted:
            emit_in_file.setdefault(t['cil_path'], []).append(fn)
            emitted.add(fn)

    # Every CIL file may need a repoint, an emit, or a GC sweep, so consider them all.
    all_files = [p for _l, p in cil_paths if p and p.exists()]

    # Pass A: repoint + emit, file by file.
    for p in all_files:
        rollback.snapshot(p)
        lines = p.read_text().split('\n')
        for t in targets_by_file.get(p, []):
            i = t['line_idx']
            lines[i] = _NA_SRC_RE.sub(lambda m, fn=t['flat_name']: m.group(1) + fn + m.group(3),
                                      lines[i], count=1)
        emits = emit_in_file.get(p, [])
        if emits:
            add = ['', _FLATTEN_BANNER]
            for fn in emits:
                base, excl = plan['flat_defs'][fn]
                add.extend(_emit_flat_def(base, excl))
            lines.extend(add)
        p.write_text('\n'.join(lines))

    # Pass B: GC -- remove chain auxes no longer needed. "Needed" = reachable from a
    # LIVE neverallow source. Computing it as reachability (not a flat "is referenced
    # anywhere" count) avoids a soon-to-be-dropped aux's own definition spuriously
    # keeping its chain-mate alive.
    roots: set = set()
    for p in all_files:
        for line in p.read_text().split('\n'):
            if line.lstrip().startswith(';'):
                continue
            m = _NA_SRC_RE.match(line)
            if m and fc.is_sepinject_aux(m.group(2)):
                roots.add(m.group(2))
    reachable: set = set()
    stack = list(roots)
    while stack:
        a = stack.pop()
        if a in reachable:
            continue
        reachable.add(a)
        refs: set = set()
        _refs_auxes(attr_map.get(a), refs)
        for r in refs:
            if r != a and r not in reachable:
                stack.append(r)
    to_comment = {a for a in plan['gc_candidates'] if a not in reachable}
    if to_comment:
        for p in all_files:
            lines = p.read_text().split('\n')
            changed = False
            for i, line in enumerate(lines):
                decl = _AUX_DECL_RE.match(line)
                sdef = _AUX_SET_RE.match(line)
                name = decl.group(1) if decl else (sdef.group(1) if sdef else None)
                if name in to_comment:
                    lines[i] = _GC_PREFIX + line
                    changed = True
            if changed:
                p.write_text('\n'.join(lines))


def _offending_allows(cil_paths) -> set:
    """The set of offending `(allow ...)` texts in the no-N crossing report. This
    mode never edits an allow, so it is invariant under a correct flatten."""
    out = si._run_secilc_neverallow_check(cil_paths)
    return {c['allow_text'] for c in si.parse_secilc_neverallow_crossings(out) if c['allow_text']}


def flatten_neverallows(rom_root: Path, cil_paths, dry_run: bool = False,
                        assume_yes: bool = False) -> int:
    """Entry point for the --flatten-neverallows standalone mode. Returns 0 on a
    clean/applied/declined-cleanly run, 1 on no-op-with-nothing-to-do only when
    that is an error, 2 when the post-apply secilc gate fails and the session was
    reverted."""
    print("\n" + "=" * 70)
    print("[*] Flattening over-nested neverallow carve-outs")
    print(f"    rom-root: {rom_root}")
    print("=" * 70)

    attr_map, all_types = si._build_na_attrmap_and_types(cil_paths, [])
    plan = build_plan(cil_paths, attr_map, all_types)
    print_report(plan)

    if not plan['targets']:
        print("\n[OK] No over-nested carve-outs found; nothing to flatten.")
        return 0

    if dry_run:
        print("\n[*] Dry-run: no files modified.")
        return 0

    if not assume_yes:
        try:
            ans = input("\nProceed with flattening? [y/N]: ").strip().lower()
        except EOFError:
            ans = ''
        if ans not in ('y', 'yes'):
            print("[*] Flatten declined; no changes made.")
            return 0

    # Gate 2 baseline: offending-allow set before any change.
    try:
        before = _offending_allows(cil_paths)
    except si._SecilcUnavailable as e:
        print(f"[!] secilc unavailable ({e}); refusing to flatten without the verification gate.")
        return 1

    try:
        si.make_validate_backup(rom_root, cil_paths)
    except OSError as e:
        print(f"[!] Backup failed: {e}. Aborting.")
        return 1

    rollback = si.RollbackSession()
    apply_plan(plan, cil_paths, attr_map, rollback)

    # Gate 2: must still compile AND the offending-allow set must be unchanged.
    try:
        after = _offending_allows(cil_paths)
    except si._SecilcUnavailable as e:
        print(f"[!] secilc failed after apply ({e}); reverting.")
        rollback.revert()
        return 2
    if after != before:
        print(f"[!] VERIFY FAILED: offending-allow set changed "
              f"(before={len(before)}, after={len(after)}); reverting.")
        rollback.revert()
        return 2

    rollback.commit()
    print(f"\n[OK] Flattened {len(plan['targets'])} carve-out(s); "
          f"crossing set unchanged ({len(before)} offending allows). Verified.")
    return 0
