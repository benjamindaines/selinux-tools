"""Pure flatten algebra for over-nested sepinject neverallow carve-outs.

A nested carve-out chain is algebraically a single flat set subtraction:

    sepinject_aux_B = (and (sepinject_aux_A) (not (su)))
    sepinject_aux_A = (and (domain)         (not (pit_installer)))
      == domain and not {pit_installer, su}

The nesting carries no extra meaning; it is an artifact of sepinject carving
incrementally (each run wrapped the previous aux in another `(not X)` instead of
adding X to one flat not-list). This module collapses such chains to a canonical
single-layer form.

Design constraints:
  * Pure. No file I/O and no sepinject import at module scope. The set resolver
    and the attribute map are injected, so the logic is unit-testable in isolation
    and the caller controls scope (notably: the attr map must be MERGED across all
    CIL files, because an aux defined in one file can be referenced from another --
    the plat/ppv leak).
  * Semantics-preserving by construction, and checkable: for any aux, the flattened
    (base and not excluded) resolves to the identical type set as the original aux.
    The caller still runs the secilc crossing-set gate as the authoritative check;
    this module's own equivalence is a cheaper per-aux pre-check.
  * Never over-merge. Canonicalization groups by (base, excluded-set), so two
    neverallows requiring different exclusions get different flat auxes; only
    identical requirements share one.
  * Bail, don't guess. Any expression that is not a recognizable
    `(and INNER (not E))` aux chain yields None and is left untouched by the caller.
"""

from __future__ import annotations

import hashlib
from typing import Callable, Optional

_AUX_PREFIXES = ('sepinject_aux_', 'sepinject_mlsaux_')

# A node is a parsed S-expression: a string atom or a (possibly nested) list, as
# produced by sepinject.parse_cil_typeattributesets / _na_parse_sexpr_one.
Resolve = Callable[[object], Optional[set]]


def is_sepinject_aux(name) -> bool:
    """True for a sepinject-generated carve-out attribute name."""
    return isinstance(name, str) and name.startswith(_AUX_PREFIXES)


def _unwrap(node):
    """Collapse CIL single-atom parenthesization: `(X)` parses to ['X'], and a
    carve-out spine nests these, so `['X']` is normalized to `X` (recursively)."""
    while isinstance(node, list) and len(node) == 1:
        node = node[0]
    return node


def flat_form(node, attr_map: dict, resolve: Resolve):
    """Collapse a (possibly nested) sepinject-aux set expression to its canonical
    (base, excluded) form.

      node      a parsed S-expression, or an aux name (str).
      attr_map  attribute name -> its raw definition node, MERGED across every CIL
                file in scope (an aux defined in ppv may be referenced from plat).
      resolve   resolve a node to a concrete set of type names; in production
                `lambda n: sepinject._na_resolve_set(n, attr_map, all_types)`.

    Returns (base_name, frozenset(excluded)) where base_name is the first
    non-sepinject-aux attribute beneath the chain (a stock attribute such as
    `domain`, or a secilc `base_typeattr_N`), and excluded is the union of every
    `(not ...)` clause up the chain. Returns None when node is not a recognizable
    `(and INNER (not E))` aux chain -- the caller then leaves it untouched.
    """
    node = _unwrap(node)
    if isinstance(node, str):
        if is_sepinject_aux(node) and node in attr_map:
            return flat_form(attr_map[node], attr_map, resolve)   # unwrap one aux layer
        return (node, frozenset())                                # base: nothing excluded
    if isinstance(node, list) and len(node) == 3 and node[0] == 'and':
        not_clause = _unwrap(node[2])
        if isinstance(not_clause, list) and len(not_clause) == 2 and not_clause[0] == 'not':
            excluded = resolve(not_clause[1])
            sub = flat_form(node[1], attr_map, resolve)
            if excluded is None or sub is None:
                return None
            base, inner_excluded = sub
            return (base, frozenset(inner_excluded | set(excluded)))
    # Anything else (e.g. an 'or' of merged statements) is not a carve-out chain.
    return None


def flat_aux_name(base: str, excluded) -> str:
    """Deterministic, collision-resistant name for a flattened aux. Uses a short
    hash of the sorted excluded set rather than concatenating (truncated) type
    names -- the latter is what produced ambiguous names like `..._minus_pit_i...`
    where `pit_installer` was silently cut to `pit_i`."""
    digest = hashlib.sha256((base + '|' + '|'.join(sorted(excluded))).encode()).hexdigest()[:8]
    return f'sepinject_aux_{base}_minus_{digest}'


def build_flatten_plan(na_refs, attr_map: dict, resolve: Resolve) -> dict:
    """Compute the canonical flattening for a set of aux-sourced neverallows.

      na_refs   iterable of (na_id, aux_name): each neverallow (opaque id) and the
                aux name it currently sources from.

    Returns a dict:
      flat_defs   new_aux_name -> (base, sorted(excluded))  -- flat auxes to emit.
      repoint     na_id -> target name: the flat aux to source from, or the bare
                  base attribute when the excluded set is empty (base and not {} ==
                  base, so no aux is needed).
      keep_auxes  original aux names that were NOT understood and must be left
                  exactly as-is (the referencing neverallow is not repointed).
      replaced    original aux names a neverallow was repointed away from; the
                  caller garbage-collects any that end up unreferenced in the final
                  file (reference-counted against the live graph -- this module does
                  not delete, so a still-used aux is never dropped).

    Grouping by (base, frozenset(excluded)) makes the don't-over-merge rule
    automatic.
    """
    flat_defs: dict = {}
    repoint: dict = {}
    keep: set = set()
    replaced: set = set()
    for na_id, aux_name in na_refs:
        form = flat_form(aux_name, attr_map, resolve)
        if form is None:
            keep.add(aux_name)
            continue
        base, excluded = form
        replaced.add(aux_name)
        if not excluded:
            repoint[na_id] = base
            continue
        name = flat_aux_name(base, excluded)
        flat_defs[name] = (base, sorted(excluded))
        repoint[na_id] = name
    return {'flat_defs': flat_defs, 'repoint': repoint,
            'keep_auxes': keep, 'replaced': replaced - keep}


def verify_equivalent(aux_name, plan_target, attr_map: dict, resolve: Resolve,
                      flat_defs: dict) -> bool:
    """Cheap per-aux pre-check: the flat target resolves to the same type set as the
    original aux. `plan_target` is the repoint value (a flat aux name, or a bare
    base attribute). Not a substitute for the secilc crossing-set gate, but it
    catches a bad flatten before anything is written."""
    original = resolve(aux_name)
    if plan_target in flat_defs:
        base, excluded = flat_defs[plan_target]
        full = resolve(base)
        flat = (full - set(excluded)) if full is not None else None
    else:
        flat = resolve(plan_target)        # repointed straight to a base attribute
    return original is not None and flat == original
