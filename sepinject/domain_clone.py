"""Scaffold a new app domain from an existing one by mirroring attribute membership.

An app domain derives almost all of its authority from the attributes it belongs to -- `appdomain`,
`untrusted_app_all`, `coredomain`, and so on -- because the bulk of app policy is written as
`allow <attribute> ...`, not as per-type rules. Cloning such a domain is therefore not a copy of its
rules but a replication of its attribute memberships: the new type, placed in the same attributes, picks
up every attribute-scoped allow automatically. In a measured platform policy the residue left over --
rules written directly against the source type -- is small (single digits), and is surfaced here as a
commented delta the operator reviews rather than discovered at runtime via denials.

Scope and constraints:
  * Pure. Text in, text out; no file I/O, no secilc, no LSP types. The caller inserts the returned block.
  * Additive. Membership is replicated with fresh `(typeattributeset ATTR (NEW))` statements, which CIL
    unions into the existing attribute -- no existing line is edited, so the clone is reviewable as an
    append and trivially revertible.
  * Named attributes only. secilc's anonymous neverallow-set attributes (`base_typeattr_N`) are bookkeeping
    regenerated from neverallow math; the new type falls into the correct ones by virtue of its real
    memberships (notably `domain`). Hand-adding it to a `base_typeattr_N` would change neverallow semantics
    unpredictably and is deliberately not done.
  * The data type is reused from the source's convention (`app_data_file`), not minted. Per-app isolation
    for apps comes from the process domain plus the per-UID MCS category (`levelFrom=all`), not from a
    distinct file type; a dedicated type is a documented follow-up, noted in the emitted scaffold.
  * Cross-file wiring (`seapp_contexts`, `mac_permissions.xml`, `file_contexts`) lives outside the `.cil`
    and cannot be written here, so it is emitted as a commented, copy-ready scaffold. A domain no
    `seapp_contexts` entry routes to is never entered; the scaffold makes that half visible at author time.
  * No entrypoint. App domains are forked from `zygote`, not exec'd, so no exec type or domain-transition
    triad is emitted. Cloning a daemon domain (whose authority is in explicit rules and which needs a
    triad) is a separate, fuller operation and is out of scope for this function.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Optional

# A single-line flat-membership typeattributeset: `(typeattributeset ATTR (m1 m2 ...))`. The `[^()]*` body
# admits only a flat member list, so set expressions (`(and ...)`, `(not ...)`) -- i.e. the base_typeattr_N
# definitions -- do not match and cannot be mistaken for direct membership.
_TAS_FLAT_RE = re.compile(r'^\(typeattributeset (?P<attr>\S+) \((?P<members>[^()]*)\)\)\s*$')

# A type-direct rule with a given source in the subject slot: `(VERB SRC ...`.
_RULE_RE = re.compile(r'^\((?P<verb>allow|allowx|dontaudit|auditallow) (?P<src>\S+)\s')

# A bare type declaration, for collision detection.
_TYPE_DECL_RE = re.compile(r'^\(type (?P<name>\S+)\)\s*$')

_BASE_ATTR_RE = re.compile(r'^base_typeattr_\d+$')

# Rules carried in the "needs" delta (functional allows). dontaudit/auditallow are audit-only and are
# reported separately as a note rather than offered for uncommenting.
_NEEDS_VERBS = ('allow', 'allowx')


@dataclass
class CloneResult:
    block: str = ''                                   # the scaffold to append at the file tail
    full_text: str = ''                               # text with block appended (parity with na_autofix.carve)
    mirrored_attrs: list = field(default_factory=list)
    delta_rules: list = field(default_factory=list)   # (verb, original_line, renamed_line) not inherited
    audit_rules: list = field(default_factory=list)   # (verb, original_line) dontaudit/auditallow, for the note
    notes: list = field(default_factory=list)
    error: Optional[str] = None


def _rename_subject_token(line: str, src: str, new: str) -> str:
    """Replace whole-token occurrences of `src` with `new`. Token boundaries are CIL-aware: `_` is a word
    character, so renaming `untrusted_app` leaves `untrusted_app_all` and `untrusted_app_25` untouched. Applied
    to a single rule line being offered as a commented suggestion; the operator reviews target positions."""
    return re.sub(r'(?<![\w])' + re.escape(src) + r'(?![\w])', new, line)


def _is_declared(lines: list, name: str) -> bool:
    return any(_TYPE_DECL_RE.match(ln.strip()) and _TYPE_DECL_RE.match(ln.strip()).group('name') == name
               for ln in lines)


def clone_app_domain(text: str, src: str, new: str, *,
                     rename_hint: Optional[str] = None,
                     data_type: str = 'app_data_file',
                     package: str = '<app.package.name>',
                     seinfo: str = '<SEINFO>',
                     app_path: str = '<path/to/app>') -> CloneResult:
    """Produce a scaffold that declares `new` and mirrors `src`'s named attribute memberships.

      text       the full CIL buffer.
      src        the source app domain to clone (e.g. untrusted_app).
      new        the new domain name.
      data_type  the seapp_contexts data-file type (reused from the source's convention).
      package / seinfo / app_path  placeholders for the cross-file scaffold comments.

    Returns a CloneResult. `error` is set (and block empty) when `src` is not a domain with mirrorable
    memberships, or when `new` is already declared.
    """
    result = CloneResult()
    lines = text.split('\n')

    if _is_declared(lines, new):
        result.error = f'{new} is already declared in this buffer'
        return result

    mirrored: list = []
    seen_attr: set = set()
    for ln in lines:
        m = _TAS_FLAT_RE.match(ln.strip())
        if not m:
            continue
        attr = m.group('attr')
        if _BASE_ATTR_RE.match(attr):
            continue
        if src in m.group('members').split() and attr not in seen_attr:
            seen_attr.add(attr)
            mirrored.append(attr)

    if not mirrored:
        result.error = (f'{src} has no mirrorable named-attribute memberships; it may not be a domain, '
                        f'or its memberships are expressed as set expressions (clone by hand)')
        return result

    needs: list = []
    audits: list = []
    for ln in lines:
        m = _RULE_RE.match(ln.strip())
        if not m or m.group('src') != src:
            continue
        stripped = ln.strip()
        if m.group('verb') in _NEEDS_VERBS:
            needs.append((m.group('verb'), stripped, _rename_subject_token(stripped, src, new)))
        else:
            audits.append((m.group('verb'), stripped))

    result.mirrored_attrs = mirrored
    result.delta_rules = needs
    result.audit_rules = audits

    out: list = []
    out.append('')
    out.append('; ==========================================================')
    out.append(f';  domain: {new}  (app domain cloned from {src} by sepolicy-lsp)')
    out.append('; ==========================================================')
    if rename_hint:
        out.append(f'; {rename_hint}')
    out.append(f'(type {new})')
    out.append(f'(roletype object_r {new})')
    out.append(f'; attribute memberships mirrored from {src}; attribute-scoped allows apply to {new} automatically')
    for attr in mirrored:
        out.append(f'(typeattributeset {attr} ({new}))')

    out.append('')
    if needs:
        out.append(f'; {src} has {len(needs)} type-direct rule(s) {new} does NOT inherit through attributes.')
        out.append('; uncomment any that {0} needs (review target positions before enabling):'.format(new))
        for _verb, original, renamed in needs:
            out.append(f';{renamed}')
            out.append(f';   from: {original}')
    else:
        out.append(f'; {src} has no type-direct rules; {new} inherits its full ruleset through attributes.')

    if audits:
        out.append(f'; ({len(audits)} dontaudit/auditallow rule(s) on {src} omitted; add only to quiet logs, '
                   'not for function.)')

    out.append('')
    out.append('; ---- cross-file wiring (lives OUTSIDE this .cil; add by hand) ----')
    out.append('; seapp_contexts  (plat_seapp_contexts, or vendor_seapp_contexts for a vendor-partition app):')
    out.append(f';   user=_app seinfo={seinfo} name={package} domain={new} type={data_type} levelFrom=all')
    out.append(f'; mac_permissions.xml  (map the app signing cert to seinfo={seinfo}):')
    out.append(f';   <signer signature="@CERT_HEX"><seinfo value="{seinfo}"/></signer>')
    out.append('; file_contexts  (only if labeling the app\'s own files; a vendor path -> vendor_file_contexts):')
    out.append(f';   /{app_path}(/.*)?   u:object_r:{data_type}:s0')
    out.append(f'; note: reuses {data_type} (as {src} does). For a dedicated data type, mint {new}_data_file and')
    out.append('; add it to file_type/data_file_type/core_data_file_type, then reference it in seapp_contexts above.')

    result.block = '\n'.join(out) + '\n'
    result.full_text = text + ('' if text.endswith('\n') else '\n') + result.block
    return result
