#!/usr/bin/env python3
"""
policy_universe.py -- Load the SELinux policy universe from Android ROM CIL files.

Parses plat_sepolicy.cil, vendor_sepolicy.cil, system_ext_sepolicy.cil, and
plat_pub_versioned.cil to extract:
  - All type declarations
  - All typeattribute declarations and their memberships
  - All class declarations and their valid permissions
  - All common declarations (shared permission sets)
  - All neverallow rules (for conflict detection)
  - All mlsconstrain rules (for conflict detection)
  - genfscon entries

The resulting PolicyUniverse object provides fast lookups for LSP completions
and diagnostics.
"""

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional


@dataclass
class ClassInfo:
    """An SELinux object class and its valid permissions."""
    name: str
    permissions: set[str] = field(default_factory=set)
    # If this class inherits from a common, the common's name.
    common: Optional[str] = None


@dataclass
class TypeInfo:
    """A declared SELinux type and its attribute memberships."""
    name: str
    attributes: set[str] = field(default_factory=set)


@dataclass
class AttributeInfo:
    """A declared SELinux typeattribute and its member types.

    `members` holds the concrete types the attribute resolves to and is populated in a finalize pass, not at
    parse time: a set expression using `not`, `all`, or a nested attribute can only be evaluated once every type
    and attribute across all files is known. `exprs` retains each raw typeattributeset body (a CIL may carry
    several for one attribute, which union) for that pass; `_resolved` memoizes the evaluation."""
    name: str
    members: set[str] = field(default_factory=set)
    exprs: list[str] = field(default_factory=list)
    _resolved: Optional[set] = field(default=None, repr=False, compare=False)


@dataclass
class NeverallowRule:
    """A parsed neverallow rule for conflict checking."""
    source_expr: object  # Raw S-expression from CIL
    target_expr: object
    class_perms: dict[str, set[str]]  # class -> set of permissions
    line_number: int
    file_path: str


@dataclass
class PolicyUniverse:
    """The complete SELinux policy model loaded from CIL files."""
    types: dict[str, TypeInfo] = field(default_factory=dict)
    attributes: dict[str, AttributeInfo] = field(default_factory=dict)
    classes: dict[str, ClassInfo] = field(default_factory=dict)
    commons: dict[str, set[str]] = field(default_factory=dict)
    # All type and attribute names as a flat set for quick membership checks.
    all_names: set[str] = field(default_factory=set)
    # Neverallow and mlsconstrain rules for conflict detection.
    neverallows: list[NeverallowRule] = field(default_factory=list)
    # genfscon entries: (fs_type, path, context_str)
    genfscons: list[tuple[str, str, str]] = field(default_factory=list)
    # Source CIL file paths that were loaded.
    cil_files: list[str] = field(default_factory=list)

    # --- Macro dictionaries (from AOSP te_macros / global_macros) ---
    # Populated from sepinject's definitions for completion suggestions.
    perm_macros: dict[str, str] = field(default_factory=dict)
    class_macros: dict[str, str] = field(default_factory=dict)
    te_macros: list[str] = field(default_factory=list)

    def type_names(self) -> set[str]:
        """All declared type names (not attributes)."""
        return set(self.types.keys())

    def attribute_names(self) -> set[str]:
        """All declared typeattribute names."""
        return set(self.attributes.keys())

    def class_names(self) -> set[str]:
        """All declared class names."""
        return set(self.classes.keys())

    def permissions_for_class(self, cls_name: str) -> set[str]:
        """Valid permissions for a given class, including inherited common perms."""
        ci = self.classes.get(cls_name)
        if ci is None:
            return set()
        perms = set(ci.permissions)
        if ci.common and ci.common in self.commons:
            perms |= self.commons[ci.common]
        return perms

    def all_permissions(self) -> set[str]:
        """Every distinct permission name across all classes and commons."""
        result = set()
        for ci in self.classes.values():
            result |= ci.permissions
        for perms in self.commons.values():
            result |= perms
        return result

    def attributes_for_type(self, type_name: str) -> set[str]:
        """Which attributes a given type belongs to."""
        ti = self.types.get(type_name)
        return ti.attributes if ti else set()

    def types_in_attribute(self, attr_name: str) -> set[str]:
        """Which types belong to a given attribute."""
        ai = self.attributes.get(attr_name)
        return ai.members if ai else set()


# ---------------------------------------------------------------------------
# CIL parser patterns
# ---------------------------------------------------------------------------

_RE_TYPE_DECL = re.compile(
    r'^\s*\(\s*type\s+([A-Za-z_][\w]*)\s*\)')
_RE_TYPEATTR_DECL = re.compile(
    r'^\s*\(\s*typeattribute\s+([A-Za-z_][\w]*)\s*\)')
_RE_TYPEATTR_SET = re.compile(
    r'^\s*\(\s*typeattributeset\s+([A-Za-z_][\w]*)\s+(.*)\)\s*$')
_RE_CLASS_DECL = re.compile(
    r'^\s*\(\s*class\s+([A-Za-z_][\w]*)\s*\((.*?)\)\s*\)')
_RE_COMMON_DECL = re.compile(
    r'^\s*\(\s*common\s+([A-Za-z_][\w]*)\s*\((.*?)\)\s*\)')
_RE_CLASSCOMMON = re.compile(
    r'^\s*\(\s*classcommon\s+([A-Za-z_][\w]*)\s+([A-Za-z_][\w]*)\s*\)')
_RE_CLASSPERM = re.compile(
    r'^\s*\(\s*classpermission\s+([A-Za-z_][\w]*)\s*\)')
# The context is a CIL s-expression -- e.g. (u object_r t ((s0) (s0))) -- so the context group is matched
# greedily to the final close paren. A non-greedy match truncates at the first ')' inside the context.
_RE_GENFSCON = re.compile(
    r'^\s*\(\s*genfscon\s+"?([^"\s]+)"?\s+"([^"]*)"\s+(.*)\)\s*$')
_RE_NEVERALLOW = re.compile(
    r'^\s*\(\s*neverallow\s+')


def _extract_names_from_sexpr(sexpr_text: str) -> set[str]:
    """Extract bare names from a simple CIL S-expression string.

    Handles patterns like:
        (type1 type2 type3)
        ((not (type1 type2)))
        (and type1 type2)
    Returns just the alphanumeric identifiers, filtering out operators.
    """
    names = set()
    operators = {'and', 'or', 'not', 'xor', 'all'}
    for token in re.findall(r'[A-Za-z_][\w]*', sexpr_text):
        if token not in operators:
            names.add(token)
    return names


_SEXPR_TOKEN_RE = re.compile(r'\(|\)|[^\s()]+')
_SET_OPERATORS = {'and', 'or', 'not', 'xor', 'all'}


def _parse_sexpr(text: str):
    """Parse a CIL set-expression body into a nested token list: '(a (not b))' -> ['a', ['not', 'b']]. A single
    outer parenthesized node is unwrapped, so a well-formed body returns its inner list."""
    stack = [[]]
    for tok in _SEXPR_TOKEN_RE.findall(text):
        if tok == '(':
            node: list = []
            stack[-1].append(node)
            stack.append(node)
        elif tok == ')':
            if len(stack) > 1:
                stack.pop()
        else:
            stack[-1].append(tok)
    top = stack[0]
    return top[0] if len(top) == 1 else top


def _eval_set_expr(node, universe: 'PolicyUniverse', resolving: set) -> set[str]:
    """Evaluate a parsed set expression to the concrete type set it denotes. An attribute operand expands to its
    own members; `all` is every concrete type; `not` complements against every concrete type; `and`, `or`, and
    `xor` are intersection, union, and symmetric difference. A list with no leading operator is the union of its
    operands, which covers the plain-membership form (t1 t2 t3)."""
    if isinstance(node, str):
        return _resolve_name(node, universe, resolving)
    if not node:
        return set()
    head = node[0]
    if isinstance(head, str) and head in _SET_OPERATORS:
        if head == 'all':
            return set(universe.types)
        operands = [_eval_set_expr(x, universe, resolving) for x in node[1:]]
        if head == 'and':
            return set.intersection(*operands) if operands else set()
        if head == 'or':
            return set().union(*operands) if operands else set()
        if head == 'xor':
            acc: set[str] = set()
            for s in operands:
                acc ^= s
            return acc
        excluded = set().union(*operands) if operands else set()   # head == 'not'
        return set(universe.types) - excluded
    acc = set()
    for x in node:
        acc |= _eval_set_expr(x, universe, resolving)
    return acc


def _resolve_name(name: str, universe: 'PolicyUniverse', resolving: set) -> set[str]:
    """A name naming an attribute resolves to that attribute's members; any other name is a single concrete type
    (declared or implied)."""
    if name in universe.attributes:
        return _resolve_attr_members(name, universe, resolving)
    return {name}


def _resolve_attr_members(attr_name: str, universe: 'PolicyUniverse', resolving: set) -> set[str]:
    """Resolve and memoize an attribute's concrete member set, unioning each of its typeattributeset bodies. A
    reference cycle yields the empty set for the re-entered attribute so resolution terminates."""
    ai = universe.attributes[attr_name]
    if ai._resolved is not None:
        return ai._resolved
    if attr_name in resolving:
        return set()
    resolving.add(attr_name)
    acc: set[str] = set()
    for body in ai.exprs:
        acc |= _eval_set_expr(_parse_sexpr(body), universe, resolving)
    resolving.discard(attr_name)
    ai._resolved = acc
    return acc


def _finalize(universe: 'PolicyUniverse') -> None:
    """Resolve attribute membership after every file is parsed, then populate the reverse type->attribute map.

    First, any bare name in a set expression that is neither an attribute nor a declared type is recorded as an
    implied type, so the concrete-type universe that `all` and `not` range over is complete before evaluation.
    Membership is then evaluated from the retained set expressions rather than harvested from their atoms, so
    `not` excludes its operand, `all` expands to every type, and a nested attribute expands to its own types."""
    for attr_info in list(universe.attributes.values()):
        for body in attr_info.exprs:
            for name in _extract_names_from_sexpr(body):
                if name not in universe.attributes and name not in universe.types:
                    universe.types[name] = TypeInfo(name=name)
                    universe.all_names.add(name)
    for attr_name, attr_info in universe.attributes.items():
        members = _resolve_attr_members(attr_name, universe, set())
        attr_info.members = members
        for member in members:
            ti = universe.types.get(member)
            if ti is not None:
                ti.attributes.add(attr_name)


def load_cil_file(path: Path, universe: PolicyUniverse) -> None:
    """Parse a single CIL file and populate the universe."""
    if not path.exists():
        return

    text = path.read_text(errors='replace')
    str_path = str(path)
    universe.cil_files.append(str_path)

    for line_no, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if not stripped or stripped.startswith(';'):
            continue

        # Type declaration: (type NAME)
        m = _RE_TYPE_DECL.match(stripped)
        if m:
            name = m.group(1)
            if name not in universe.types:
                universe.types[name] = TypeInfo(name=name)
            universe.all_names.add(name)
            continue

        # Typeattribute declaration: (typeattribute NAME)
        m = _RE_TYPEATTR_DECL.match(stripped)
        if m:
            name = m.group(1)
            if name not in universe.attributes:
                universe.attributes[name] = AttributeInfo(name=name)
            universe.all_names.add(name)
            continue

        # Typeattributeset: (typeattributeset ATTR <set-expression>). The body is retained verbatim and evaluated
        # in the finalize pass (see _finalize), because set operators need the fully loaded universe. Members and
        # the reverse type->attribute map are populated there, not here.
        m = _RE_TYPEATTR_SET.match(stripped)
        if m:
            attr_name = m.group(1)
            members_text = m.group(2)
            if attr_name not in universe.attributes:
                universe.attributes[attr_name] = AttributeInfo(name=attr_name)
            universe.attributes[attr_name].exprs.append(members_text)
            universe.all_names.add(attr_name)
            continue

        # Class declaration: (class NAME (perm1 perm2 ...))
        m = _RE_CLASS_DECL.match(stripped)
        if m:
            cls_name = m.group(1)
            perms_text = m.group(2)
            perms = set(perms_text.split()) if perms_text.strip() else set()
            if cls_name not in universe.classes:
                universe.classes[cls_name] = ClassInfo(name=cls_name, permissions=perms)
            else:
                universe.classes[cls_name].permissions |= perms
            continue

        # Common declaration: (common NAME (perm1 perm2 ...))
        m = _RE_COMMON_DECL.match(stripped)
        if m:
            common_name = m.group(1)
            perms_text = m.group(2)
            perms = set(perms_text.split()) if perms_text.strip() else set()
            if common_name not in universe.commons:
                universe.commons[common_name] = perms
            else:
                universe.commons[common_name] |= perms
            continue

        # Classcommon linkage: (classcommon CLASS COMMON)
        m = _RE_CLASSCOMMON.match(stripped)
        if m:
            cls_name = m.group(1)
            common_name = m.group(2)
            if cls_name in universe.classes:
                universe.classes[cls_name].common = common_name
            else:
                universe.classes[cls_name] = ClassInfo(
                    name=cls_name, common=common_name)
            continue

        # Genfscon: (genfscon "fs" "/path" context)
        m = _RE_GENFSCON.match(stripped)
        if m:
            universe.genfscons.append((m.group(1), m.group(2), m.group(3)))
            continue


# Relative paths of the four core CILs under a ROM super-root, each role listed with the layout variants seen
# across extractions. Mapping CIL files (mapping/<ver>.cil) are intentionally absent: they carry cross-partition
# duplicate declarations that secilc rejects, and the canonical build resolves the four core CILs without them.
# Shared with the fetch-mode derivation (policy_fetch) so the two cannot drift. First match per basename wins.
CIL_CANDIDATES = [
    'system/fs_tree/system/etc/selinux/plat_sepolicy.cil',
    'system/etc/selinux/plat_sepolicy.cil',
    'vendor/fs_tree/etc/selinux/vendor_sepolicy.cil',
    'vendor/etc/selinux/vendor_sepolicy.cil',
    'system_ext/fs_tree/system_ext/etc/selinux/system_ext_sepolicy.cil',
    # system_ext extracted as its own partition root (not nested under a second system_ext/ dir).
    'system_ext/fs_tree/etc/selinux/system_ext_sepolicy.cil',
    'system_ext/etc/selinux/system_ext_sepolicy.cil',
    'system/fs_tree/system/etc/selinux/plat_pub_versioned.cil',
    'system/etc/selinux/plat_pub_versioned.cil',
    # plat_pub_versioned.cil ships on the vendor partition in AOSP; a super-image extraction keeps it there.
    'vendor/fs_tree/etc/selinux/plat_pub_versioned.cil',
    'vendor/etc/selinux/plat_pub_versioned.cil',
]


def _find_cil_files(rom_root: Path) -> list[Path]:
    """Locate the standard Android CIL files under a ROM root (see CIL_CANDIDATES for the layout variants)."""
    found = []
    for c in CIL_CANDIDATES:
        p = rom_root / c
        if p.exists():
            found.append(p)
    return found


def load_from_rom(rom_root: str | Path) -> PolicyUniverse:
    """Load the full policy universe from an extracted Android ROM."""
    rom_root = Path(rom_root)
    universe = PolicyUniverse()

    # Populate AOSP macro dictionaries (from sepinject's definitions).
    universe.perm_macros = {
        'x_file_perms':         'getattr execute execute_no_trans map',
        'r_file_perms':         'getattr open read ioctl lock map watch watch_reads',
        'w_file_perms':         'open append write lock map',
        'rx_file_perms':        'r_file_perms x_file_perms',
        'ra_file_perms':        'r_file_perms append',
        'rw_file_perms':        'r_file_perms w_file_perms',
        'rwx_file_perms':       'rw_file_perms x_file_perms',
        'create_file_perms':    'create rename setattr unlink rw_file_perms',
        'r_dir_perms':          'open getattr read search ioctl lock watch watch_reads',
        'w_dir_perms':          'open search write add_name remove_name lock',
        'ra_dir_perms':         'r_dir_perms add_name write',
        'rw_dir_perms':         'r_dir_perms w_dir_perms',
        'create_dir_perms':     'create reparent rename rmdir setattr rw_dir_perms',
        'r_ipc_perms':          'getattr read associate unix_read',
        'w_ipc_perms':          'write unix_write',
        'rw_ipc_perms':         'r_ipc_perms w_ipc_perms',
        'create_ipc_perms':     'create setattr destroy rw_ipc_perms',
        'rw_socket_perms':
            'ioctl read getattr write setattr lock append bind connect '
            'getopt setopt shutdown map',
        'rw_socket_perms_no_ioctl':
            'read getattr write setattr lock append bind connect '
            'getopt setopt shutdown map',
        'create_socket_perms':            'create rw_socket_perms',
        'create_socket_perms_no_ioctl':   'create rw_socket_perms_no_ioctl',
        'rw_stream_socket_perms':         'rw_socket_perms listen accept',
        'create_stream_socket_perms':     'create rw_stream_socket_perms',
    }
    universe.class_macros = {
        'capability_class_set':         'capability capability2 cap_userns cap2_userns',
        'global_capability_class_set':  'capability cap_userns',
        'global_capability2_class_set': 'capability2 cap2_userns',
        'devfile_class_set':            'chr_file blk_file',
        'notdevfile_class_set':         'file lnk_file sock_file fifo_file',
        'file_class_set':               'devfile_class_set notdevfile_class_set',
        'dir_file_class_set':           'dir file_class_set',
        'dgram_socket_class_set':       'udp_socket unix_dgram_socket',
        'stream_socket_class_set':      'tcp_socket unix_stream_socket sctp_socket',
        'unpriv_socket_class_set':
            'tcp_socket udp_socket unix_stream_socket unix_dgram_socket sctp_socket',
        'network_socket_class_set':     'icmp_socket rawip_socket tcp_socket udp_socket',
        'ipc_class_set':                'sem msgq shm ipc',
    }
    universe.te_macros = [
        'init_daemon_domain',
        'domain_auto_trans',
        'domain_trans',
        'set_prop',
        'get_prop',
        'binder_use',
        'binder_call',
        'binder_service',
        'unix_socket_connect',
    ]

    cil_files = _find_cil_files(rom_root)
    for cil_path in cil_files:
        load_cil_file(cil_path, universe)

    _finalize(universe)
    return universe


def load_from_cil_paths(cil_paths: list[str | Path]) -> PolicyUniverse:
    """Load the policy universe from explicit CIL file paths."""
    universe = PolicyUniverse()
    for p in cil_paths:
        load_cil_file(Path(p), universe)
    _finalize(universe)
    return universe


# ---------------------------------------------------------------------------
# CLI for quick inspection
# ---------------------------------------------------------------------------
if __name__ == '__main__':
    import sys
    if len(sys.argv) < 2:
        print(f'Usage: {sys.argv[0]} <rom-root | cil-file ...>')
        print()
        print('Load the SELinux policy universe and print summary statistics.')
        sys.exit(1)

    target = Path(sys.argv[1])
    if target.is_dir():
        u = load_from_rom(target)
    else:
        u = load_from_cil_paths([Path(a) for a in sys.argv[1:]])

    print(f'CIL files loaded: {len(u.cil_files)}')
    print(f'Types:            {len(u.types)}')
    print(f'Attributes:       {len(u.attributes)}')
    print(f'Classes:          {len(u.classes)}')
    print(f'Commons:          {len(u.commons)}')
    print(f'Genfscons:        {len(u.genfscons)}')
    print(f'Total names:      {len(u.all_names)}')

    if '--classes' in sys.argv:
        print('\n--- Classes ---')
        for name in sorted(u.classes):
            perms = u.permissions_for_class(name)
            print(f'  {name}: {len(perms)} perms')

    if '--types' in sys.argv:
        print('\n--- Types (first 50) ---')
        for name in sorted(u.types)[:50]:
            attrs = u.attributes_for_type(name)
            attr_str = ', '.join(sorted(attrs)[:5])
            if len(attrs) > 5:
                attr_str += f' ... (+{len(attrs)-5})'
            print(f'  {name}: [{attr_str}]')
