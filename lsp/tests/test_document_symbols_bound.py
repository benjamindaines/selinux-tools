"""The documentSymbol outline must stay bounded in BOTH sections.

A large mods region (hundreds of carve-out attributes and their rules) below the BEGIN_MODS marker used to
serialize into a ~1 MB reply with thousands of nodes, which crashed the editor's tree widget on refresh. The
working section must honor the same node budget as the stock section.
"""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'lsp' / 'server'))

import sepolicy_lsp as S          # noqa: E402


def _count(nodes):
    n = 0
    for s in nodes:
        n += 1 + _count(s.children or [])
    return n


def _big_mods_buffer(n_rules=2600):
    lines = ['(type stock_type)', '; ~~~:BEGIN_MODS:~~~']
    for i in range(240):
        lines.append(f'(typeattribute sepinject_aux_base_typeattr_{i}_minus_pit_installer_{i:06x})')
    for i in range(n_rules):
        lines.append(f'(allow dom_{i % 6} target_{i} (file (read)))')
    return '\n'.join(lines) + '\n'


def test_oversized_working_section_is_reduced():
    S._symbols_max_nodes = 2000
    S._symbols_stock_mode = 'declarations'
    S._symbols_include_stock = True
    syms = S._document_symbols(_big_mods_buffer())
    work = next(s for s in syms if s.name.startswith('Working mods'))
    assert 'collapsed' in work.name                         # reduction kicked in for the work section
    assert _count([work]) < 400                             # bounded, not the thousands of raw rule nodes


def test_small_working_section_is_full():
    S._symbols_max_nodes = 2000
    S._symbols_stock_mode = 'declarations'
    S._symbols_include_stock = True
    text = ('(type stock_type)\n; ~~~:BEGIN_MODS:~~~\n'
            '(type my_type)\n(allow my_type target (file (read)))\n')
    syms = S._document_symbols(text)
    work = next(s for s in syms if s.name == 'Working mods')  # exact label: not reduced
    assert work.children                                      # full tree, enumerated
