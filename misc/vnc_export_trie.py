"""Bounded host-only lookup of ordinary Mach-O export-trie metadata.

This module reads no files and executes no image. A missing export returns
None only after the reachable trie is structurally validated. Reexports and
resolver addresses are metadata, never resolved or invoked here. Addresses
retain the encoded value; callers must apply the appropriate image semantics.
"""
from __future__ import annotations


MAX_BYTES = 2 * 1024 * 1024
MAX_STRING_BYTES = 512
MAX_NODES = 65536
MAX_EDGES = 131072
MAX_GRAPH_DEPTH = 4096
MAX_PATH_STEPS = 512

KIND_MASK = 0x03
WEAK_DEFINITION = 0x04
REEXPORT = 0x08
STUB_AND_RESOLVER = 0x10
KNOWN_FLAGS = KIND_MASK | WEAK_DEFINITION | REEXPORT | STUB_AND_RESOLVER
KINDS = {0: 'regular', 1: 'thread_local', 2: 'absolute'}


class Refused(ValueError):
    """Malformed, unsupported or over-limit export metadata; not absence."""


def _need(condition, reason):
    if not condition:
        raise Refused(reason)


def _uleb(raw, cursor, end):
    value = 0
    for index in range(10):
        _need(cursor < end, 'truncated_uleb')
        byte = raw[cursor]
        cursor += 1
        # A u64 has one remaining bit in byte ten. That byte cannot continue.
        _need(index != 9 or byte & 0xfe == 0, 'uleb_overflow')
        value |= (byte & 0x7f) << (index * 7)
        if not byte & 0x80:
            return value, cursor
    raise Refused('uleb_overflow')


def _cstring(raw, cursor, end, *, allow_empty=False):
    stop = raw.find(b'\0', cursor, min(end, cursor + MAX_STRING_BYTES + 1))
    _need(stop >= 0, 'string_unterminated_or_limit')
    _need(allow_empty or stop > cursor, 'empty_edge')
    encoded = raw[cursor:stop]
    try:
        value = encoded.decode('utf-8', 'strict')
    except UnicodeError as exc:
        raise Refused('string_encoding') from exc
    return value, stop + 1


def _terminal(raw, cursor, end):
    flags, cursor = _uleb(raw, cursor, end)
    _need(flags & ~KNOWN_FLAGS == 0, 'unsupported_flags')
    kind = flags & KIND_MASK
    _need(kind in KINDS, 'unsupported_kind')
    _need(not (flags & REEXPORT and flags & STUB_AND_RESOLVER),
          'conflicting_terminal_flags')
    _need(not flags & (REEXPORT | STUB_AND_RESOLVER) or kind == 0,
          'unsupported_terminal_kind_flags')
    result = {'kind': KINDS[kind], 'flags': flags,
              'weak_definition': bool(flags & WEAK_DEFINITION)}
    if flags & REEXPORT:
        ordinal, cursor = _uleb(raw, cursor, end)
        name, cursor = _cstring(raw, cursor, end, allow_empty=True)
        # Empty import_name encodes reuse of the queried export name. Preserve
        # it rather than silently substituting or following an ordinal here.
        result.update(ordinal=ordinal, import_name=name)
    else:
        address, cursor = _uleb(raw, cursor, end)
        result['address'] = address
        if flags & STUB_AND_RESOLVER:
            resolver, cursor = _uleb(raw, cursor, end)
            result['resolver_address'] = resolver
    _need(cursor == end, 'terminal_extra_bytes')
    return result


def _node(raw, offset):
    terminal_size, cursor = _uleb(raw, offset, len(raw))
    _need(terminal_size <= len(raw) - cursor, 'terminal_extent')
    terminal_end = cursor + terminal_size
    terminal = _terminal(raw, cursor, terminal_end) if terminal_size else None
    cursor = terminal_end
    _need(cursor < len(raw), 'missing_child_count')
    count = raw[cursor]
    cursor += 1
    children = []
    for _ in range(count):
        label, cursor = _cstring(raw, cursor, len(raw))
        child, cursor = _uleb(raw, cursor, len(raw))
        _need(0 < child < len(raw), 'child_offset')
        children.append((label, child))
    # Prefix-related sibling labels would make one query match two edges.
    ordered = sorted(label for label, _ in children)
    for previous, following in zip(ordered, ordered[1:]):
        _need(not following.startswith(previous), 'ambiguous_edges')
    return {'terminal': terminal, 'children': children, 'end': cursor}


def _validated_nodes(raw):
    nodes, colors = {}, {}
    edges = 0
    stack = [(0, False, 0)]
    while stack:
        offset, leaving, depth = stack.pop()
        _need(depth <= MAX_GRAPH_DEPTH, 'graph_depth_limit')
        if leaving:
            colors[offset] = 2
            continue
        color = colors.get(offset, 0)
        _need(color != 1, 'cycle')
        if color == 2:
            continue
        _need(len(nodes) < MAX_NODES, 'node_limit')
        node = _node(raw, offset)
        nodes[offset] = node
        colors[offset] = 1
        edges += len(node['children'])
        _need(edges <= MAX_EDGES, 'edge_limit')
        stack.append((offset, True, depth))
        stack.extend((child, False, depth + 1)
                     for _, child in reversed(node['children']))
    previous_end = 0
    for offset in sorted(nodes):
        _need(offset >= previous_end, 'overlapping_nodes')
        previous_end = nodes[offset]['end']
    return nodes


def lookup_export(raw: bytes, symbol: str):
    """Return encoded terminal metadata or None for a validated absent symbol.

    Empty bytes are not a trie encoding. A caller observing an actual zero-size
    export section must handle that separate image-level observation itself.
    Shared acyclic child nodes are permitted. Unreachable alignment bytes are
    not interpreted; every reachable child table and terminal is validated.
    """
    _need(type(raw) is bytes and 0 < len(raw) <= MAX_BYTES, 'input_size_or_type')
    _need(type(symbol) is str and symbol and '\0' not in symbol, 'symbol_type')
    try:
        encoded = symbol.encode('utf-8', 'strict')
    except UnicodeError as exc:
        raise Refused('symbol_encoding') from exc
    _need(len(encoded) <= MAX_STRING_BYTES, 'symbol_limit')
    nodes = _validated_nodes(raw)
    offset, remaining = 0, symbol
    for _ in range(MAX_PATH_STEPS + 1):
        node = nodes[offset]
        if not remaining:
            # Return a fresh dictionary so no caller state can affect another
            # lookup. No image addresses or reexports are dereferenced here.
            terminal = node['terminal']
            return None if terminal is None else dict(terminal)
        matches = [(edge, child) for edge, child in node['children']
                   if remaining.startswith(edge)]
        if not matches:
            return None
        _need(len(matches) == 1, 'ambiguous_edges')
        edge, offset = matches[0]
        remaining = remaining[len(edge):]
    raise Refused('path_step_limit')
