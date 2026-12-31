"""Invented export tries test parser bounds, never execute a resolver."""
import base64
import hashlib
import importlib.util
import json
from pathlib import Path
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location('vnc_exports_under_test', HERE/'vnc_export_trie.py')
m = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(m)


def uleb(value):
    result = bytearray()
    while True:
        byte = value & 127; value >>= 7
        result.append(byte | (128 if value else 0))
        if not value:return bytes(result)


def fixture(exports):
    root = {'terminal': b'', 'children': {}}
    for name, terminal in exports.items():
        node = root
        for letter in name:
            node = node['children'].setdefault(letter, {'terminal': b'', 'children': {}})
        node['terminal'] = terminal
    nodes = []
    def collect(node):
        nodes.append(node)
        for child in node['children'].values():collect(child)
    collect(root)
    offsets = {id(node): 0 for node in nodes}
    for _ in range(20):
        chunks = []
        for node in nodes:
            chunk = uleb(len(node['terminal'])) + node['terminal'] + bytes([len(node['children'])])
            for label, child in node['children'].items():
                chunk += label.encode() + b'\0' + uleb(offsets[id(child)])
            chunks.append(chunk)
        revised = {}; cursor = 0
        for node, chunk in zip(nodes, chunks):revised[id(node)] = cursor;cursor += len(chunk)
        if offsets == revised:return b''.join(chunks)
        offsets = revised
    raise AssertionError('fixture layout did not converge')


class ExportTrieTests(unittest.TestCase):
    def test_regular_weak_absolute_and_thread_local_values(self):
        raw = fixture({'_plain': b'\0'+uleb(1234), '_weak': b'\4'+uleb(8),
                       '_absolute': b'\2'+uleb(999), '_thread': b'\1'+uleb(12)})
        self.assertEqual(m.lookup_export(raw, '_plain')['address'], 1234)
        self.assertIs(m.lookup_export(raw, '_weak')['weak_definition'], True)
        self.assertEqual(m.lookup_export(raw, '_absolute')['kind'], 'absolute')
        self.assertEqual(m.lookup_export(raw, '_thread')['kind'], 'thread_local')
        self.assertIsNone(m.lookup_export(raw, '_absent'))

    def test_reexport_name_and_ordinal_are_metadata_only(self):
        raw = fixture({'_alias': b'\10'+uleb(2)+b'_target\0', '_same': b'\10'+uleb(1)+b'\0'})
        self.assertEqual(m.lookup_export(raw, '_alias')['import_name'], '_target')
        self.assertEqual(m.lookup_export(raw, '_alias')['ordinal'], 2)
        self.assertEqual(m.lookup_export(raw, '_same')['import_name'], '')

    def test_stub_and_resolver_addresses_are_not_invoked(self):
        raw = fixture({'_resolver': b'\20'+uleb(3)+uleb(42)})
        result = m.lookup_export(raw, '_resolver')
        self.assertEqual((result['address'], result['resolver_address']), (3, 42))

    def test_symbol_prefixes_are_distinct(self):
        raw = fixture({'_foo': b'\0\1', '_foobar': b'\0\2'})
        self.assertEqual(m.lookup_export(raw, '_foo')['address'], 1)
        self.assertEqual(m.lookup_export(raw, '_foobar')['address'], 2)
        self.assertIsNone(m.lookup_export(raw, '_fo'))
        self.assertIsNone(m.lookup_export(raw, '_fooz'))

    def test_all_truncated_prefixes_refuse_even_for_absent_query(self):
        raw = fixture({'_first': b'\0\1', '_other': b'\0\2'})
        for length in range(len(raw)):
            with self.subTest(length=length), self.assertRaises(m.Refused):
                m.lookup_export(raw[:length], '_never_present')

    def test_uleb_overflow_and_invalid_terminal_extents(self):
        for raw in [b'\x80', b'\x80'*10, b'\x80'*9+b'\x02', b'\xff\x01\0']:
            with self.subTest(raw=raw), self.assertRaises(m.Refused):m.lookup_export(raw, '_x')

    def test_cycles_and_out_of_range_offsets_refused(self):
        for raw in [b'\0\1x\0\0', b'\0\1x\0\x7f', b'\0\1x\0\5\0\1y\0\5']:
            with self.subTest(raw=raw), self.assertRaises(m.Refused):m.lookup_export(raw, 'x')

    def test_duplicate_or_prefix_ambiguous_edges_refused(self):
        for raw in [b'\0\2a\0\x09ab\0\x0d'+b'\2\0\1\0'*2,
                    b'\0\2a\0\x08a\0\x0c'+b'\2\0\1\0'*2]:
            with self.assertRaises(m.Refused):m.lookup_export(raw, 'a')

    def test_off_path_malformed_terminal_is_not_reported_as_absence(self):
        raw = fixture({'_good': b'\0\1', '_bad': b'\x20\1'})
        with self.assertRaisesRegex(m.Refused, '^unsupported_flags$'):
            m.lookup_export(raw, '_missing')

    def test_unknown_flags_kinds_conflicts_and_extra_terminal_bytes_refuse(self):
        for terminal in [b'\x20\1', b'\3\1', b'\x18\1\0', b'\0\1\0',
                         b'\x12\1\2', b'\x09\1\0']:
            with self.subTest(terminal=terminal), self.assertRaises(m.Refused):
                m.lookup_export(fixture({'_bad': terminal}), '_bad')

    def test_string_encoding_empty_edges_and_limits(self):
        for raw in [b'\0\1\0\4\0', b'\0\1\xff\0\5\0', b'\0\1'+b'x'*513+b'\0\1']:
            with self.assertRaises(m.Refused):m.lookup_export(raw, '_x')
        raw = fixture({'_x': b'\0\1'})
        for symbol in ['', None, True, 'x\0y', '\ud800', 'x'*513]:
            with self.assertRaises(m.Refused):m.lookup_export(raw, symbol)

    def test_graph_budgets_are_enforced_before_missing_result(self):
        raw = fixture({'_abc': b'\0\1'})
        for field in ['MAX_NODES', 'MAX_EDGES', 'MAX_GRAPH_DEPTH', 'MAX_PATH_STEPS']:
            with patch.object(m, field, 0), self.assertRaises(m.Refused):m.lookup_export(raw, '_abc')

    def test_real_copied_export_graphs_if_available(self):
        pointer = HERE.parents[2]/'outputs/vnc-cache-exports-location.txt'
        if not pointer.is_file():self.skipTest('private copied cache witness not distributed')
        path = Path(pointer.read_text().strip())/'stdout.private.bin'
        if not path.is_file():self.skipTest('private copied cache witness unavailable')
        snapshot = json.loads(path.read_bytes()); self.assertIs(snapshot['complete_capture'], True)
        images = {Path(row['path']).name: row for row in snapshot['images'] if row['lookup']=='captured'}
        for row in images.values():
            raw = base64.b64decode(row['export_base64'], validate=True)
            self.assertEqual(hashlib.sha256(raw).hexdigest(), row['export_sha256'])
            self.assertIsNone(m.lookup_export(raw, '_macws_deliberately_absent_export_20261231'))
        raw = base64.b64decode(images['CoreFoundation']['export_base64'])
        self.assertEqual(m.lookup_export(raw, '_OBJC_CLASS_$_NSConstantArray')['kind'], 'regular')


if __name__ == '__main__':unittest.main()
