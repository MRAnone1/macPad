"""Synthetic Mach-O bounds plus separately identified local candidate metadata."""
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location('vnc_candidate_under_test', HERE / 'vnc_candidate_inspection.py')
m = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(m)


def fixture(reserved=b'\0'):
    """Invented non-executed metadata with one definition and one import."""
    path = b'/usr/lib/libSystem.B.dylib\0'
    dylib_size = (24 + len(path) + 7) & ~7
    dylib = struct.pack('<6I', 0xc, dylib_size, 24, 0, 0x10000, 0x10000) + path
    dylib += b'\0' * (dylib_size - len(dylib))
    uid = struct.pack('<II', 0x1b, 24) + bytes.fromhex('123456789abc4def8abcdef012345678')
    build = struct.pack('<6I', 0x32, 24, 1, 0xd0400, 0x1b0300, 0)
    command_size = 152 + len(uid) + len(build) + len(dylib) + 24 + 80
    data_offset = 32 + command_size
    strings = reserved + b'_rfbScreen\0_puts\0'
    symoff = data_offset + 8
    stroff = symoff + 32
    total = stroff + len(strings)
    segment = struct.pack('<II16sQQQQiiII', 0x19, 152, b'__TEXT', 0x100000000,
                          4096, 0, total, 7, 5, 1, 0)
    segment += struct.pack('<16s16sQQ8I', b'__text', b'__TEXT', 0x100000000 + data_offset,
                           8, data_offset, 2, 0, 0, 0, 0, 0, 0)
    symtab = struct.pack('<6I', 2, 24, symoff, 2, stroff, len(strings))
    dysym = [0] * 18
    dysym[2:6] = [0, 1, 1, 1]
    commands = segment + uid + build + dylib + symtab + struct.pack('<II18I', 0xb, 80, *dysym)
    header = struct.pack('<8I', 0xfeedfacf, 0x100000c, 0, 2, 6, len(commands), 0, 0)
    symbols = struct.pack('<IBBHQ', len(reserved), 0xf, 1, 0, 0x100000000 + data_offset)
    symbols += struct.pack('<IBBHQ', strings.index(b'_puts'), 1, 0, 0x100, 0)
    return header + commands + bytes(8) + symbols + strings


def command_offset(raw, command):
    cursor = 32
    for _ in range(struct.unpack_from('<I', raw, 16)[0]):
        value, size = struct.unpack_from('<II', raw, cursor)
        if value == command:
            return cursor
        cursor += size
    raise AssertionError('missing fixture command')


class StaticInspectionTests(unittest.TestCase):
    def test_reserved_zero_and_apple_space_sentinel_have_no_symbol_name(self):
        for reserved in (b'\0', b' \0'):
            raw = fixture(reserved)
            self.assertEqual(m.inspect_bytes(raw)['imports'][0]['name'], '_puts')
            changed = bytearray(raw); at = command_offset(raw, 2)
            symoff = struct.unpack_from('<I', raw, at+8)[0]
            struct.pack_into('<I', changed, symoff+16, 0)
            with self.assertRaises(m.Refused):m.inspect_bytes(bytes(changed))

    def test_synthetic_import_ordinal_and_selected_definition(self):
        raw = fixture(); result = m.inspect_bytes(raw)
        self.assertEqual(result['undefined_import_count'], 1)
        self.assertEqual(result['imports'][0]['name'], '_puts')
        self.assertEqual(result['imports'][0]['dependency_path'], '/usr/lib/libSystem.B.dylib')
        self.assertEqual(result['selected_defined_symbols']['_rfbScreen']['section_name'], '__text')
        self.assertIsNone(result['selected_defined_symbols']['_backingScale'])
        self.assertEqual(result['file_sha256'], hashlib.sha256(raw).hexdigest())
        for field in ('runtime_symbol_resolution_verified', 'runtime_compatibility_verified',
                      'code_admission_verified', 'device_acceptance', 'original_freeze_fixed'):
            self.assertIs(result[field], False)

    def test_every_truncated_prefix_refused(self):
        raw = fixture()
        for length in range(len(raw)):
            with self.subTest(length=length), self.assertRaises(m.Refused):
                m.inspect_bytes(raw[:length])

    def test_header_and_command_bounds(self):
        for offset, value in [(0, 0), (4, 0x1000007), (12, 6), (16, 5000),
                              (20, 2**32-1), (28, 1), (36, 0), (36, 7)]:
            raw = bytearray(fixture()); struct.pack_into('<I', raw, offset, value)
            with self.subTest(offset=offset, value=value), self.assertRaises(m.Refused):
                m.inspect_bytes(bytes(raw))

    def test_segment_section_and_protection_bounds(self):
        for offset, fmt, value in [(32+40, '<Q', 2**63), (32+56, '<i', -1),
                                   (32+60, '<i', 8), (32+64, '<I', 256),
                                   (32+72+48, '<I', 2**31)]:
            raw = bytearray(fixture()); struct.pack_into(fmt, raw, offset, value)
            with self.subTest(offset=offset), self.assertRaises(m.Refused):
                m.inspect_bytes(bytes(raw))

    def test_uuid_build_and_dylib_name_are_not_inferred(self):
        raw = fixture()
        for command, relative, value in [(0x1b, 8, bytes(16)), (0x32, 8, struct.pack('<I', 2)),
                                          (0xc, 8, struct.pack('<I', 999))]:
            changed = bytearray(raw); at = command_offset(raw, command) + relative
            changed[at:at+len(value)] = value
            with self.subTest(command=command), self.assertRaises(m.Refused):
                m.inspect_bytes(bytes(changed))

    def test_symbol_tables_and_names_are_bounded(self):
        raw = fixture(); at = command_offset(raw, 2)
        for relative, value in [(8, 2**32-1), (12, 100001), (16, 0), (20, 0)]:
            changed = bytearray(raw); struct.pack_into('<I', changed, at+relative, value)
            with self.subTest(relative=relative), self.assertRaises(m.Refused):
                m.inspect_bytes(bytes(changed))
        changed = bytearray(raw); changed[-1] = 65
        with self.assertRaises(m.Refused):
            m.inspect_bytes(bytes(changed))

    def test_special_ordinals_common_symbols_and_wrong_ranges_refused(self):
        raw = fixture(); symtab = command_offset(raw, 2)
        symoff = struct.unpack_from('<I', raw, symtab+8)[0]
        for ordinal in (0, 2, 0xfe, 0xff):
            changed = bytearray(raw); struct.pack_into('<H', changed, symoff+16+6, ordinal<<8)
            with self.subTest(ordinal=ordinal), self.assertRaisesRegex(m.Refused, 'library_ordinal'):
                m.inspect_bytes(bytes(changed))
        changed = bytearray(raw); struct.pack_into('<Q', changed, symoff+16+8, 1)
        with self.assertRaises(m.Refused):m.inspect_bytes(bytes(changed))
        changed = bytearray(raw); dysym = command_offset(raw, 0xb)
        struct.pack_into('<I', changed, dysym+8+4*4, 0)
        with self.assertRaises(m.Refused):m.inspect_bytes(bytes(changed))

    def test_weak_reference_bits_and_unknown_exact_identity(self):
        raw = bytearray(fixture()); at = command_offset(raw, 2)
        symoff = struct.unpack_from('<I', raw, at+8)[0]
        struct.pack_into('<H', raw, symoff+16+6, 0x1c0)
        result = m.inspect_bytes(bytes(raw))['imports'][0]
        self.assertIs(result['weak_reference'], True)
        self.assertIs(result['reference_to_weak_definition'], True)
        with self.assertRaisesRegex(m.Refused, '^unreviewed_candidate_identity$'):
            m.assess_candidate(bytes(raw))

    def test_cli_is_read_only_and_refuses_other_bytes(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder)/'unknown'; data = fixture(); path.write_bytes(data)
            process = subprocess.run([sys.executable, str(HERE/'vnc_candidate_inspection.py'), str(path)],
                                     capture_output=True, timeout=10)
            self.assertEqual(process.returncode, 2)
            self.assertEqual(path.read_bytes(), data)
            result = json.loads(process.stdout)
            self.assertEqual(result['reason'], 'unreviewed_candidate_identity')
            self.assertIs(result['device_acceptance'], False)


class LocalExactCandidate(unittest.TestCase):
    def test_retained_actual_candidate_if_available(self):
        pointer = HERE.parents[2]/'outputs/vnc-source-build-location.txt'
        if not pointer.is_file():self.skipTest('private build artifact is not distributed with tests')
        path = Path(pointer.read_text().strip())/'derived/Build/Products/Deployment/OSXvnc-server'
        if not path.is_file():self.skipTest('private build artifact unavailable')
        result = m.assess_candidate(m.read_file(path))
        self.assertEqual(result['UUID'], m.REVIEWED_UUID)
        self.assertEqual(result['undefined_import_count'], 253)
        self.assertEqual(result['selected_defined_symbols']['_rfbScreen']['image_relative_offset'], 0x69448)
        self.assertEqual(result['selected_defined_symbols']['_rfbGetFramebufferUpdateInRect']['image_relative_offset'], 0x9c68)


if __name__ == '__main__':unittest.main()
