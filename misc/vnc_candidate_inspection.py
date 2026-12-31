#!/usr/bin/env python3
"""Bounded, read-only Mach-O metadata for the reviewed VNC source candidate.

This inspects load commands and nlist metadata, not instructions, dyld's actual
binding decisions, signatures, runtime availability or permission to execute.
The command-line profile refuses all bytes except the separately built candidate.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import struct
import sys
import uuid

MAX_BYTES = 64 * 1024 * 1024
MAX_COMMAND_BYTES = 1024 * 1024
MAX_COMMANDS = 4096
MAX_SYMBOLS = 100000
MAX_STRING_BYTES = 16 * 1024 * 1024
MAX_NAME_BYTES = 4096
REVIEWED_SHA256 = '21e045e9f529efd422cb50ae46552c305bcd1c294549517ecc7b7a1e082e7b1e'
REVIEWED_UUID = 'b5914ec6-6459-3aa0-9f8e-ec4a28214176'
SELECTED_SYMBOLS = ('_rfbScreen', '_rfbBackingScale', '_backingScale',
    '_refreshCallback', '_rfbGetFramebuffer', '_rfbGetFramebufferInRect',
    '_rfbGetFramebufferUpdateInRect',
    '_rfbSendFramebufferUpdate', '_ReadExact', '_rfbProcessClientNormalMessage')
DYLIB_COMMANDS = {0xc: 'load', 0x80000018: 'weak', 0x8000001f: 'reexport',
                  0x80000023: 'upward', 0x20: 'lazy'}
LINKEDIT_COMMANDS = {0x1d, 0x1e, 0x26, 0x29, 0x2b, 0x80000033, 0x80000034}


class Refused(ValueError):
    """Unknown profile or unsupported/malformed metadata; never execute it."""


def need(condition, reason):
    if not condition:
        raise Refused(reason)


def version(value):
    return '{}.{}.{}'.format(value >> 16, (value >> 8) & 255, value & 255)


def cstring(raw, start, end, reason):
    need(type(start) is int and 0 <= start < end <= len(raw), reason + '_extent')
    stop = raw.find(b'\0', start, min(end, start + MAX_NAME_BYTES + 1))
    need(stop >= start, reason + '_termination')
    try:
        return raw[start:stop].decode('utf-8')
    except UnicodeError as exc:
        raise Refused(reason + '_encoding') from exc


def fixed_name(raw):
    try:
        return raw.split(b'\0', 1)[0].decode('ascii')
    except UnicodeError as exc:
        raise Refused('segment_section_name') from exc


def inspect_bytes(raw):
    """Parse bounded relevant metadata; this is not a general Mach-O validator."""
    need(type(raw) is bytes and 32 <= len(raw) <= MAX_BYTES, 'file_size_type')
    magic, cpu, subtype, filetype, count, command_bytes, flags, reserved = struct.unpack_from('<8I', raw)
    need(magic == 0xfeedfacf and cpu == 0x100000c and subtype & 0xffffff in (0, 2)
         and filetype == 2 and reserved == 0, 'mach_header_profile')
    need(0 < count <= MAX_COMMANDS and 8 * count <= command_bytes <= MAX_COMMAND_BYTES
         and 32 + command_bytes <= len(raw), 'load_commands_extent')
    dependencies, sections, segments = [], [], []
    identities, builds, symtabs, dysymtabs = [], [], [], []
    cursor, end = 32, 32 + command_bytes
    commands = []
    for _ in range(count):
        need(cursor + 8 <= end, 'load_command_header')
        cmd, size = struct.unpack_from('<II', raw, cursor)
        need(size >= 8 and size % 8 == 0 and cursor + size <= end, 'load_command_extent')
        data = raw[cursor:cursor + size]
        commands.append({'command': cmd, 'bytes': size})
        if cmd in DYLIB_COMMANDS:
            need(size >= 32, 'dylib_command_extent')
            nameoff, timestamp, current, compatible = struct.unpack_from('<4I', data, 8)
            need(24 <= nameoff < size, 'dylib_name_offset')
            name = cstring(data, nameoff, size, 'dylib_name')
            need(bool(name), 'dylib_name_empty')
            dependencies.append({'ordinal': len(dependencies) + 1, 'kind': DYLIB_COMMANDS[cmd],
                'path': name, 'timestamp': timestamp, 'current_version': version(current),
                'compatibility_version': version(compatible)})
        elif cmd == 0x19:
            need(size >= 72, 'segment_extent')
            (_, _, name, address, vmsize, fileoff, filesize, maximum, initial,
             nsects, segflags) = struct.unpack_from('<II16sQQQQiiII', data)
            need(nsects <= 255 and size == 72 + 80 * nsects and
                 len(sections) + nsects <= 255, 'segment_sections_extent')
            need(address + vmsize < 2**64 and filesize <= vmsize and
                 fileoff + filesize <= len(raw) and 0 <= initial <= 7 and
                 0 <= maximum <= 7 and initial & ~maximum == 0,
                 'segment_mapping_extent')
            segment = fixed_name(name)
            segments.append({'name': segment, 'vm_address': address, 'vm_bytes': vmsize,
                             'file_offset': fileoff, 'file_bytes': filesize})
            for index in range(nsects):
                values = struct.unpack_from('<16s16sQQ8I', data, 72 + 80 * index)
                section, owner = fixed_name(values[0]), fixed_name(values[1])
                secaddr, secsize, secoff, align, reloff, nreloc, secflags = values[2:9]
                need(owner == segment and address <= secaddr <= address + vmsize and
                     secaddr + secsize <= address + vmsize and align <= 31,
                     'section_virtual_extent')
                if secflags & 255 not in (1, 0xc, 0x12):
                    need(fileoff <= secoff and secoff + secsize <= fileoff + filesize,
                         'section_file_extent')
                need(nreloc <= MAX_SYMBOLS and (nreloc == 0 or
                     reloff + 8 * nreloc <= len(raw)), 'section_relocation_extent')
                sections.append({'number': len(sections) + 1, 'name': section,
                    'segment': owner, 'vm_address': secaddr, 'vm_bytes': secsize,
                    'file_offset': secoff, 'flags': secflags})
        elif cmd == 0x1b:
            need(size == 24 and any(data[8:24]), 'uuid_command')
            identities.append(str(uuid.UUID(bytes=data[8:24])))
        elif cmd == 0x32:
            need(size >= 24, 'build_command_extent')
            platform, minimum, sdk, ntools = struct.unpack_from('<4I', data, 8)
            need(platform == 1 and ntools <= 64 and size == 24 + 8 * ntools,
                 'build_command_profile')
            builds.append({'platform': 'macOS', 'minimum_os': version(minimum), 'sdk': version(sdk),
                'tools': [{'tool': struct.unpack_from('<I', data, 24 + 8 * i)[0],
                           'version': version(struct.unpack_from('<I', data, 28 + 8 * i)[0])}
                          for i in range(ntools)]})
        elif cmd == 0x2:
            need(size == 24, 'symtab_command')
            symtabs.append(struct.unpack_from('<4I', data, 8))
        elif cmd == 0xb:
            need(size == 80, 'dysymtab_command')
            dysymtabs.append(struct.unpack_from('<18I', data, 8))
        elif cmd in LINKEDIT_COMMANDS:
            need(size == 16, 'linkedit_command_extent')
            offset, length = struct.unpack_from('<II', data, 8)
            need(offset + length <= len(raw), 'linkedit_data_extent')
        elif cmd == 0xe:
            need(size >= 16, 'dylinker_command_extent')
            nameoff = struct.unpack_from('<I', data, 8)[0]
            need(12 <= nameoff < size and bool(cstring(data, nameoff, size, 'dylinker_name')),
                 'dylinker_name')
        elif cmd == 0x2a:
            need(size == 16, 'source_version_command')
        elif cmd == 0x80000028:
            need(size == 24, 'main_command_extent')
            need(struct.unpack_from('<Q', data, 8)[0] < len(raw), 'entry_file_offset')
        else:
            raise Refused('load_command_unsupported')
        cursor += size
    need(cursor == end, 'load_commands_incomplete')
    need(len(identities) == len(builds) == len(symtabs) == len(dysymtabs) == 1,
         'metadata_command_cardinality')
    texts = [segment for segment in segments if segment['name'] == '__TEXT']
    need(len(texts) == 1, 'text_segment_cardinality')
    text_base = texts[0]['vm_address']
    symoff, nsyms, stroff, strsize = symtabs[0]
    need(0 < nsyms <= MAX_SYMBOLS and 0 < strsize <= MAX_STRING_BYTES and
         end <= symoff and symoff + 16 * nsyms <= len(raw) and
         end <= stroff and stroff + strsize <= len(raw) and
         (symoff + 16 * nsyms <= stroff or stroff + strsize <= symoff),
         'symbol_tables_extent')
    strings = raw[stroff:stroff + strsize]
    # Index zero is reserved. Apple ld also emits a space/NUL sentinel;
    # neither spelling is an actual symbol name at index zero.
    need(strings.startswith((b'\0', b' \0')), 'string_table_reserved_entry')
    dysym = dysymtabs[0]
    ranges = [(dysym[i], dysym[i] + dysym[i + 1]) for i in (0, 2, 4)]
    need(all(0 <= first <= last <= nsyms for first, last in ranges), 'dysymtab_symbol_range')
    nonempty = sorted((first, last) for first, last in ranges if first != last)
    need(all(a[1] <= b[0] for a, b in zip(nonempty, nonempty[1:])), 'dysymtab_symbol_overlap')
    first_undefined, last_undefined = ranges[2]
    imports, undefined_indices = [], []
    selected = {name: None for name in SELECTED_SYMBOLS}
    for index in range(nsyms):
        strx, kind, section_number, description, value = struct.unpack_from('<IBBHQ', raw, symoff + 16 * index)
        need(strx < strsize, 'symbol_name_index')
        name = '' if strx == 0 else cstring(strings, strx, strsize, 'symbol_name')
        if kind & 0xe0:
            continue  # STAB metadata is not a dynamic import or N_SECT definition.
        symbol_type = kind & 0x0e
        if symbol_type == 0:
            need(kind & 1 and section_number == 0 and value == 0 and bool(name),
                 'undefined_symbol_profile')
            ordinal = description >> 8
            need(1 <= ordinal <= len(dependencies), 'unsupported_library_ordinal')
            imports.append({'symbol_index': index, 'name': name, 'library_ordinal': ordinal,
                'dependency_path': dependencies[ordinal - 1]['path'],
                'dependency_kind': dependencies[ordinal - 1]['kind'],
                'n_desc': description, 'reference_type': description & 7,
                'weak_reference': bool(description & 0x40),
                'reference_to_weak_definition': bool(description & 0x80)})
            undefined_indices.append(index)
        elif symbol_type == 0x0e:
            need(1 <= section_number <= len(sections), 'defined_symbol_section')
            if name in selected:
                need(selected[name] is None, 'selected_symbol_ambiguous')
                section = sections[section_number - 1]
                need(section['vm_address'] <= value <= section['vm_address'] + section['vm_bytes']
                     and value >= text_base, 'selected_symbol_value')
                selected[name] = {'symbol_index': index, 'n_type': kind,
                    'section_number': section_number, 'section_name': section['name'],
                    'segment_name': section['segment'], 'value': value,
                    'image_relative_offset': value - text_base}
    need(undefined_indices == list(range(first_undefined, last_undefined)),
         'undefined_symbol_range_mismatch')
    return {'schema': 'macws.vnc-static-inspection.v1', 'scope': 'bounded-file-metadata-only',
        'file_bytes': len(raw), 'file_sha256': hashlib.sha256(raw).hexdigest(),
        'architecture': 'arm64e' if subtype & 0xffffff == 2 else 'arm64',
        'UUID': identities[0], 'mach_header_flags': flags, 'build': builds[0],
        'load_command_count': count, 'load_commands': commands, 'dependencies': dependencies,
        'symbol_count': nsyms, 'undefined_import_count': len(imports), 'imports': imports,
        'text_vm_address': text_base, 'selected_defined_symbols': selected,
        'runtime_symbol_resolution_verified': False, 'runtime_compatibility_verified': False,
        'code_admission_verified': False, 'device_acceptance': False, 'original_freeze_fixed': False}


def assess_candidate(raw):
    need(type(raw) is bytes and hashlib.sha256(raw).hexdigest() == REVIEWED_SHA256,
         'unreviewed_candidate_identity')
    result = inspect_bytes(raw)
    need(result['UUID'] == REVIEWED_UUID and result['architecture'] == 'arm64' and
         result['build']['minimum_os'] == '13.4.0', 'reviewed_candidate_profile')
    result['reviewed_file_identity_matches'] = True
    return result


def read_file(path):
    with Path(path).open('rb') as stream:
        before = os.fstat(stream.fileno())
        need(stat.S_ISREG(before.st_mode) and 32 <= before.st_size <= MAX_BYTES, 'file_kind_size')
        raw = stream.read(MAX_BYTES + 1)
        after = os.fstat(stream.fileno())
        current = Path(path).stat()
        token = lambda item: (item.st_dev, item.st_ino, item.st_size, item.st_mtime_ns, item.st_ctime_ns)
        need(len(raw) == before.st_size and token(before) == token(after) == token(current),
             'file_identity_changed')
    return raw


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('candidate', metavar='MACHO')
    args = parser.parse_args(argv)
    try:
        result = assess_candidate(read_file(args.candidate))
        status = 0
    except (OSError, Refused) as exc:
        result = {'schema': 'macws.vnc-static-inspection.v1', 'scope': 'bounded-file-metadata-only',
            'completed': False, 'reason': str(exc) if isinstance(exc, Refused) else 'input_io_error',
            'runtime_symbol_resolution_verified': False, 'runtime_compatibility_verified': False,
            'code_admission_verified': False, 'device_acceptance': False, 'original_freeze_fixed': False}
        status = 2
    print(json.dumps(result, indent=2, sort_keys=True, allow_nan=False))
    return status


if __name__ == '__main__':
    sys.exit(main())
