#!/usr/bin/env python3
"""One read-only snapshot of the legacy VNC four-byte-pixel file contract.

No server, graphics API, mapping, retry or writer is created. Consistency checks
do not establish producer identity, a new process generation, pixel-format
attestation, physical presentation or compatibility with a VNC executable.
"""
import argparse
from dataclasses import dataclass
import fcntl
import hashlib
import json
import os
from pathlib import Path
import signal
import stat
import struct
import sys

MAGIC = 0x564e4346
HEADER_BYTES = 16
MAX_DIMENSION = 8192
MAX_STRIDE = 1024 * 1024
MAX_PIXEL_BYTES = 64 * 1024 * 1024
MAX_FILE_BYTES = MAX_PIXEL_BYTES + 24


class Refused(ValueError):
    """Unknown, busy, stale, inconsistent or over-limit file data."""


def need(condition, reason):
    if not condition:
        raise Refused(reason)


@dataclass(frozen=True)
class Layout:
    width: int
    height: int
    stride: int
    pixel_bytes: int
    sequence_offset: int
    file_bytes: int


def parse_header(raw, file_size):
    need(type(raw) is bytes and len(raw) == HEADER_BYTES, 'header_extent')
    need(type(file_size) is int and 24 <= file_size <= MAX_FILE_BYTES, 'file_size_limit')
    magic, width, height, stride = struct.unpack('<4I', raw)
    need(magic == MAGIC, 'header_magic')
    need(1 <= width <= MAX_DIMENSION and 1 <= height <= MAX_DIMENSION, 'geometry')
    need(width * 4 <= stride <= MAX_STRIDE and stride % 4 == 0, 'stride')
    pixel_bytes = stride * height
    need(pixel_bytes <= MAX_PIXEL_BYTES, 'pixel_byte_limit')
    sequence_offset = HEADER_BYTES + pixel_bytes
    need(sequence_offset % 8 == 0, 'sequence_alignment')
    need(sequence_offset + 8 == file_size, 'file_extent_or_unknown_extension')
    return Layout(width, height, stride, pixel_bytes, sequence_offset, file_size)


def sequence(raw):
    need(type(raw) is bytes and len(raw) == 8, 'sequence_extent')
    value = struct.unpack('<Q', raw)[0]
    need(value > 0 and value % 2 == 0, 'frame_not_committed')
    return value


@dataclass(frozen=True)
class Snapshot:
    layout: Layout
    publication_sequence: int
    pixels: bytes

    def report(self):
        layout = self.layout
        points = [(layout.width//4, layout.height//4),
                  (layout.width*3//4, layout.height//4),
                  (layout.width//4, layout.height*3//4),
                  (layout.width*3//4, layout.height*3//4)]
        samples = []
        for x, y in points:
            offset = y * layout.stride + x * 4
            samples.append(list(self.pixels[offset:offset+4]))
        return {'schema': 'macws.vnc-file-snapshot.v1',
                'scope': 'one-legacy-file-snapshot-only', 'snapshot_consistent': True,
                'width': layout.width, 'height': layout.height, 'stride': layout.stride,
                'pixel_bytes': layout.pixel_bytes, 'file_bytes': layout.file_bytes,
                'publication_sequence': self.publication_sequence,
                'pixel_sha256': hashlib.sha256(self.pixels).hexdigest(),
                'quarter_pixel_bytes': samples, 'bytes_per_pixel': 4,
                'pixel_format_attested': False, 'producer_identity_verified': False,
                'process_generation_verified': False, 'physical_presentation_verified': False,
                'VNC_compatibility_verified': False, 'device_acceptance': False,
                'original_freeze_fixed': False}


def _token(value):
    return (value.st_dev, value.st_ino, value.st_size, value.st_mtime_ns, value.st_ctime_ns)


def _read(fd, size, offset):
    raw = os.pread(fd, size, offset)
    need(len(raw) == size, 'short_file_read')
    return raw


def read_snapshot(path, *, previous_sequence=0):
    """Five bounded reads under a nonblocking shared lock; no retries.

    Caller must independently bind the producer/run before treating a sequence
    as fresh. Same-size restarts can reuse counters; this format has no run ID.
    A parent deadline is still needed for a library call whose filesystem stalls.
    """
    need(type(previous_sequence) is int and 0 <= previous_sequence < 2**64 and
         previous_sequence % 2 == 0, 'previous_sequence_value')
    need(hasattr(os, 'O_NOFOLLOW') and hasattr(os, 'pread'), 'platform_file_api')
    need(isinstance(path, (str, Path)) and '\0' not in str(path), 'path_value')
    path = Path(path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, 'O_NONBLOCK', 0) |
                 getattr(os, 'O_CLOEXEC', 0))
    locked = False
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise Refused('producer_busy') from error
        locked = True
        before = os.fstat(fd)
        need(stat.S_ISREG(before.st_mode), 'not_regular_file')
        need(24 <= before.st_size <= MAX_FILE_BYTES, 'file_size_limit')
        initial_path = path.lstat()
        need(stat.S_ISREG(initial_path.st_mode) and _token(initial_path) == _token(before),
             'file_path_identity_changed')
        header = _read(fd, HEADER_BYTES, 0)
        layout = parse_header(header, before.st_size)
        first = sequence(_read(fd, 8, layout.sequence_offset))
        need(first > previous_sequence, 'sequence_not_newer')
        pixels = _read(fd, layout.pixel_bytes, HEADER_BYTES)
        last = sequence(_read(fd, 8, layout.sequence_offset))
        repeated_header = _read(fd, HEADER_BYTES, 0)
        need(first == last, 'sequence_changed')
        need(header == repeated_header, 'header_changed')
        after = os.fstat(fd)
        final_path = path.lstat()
        need(stat.S_ISREG(final_path.st_mode) and
             _token(before) == _token(after) == _token(final_path), 'file_identity_changed')
        return Snapshot(layout, last, pixels)
    finally:
        try:
            if locked:fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('frame_file')
    parser.add_argument('--previous-sequence', type=int, default=0)
    args = parser.parse_args(argv)
    # This is a command-line process deadline, not a graphics cancellation.
    # Library callers retain responsibility for their own parent deadline.
    def deadline(signum, frame):
        del signum, frame
        raise Refused('file_read_deadline')
    signal.signal(signal.SIGALRM, deadline)
    signal.alarm(10)
    try:
        result = read_snapshot(args.frame_file, previous_sequence=args.previous_sequence).report()
        status = 0
    except (OSError, Refused) as error:
        result = {'schema': 'macws.vnc-file-snapshot.v1', 'snapshot_consistent': False,
                  'reason': str(error) if isinstance(error, Refused) else 'input_io_error',
                  'producer_identity_verified': False, 'process_generation_verified': False,
                  'physical_presentation_verified': False, 'VNC_compatibility_verified': False,
                  'device_acceptance': False, 'original_freeze_fixed': False}
        status = 2
    finally:
        signal.alarm(0)
    print(json.dumps(result, indent=2, sort_keys=True, allow_nan=False))
    return status


if __name__ == '__main__':sys.exit(main())
