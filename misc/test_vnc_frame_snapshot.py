"""Synthetic legacy frame files; no device, GPU or VNC server is used."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from misc import vnc_frame_snapshot as m

HERE = Path(__file__).resolve().parent


def fixture(width=4, height=2, stride=16, sequence=2):
    pixels = bytearray(stride*height)
    colors = [bytes([0, 0, 255, 255]), bytes([0, 255, 0, 255]),
              bytes([255, 0, 0, 255]), bytes([0, 255, 255, 255])]
    for y in range(height):
        for x in range(width):
            at = y*stride+x*4
            pixels[at:at+4] = colors[(2 if y>=height//2 else 0)+(1 if x>=width//2 else 0)]
    return struct.pack('<4I', m.MAGIC, width, height, stride)+pixels+struct.pack('<Q', sequence)


class FrameSnapshotTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name);self.path = self.root/'frame'
        self.raw = fixture();self.path.write_bytes(self.raw)

    def test_complete_frame_preserves_bytes_and_never_grants_acceptance(self):
        before = self.path.stat();snapshot = m.read_snapshot(self.path)
        self.assertEqual(snapshot.pixels, self.raw[16:-8])
        self.assertEqual(self.path.read_bytes(), self.raw)
        after = self.path.stat()
        self.assertEqual((before.st_mtime_ns,before.st_ctime_ns),(after.st_mtime_ns,after.st_ctime_ns))
        result = snapshot.report()
        self.assertEqual(result['quarter_pixel_bytes'], [[0,0,255,255],[0,255,0,255],
                                                        [255,0,0,255],[0,255,255,255]])
        self.assertEqual(result['pixel_sha256'], hashlib.sha256(self.raw[16:-8]).hexdigest())
        for field in ('pixel_format_attested','producer_identity_verified','process_generation_verified',
                      'physical_presentation_verified','VNC_compatibility_verified',
                      'device_acceptance','original_freeze_fixed'):
            self.assertIs(result[field], False)

    def test_padded_rows_are_preserved_without_expanding_visible_width(self):
        raw = fixture(stride=24);self.path.write_bytes(raw)
        snapshot = m.read_snapshot(self.path)
        self.assertEqual(snapshot.layout.width, 4);self.assertEqual(snapshot.layout.stride,24)
        self.assertEqual(snapshot.pixels, raw[16:-8])
        self.assertEqual(snapshot.report()['quarter_pixel_bytes'][1], [0,255,0,255])

    def test_little_endian_integer_magic_not_comment_spelling(self):
        self.assertEqual(self.raw[:4], b'FCNV')
        self.path.write_bytes(b'VNCF'+self.raw[4:])
        with self.assertRaisesRegex(m.Refused,'^header_magic$'):m.read_snapshot(self.path)

    def test_header_bounds_geometry_stride_and_unknown_extensions(self):
        for width,height,stride in [(0,2,16),(4,0,16),(8193,2,32772),(4,8193,16),
                                    (4,2,12),(4,2,17),(4,2,2**20+4),
                                    (8192,8192,32768)]:
            header=struct.pack('<4I',m.MAGIC,width,height,stride)
            with self.subTest(width=width,height=height,stride=stride),self.assertRaises(m.Refused):
                m.parse_header(header,24+stride*height)
        with self.assertRaisesRegex(m.Refused,'file_extent'):
            m.parse_header(self.raw[:16],len(self.raw)+8)

    def test_all_truncated_files_and_extra_data_are_refused(self):
        for length in range(len(self.raw)):
            self.path.write_bytes(self.raw[:length])
            with self.subTest(length=length),self.assertRaises(m.Refused):m.read_snapshot(self.path)
        self.path.write_bytes(self.raw+b'extension')
        with self.assertRaises(m.Refused):m.read_snapshot(self.path)

    def test_atomic_sequence_alignment_is_required_without_padding_guess(self):
        with self.assertRaisesRegex(m.Refused,'^sequence_alignment$'):
            m.parse_header(struct.pack('<4I',m.MAGIC,1,1,4),28)

    def test_zero_odd_stale_and_regressed_sequences_are_refused(self):
        for value in (0,1,3,2**64-1):
            self.path.write_bytes(fixture(sequence=value))
            with self.subTest(value=value),self.assertRaisesRegex(m.Refused,'^frame_not_committed$'):
                m.read_snapshot(self.path)
        self.path.write_bytes(self.raw)
        for prior in (2,4):
            with self.assertRaisesRegex(m.Refused,'^sequence_not_newer$'):
                m.read_snapshot(self.path,previous_sequence=prior)
        self.path.write_bytes(fixture(sequence=4))
        self.assertEqual(m.read_snapshot(self.path,previous_sequence=2).publication_sequence,4)

    def test_previous_sequence_and_path_types_are_checked_before_file_io(self):
        for value in (True,-2,1,2**64,'2',None):
            with patch.object(m.os,'open',side_effect=AssertionError('file opened')):
                with self.assertRaisesRegex(m.Refused,'^previous_sequence_value$'):
                    m.read_snapshot(self.path,previous_sequence=value)
        for value in (None,123,'a\0b'):
            with patch.object(m.os,'open',side_effect=AssertionError('file opened')):
                with self.assertRaisesRegex(m.Refused,'^path_value$'):m.read_snapshot(value)

    def test_busy_writer_refuses_immediately_without_retry(self):
        fd=os.open(self.path,os.O_RDWR);self.addCleanup(os.close,fd)
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        with patch.object(m.os,'pread',side_effect=AssertionError('data read while busy')):
            with self.assertRaisesRegex(m.Refused,'^producer_busy$'):m.read_snapshot(self.path)

    def test_success_and_failure_release_owned_lock(self):
        m.read_snapshot(self.path)
        self.path.write_bytes(fixture(sequence=0))
        with self.assertRaises(m.Refused):m.read_snapshot(self.path)
        fd=os.open(self.path,os.O_RDWR)
        try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        finally:os.close(fd)

    def test_symlink_directory_and_fifo_are_not_frame_files(self):
        link=self.root/'link';link.symlink_to(self.path)
        with self.assertRaises(OSError):m.read_snapshot(link)
        with self.assertRaises((m.Refused,OSError)):m.read_snapshot(self.root)
        fifo=self.root/'fifo';os.mkfifo(fifo)
        with self.assertRaises((m.Refused,OSError)):m.read_snapshot(fifo)

    def test_oversize_regular_file_refuses_before_reading_any_data(self):
        with self.path.open('r+b') as stream:stream.truncate(m.MAX_FILE_BYTES+1)
        with patch.object(m.os,'pread',side_effect=AssertionError('oversize data read')):
            with self.assertRaisesRegex(m.Refused,'^file_size_limit$'):m.read_snapshot(self.path)

    def _after_pixel_read(self, action):
        original=m.os.pread;called=[]
        def intercepted(fd,length,offset):
            raw=original(fd,length,offset);called.append((length,offset))
            if len(called)==3:action()
            return raw
        return patch.object(m.os,'pread',side_effect=intercepted)

    def test_sequence_change_while_copying_is_rejected(self):
        def update():
            with self.path.open('r+b') as stream:stream.seek(len(self.raw)-8);stream.write(struct.pack('<Q',4))
        with self._after_pixel_read(update),self.assertRaisesRegex(m.Refused,'^sequence_changed$'):
            m.read_snapshot(self.path)

    def test_header_change_while_copying_is_rejected(self):
        def update():
            with self.path.open('r+b') as stream:stream.write(b'bad!')
        with self._after_pixel_read(update),self.assertRaisesRegex(m.Refused,'^header_changed$'):
            m.read_snapshot(self.path)

    def test_inplace_mutation_or_path_replacement_is_rejected(self):
        def mutate():
            before=self.path.stat();os.utime(self.path,ns=(before.st_atime_ns,before.st_mtime_ns+1000000000))
        with self._after_pixel_read(mutate),self.assertRaisesRegex(m.Refused,'^file_identity_changed$'):
            m.read_snapshot(self.path)
        self.path.write_bytes(self.raw)
        replacement=self.root/'replacement';replacement.write_bytes(self.raw)
        with self._after_pixel_read(lambda:os.replace(replacement,self.path)),\
                self.assertRaisesRegex(m.Refused,'^file_identity_changed$'):
            m.read_snapshot(self.path)

    def test_short_pixel_read_is_not_padded_or_retried(self):
        original=m.os.pread;calls=[]
        def intercepted(fd,length,offset):
            calls.append((length,offset));raw=original(fd,length,offset)
            return raw[:-1] if len(calls)==3 else raw
        with patch.object(m.os,'pread',side_effect=intercepted):
            with self.assertRaisesRegex(m.Refused,'^short_file_read$'):m.read_snapshot(self.path)
        self.assertEqual(len(calls),3)

    def test_truncation_during_copy_refuses_without_a_persistent_mapping(self):
        def truncate():
            with self.path.open('r+b') as stream:stream.truncate(16)
        with self._after_pixel_read(truncate),self.assertRaisesRegex(m.Refused,'^short_file_read$'):
            m.read_snapshot(self.path)

    def test_cli_reports_one_snapshot_or_refusal_without_modifying_input(self):
        argv=[sys.executable,str(HERE/'vnc_frame_snapshot.py'),str(self.path)]
        process=subprocess.run(argv,capture_output=True,timeout=12)
        self.assertEqual(process.returncode,0);self.assertIs(json.loads(process.stdout)['snapshot_consistent'],True)
        self.assertEqual(self.path.read_bytes(),self.raw)
        process=subprocess.run(argv+['--previous-sequence','2'],capture_output=True,timeout=12)
        self.assertEqual(process.returncode,2)
        self.assertEqual(json.loads(process.stdout)['reason'],'sequence_not_newer')
        self.assertEqual(self.path.read_bytes(),self.raw)


if __name__ == '__main__':unittest.main()
