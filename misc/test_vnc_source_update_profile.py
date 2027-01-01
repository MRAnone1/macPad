"""Pinned source transform and compiled actual-body tests; never run OSXvnc."""
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile
import unittest
from misc import vnc_source_update_profile as profile

HERE = Path(__file__).resolve().parent
REFERENCE = HERE.parents[2]/'work/vnc-source-reference-20261231/OSXvnc-server/rfbserver.c'


class SourceUpdateTests(unittest.TestCase):
    def test_unknown_or_modified_source_refuses(self):
        for raw in [b'', b'#!/bin/sh\nexit 0', bytearray(b'unknown')]:
            with self.assertRaisesRegex(profile.Refused, 'unreviewed_source_identity'):
                profile.prepare(raw)
        if REFERENCE.is_file():
            with self.assertRaises(profile.Refused):
                profile.prepare(REFERENCE.read_bytes()+b'\n')

    def reference(self):
        if not REFERENCE.is_file():
            self.skipTest('pinned source reference not distributed; no automatic download')
        return REFERENCE.read_bytes()

    def test_generated_profile_guards_and_cli_never_overwrite(self):
        raw = self.reference()
        generated = profile.prepare(raw)
        self.assertEqual(generated, profile.prepare(raw))
        text = generated['rfbserver.c'].decode()
        owned = generated['macws_vnc_owned_update.inc'].decode()
        self.assertNotIn('rfbGetFramebuffer();', owned)
        self.assertNotIn('rfbGetFramebufferUpdateInRect(x,y,w,h);', owned)
        self.assertIn('if (!macws_vnc_frame_matches(cl, frame)) return FALSE;', owned)
        self.assertLess(owned.index('screenBuffer = NULL'), owned.index('Bool rfbSendFramebufferUpdate('))
        self.assertIn('if (cl->sock >= 0) rfbCloseClient(cl);', owned)
        scale = text[text.index('case rfbSetScaleFactorULTRA:'):]
        self.assertLess(scale.index('rfbCloseClient(cl);'), scale.index('sz_rfbSetScaleFactorMsg'))
        self.assertIn('Swap16IfLE(msg.se.nEncodings) != 1', text)
        self.assertIn('Swap32IfLE(encoding) != rfbEncodingRaw', text)
        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder)/'new'
            cmd = [sys.executable, str(HERE/'vnc_source_update_profile.py'), str(REFERENCE), str(output)]
            first = subprocess.run(cmd, capture_output=True, timeout=10)
            self.assertEqual(first.returncode, 0, first.stderr)
            report = json.loads(first.stdout)
            self.assertFalse(report['launch_allowed'])
            self.assertFalse(report['provider_configured'])
            self.assertFalse(report['startup_capture_adapted'])
            self.assertEqual({p.name:p.read_bytes() for p in output.iterdir()}, generated)
            again = subprocess.run(cmd, capture_output=True, timeout=10)
            self.assertEqual(again.returncode, 2)
            self.assertEqual({p.name:p.read_bytes() for p in output.iterdir()}, generated)
        self.assertEqual(REFERENCE.read_bytes(), raw)

    def test_actual_generated_update_body_with_fake_transport(self):
        generated = profile.prepare(self.reference())
        cc = shutil.which('clang')
        if not cc:self.skipTest('clang unavailable')
        flags = ['-std=c11','-Wall','-Wextra','-Werror','-pthread','-O1','-g']
        if platform.system() == 'Darwin':
            sdk = subprocess.check_output(['xcrun','--sdk','macosx','--show-sdk-path'],text=True).strip()
            flags += ['-isysroot',sdk]
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder)
            for name, value in generated.items():(path/name).write_bytes(value)
            for label,extra in [('strict',[]),('sanitized',['-fsanitize=address,undefined',
                    '-fno-sanitize-recover=all','-fno-omit-frame-pointer'])]:
                with self.subTest(mode=label):
                    executable = path/label
                    cmd = [cc,*flags,*extra,'-I',str(path),'-I',str(HERE),
                           str(HERE/'vnc_source_update_test.c'),'-o',str(executable)]
                    built = subprocess.run(cmd,capture_output=True,timeout=45)
                    self.assertEqual(built.returncode,0,built.stdout+built.stderr)
                    env=os.environ.copy();env['ASAN_OPTIONS']='detect_leaks=0:abort_on_error=1'
                    env['UBSAN_OPTIONS']='halt_on_error=1:print_stacktrace=1'
                    run=subprocess.run([str(executable)],capture_output=True,timeout=30,env=env)
                    self.assertEqual(run.returncode,0,run.stdout+run.stderr)
                    self.assertIn(b'PASS 5 generated-source transaction scenarios',run.stdout)


if __name__ == '__main__':unittest.main()
