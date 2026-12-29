"""Pinned shader extraction and no-GPU boundary checks for the Mac probe.

Real GPU modes are separate explicit runtime observations, never normal unit
tests or evidence of an iPad drawable being displayed.
"""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import select
import signal
import subprocess
import sys
import tempfile
import unittest


HERE = Path(__file__).resolve().parent / 'presentation_lifecycle_v2_preview'
APP_SHA = '9a3bb0c44e3146bcb847d04ca3a2cd80a5ceff5dfe30b2be68a62e9f22ce0c29'
SHADER_SHA = '5948c264ddbb03ee2591c0fd57581511e2f48138794f4092c21abf4b7e6a375f'
DEVELOPER = Path('/Applications/Xcode.app/Contents/Developer')
NATIVE = (sys.platform == 'darwin' and not os.environ.get('DYLD_INSERT_LIBRARIES')
          and (DEVELOPER / 'Toolchains/XcodeDefault.xctoolchain/usr/bin/clang').is_file())


class ExactShaderTests(unittest.TestCase):
    def test_frozen_shader_is_exact_known_app_literal_bytes(self):
        raw = (HERE / 'main.m').read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), APP_SHA)
        text = raw.decode('utf-8')
        marker = 'NSString *source = '
        self.assertEqual(text.count(marker), 1)
        begin = text.index(marker) + len(marker)
        end = text.index(';\n    NSError *error = nil;', begin)
        literal = text[begin:end]
        pattern = r'@?"(?:[^"\\]|\\.)*"'
        tokens = re.findall(pattern, literal)
        self.assertEqual(len(tokens), 3)
        self.assertEqual(re.sub(pattern, '', literal).strip(), '')
        decoded = ''.join(json.loads(t[1:] if t.startswith('@') else t)
                          for t in tokens).encode('utf-8')
        self.assertEqual(decoded, (HERE / 'palette-v2.metal').read_bytes())
        self.assertEqual(len(decoded), 517)
        self.assertEqual(hashlib.sha256(decoded).hexdigest(), SHADER_SHA)


@unittest.skipUnless(NATIVE, 'Mac and full Xcode required; no injected libraries')
class NoGPUProbeBoundaries(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix='v2-shader-boundary-')
        cls.addClassCleanup(cls.temp.cleanup)
        cls.root = Path(cls.temp.name)
        cls.binary = cls.root / 'host_palette_probe_v2'
        environment = dict(os.environ)
        environment.pop('SDKROOT', None)
        environment['DEVELOPER_DIR'] = str(DEVELOPER)
        args = [str(DEVELOPER / 'Toolchains/XcodeDefault.xctoolchain/usr/bin/clang'),
                '-isysroot', str(DEVELOPER / 'Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk'),
                '-fobjc-arc', '-Wall', '-Wextra', '-Werror', '-mmacosx-version-min=13.0',
                '-framework', 'Foundation', '-framework', 'Metal',
                str(HERE / 'host_palette_probe_v2.m'), '-o', str(cls.binary)]
        result = subprocess.run(args, capture_output=True, env=environment, timeout=60)
        if result.returncode:
            raise RuntimeError(result.stderr.decode('utf-8', errors='replace'))

    def refused_input(self, data):
        source = self.root / 'untrusted.metal'
        source.write_bytes(data)
        result = subprocess.run([str(self.binary), str(source), 'frame1'],
                                capture_output=True, timeout=5)
        self.assertEqual(result.returncode, 2)
        self.assertNotIn(b'create_metal_device', result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report['gpu_command_buffers_submitted'], 0)
        for field in ('gpu_executed', 'device_acceptance', 'ui_lifecycle_observed',
                      'presentation_observed', 'original_freeze_fixed'):
            self.assertIs(report[field], False)
        self.assertNotIn('metal_device_present', report)
        return report

    def test_unknown_mode_refused_before_file_or_device_access(self):
        result = subprocess.run([str(self.binary), str(self.root / 'absent'), 'unknown'],
                                capture_output=True, timeout=5)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, b'')
        self.assertEqual(result.stderr, b'')

    def test_bad_lengths_and_identity_refused_before_metal(self):
        raw = (HERE / 'palette-v2.metal').read_bytes()
        for data in (b'', raw[:-1], raw + b'\n', b'x' * 65537):
            with self.subTest(length=len(data)):
                self.assertEqual(self.refused_input(data)['outcome'], 'shader_input_refused')
        changed = bytes([raw[0] ^ 1]) + raw[1:]
        self.assertEqual(self.refused_input(changed)['outcome'], 'shader_identity_refused')

    def test_probe_report_is_not_an_app_presentation_record(self):
        report = self.refused_input(b'bad shader')
        spec = importlib.util.spec_from_file_location('v2_probe_report_boundary', HERE / 'check_report.py')
        checker = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(checker)
        with self.assertRaises(checker.Refused):
            checker.assess(json.dumps(report).encode('utf-8'))

    def test_installed_alarm_handler_exits_during_input_phase_without_logging(self):
        # Keep a writer open without bytes so Foundation's input read waits.
        # Deliver SIGALRM explicitly after the input-phase marker. This does
        # not establish Foundation's exact read position, 15-second timer
        # accuracy or startup before main.
        fifo = self.root / 'blocked-shader'
        os.mkfifo(fifo)
        keeper = os.open(fifo, os.O_RDWR | os.O_NONBLOCK)
        process = subprocess.Popen([str(self.binary), str(fifo), 'frame1'],
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            ready, _, _ = select.select([process.stderr], [], [], 3)
            self.assertTrue(ready, 'read phase not reached')
            self.assertEqual(process.stderr.readline(), b'HOST_PALETTE_V2_PHASE read_pinned_shader\n')
            process.send_signal(signal.SIGALRM)
            stdout, stderr = process.communicate(timeout=3)
            self.assertEqual(process.returncode, 124)
            self.assertEqual(stdout, b'')
            self.assertEqual(stderr, b'')
        finally:
            if process.poll() is None:
                process.kill()
                process.communicate(timeout=3)
            os.close(keeper)


if __name__ == '__main__':
    unittest.main()
