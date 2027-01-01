"""Compile/run the standalone C ownership contract, never a VNC executable."""
import os
from pathlib import Path
import platform
import shutil
import subprocess
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
CC = shutil.which('clang')
FLAGS = ['-std=c11', '-Wall', '-Wextra', '-Werror', '-pthread', '-O1', '-g']


@unittest.skipUnless(CC, 'clang unavailable')
class OwnedFrameTests(unittest.TestCase):
    def compiler_flags(self):
        flags = list(FLAGS)
        if platform.system() == 'Darwin':
            sdk = self.command(['xcrun', '--sdk', 'macosx', '--show-sdk-path']).strip()
            self.assertTrue(Path(sdk).is_dir())
            flags += ['-isysroot', sdk]
        return flags

    def command(self, args, *, env=None):
        result = subprocess.run(args, cwd=HERE, capture_output=True, text=True,
                                timeout=45, env=env)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return result.stdout

    def test_strict_host_contract_and_sanitizers(self):
        flags = self.compiler_flags()
        with tempfile.TemporaryDirectory(prefix='vnc-owned-frame-test-') as folder:
            for label, extra in [('strict', []),
                                 ('sanitized', ['-fsanitize=address,undefined',
                                                '-fno-sanitize-recover=all',
                                                '-fno-omit-frame-pointer'])]:
                with self.subTest(mode=label):
                    executable = str(Path(folder)/label)
                    self.command([CC, *flags, *extra, 'vnc_owned_frame_test.c', '-o', executable])
                    env = os.environ.copy()
                    env['ASAN_OPTIONS'] = 'detect_leaks=0:abort_on_error=1'
                    env['UBSAN_OPTIONS'] = 'halt_on_error=1:print_stacktrace=1'
                    output = self.command([executable], env=env)
                    self.assertEqual(sum(line.startswith('PASS ') for line in output.splitlines()), 12)
                    self.assertIn('PASS 11 named C ownership scenarios', output)
                    self.assertIn('busy publication refuses before allocating or touching protected input', output)
                    self.assertIn('bounded concurrent readers and publisher', output)

    def test_arm64_and_arm64e_compile_only_when_supported(self):
        # These are object checks, never cross-architecture executions. Native
        # host testing above remains available to non-Apple clang installations.
        if platform.system() != 'Darwin':
            self.skipTest('Apple architecture object checks require Darwin')
        flags = self.compiler_flags()
        with tempfile.TemporaryDirectory(prefix='vnc-owned-frame-objects-') as folder:
            for arch in ['arm64', 'arm64e']:
                with self.subTest(architecture=arch):
                    probe = subprocess.run([CC, *flags, '-arch', arch, '-x', 'c', '-c', '-o',
                                            str(Path(folder)/(arch+'-probe.o')), '-'],
                                           input='int macws_arch_probe;\n', capture_output=True,
                                           text=True, timeout=30)
                    if probe.returncode:
                        self.assertTrue('invalid arch' in probe.stderr.lower() or
                                        'unsupported' in probe.stderr.lower(), probe.stderr)
                        self.skipTest('clang does not support '+arch+' object output')
                    self.command([CC, *flags, '-arch', arch, '-c', 'vnc_owned_frame.c',
                                  '-o', str(Path(folder)/(arch+'.o'))])


if __name__ == '__main__':
    unittest.main()
