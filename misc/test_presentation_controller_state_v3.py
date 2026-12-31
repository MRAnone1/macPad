"""V3 copied-controller tests with synthetic UI/Metal inputs, never device evidence."""
import importlib.util
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent / 'presentation_lifecycle_v3_preview'


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


runner = module('controller_state_v3_under_test', HERE / 'run_controller_state.py')
checker = module('controller_state_v3_report_boundary', HERE / 'check_report.py')
DEVELOPER = Path('/Applications/Xcode.app/Contents/Developer')
NATIVE = (sys.platform == 'darwin' and
          (DEVELOPER / 'Toolchains/XcodeDefault.xctoolchain/usr/bin/clang').is_file() and
          not os.environ.get('DYLD_INSERT_LIBRARIES'))


class SourceBoundaryTests(unittest.TestCase):
    def test_existing_lifecycle_and_submission_guard_methods_are_unchanged(self):
        previous = module('controller_state_v2_comparison',
                          HERE.parent / 'presentation_lifecycle_v2_preview/run_controller_state.py')
        old_source = (HERE.parent / 'presentation_lifecycle_v2_preview/main.m').read_bytes()
        _, _, before = previous.extract_profile(old_source)
        _, _, after = runner.extract_profile((HERE / 'main.m').read_bytes())
        for name in before:
            if name != 'drawInMTKView':
                self.assertEqual(before[name], after[name], name)

    def test_exact_copied_methods_remain_original_source_bytes(self):
        raw = (HERE / 'main.m').read_bytes()
        frame, methods, identities = runner.extract_profile(raw)
        self.assertIn(frame, raw)
        self.assertEqual(len(identities), 14)
        for marker in ('- (void)lifecycle:', '- (void)drawInMTKView:', '- (void)stopRun'):
            self.assertIn(marker.encode(), methods)
        self.assertEqual(runner.fingerprint(raw)['sha256'], runner.APP_SHA256)

    def test_unknown_app_source_refused_before_compiler_or_output(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            changed = root / 'unknown.m'
            changed.write_bytes((HERE / 'main.m').read_bytes() + b'\n')
            with patch.object(runner.subprocess, 'run', side_effect=AssertionError('compiler called')):
                with self.assertRaises(runner.Refused):
                    runner.run(root / 'not_created', source=changed)
            self.assertFalse((root / 'not_created').exists())

    def test_unknown_provider_source_refused_before_compiler_or_output(self):
        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder) / 'not_created'
            with patch.object(runner, 'PROVIDER_SHA256', '0' * 64), \
                    patch.object(runner.subprocess, 'run', side_effect=AssertionError('compiler called')):
                with self.assertRaisesRegex(runner.Refused, '^unsupported_provider_source$'):
                    runner.run(output)
            self.assertFalse(output.exists())


@unittest.skipUnless(NATIVE, 'Mac Foundation and full Xcode required; no injected libraries')
class NativeControllerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.temporary.cleanup)
        cls.root = Path(cls.temporary.name)
        cls.normal = cls.root / 'normal'
        cls.result = runner.run(cls.normal)

    def test_both_api_branches_execute_original_state_guards(self):
        variants = self.result['variants']
        self.assertEqual([v['variant'] for v in variants],
                         ['device-api-branch', 'simulator-api-branch'])
        self.assertEqual([v['summary']['case_count'] for v in variants], [30, 25])
        self.assertIs(self.result['ui_metadata_getters_executed'], False)
        self.assertIn('snapshotAt:lifecycle:', self.result['excluded_app_methods'])
        for variant in variants:
            summary = variant['summary']
            self.assertIs(summary['passed'], True)
            self.assertGreaterEqual(summary['case_count'], 15)
            self.assertTrue(all(case['passed'] is True for case in summary['cases']))
            for name in ('device_acceptance', 'gpu_executed', 'ui_lifecycle_observed',
                         'presentation_observed', 'original_freeze_fixed'):
                self.assertIs(summary[name], False)

    def test_native_synthetic_summary_is_not_an_app_report(self):
        for variant in ('device-api-branch', 'simulator-api-branch'):
            with self.assertRaises(checker.Refused):
                checker.assess((self.normal / (variant + '-run.stdout')).read_bytes())

    def test_actual_metadata_helper_does_not_invoke_getters_or_resolvers(self):
        summary = self.result['metadata_only']['summary']
        self.assertEqual(summary['getter_calls'], 0)
        self.assertEqual(summary['resolver_calls'], 0)
        self.assertGreaterEqual(summary['case_count'], 20)
        self.assertEqual(summary['scope'], 'host-provider-metadata-only')
        for field in ('device_acceptance', 'presentation_verified', 'original_freeze_fixed',
                      'gpu_requested', 'ui_requested'):
            self.assertIs(summary[field], False)

    def test_existing_directory_and_original_logs_are_not_overwritten(self):
        before = (self.normal / 'result.json').read_bytes()
        with self.assertRaises(FileExistsError):
            runner.run(self.normal)
        self.assertEqual((self.normal / 'result.json').read_bytes(), before)

    def test_deferred_receiver_fault_is_detected_by_native_cases(self):
        # Counterfactual test-only injection. The actual app source stays intact.
        fault = self.root / 'deferred_receiver_fault'
        fault.mkdir()
        for name in ('controller_frame.inc', 'controller_state_harness.m', 'provider_metadata.h'):
            shutil.copyfile(self.normal / name, fault / name)
        original = (self.normal / 'controller_methods.inc').read_text()
        marker = 'dispatch_async(dispatch_get_main_queue(), ^{\n            PreviewController *owner = weakSelf;'
        self.assertEqual(original.count(marker), 2)
        changed = original.replace(marker, 'dispatch_async(dispatch_get_main_queue(), ^{\n'
                                   '            (void)presented.presentedTime;\n'
                                   '            PreviewController *owner = weakSelf;', 1)
        (fault / 'controller_methods.inc').write_text(changed)
        receipt = json.loads((self.normal / 'device-api-branch-build.receipt.json').read_text())
        arguments = [value.replace(str(self.normal), str(fault)) for value in receipt['argv']]
        environment = dict(os.environ)
        environment.pop('SDKROOT', None)
        environment['DEVELOPER_DIR'] = str(DEVELOPER)
        runner.run_command(arguments, fault, 'fault-build', environment, 60)
        with self.assertRaises(runner.Refused):
            runner.run_command([str(fault / 'device-api-branch')], fault,
                               'fault-run', environment, 20)
        result = json.loads((fault / 'fault-run.stdout').read_text())
        failure = json.loads((fault / 'fault-run.receipt.json').read_text())
        self.assertEqual(failure['exit'], 1)
        self.assertIs(result['passed'], False)
        self.assertEqual(result['reason'], 'callback observation')
        self.assertIs(result['device_acceptance'], False)


if __name__ == '__main__':
    unittest.main()
