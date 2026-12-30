"""Regressions from saved, run-ID-redacted device exports.

These are saved record checks, not new device executions or authenticity tests.
Counterfactual edits below exist only in memory and must never become evidence.
"""
from copy import deepcopy
import hashlib
import importlib.util
import json
from pathlib import Path
import unittest


HERE = Path(__file__).resolve().parent
RECORDS = HERE.parent / 'docs/evidence/ipados-1641-presentation-device-20261228'
SPEC = importlib.util.spec_from_file_location(
    'captured_presentation_checker', HERE / 'presentation_lifecycle_preview/check_report.py')
checker = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(checker)


def encoded(report):
    return json.dumps(report).encode('utf-8')


class CapturedPresentationRecords(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ui = (RECORDS / 'uikit-first.json').read_bytes()
        cls.metal = (RECORDS / 'metal-return-zero.json').read_bytes()

    def test_archived_fixtures_are_the_reviewed_redacted_bytes(self):
        for data, digest in (
                (self.ui, '82bdf77d9187afd77784ed5bb75c49c9829e8e2a605f3be9d95fe781a58c4ce2'),
                (self.metal, 'a5a6e545874c23979aafe50d0e09ac16fcc459461f9f839a0209154c94d78ed0')):
            self.assertEqual(hashlib.sha256(data).hexdigest(), digest)

    def test_actual_uikit_record_is_consistent_without_acceptance(self):
        result = checker.assess(self.ui)
        self.assertIs(result['completed_record_consistent'], True)
        self.assertEqual(result['mode'], 'UIKit')
        for field in ('authenticity_verified', 'device_acceptance',
                      'device_presentation_records_complete', 'original_freeze_fixed'):
            self.assertIs(result[field], False)
        self.assertIs(result['human_review_required'], True)

    def test_failed_metal_and_pair_remain_incomplete(self):
        with self.assertRaisesRegex(checker.Refused, '^run_incomplete$'):
            checker.assess(self.metal)
        with self.assertRaisesRegex(checker.Refused, '^run_incomplete$'):
            checker.assess_pair(self.ui, self.metal)

    def test_gpu_success_and_callback_arrival_do_not_establish_second_presentation(self):
        report = checker.load(self.metal)
        events = report['events']
        completions = [e for e in events if e['event'] == 'command_completed']
        self.assertEqual([e['frame'] for e in completions], [1, 2])
        for event in completions:
            self.assertEqual(event['status'], 4)
            self.assertEqual(event['error'], '')
            self.assertIs(event['four_samples_match'], True)
            self.assertEqual(event['sample_bgra'], checker.EXPECTED_BGRA)
        presentations = [e for e in events if e['event'] == 'drawable_presented']
        self.assertEqual([e['frame'] for e in presentations], [1, 2])
        self.assertGreater(presentations[0]['presented_time'], 0)
        self.assertEqual(presentations[1]['presented_time'], 0)
        self.assertEqual(presentations[1]['positive_presented_time'], 0)
        self.assertEqual([e['frame'] for e in events if e['event'] == 'human_colors_visible'], [1])
        self.assertEqual(events[-1]['event'], 'run_failed')

    def test_counterfactual_success_or_human_confirmation_cannot_override_zero_time(self):
        original = checker.load(self.metal)
        for alteration in ('summary', 'human_confirmation', 'positive_flag'):
            with self.subTest(alteration=alteration):
                report = deepcopy(original)
                report['outcome'] = 'two_frames_observed_and_confirmed'
                if alteration != 'summary':
                    # Invent a confirmation only in this negative test, never
                    # append the user's separate chat observation to a report.
                    failed = report['events'].pop()
                    failed['event'] = 'human_colors_visible'
                    del failed['reason']
                    report['events'].append(failed)
                if alteration == 'positive_flag':
                    next(e for e in report['events'] if e['event'] == 'drawable_presented'
                         and e['frame'] == 2)['positive_presented_time'] = 1
                with self.assertRaisesRegex(checker.Refused, '^presentation_value$'):
                    checker.assess(encoded(report))
        self.assertEqual(checker.load(self.metal), original)

    def test_recovered_v2_manual_uikit_record_keeps_real_scene_state_and_no_acceptance(self):
        path = HERE.parent / 'docs/evidence/ipados-1641-v2-uikit-manual-20261230/record.json'
        raw = path.read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(),
                         '49166517c6fddc28dc8262ead31a2863ca0f9354918949ee3e7978dd47d67c49')
        spec = importlib.util.spec_from_file_location(
            'recovered_v2_record_checker', HERE / 'presentation_lifecycle_v2_preview/check_report.py')
        v2 = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(v2)
        result = v2.assess(raw)
        self.assertIs(result['completed_record_consistent'], True)
        self.assertEqual((result['mode'], result['trigger']), ('UIKit', 'manual'))
        for field in ('authenticity_verified', 'device_acceptance',
                      'device_presentation_records_complete', 'metadata_atomic',
                      'original_freeze_fixed'):
            self.assertIs(result[field], False)
        snapshots = [e for e in json.loads(raw)['events'] if e['event'] == 'ui_snapshot']
        self.assertEqual([e['scene_activation_state'] for e in snapshots], [0, 0, 1, 2, 1, 0, 0])
        resign = next(e for e in snapshots if
                      e['lifecycle_name'] == 'UIApplicationWillResignActiveNotification')
        # Actual UIKit delivered app state 0 and scene state 1 in this snapshot.
        # Neither an assumed app-state 1 nor a null scene is a producer contract.
        self.assertEqual((resign['application_state'], resign['scene_activation_state']), (0, 1))

    def test_v2_metal_both_return_triggers_preserve_failed_timestamp_records(self):
        spec = importlib.util.spec_from_file_location(
            'captured_v2_metal_checker', HERE / 'presentation_lifecycle_v2_preview/check_report.py')
        v2 = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(v2)
        folder = HERE.parent / 'docs/evidence/ipados-1641-v2-metal-return-20261230'
        for mode, digest in (
                ('manual', '2ab6318a4b268237439c4c9f1636f577e1f4239666cdf64dbed8e5762cd38bce'),
                ('immediate', '7c20afb86c40a8088bc2d5cc569513ee74e91de1a28cc97b0b80d39948050d9f')):
            with self.subTest(trigger=mode):
                raw = (folder / (mode + '.json')).read_bytes()
                self.assertEqual(hashlib.sha256(raw).hexdigest(), digest)
                with self.assertRaisesRegex(v2.Refused, '^run_incomplete$'):
                    v2.assess(raw)
                report = json.loads(raw)
                self.assertEqual(report['trigger'], mode)
                completed = [e for e in report['events'] if e['event'] == 'command_completed']
                self.assertEqual([e['frame'] for e in completed], [1, 2])
                for frame, row in enumerate(completed, 1):
                    self.assertEqual(row['status'], 4)
                    self.assertIs(row['four_samples_match'], True)
                    self.assertEqual(row['sample_bgra'], v2.PIXELS[frame])
                # This counterfactual must never be saved as runtime evidence:
                # even a forged success and second human event cannot turn the
                # captured zero time into a positive presentation witness.
                report['outcome'] = 'two_frames_observed_and_confirmed'
                failed = report['events'][-1]
                self.assertEqual(failed['event'], 'run_failed')
                failed.update(event='human_colors_visible', arrangement=v2.ARRANGEMENTS[2])
                del failed['reason']
                with self.assertRaisesRegex(v2.Refused, '^presentation_value$'):
                    v2.assess(encoded(report))


if __name__ == '__main__':
    unittest.main()
