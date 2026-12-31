"""Synthetic v3 report boundaries; no fixture here is a device witness."""
from copy import deepcopy
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from misc.test_presentation_lifecycle_v2_report import fixture as v2_fixture

HERE = Path(__file__).resolve().parent
HELPER = HERE / 'presentation_lifecycle_v3_preview/check_report.py'
SPEC = importlib.util.spec_from_file_location('provider_report_v3_under_test', HELPER)
checker = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(checker)


def metadata(time, status='resolved'):
    rank = checker.STATUSES.index(status)
    return {'lookup_status': status, 'class_name': 'SyntheticDrawable' if rank >= 2 else None,
        'selector': 'presentedTime', 'method_encoding': 'd16@0:8' if rank >= 3 else None,
        'method_return_type': 'd' if rank >= 3 else None,
        'method_argument_count': 2 if rank >= 3 else None,
        'implementation_image': 'SyntheticFramework' if rank >= 4 else None,
        'implementation_image_uuid': '12345678-9ABC-4DEF-8ABC-DEF012345678' if rank == 5 else None,
        'observation_began_uptime_seconds': time - .02,
        'observation_ended_uptime_seconds': time - .01}


def fixture(mode='Metal', trigger='manual', *, target='device', presented_first=False):
    report = v2_fixture(mode, trigger, target=target, presented_first=presented_first)
    report['schema'] = 'macws.presentation-comparison.v3'
    result = []
    for event in report['events']:
        if event['event'] == 'app_ready':
            event['bundle_version'] = '3'
        if event['event'] == 'ui_snapshot' and event['point'] == 'commit':
            # Insert the bounded acquisition between request and commit snapshot.
            acquired = {k: event[k] for k in ('run', 'frame', 'wall_seconds', 'uptime_seconds')}
            acquired.update(event='drawable_acquired',
                drawable_id=event['frame'] - 1 if target == 'device' else None)
            acquired['uptime_seconds'] -= .2
            acquired['wall_seconds'] -= .2
            acquired['provider'] = metadata(acquired['uptime_seconds'])
            result.append(acquired)
        if event['event'] == 'drawable_presented':
            event.update(provider=metadata(event['uptime_seconds']), same_object_as_acquisition=True)
        result.append(event)
    report['events'] = result
    return report


def raw(report):
    return json.dumps(report, separators=(',', ':'), allow_nan=False).encode('utf-8')


def event(report, name, frame=1):
    return next(e for e in report['events'] if e['event'] == name and e['frame'] == frame)


class ProviderReportTests(unittest.TestCase):
    def refuse(self, report, reason=None, **options):
        with self.assertRaises(checker.Refused) as caught:
            checker.assess(raw(report), **options)
        if reason:
            self.assertEqual(str(caught.exception), reason)

    def test_completed_modes_triggers_and_callback_orders_preserve_original_hash(self):
        for mode in ('UIKit', 'Metal'):
            for trigger in ('immediate', 'manual'):
                for order in (False, True):
                    with self.subTest(mode=mode, trigger=trigger, presented_first=order):
                        report = fixture(mode, trigger, presented_first=order)
                        before = deepcopy(report); data = raw(report)
                        result = checker.assess(data)
                        self.assertEqual(result['input_sha256'], hashlib.sha256(data).hexdigest())
                        self.assertEqual(result['context']['bundle_version'], '3')
                        self.assertEqual(len(result['provider_observations']), 2 if mode == 'Metal' else 0)
                        for flag in ('authenticity_verified', 'device_acceptance', 'original_freeze_fixed',
                                     'metadata_atomic', 'provider_metadata_atomic', 'provider_bindings_verified'):
                            self.assertIs(result[flag], False)
                        self.assertEqual(report, before)

    def test_each_unknown_lookup_status_remains_explicit_without_inference(self):
        for status in checker.STATUSES:
            report = fixture()
            for item in report['events']:
                if 'provider' in item:
                    item['provider'] = metadata(item['uptime_seconds'], status)
            result = checker.assess(raw(report))
            self.assertEqual(result['provider_observations'][0]['callback']['lookup_status'], status)
            self.assertIs(result['provider_bindings_verified'], False)

    def test_false_object_match_and_different_ids_are_observations_not_hidden(self):
        report = fixture()
        event(report, 'drawable_presented', 2).update(same_object_as_acquisition=False, drawable_id=17)
        result = checker.assess(raw(report))
        second = result['provider_observations'][1]
        self.assertIs(second['same_address_observed'], False)
        self.assertIs(second['acquisition_id_matches_callback_id'], False)
        self.assertIs(result['device_acceptance'], False)
        event(report, 'drawable_presented', 1)['drawable_id'] = 99
        self.refuse(report, 'presentation_not_advanced')

    def test_simulator_has_null_acquisition_id_and_no_device_presentation_claim(self):
        report = fixture(target='simulator')
        self.refuse(report, 'simulator_is_not_device_evidence')
        result = checker.assess(raw(report), allow_simulator=True)
        self.assertEqual(result['provider_observations'], [])
        self.assertIs(result['device_presentation_records_complete'], False)
        event(report, 'drawable_acquired')['drawable_id'] = 1
        self.refuse(report, 'simulator_acquisition_id', allow_simulator=True)

    def test_zero_time_and_failed_outcome_still_refused(self):
        report = fixture()
        event(report, 'drawable_presented', 2).update(presented_time=0, positive_presented_time=1)
        self.refuse(report, 'presentation_value')
        report['outcome'] = 'failed_or_stopped'
        self.refuse(report, 'run_incomplete')

    def test_existing_frame_sample_guard_is_preserved(self):
        report = fixture()
        event(report, 'command_completed', 2)['sample_bgra'] = deepcopy(checker.core().PIXELS[1])
        self.refuse(report, 'frame_pixels')

    def test_schema_version_and_legacy_refusals(self):
        report = fixture()
        with self.assertRaises(checker.core().Refused):
            checker.core().assess(raw(report))
        self.refuse(v2_fixture('Metal', 'manual'), 'report_schema')
        event(report, 'app_ready', 0)['bundle_version'] = '2'
        self.refuse(report, 'unsupported_bundle_version')

    def test_provider_keys_selector_status_and_unknown_fields_are_strict(self):
        mutations = [('selector', 'someGetter'), ('lookup_status', 'guessed'), ('extra', 1)]
        for key, value in mutations:
            report = fixture(); event(report, 'drawable_acquired')['provider'][key] = value
            self.refuse(report)
        report = fixture(); p = event(report, 'drawable_acquired')['provider']
        p['lookup_status'] = 'method_unavailable'
        self.refuse(report, 'provider_unknown_method')
        report = fixture(); del event(report, 'drawable_presented')['provider']
        self.refuse(report, 'event_keys')

    def test_wrong_method_abi_is_never_normalized_to_a_double_getter(self):
        for field, value in [('method_return_type', '@'), ('method_encoding', '@16@0:8'),
                             ('method_argument_count', 3), ('method_argument_count', True)]:
            report = fixture(); event(report, 'drawable_presented')['provider'][field] = value
            self.refuse(report)

    def test_image_uuid_bounds_paths_and_types_are_strict(self):
        for key, value in [('class_name', 'x' * 256), ('class_name', '\ud800'),
                           ('implementation_image', '/System/Library/Synthetic'),
                           ('implementation_image', '..'), ('implementation_image', 'a\\b'),
                           ('implementation_image_uuid', '00000000-0000-0000-0000-000000000000'),
                           ('implementation_image_uuid', 'not-an-image-uuid')]:
            report = fixture(); event(report, 'drawable_presented')['provider'][key] = value
            self.refuse(report)

    def test_metadata_intervals_cannot_extend_past_their_event_or_precede_request(self):
        report = fixture(); p = event(report, 'drawable_acquired')['provider']
        p['observation_ended_uptime_seconds'] += 10
        self.refuse(report, 'provider_interval')
        report = fixture(); p = event(report, 'drawable_acquired')['provider']
        p['observation_began_uptime_seconds'] = 0
        self.refuse(report, 'acquisition_interval')
        report = fixture(); p = event(report, 'drawable_presented')['provider']
        p['observation_began_uptime_seconds'] = 0
        self.refuse(report, 'callback_provider_interval')

    def test_acquisition_is_required_unique_and_before_commit(self):
        report = fixture(); report['events'].remove(event(report, 'drawable_acquired'))
        self.refuse(report, 'missing_acquisition')
        report = fixture(); index = report['events'].index(event(report, 'drawable_acquired'))
        report['events'].insert(index, deepcopy(report['events'][index]))
        self.refuse(report, 'acquisition_order')
        report = fixture(); acquired = event(report, 'drawable_acquired')
        report['events'].remove(acquired); report['events'].insert(1, acquired)
        self.refuse(report, 'acquisition_order')

    def test_uikit_cannot_contain_provider_events_and_callback_bool_is_typed(self):
        report = fixture('UIKit'); report['events'].append(event(fixture(), 'drawable_acquired'))
        self.refuse(report, 'provider_mode')
        report = fixture(); event(report, 'drawable_presented')['same_object_as_acquisition'] = 1
        self.refuse(report, 'provider_object_match_type')

    def test_paired_reports_keep_context_and_trigger_guards(self):
        ui, metal = fixture('UIKit'), fixture('Metal')
        result = checker.assess_pair(raw(ui), raw(metal))
        self.assertIs(result['completed_record_consistent'], True)
        self.assertIs(result['provider_bindings_verified'], False)
        with self.assertRaisesRegex(checker.Refused, '^pair_trigger_mismatch$'):
            checker.assess_pair(raw(ui), raw(fixture('Metal', 'immediate')))

    def test_unknown_v2_checker_source_is_refused_before_execution(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'unknown.py'; path.write_text('raise RuntimeError("must not execute")')
            with patch.object(checker, 'CORE', None), patch.object(checker, 'CORE_PATH', path):
                with self.assertRaisesRegex(checker.Refused, '^core_source_identity$'):
                    checker.assess(raw(fixture()))

    def test_cli_retains_failed_report_and_has_no_acceptance(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'failed.json'
            report = fixture(); report['outcome'] = 'failed_or_stopped'
            data = raw(report); path.write_bytes(data)
            process = subprocess.run([sys.executable, str(HELPER), str(path)],
                                     capture_output=True, timeout=10)
            self.assertEqual(process.returncode, 2)
            self.assertEqual(path.read_bytes(), data)
            result = json.loads(process.stdout)
            self.assertEqual(result['reason'], 'run_incomplete')
            self.assertIs(result['provider_bindings_verified'], False)


if __name__ == '__main__':
    unittest.main()
