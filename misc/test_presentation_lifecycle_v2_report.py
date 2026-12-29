"""Invented v2 report contracts; these fixtures are not device evidence."""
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


HERE = Path(__file__).resolve().parent
HELPER = HERE / 'presentation_lifecycle_v2_preview/check_report.py'
SPEC = importlib.util.spec_from_file_location('presentation_v2_under_test', HELPER)
checker = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(checker)
OLD = checker.core()
RUN_UI = '11111111-2222-4333-8444-555555555555'
RUN_METAL = 'AAAAAAAA-BBBB-4CCC-8DDD-EEEEEEEEEEEE'
RESIGN = 'UIApplicationWillResignActiveNotification'
BACKGROUND = 'UIApplicationDidEnterBackgroundNotification'
FOREGROUND = 'UIApplicationWillEnterForegroundNotification'
ACTIVE = 'UIApplicationDidBecomeActiveNotification'


def fixture(mode='UIKit', trigger='immediate', *, presented_first=False, target='device'):
    """Invented, bounded event stream; never a recording from an iPad."""
    run = RUN_UI if mode == 'UIKit' else RUN_METAL
    events = []

    def add(name, frame=0, fields=None, identifier=run):
        tick = len(events) + 1
        value = {'event': name, 'run': identifier, 'frame': frame,
                 'wall_seconds': 1700000000.0 + tick, 'uptime_seconds': 100.0 + tick}
        value.update(fields or {})
        events.append(value)

    def snapshot(point, frame=0, name='', identifier=run, state=0):
        now = 100.0 + len(events) + 1
        add('ui_snapshot', frame, {'point': point, 'lifecycle_name': name,
            'observation_began_uptime_seconds': now - .02,
            'observation_ended_uptime_seconds': now - .01,
            'application_state': state, 'window_attached': True, 'scene_activation_state': 0,
            'view_hidden': False, 'view_alpha': 1.0, 'layer_hidden': False,
            'layer_opacity': 1.0, 'bounds_x': 0.0, 'bounds_y': 0.0,
            'bounds_width': 320.0, 'bounds_height': 240.0,
            'drawable_width': 640.0 if mode == 'Metal' else 0.0,
            'drawable_height': 480.0 if mode == 'Metal' else 0.0}, identifier)

    def lifecycle(name, state, frame=0, identifier=run):
        add(name, frame, {'application_state': state}, identifier)
        snapshot('lifecycle', frame, name, identifier, state)

    add('app_ready', fields={'machine': 'iPad13,6', 'os': '16.4.1',
        'os_build': 'Version 16.4.1 (Build 20E252)', 'bundle_version': '2',
        'target': target, 'presentation_callback_supported': int(target == 'device')}, identifier='')
    lifecycle(ACTIVE, 0, identifier='')
    add('run_started', fields={'mode': mode, 'trigger': trigger, 'thermal': 0, 'low_power': False})
    if mode == 'Metal':
        add('metal_setup_started')
        add('drawable_size_changed', fields={'width': 640, 'height': 480})
        add('metal_setup_finished', fields={'pipeline_ready': 1, 'error': ''})
    for frame in (1, 2):
        snapshot('request', frame)
        add('frame_requested', frame, {'arrangement': checker.ARRANGEMENTS[frame]})
        if mode == 'UIKit':
            add('uikit_draw', frame, {'arrangement': checker.ARRANGEMENTS[frame]})
        else:
            if target == 'simulator':
                add('presentation_callback_unavailable', frame, {'target': target})
            snapshot('commit', frame)
            add('command_commit', frame, {'drawable_width': 640, 'drawable_height': 480})

            def completed():
                add('command_completed', frame, {'status': 4, 'error': '',
                    'sample_bgra': deepcopy(checker.PIXELS[frame]), 'four_samples_match': True})

            def presented():
                add('drawable_presented', frame, {'presented_time': 150.0 + frame,
                    'positive_presented_time': 1, 'drawable_id': frame - 1})

            if target == 'device' and presented_first:
                presented()
            completed()
            if target == 'device' and not presented_first:
                presented()
        add('human_colors_visible', frame, {'arrangement': checker.ARRANGEMENTS[frame]})
        if frame == 1:
            lifecycle(RESIGN, 1, frame)
            lifecycle(BACKGROUND, 2, frame)
            lifecycle(FOREGROUND, 1, frame)
            lifecycle(ACTIVE, 0, frame)
            if trigger == 'manual':
                add('manual_frame_armed', frame)
                add('manual_frame_requested', frame)
    return {'schema': 'macws.presentation-comparison.v2', 'events': events,
            'mode': mode, 'trigger': trigger, 'finished': True,
            'outcome': 'two_frames_observed_and_confirmed', 'target': target,
            'presentation_callback_supported': int(target == 'device'),
            'dropped_events': 0, 'human_review_required': True}


def raw(report):
    return json.dumps(report, separators=(',', ':')).encode('utf-8')


def event(report, name, frame=None):
    return next(e for e in report['events'] if e['event'] == name and
                (frame is None or e['frame'] == frame))


class V2ReportTests(unittest.TestCase):
    def conservative(self, result):
        for field in ('authenticity_verified', 'device_acceptance', 'original_freeze_fixed',
                      'metadata_atomic'):
            self.assertIs(result[field], False)
        self.assertIs(result['human_review_required'], True)

    def refuse(self, report, code=None, **kwargs):
        with self.assertRaises(checker.Refused) as refusal:
            checker.assess(raw(report), **kwargs)
        if code:
            self.assertEqual(str(refusal.exception), code)

    def test_modes_triggers_and_both_callback_orders_have_only_record_success(self):
        for mode in ('UIKit', 'Metal'):
            for trigger in ('immediate', 'manual'):
                for first in (False, True):
                    with self.subTest(mode=mode, trigger=trigger, presented_first=first):
                        report = fixture(mode, trigger, presented_first=first)
                        before = deepcopy(report)
                        data = raw(report)
                        result = checker.assess(data)
                        self.conservative(result)
                        self.assertIs(result['completed_record_consistent'], True)
                        self.assertEqual(result['input_sha256'], hashlib.sha256(data).hexdigest())
                        self.assertEqual(result['context']['bundle_version'], '2')
                        self.assertEqual(report, before)

    def test_simulator_is_explicitly_lower_capability(self):
        for trigger in ('immediate', 'manual'):
            for mode in ('UIKit', 'Metal'):
                report = fixture(mode, trigger, target='simulator')
                self.refuse(report)
                result = checker.assess(raw(report), allow_simulator=True)
                self.conservative(result)
                self.assertIs(result['device_presentation_records_complete'], False)

    def test_v1_checker_refuses_v2_and_v2_refuses_v1(self):
        report = fixture()
        with self.assertRaises(OLD.Refused):
            OLD.assess(raw(report))
        del report['trigger']
        report['schema'] = 'macws.presentation-comparison.v1'
        self.refuse(report, 'report_keys')
        report['trigger'] = 'immediate'
        self.refuse(report, 'report_schema')

    def test_unknown_version_trigger_and_started_mismatch(self):
        for key, value in (('schema', 'macws.presentation-comparison.v3'),
                           ('trigger', 'retry'), ('trigger', True), ('trigger', [])):
            with self.subTest(key=key, value=value):
                report = fixture(); report[key] = value; self.refuse(report)
        report = fixture(); event(report, 'run_started')['trigger'] = 'manual'
        self.refuse(report, 'started_trigger')
        report = fixture(); event(report, 'app_ready')['bundle_version'] = '1'
        self.refuse(report, 'unsupported_bundle_version')

    def test_distinct_second_arrangement_is_mandatory_at_each_endpoint(self):
        for mode in ('UIKit', 'Metal'):
            names = ('frame_requested', 'human_colors_visible') + (('uikit_draw',) if mode == 'UIKit' else ())
            for name in names:
                report = fixture(mode)
                event(report, name, 2)['arrangement'] = checker.ARRANGEMENTS[1]
                self.refuse(report, 'frame_arrangement')

    def test_correct_frame_pixels_are_independent_of_match_flag(self):
        for frame in (1, 2):
            for value in (deepcopy(checker.PIXELS[3 - frame]), [[True, 0, 0, 255]] * 4,
                          [[255, 0, 0, 255.0]] * 4, [], None):
                with self.subTest(frame=frame, value=value):
                    report = fixture('Metal'); event(report, 'command_completed', frame)['sample_bgra'] = value
                    self.refuse(report, 'frame_pixels')

    def test_zero_second_time_and_forged_positive_flag_cannot_be_normalized_away(self):
        for trigger in ('immediate', 'manual'):
            for flag in (0, 1):
                report = fixture('Metal', trigger)
                event(report, 'drawable_presented', 2).update(presented_time=0, positive_presented_time=flag)
                self.refuse(report, 'presentation_value')

    def test_failed_report_is_refused_before_any_success_normalization(self):
        report = fixture('Metal'); report['outcome'] = 'failed_or_stopped'
        self.refuse(report, 'run_incomplete')

    def test_manual_events_are_required_unique_and_never_in_immediate(self):
        for missing in checker.MANUAL:
            report = fixture(trigger='manual')
            report['events'].remove(event(report, missing))
            self.refuse(report)
        for duplicate in checker.MANUAL:
            report = fixture(trigger='manual')
            e = event(report, duplicate); report['events'].insert(report['events'].index(e), deepcopy(e))
            self.refuse(report)
        report = fixture(trigger='manual'); report['trigger'] = 'immediate'
        event(report, 'run_started')['trigger'] = 'immediate'; self.refuse(report, 'manual_scope')

    def test_manual_request_cannot_precede_return_arm_or_first_confirmation(self):
        for before in ('manual_frame_armed', 'human_colors_visible', BACKGROUND):
            report = fixture(trigger='manual')
            request = event(report, 'manual_frame_requested'); report['events'].remove(request)
            target = event(report, before); report['events'].insert(report['events'].index(target), request)
            self.refuse(report)

    def test_manual_request_requires_its_exact_frame2_request_snapshot(self):
        report = fixture(trigger='manual')
        row = event(report, 'manual_frame_requested'); row['frame'] = 2
        self.refuse(report)
        report = fixture(trigger='manual')
        row = event(report, 'manual_frame_requested'); report['events'].remove(row)
        report['events'].insert(report['events'].index(event(report, 'frame_requested', 2)), row)
        self.refuse(report)

    def test_transient_inactivity_invalidates_armed_manual_return(self):
        report = fixture(trigger='manual')
        armed = event(report, 'manual_frame_armed')
        extra = []
        # A transient interruption is not another qualifying background/return.
        # Copy matching metadata only inside this synthetic negative control.
        for name, state in ((RESIGN, 1), (ACTIVE, 0)):
            original = event(report, name, 1)
            row = deepcopy(original)
            row['application_state'] = state
            snap = deepcopy(report['events'][report['events'].index(original) + 1])
            snap['application_state'] = state
            extra.extend((row, snap))
        index = report['events'].index(armed) + 1
        report['events'][index:index] = extra
        self.refuse(report, 'return_interrupted_before_frame2')

    def test_full_second_background_return_cannot_revive_manual_arm(self):
        report = fixture(trigger='manual')
        armed = event(report, 'manual_frame_armed')
        extra = []
        for name, state in ((RESIGN, 1), (BACKGROUND, 2), (FOREGROUND, 1), (ACTIVE, 0)):
            original = event(report, name, 1)
            row = deepcopy(original)
            row['application_state'] = state
            snap = deepcopy(report['events'][report['events'].index(original) + 1])
            snap['application_state'] = state
            extra.extend((row, snap))
        index = report['events'].index(armed) + 1
        report['events'][index:index] = extra
        self.refuse(report, 'return_interrupted_before_frame2')

    def test_second_return_before_manual_arm_or_immediate_request_is_impossible(self):
        for trigger in ('manual', 'immediate'):
            with self.subTest(trigger=trigger):
                report = fixture(trigger=trigger)
                extra = []
                for name, state in ((RESIGN, 1), (BACKGROUND, 2), (FOREGROUND, 1), (ACTIVE, 0)):
                    original = event(report, name, 1)
                    row = deepcopy(original)
                    row['application_state'] = state
                    snap = deepcopy(report['events'][report['events'].index(original) + 1])
                    snap['application_state'] = state
                    extra.extend((row, snap))
                if trigger == 'manual':
                    index = report['events'].index(event(report, 'manual_frame_armed'))
                else:
                    index = report['events'].index(event(report, 'frame_requested', 2)) - 1
                report['events'][index:index] = extra
                for tick, row in enumerate(report['events'], start=101):
                    row['uptime_seconds'] = float(tick)
                    row['wall_seconds'] = float(1700000000 + tick)
                    if row['event'] == 'ui_snapshot':
                        row['observation_began_uptime_seconds'] = tick - .02
                        row['observation_ended_uptime_seconds'] = tick - .01
                self.refuse(report, 'return_interrupted_before_frame2')

    def test_lifecycle_after_completed_second_frame_remains_permitted(self):
        for trigger in ('manual', 'immediate'):
            report = fixture(trigger=trigger)
            for name, state in ((RESIGN, 1), (BACKGROUND, 2), (FOREGROUND, 1), (ACTIVE, 0)):
                row = deepcopy(event(report, name, 1))
                row.update(frame=2, application_state=state)
                snap = deepcopy(report['events'][report['events'].index(event(report, name, 1)) + 1])
                snap.update(frame=2, application_state=state)
                report['events'].extend((row, snap))
            self.conservative(checker.assess(raw(report)))

    def test_lifecycle_and_endpoint_snapshots_are_required_unique_and_associated(self):
        for point in ('request', 'commit', 'lifecycle'):
            report = fixture('Metal')
            row = next(e for e in report['events'] if e['event'] == 'ui_snapshot' and e['point'] == point)
            report['events'].remove(row); self.refuse(report)
            report = fixture('Metal')
            row = next(e for e in report['events'] if e['event'] == 'ui_snapshot' and e['point'] == point)
            report['events'].insert(report['events'].index(row), deepcopy(row)); self.refuse(report)
        for key, value in (('run', RUN_METAL), ('frame', 2), ('lifecycle_name', BACKGROUND)):
            report = fixture()
            row = event(report, 'ui_snapshot'); row[key] = value; self.refuse(report)

    def test_snapshot_types_ranges_and_nonfinite_values(self):
        changes = [('point', 'callback'), ('point', []), ('application_state', True),
            ('application_state', 3), ('window_attached', 1), ('view_hidden', 0),
            ('layer_hidden', 1), ('scene_activation_state', True), ('scene_activation_state', 3),
            ('view_alpha', -1), ('view_alpha', 2), ('layer_opacity', '1'),
            ('bounds_width', -1), ('bounds_height', float('nan')), ('drawable_width', True),
            ('drawable_height', float('inf')), ('bounds_x', float('inf')),
            ('observation_began_uptime_seconds', -1), ('observation_ended_uptime_seconds', 1e9)]
        for field, value in changes:
            with self.subTest(field=field, value=value):
                report = fixture(); event(report, 'ui_snapshot')[field] = value; self.refuse(report)

    def test_snapshot_negative_positions_nullable_scene_and_nonatomic_state_are_not_presentation_proof(self):
        report = fixture()
        row = event(report, 'ui_snapshot')
        row.update(bounds_x=-5.0, bounds_y=-2.0, scene_activation_state=None,
                   application_state=1, window_attached=False)
        self.conservative(checker.assess(raw(report)))

    def test_uikit_cannot_claim_drawable_geometry_or_commit_snapshots(self):
        report = fixture(); event(report, 'ui_snapshot')['drawable_width'] = 10
        self.refuse(report, 'uikit_drawable_size')
        report = fixture(); row = next(e for e in report['events'] if e['event'] == 'ui_snapshot' and e['point'] == 'request')
        row['point'] = 'commit'; self.refuse(report)

    def test_unknown_top_event_or_snapshot_keys_are_not_discarded(self):
        for where in ('top', 'event', 'snapshot'):
            report = fixture()
            destination = report if where == 'top' else event(report, 'run_started' if where == 'event' else 'ui_snapshot')
            destination['unsupported'] = 1; self.refuse(report)

    def test_original_v1_typed_flags_callback_ids_and_endpoint_guards_still_apply(self):
        mutations = [('command_completed', 'status', True), ('command_completed', 'four_samples_match', 1),
                     ('drawable_presented', 'positive_presented_time', True),
                     ('drawable_presented', 'drawable_id', -1), ('metal_setup_finished', 'pipeline_ready', True)]
        for name, key, value in mutations:
            report = fixture('Metal'); event(report, name)[key] = value; self.refuse(report)
        report = fixture('Metal')
        event(report, 'drawable_presented', 2)['drawable_id'] = 0
        self.refuse(report, 'presentation_not_advanced')

    def test_parser_bounds_unknown_events_and_no_unhandled_input_exceptions(self):
        for data in (b'', b'null', b'[]', b'{', b'{} {}', b'\xff', b'[' * 40 + b'0' + b']' * 40,
                     b' ' * (1024 * 1024 + 1), b'{"x":1,"x":2}'):
            with self.subTest(prefix=data[:20]):
                with self.assertRaises(checker.Refused):
                    checker.assess(data)
        report = fixture(); report['events'] *= 20; self.refuse(report, 'event_count')
        report = fixture(); event(report, 'uikit_draw')['event'] = 'future_draw'; self.refuse(report, 'unknown_event')

    def test_unknown_core_source_is_refused_without_execution(self):
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder) / 'unknown_core.py'
            source.write_text('raise AssertionError("untrusted core executed")\n')
            with patch.object(checker, 'CORE', None), patch.object(checker, 'CORE_PATH', source):
                self.refuse(fixture(), 'core_source_identity')

    def test_pair_requires_same_trigger_context_distinct_runs_and_uikit_first(self):
        for trigger in ('immediate', 'manual'):
            self.conservative(checker.assess_pair(raw(fixture(trigger=trigger)), raw(fixture('Metal', trigger))))
        cases = [(fixture(), fixture('Metal', 'manual')), (fixture('Metal'), fixture()), (fixture(), fixture())]
        for first, second in cases:
            with self.assertRaises(checker.Refused):
                checker.assess_pair(raw(first), raw(second))
        first, second = fixture(), fixture('Metal')
        event(second, 'app_ready')['os_build'] = 'different'
        with self.assertRaises(checker.Refused):
            checker.assess_pair(raw(first), raw(second))

    def test_cli_keeps_inputs_original_and_returns_conservative_json(self):
        with tempfile.TemporaryDirectory() as folder:
            ui, metal = Path(folder) / 'synthetic-ui.json', Path(folder) / 'synthetic-metal.json'
            ui.write_bytes(raw(fixture())); metal.write_bytes(raw(fixture('Metal')))
            before = ui.read_bytes(), metal.read_bytes()
            completed = subprocess.run([sys.executable, str(HELPER), str(ui), str(metal)],
                capture_output=True, text=True, timeout=5, check=False)
            self.assertEqual(completed.returncode, 0, completed.stderr)
            self.conservative(json.loads(completed.stdout))
            self.assertEqual((ui.read_bytes(), metal.read_bytes()), before)
            missing = subprocess.run([sys.executable, str(HELPER), str(Path(folder) / 'missing')],
                capture_output=True, text=True, timeout=5, check=False)
            self.assertEqual(missing.returncode, 2)
            self.assertEqual(json.loads(missing.stdout)['reason'], 'input_io_error')


if __name__ == '__main__':
    unittest.main()
