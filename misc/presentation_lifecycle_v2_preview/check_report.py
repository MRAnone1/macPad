#!/usr/bin/env python3
"""Check standalone v2 records offline; never attest origin or device acceptance.

New metadata, trigger order and frame-specific pixels are checked first. A
private in-memory normalization then reuses the exact pinned v1 state checker.
Input files and the installed app are never changed. Metadata is not atomic
proof that a drawable was eligible for presentation.
"""
from copy import deepcopy
import argparse
import hashlib
import json
from pathlib import Path
import sys
import types


CORE_SHA256 = 'bf343496502237a2cd9f19571cd20dfe0fcba09213628eabf93a38f637cf592e'
CORE_PATH = Path(__file__).resolve().parent.parent / 'presentation_lifecycle_preview/check_report.py'
CORE = None
ARRANGEMENTS = {1: 'red-green-blue-yellow', 2: 'blue-yellow-red-green'}
PIXELS = {1: [[0, 0, 255, 255], [0, 255, 0, 255], [255, 0, 0, 255], [0, 255, 255, 255]],
          2: [[255, 0, 0, 255], [0, 255, 255, 255], [0, 0, 255, 255], [0, 255, 0, 255]]}
ARRANGEMENT_EVENTS = {'frame_requested', 'uikit_draw', 'human_colors_visible'}
SNAPSHOT_FIELDS = {'point', 'lifecycle_name', 'observation_began_uptime_seconds',
    'observation_ended_uptime_seconds', 'application_state', 'window_attached',
    'scene_activation_state', 'view_hidden', 'view_alpha', 'layer_hidden',
    'layer_opacity', 'bounds_x', 'bounds_y', 'bounds_width', 'bounds_height',
    'drawable_width', 'drawable_height'}
MANUAL = {'manual_frame_armed', 'manual_frame_requested'}


class Refused(ValueError):
    """Missing, unknown, inconsistent or incomplete v2 evidence."""


def need(condition, code):
    if not condition:
        raise Refused(code)


def core():
    global CORE
    if CORE is None:
        try:
            with CORE_PATH.open('rb') as stream:
                raw = stream.read(65537)
        except OSError as exc:
            raise Refused('core_unavailable') from exc
        need(hashlib.sha256(raw).hexdigest() == CORE_SHA256, 'core_source_identity')
        module = types.ModuleType('pinned_v1_presentation_core')
        module.__file__ = str(CORE_PATH)
        exec(compile(raw, str(CORE_PATH), 'exec'), module.__dict__)
        CORE = module
    return CORE


def snapshot(event, old):
    need(event['point'] in ('request', 'commit', 'lifecycle'), 'snapshot_point')
    life = event['lifecycle_name']
    need(type(life) is str and (life in old.LIFECYCLE if event['point'] == 'lifecycle'
                              else life == ''), 'snapshot_lifecycle')
    start, end = (event[k] for k in ('observation_began_uptime_seconds',
                                    'observation_ended_uptime_seconds'))
    need(old.number(start) and old.number(end) and start <= end <= event['uptime_seconds'],
         'snapshot_interval')
    need(old.integer(event['application_state'], 0, 2), 'snapshot_application_state')
    for field in ('window_attached', 'view_hidden', 'layer_hidden'):
        need(type(event[field]) is bool, 'snapshot_boolean')
    scene = event['scene_activation_state']
    need(scene is None or old.integer(scene, -1, 2), 'snapshot_scene_state')
    for field in ('view_alpha', 'layer_opacity'):
        need(old.number(event[field]) and event[field] <= 1, 'snapshot_opacity')
    for field in ('bounds_x', 'bounds_y'):
        need(old.number(event[field], -sys.float_info.max), 'snapshot_position')
    for field in ('bounds_width', 'bounds_height', 'drawable_width', 'drawable_height'):
        need(old.number(event[field]), 'snapshot_size')


def assess(raw, *, allow_simulator=False):
    old = core()
    try:
        report = old.load(raw)
    except old.Refused as exc:
        raise Refused(str(exc)) from exc
    need(type(report) is dict and set(report) == old.TOP | {'trigger'}, 'report_keys')
    need(report['schema'] == 'macws.presentation-comparison.v2', 'report_schema')
    trigger, mode = report['trigger'], report['mode']
    need(type(trigger) is str and trigger in ('immediate', 'manual'), 'report_trigger')
    need(type(mode) is str and mode in ('UIKit', 'Metal'), 'report_mode')
    need(report['finished'] is True and report['outcome'] == 'two_frames_observed_and_confirmed',
         'run_incomplete')
    events = report['events']
    need(type(events) is list and 0 < len(events) <= old.MAX_EVENTS, 'event_count')
    fields = {name: set(extra) for name, extra in old.FIELDS.items()}
    for name in ARRANGEMENT_EVENTS:
        fields[name].add('arrangement')
    fields['run_started'].add('trigger')
    fields.update(ui_snapshot=SNAPSHOT_FIELDS, **{name: set() for name in MANUAL})

    # Validate every new/removed event too; normalization must not hide unknown
    # keys, bad types, out-of-scope events or malformed original observations.
    for event in events:
        need(type(event) is dict, 'event_type')
        name = event.get('event')
        need(type(name) is str and name in fields, 'unknown_event')
        need(set(event) == old.BASE | fields[name], 'event_keys')
        need(old.integer(event['frame'], 0, 2), 'frame_number')
        need(type(event['run']) is str and len(event['run']) <= 36, 'run_type')
        need(old.number(event['wall_seconds']) and old.number(event['uptime_seconds']), 'event_time')
        if name in ARRANGEMENT_EVENTS:
            need(event['frame'] in ARRANGEMENTS and
                 event['arrangement'] == ARRANGEMENTS[event['frame']], 'frame_arrangement')
        if name == 'run_started':
            need(event['trigger'] == trigger, 'started_trigger')
        if name == 'app_ready':
            need(event['bundle_version'] == '2', 'unsupported_bundle_version')
        if name == 'ui_snapshot':
            snapshot(event, old)
        if name == 'command_completed':
            expected = PIXELS.get(event['frame'])
            pixels = event['sample_bgra']
            need(expected is not None and type(pixels) is list and len(pixels) == 4 and
                 all(type(p) is list and len(p) == 4 and all(old.integer(c, 0, 255) for c in p)
                     for p in pixels) and pixels == expected, 'frame_pixels')

    current, run = 0, ''
    first_confirmed = background = returned = armed = requested = False
    first_return_seen = False
    normalized = []
    for index, event in enumerate(events):
        name, frame = event['event'], event['frame']
        previous = events[index - 1] if index else None
        following = events[index + 1] if index + 1 < len(events) else None
        if name == 'ui_snapshot':
            point = event['point']
            other = previous if point == 'lifecycle' else following
            expected = event['lifecycle_name'] if point == 'lifecycle' else {
                'request': 'frame_requested', 'commit': 'command_commit'}[point]
            need(other is not None and other['event'] == expected and
                 (other['run'], other['frame']) == (event['run'], frame), 'snapshot_association')
            if point == 'commit':
                need(mode == 'Metal', 'uikit_commit_snapshot')
            if mode == 'UIKit':
                need(event['drawable_width'] == 0 and event['drawable_height'] == 0,
                     'uikit_drawable_size')
            continue
        if name in old.LIFECYCLE:
            need(following is not None and following['event'] == 'ui_snapshot' and
                 following['point'] == 'lifecycle' and following['lifecycle_name'] == name,
                 'missing_lifecycle_snapshot')
            # Source draws or arms synchronously at its first qualifying return.
            # A later departure before frame 2 cannot revive that return, even
            # if a forged report postpones its manual arm until a second return.
            need(not (current == 1 and first_return_seen and
                      name in ('UIApplicationWillResignActiveNotification',
                               'UIApplicationDidEnterBackgroundNotification')),
                 'return_interrupted_before_frame2')
            if name in ('UIApplicationWillResignActiveNotification',
                        'UIApplicationWillEnterForegroundNotification'):
                returned = False
            elif name == 'UIApplicationDidEnterBackgroundNotification':
                background = first_confirmed and current == 1
                returned = False
            elif name == 'UIApplicationDidBecomeActiveNotification' and background:
                returned = current == 1 and first_confirmed
                first_return_seen = first_return_seen or returned
                background = False
        elif name == 'run_started':
            run = event['run']
        elif name in MANUAL:
            need(trigger == 'manual' and current == frame == 1 and event['run'] == run and
                 returned and first_confirmed, 'manual_scope')
            if name == 'manual_frame_armed':
                need(not armed and not requested and previous is not None and
                     previous['event'] == 'ui_snapshot' and previous['point'] == 'lifecycle' and
                     previous['lifecycle_name'] == 'UIApplicationDidBecomeActiveNotification',
                     'manual_arm_order')
                armed = True
            else:
                need(armed and not requested, 'manual_request_order')
                need(following is not None and following['event'] == 'ui_snapshot' and
                     following['point'] == 'request' and following['frame'] == 2,
                     'manual_request_association')
                requested = True
            continue
        elif name in ('frame_requested', 'command_commit'):
            point = 'request' if name == 'frame_requested' else 'commit'
            need(previous is not None and previous['event'] == 'ui_snapshot' and
                 previous['point'] == point, 'missing_endpoint_snapshot')
            if name == 'frame_requested':
                if frame == 2 and trigger == 'manual':
                    need(armed and requested, 'manual_frame_without_request')
                current = frame
        elif name == 'human_colors_visible' and frame == 1:
            first_confirmed = True
        normalized.append(deepcopy(event))

    need(trigger != 'manual' or armed and requested, 'manual_trigger_incomplete')
    # This bridge is internal only. It first validates v2's frame-specific
    # samples, then maps them to v1's fixed palette to reuse its endpoint,
    # lifecycle, typed flags, callback order and positive-time guards. Never
    # emit this synthetic normalized report as an original runtime artifact.
    for event in normalized:
        if event['event'] == 'app_ready':
            event['bundle_version'] = '1'
        if event['event'] == 'run_started':
            del event['trigger']
        if event['event'] in ARRANGEMENT_EVENTS:
            del event['arrangement']
        if event['event'] == 'command_completed':
            event['sample_bgra'] = deepcopy(old.EXPECTED_BGRA)
    legacy = {key: deepcopy(value) for key, value in report.items() if key != 'trigger'}
    legacy.update(schema='macws.presentation-comparison.v1', events=normalized)
    try:
        result = old.assess(json.dumps(legacy, allow_nan=False).encode('utf-8'),
                            allow_simulator=allow_simulator)
    except old.Refused as exc:
        raise Refused(str(exc)) from exc
    result.update(schema='macws.presentation-record-assessment.v2', trigger=trigger,
                  input_sha256=hashlib.sha256(raw).hexdigest(), core_sha256=CORE_SHA256,
                  metadata_atomic=False)
    result['context']['bundle_version'] = '2'
    return result


def assess_pair(uikit_raw, metal_raw, *, allow_simulator=False):
    ui = assess(uikit_raw, allow_simulator=allow_simulator)
    metal = assess(metal_raw, allow_simulator=allow_simulator)
    need(ui['mode'] == 'UIKit' and metal['mode'] == 'Metal', 'pair_mode_order')
    need(ui['trigger'] == metal['trigger'], 'pair_trigger_mismatch')
    need(ui['target'] == metal['target'] and ui['context'] == metal['context'],
         'pair_context_mismatch')
    need(ui['run'].upper() != metal['run'].upper(), 'pair_run_reused')
    return {'schema': 'macws.presentation-pair-assessment.v2',
            'completed_record_consistent': True, 'compatible_reported_contexts': True,
            'reports': [ui, metal], 'trigger': ui['trigger'], 'device_acceptance': False,
            'authenticity_verified': False, 'human_review_required': True,
            'original_freeze_fixed': False, 'metadata_atomic': False,
            'unverified': ['report authenticity', 'installed app identity', 'fresh processes',
                'matching orientation, geometry and charging state', 'Home/touch health',
                'post-trial thermal state and crash reports', 'cause of v1 zero timestamp']}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--allow-simulator', action='store_true')
    parser.add_argument('reports', nargs='+', metavar='REPORT')
    args = parser.parse_args(argv)
    if len(args.reports) not in (1, 2):
        parser.error('supply one v2 report, or UIKit then Metal with the same trigger')
    try:
        data = []
        for name in args.reports:
            with Path(name).open('rb') as stream:
                data.append(stream.read(1024 * 1024 + 1))
        result = (assess(data[0], allow_simulator=args.allow_simulator) if len(data) == 1 else
                  assess_pair(*data, allow_simulator=args.allow_simulator))
        status = 0
    except (OSError, Refused) as exc:
        result = {'completed_record_consistent': False,
                  'reason': str(exc) if isinstance(exc, Refused) else 'input_io_error',
                  'device_acceptance': False, 'authenticity_verified': False,
                  'human_review_required': True, 'original_freeze_fixed': False}
        status = 2
    print(json.dumps(result, sort_keys=True, indent=2, allow_nan=False))
    return status


if __name__ == '__main__':
    sys.exit(main())
