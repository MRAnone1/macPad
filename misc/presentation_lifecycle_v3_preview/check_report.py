#!/usr/bin/env python3
"""Check v3 provider observations and reuse pinned v2 guards in memory only.

No input is rewritten, no report origin is attested, and unknown metadata is
not inferred from class names. A failed or zero-time report remains refused.
"""
from copy import deepcopy
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
import types

CORE_SHA256 = 'db1ace497f3b604d6c901e6759e26971b86eea7d76acda45175f4fab5b0945a2'
CORE_PATH = Path(__file__).resolve().parent.parent / 'presentation_lifecycle_v2_preview/check_report.py'
CORE = None
PROVIDER_KEYS = {'lookup_status', 'class_name', 'selector', 'method_encoding',
    'method_return_type', 'method_argument_count', 'implementation_image',
    'implementation_image_uuid', 'observation_began_uptime_seconds',
    'observation_ended_uptime_seconds'}
STATUSES = ('object_unavailable', 'class_unavailable', 'method_unavailable',
            'image_unavailable', 'uuid_unavailable', 'resolved')


class Refused(ValueError):
    """Unknown, inconsistent, incomplete or incompatible observations."""


def need(condition, reason):
    if not condition:
        raise Refused(reason)


def core():
    global CORE
    if CORE is None:
        try:
            with CORE_PATH.open('rb') as stream:
                raw = stream.read(65537)
        except OSError as exc:
            raise Refused('core_unavailable') from exc
        need(hashlib.sha256(raw).hexdigest() == CORE_SHA256, 'core_source_identity')
        module = types.ModuleType('pinned_v2_presentation_core')
        module.__file__ = str(CORE_PATH)
        exec(compile(raw, str(CORE_PATH), 'exec'), module.__dict__)
        CORE = module
    return CORE


def bounded_text(value, maximum):
    if type(value) is not str or not value or '\x00' in value:
        return False
    try:
        return len(value.encode('utf-8')) <= maximum
    except UnicodeEncodeError:
        return False


def provider(value, event_time, old):
    need(type(value) is dict and set(value) == PROVIDER_KEYS, 'provider_keys')
    status = value['lookup_status']
    need(type(status) is str and status in STATUSES, 'provider_status')
    need(value['selector'] == 'presentedTime', 'provider_selector')
    begin, end = (value[k] for k in ('observation_began_uptime_seconds',
                                    'observation_ended_uptime_seconds'))
    need(old.number(begin) and old.number(end) and begin <= end <= event_time,
         'provider_interval')
    rank = STATUSES.index(status)
    name = value['class_name']
    need(bounded_text(name, 255) if rank >= 2 else name is None, 'provider_class')
    method_fields = ('method_encoding', 'method_return_type', 'method_argument_count')
    if rank >= 3:
        encoding, result_type, count = (value[k] for k in method_fields)
        need(bounded_text(encoding, 511) and bounded_text(result_type, 63) and
             old.integer(count, 0, 4096), 'provider_method_metadata')
        # This version reviews the ordinary no-extra-argument double getter.
        # Wrong ABI is retained in raw evidence but cannot be normalized away.
        need(result_type == 'd' and count == 2 and
             re.fullmatch(r'd[0-9]+@0:[0-9]+', encoding) is not None,
             'provider_method_abi')
    else:
        need(all(value[k] is None for k in method_fields), 'provider_unknown_method')
    image = value['implementation_image']
    if rank >= 4:
        need(bounded_text(image, 4095) and image not in ('.', '..') and
             '/' not in image and '\\' not in image, 'provider_image')
    else:
        need(image is None, 'provider_unknown_image')
    uuid = value['implementation_image_uuid']
    if rank == 5:
        need(type(uuid) is str and re.fullmatch(
            r'[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}', uuid) is not None and
            uuid.replace('-', '').strip('0') != '', 'provider_uuid')
    else:
        need(uuid is None, 'provider_unknown_uuid')


def assess(raw, *, allow_simulator=False):
    v2 = core()
    old = v2.core()
    try:
        report = old.load(raw)
    except old.Refused as exc:
        raise Refused(str(exc)) from exc
    need(type(report) is dict and set(report) == old.TOP | {'trigger'}, 'report_keys')
    need(report['schema'] == 'macws.presentation-comparison.v3', 'report_schema')
    need(report['finished'] is True and
         report['outcome'] == 'two_frames_observed_and_confirmed', 'run_incomplete')
    need(report['mode'] in ('UIKit', 'Metal'), 'report_mode')
    need(report['target'] in ('device', 'simulator'), 'report_target')
    events = report['events']
    need(type(events) is list and 0 < len(events) <= old.MAX_EVENTS, 'event_count')
    normalized, acquisitions, requests, commits, observations = [], {}, {}, {}, []
    for event in events:
        need(type(event) is dict, 'event_type')
        name = event.get('event')
        need(type(name) is str, 'unknown_event')
        need(old.BASE <= set(event), 'event_keys')
        need(old.integer(event['frame'], 0, 2), 'frame_number')
        need(type(event['run']) is str and len(event['run']) <= 36, 'run_type')
        need(old.number(event['wall_seconds']) and old.number(event['uptime_seconds']), 'event_time')
        key = event['run'], event['frame']
        if name == 'frame_requested':
            requests[key] = event
        if name == 'drawable_acquired':
            need(report['mode'] == 'Metal', 'provider_mode')
            need(set(event) == old.BASE | {'drawable_id', 'provider'}, 'event_keys')
            need(key in requests and key not in acquisitions and key not in commits,
                 'acquisition_order')
            need(event['frame'] in (1, 2) and event['run'], 'acquisition_scope')
            if report['target'] == 'simulator':
                need(event['drawable_id'] is None, 'simulator_acquisition_id')
            else:
                need(old.integer(event['drawable_id']), 'acquisition_id')
            provider(event['provider'], event['uptime_seconds'], old)
            need(event['provider']['observation_began_uptime_seconds'] >=
                 requests[key]['uptime_seconds'], 'acquisition_interval')
            acquisitions[key] = event
            continue
        if name == 'command_commit':
            need(key in acquisitions, 'missing_acquisition')
            need(acquisitions[key]['provider']['observation_ended_uptime_seconds'] <=
                 event['uptime_seconds'], 'acquisition_interval')
            commits[key] = event
        item = deepcopy(event)
        if name == 'drawable_presented':
            need(report['mode'] == 'Metal' and report['target'] == 'device', 'provider_mode')
            need(set(event) == old.BASE | old.FIELDS[name] |
                 {'provider', 'same_object_as_acquisition'}, 'event_keys')
            need(key in acquisitions and key in commits, 'provider_callback_scope')
            need(type(event['same_object_as_acquisition']) is bool, 'provider_object_match_type')
            provider(event['provider'], event['uptime_seconds'], old)
            need(event['provider']['observation_began_uptime_seconds'] >=
                 commits[key]['uptime_seconds'], 'callback_provider_interval')
            acquired = acquisitions[key]
            observations.append({'run': event['run'], 'frame': event['frame'],
                'same_address_observed': event['same_object_as_acquisition'],
                'acquisition_id_matches_callback_id': acquired['drawable_id'] == event['drawable_id'],
                'acquisition': deepcopy(acquired['provider']), 'callback': deepcopy(event['provider'])})
            del item['provider']
            del item['same_object_as_acquisition']
        if name == 'app_ready':
            need(event.get('bundle_version') == '3', 'unsupported_bundle_version')
            item['bundle_version'] = '2'
        normalized.append(item)
    if report['mode'] == 'Metal':
        need(set(acquisitions) == set(commits) == set(requests), 'acquisition_coverage')
    else:
        need(not acquisitions and not observations, 'provider_mode')
    bridge = deepcopy(report)
    bridge.update(schema='macws.presentation-comparison.v2', events=normalized)
    try:
        result = v2.assess(json.dumps(bridge, allow_nan=False).encode('utf-8'),
                           allow_simulator=allow_simulator)
    except v2.Refused as exc:
        raise Refused(str(exc)) from exc
    result.update(schema='macws.presentation-record-assessment.v3',
                  input_sha256=hashlib.sha256(raw).hexdigest(),
                  v2_core_sha256=CORE_SHA256, provider_observations=observations,
                  provider_metadata_atomic=False, provider_bindings_verified=False)
    result['context']['bundle_version'] = '3'
    return result


def assess_pair(uikit_raw, metal_raw, *, allow_simulator=False):
    ui = assess(uikit_raw, allow_simulator=allow_simulator)
    metal = assess(metal_raw, allow_simulator=allow_simulator)
    need(ui['mode'] == 'UIKit' and metal['mode'] == 'Metal', 'pair_mode_order')
    need(ui['trigger'] == metal['trigger'], 'pair_trigger_mismatch')
    need(ui['target'] == metal['target'] and ui['context'] == metal['context'],
         'pair_context_mismatch')
    need(ui['run'].upper() != metal['run'].upper(), 'pair_run_reused')
    return {'schema': 'macws.presentation-pair-assessment.v3', 'reports': [ui, metal],
            'completed_record_consistent': True, 'compatible_reported_contexts': True,
            'device_acceptance': False, 'authenticity_verified': False,
            'human_review_required': True, 'original_freeze_fixed': False,
            'metadata_atomic': False, 'provider_bindings_verified': False}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--allow-simulator', action='store_true')
    parser.add_argument('reports', nargs='+', metavar='REPORT')
    args = parser.parse_args(argv)
    if len(args.reports) not in (1, 2):
        parser.error('supply one v3 report, or UIKit then Metal with the same trigger')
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
                  'human_review_required': True, 'original_freeze_fixed': False,
                  'provider_bindings_verified': False}
        status = 2
    print(json.dumps(result, sort_keys=True, indent=2, allow_nan=False))
    return status


if __name__ == '__main__':
    sys.exit(main())
