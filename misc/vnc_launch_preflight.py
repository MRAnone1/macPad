#!/usr/bin/env python3
"""Read-only refusal gate for the current unverified VNC/adapter pair.

There is deliberately no launch, signing, debug-admission or force option.
Static metadata and the copied exact-hook witness cannot grant device acceptance.
"""
import argparse
import hashlib
import json
import sys

if __package__:
    from . import vnc_candidate_inspection as candidate
else:
    import vnc_candidate_inspection as candidate

HOOK_SHA256 = 'bcd544a537fc81cbc16ec3fb8de2c7677708d35ada10c0caf044ba83f005340b'
HOOK_BYTES = 1422432
HOOK_UUID = '2552c7f2-0946-3525-9771-d6d48b44c0e9'
EXPECTED_OFFSETS = {
    '_refreshCallback': 0xd114,
    '_rfbGetFramebuffer': 0xd9d4,
    '_rfbGetFramebufferUpdateInRect': 0xdc28,
    '_rfbSendFramebufferUpdate': 0x14e38,
    '_rfbScreen': 0x79bf8,
}


def assess_pair(candidate_raw, hook_raw):
    result = {'schema': 'macws.vnc-launch-preflight.v1', 'scope': 'read-only-static-refusal-gate',
              'launch_allowed': False, 'server_executed': False, 'device_mutations': 0,
              'runtime_compatibility_verified': False, 'device_acceptance': False,
              'original_freeze_fixed': False}
    try:
        inspection = candidate.assess_candidate(candidate_raw)
        candidate.need(type(hook_raw) is bytes and len(hook_raw) == HOOK_BYTES and
                       hashlib.sha256(hook_raw).hexdigest() == HOOK_SHA256,
                       'unreviewed_selected_hook_identity')
    except candidate.Refused as error:
        result['reason'] = str(error)
        return result
    comparisons = []
    for name, expected in EXPECTED_OFFSETS.items():
        symbol = inspection['selected_defined_symbols'][name]
        actual = symbol['image_relative_offset'] if symbol is not None else None
        comparisons.append({'symbol': name, 'hook_expected_offset': expected,
                            'candidate_offset': actual, 'matches': actual == expected})
    result.update(candidate_sha256=inspection['file_sha256'], candidate_UUID=inspection['UUID'],
                  selected_hook_sha256=HOOK_SHA256, selected_hook_UUID=HOOK_UUID,
                  copied_constructor_witness_offset=0xb1e4,
                  offset_comparisons=comparisons,
                  backing_scale_layout_established=False,
                  actual_wrapper_behavior_review_complete=False,
                  actual_runtime_import_binding_verified=False,
                  reason='adapter_layout_incompatible_or_unreviewed')
    # Even coincident addresses would not establish layout/ABI or an execution
    # profile. A future admitted pair requires a separately reviewed profile.
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('candidate')
    parser.add_argument('--hook', required=True)
    args = parser.parse_args(argv)
    try:
        result = assess_pair(candidate.read_file(args.candidate), candidate.read_file(args.hook))
    except (OSError, candidate.Refused) as error:
        result = {'schema': 'macws.vnc-launch-preflight.v1', 'launch_allowed': False,
                  'reason': str(error) if isinstance(error, candidate.Refused) else 'input_io_error',
                  'server_executed': False, 'device_mutations': 0, 'device_acceptance': False,
                  'original_freeze_fixed': False}
    print(json.dumps(result, indent=2, sort_keys=True, allow_nan=False))
    return 2  # This profile cannot authorize execution.


if __name__ == '__main__':sys.exit(main())
