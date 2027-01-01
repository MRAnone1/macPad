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
# Exact-candidate instruction witness, not a symbol-name guess or a patch
# address. rfbScreenInit+0x6c stores the backingScaleFactor result as d0;
# +0x94 stores double 1.0 on the fallback path. Both address base+0x69a40.
# assess_candidate pins the complete binary before this metadata is reported.
BACKING_SCALE_WITNESS = {
    'hook_expected_offset': 0x7a1e8,
    'candidate_offset': 0x69a40,
    'candidate_store_instruction_offset': 0xb078,
    'candidate_fallback_store_instruction_offset': 0xb0a0,
    'candidate_framebuffer_load_instruction_offset': 0x9aa8,
    'storage_bytes': 8,
    'matches': False,
    'evidence_kind': 'exact-binary-disassembly',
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
                  backing_scale_comparison=dict(BACKING_SCALE_WITNESS),
                  known_address_mismatch_count=sum(not row['matches'] for row in comparisons) +
                      int(not BACKING_SCALE_WITNESS['matches']),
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
