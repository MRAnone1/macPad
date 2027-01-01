"""The known mismatch and unknown bytes must never authorize execution."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from misc import vnc_launch_preflight as gate

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]


def actual_pair(test):
    pointer = ROOT/'outputs/vnc-source-build-location.txt'
    hook = ROOT/'work/metal-preflight/runtime-fullframe-streamgate-20261009/libmachook_fullframe_streamgate_20261009_arm64.dylib'
    if not pointer.is_file() or not hook.is_file():test.skipTest('private retained binaries not distributed')
    binary = Path(pointer.read_text().strip())/'derived/Build/Products/Deployment/OSXvnc-server'
    if not binary.is_file():test.skipTest('private built candidate unavailable')
    return binary, hook


class PreflightTests(unittest.TestCase):
    def test_unknown_bytes_refused_without_any_subprocess(self):
        with patch.object(subprocess, 'run', side_effect=AssertionError('execution attempted')):
            result = gate.assess_pair(b'unknown', b'unknown')
        self.assertIs(result['launch_allowed'], False)
        self.assertEqual(result['reason'], 'unreviewed_candidate_identity')

    def test_exact_known_pair_has_five_mismatches_and_no_admission(self):
        binary, hook = actual_pair(self)
        with patch.object(subprocess, 'run', side_effect=AssertionError('execution attempted')):
            result = gate.assess_pair(binary.read_bytes(), hook.read_bytes())
        self.assertIs(result['launch_allowed'], False)
        self.assertEqual(len(result['offset_comparisons']), 5)
        self.assertTrue(all(not row['matches'] for row in result['offset_comparisons']))
        self.assertEqual(result['known_address_mismatch_count'], 6)
        scale = result['backing_scale_comparison']
        self.assertEqual(scale['candidate_offset'], 0x69a40)
        self.assertEqual(scale['hook_expected_offset'], 0x7a1e8)
        self.assertEqual(scale['candidate_store_instruction_offset'], 0xb078)
        self.assertEqual(scale['candidate_framebuffer_load_instruction_offset'], 0x9aa8)
        self.assertFalse(scale['matches'])
        self.assertIs(result['backing_scale_layout_established'], False)
        self.assertIs(result['actual_runtime_import_binding_verified'], False)
        self.assertEqual(result['device_mutations'], 0)

    def test_scale_witness_never_reported_for_unreviewed_bytes(self):
        result = gate.assess_pair(b'unknown', b'unknown')
        self.assertNotIn('backing_scale_comparison', result)
        self.assertNotIn('known_address_mismatch_count', result)

    def test_scale_report_is_owned_and_does_not_grant_layout_acceptance(self):
        binary, hook = actual_pair(self)
        result = gate.assess_pair(binary.read_bytes(), hook.read_bytes())
        result['backing_scale_comparison']['candidate_offset'] = 0
        again = gate.assess_pair(binary.read_bytes(), hook.read_bytes())
        self.assertEqual(again['backing_scale_comparison']['candidate_offset'], 0x69a40)
        self.assertFalse(again['launch_allowed'])
        self.assertFalse(again['backing_scale_layout_established'])

    def test_changed_hook_and_changed_candidate_fail_identity(self):
        binary, hook = actual_pair(self)
        raw = binary.read_bytes(); selected = hook.read_bytes()
        result = gate.assess_pair(raw, selected[:-1]+bytes([selected[-1]^1]))
        self.assertEqual(result['reason'], 'unreviewed_selected_hook_identity')
        result = gate.assess_pair(raw[:-1]+bytes([raw[-1]^1]), selected)
        self.assertEqual(result['reason'], 'unreviewed_candidate_identity')

    def test_cli_arbitrary_executable_input_is_data_not_a_program(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder); marker = path/'must_not_exist'; binary = path/'program'
            binary.write_text('#!/bin/sh\ntouch '+str(marker)+'\n'); binary.chmod(0o755)
            process = subprocess.run([sys.executable, str(HERE/'vnc_launch_preflight.py'),
                                      str(binary), '--hook', str(binary)], capture_output=True, timeout=10)
            self.assertEqual(process.returncode, 2)
            self.assertFalse(marker.exists())
            self.assertIs(json.loads(process.stdout)['launch_allowed'], False)


if __name__ == '__main__':unittest.main()
