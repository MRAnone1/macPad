#!/usr/bin/env python3
"""Compile selected, unchanged v2 candidate controller methods against synthetic Mac shims.

No UIKit, Simulator, GPU, iPad, network or installation is used. The required
output directory must be new; every generated input and raw result is retained.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys


APP_SHA256 = '9a3bb0c44e3146bcb847d04ca3a2cd80a5ceff5dfe30b2be68a62e9f22ce0c29'
METHODS = (
    ('record', '- (void)record:(NSDictionary *)event'),
    ('triggerName', '- (NSString *)triggerName'),
    ('drawSecondFrame', '- (void)drawSecondFrame'),
    ('modeChanged', '- (void)modeChanged'),
    ('startRun', '- (void)startRun'),
    ('requestFrame', '- (void)requestFrame:(NSUInteger)number'),
    ('paletteDrawnNumber', '- (void)paletteDrawnNumber:(NSUInteger)number'),
    ('frameObserved', '- (void)frameObserved:(FrameObservation *)frame'),
    ('confirmVisible', '- (void)confirmVisible'),
    ('lifecycle', '- (void)lifecycle:(NSNotification *)notification'),
    ('fail', '- (void)fail:(NSString *)message'),
    ('stopRun', '- (void)stopRun'),
    ('drawInMTKView', '- (void)drawInMTKView:(MTKView *)view'),
    ('drawableSizeWillChange', '- (void)mtkView:(MTKView *)view drawableSizeWillChange:(CGSize)size'),
)


class Refused(ValueError):
    pass


def need(condition, reason):
    if not condition:
        raise Refused(reason)


def fingerprint(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def extract_profile(raw):
    """Fixed known-source slicing, never a general Objective-C parser."""
    need(type(raw) is bytes and hashlib.sha256(raw).hexdigest() == APP_SHA256,
         'unsupported_app_source')
    text = raw.decode('utf-8')
    start = text.index('static NSDictionary *Event(')
    end = text.index('@interface PaletteView')
    frame = text[start:end].encode('utf-8')
    methods = {}
    for name, marker in METHODS:
        need(text.count(marker) == 1, 'method_anchor')
        first = text.index(marker)
        # This byte-pinned source profile has ordinary top-level method/end
        # boundaries. Refuse all other source versions before using the slices.
        candidates = [i for i in (text.find('\n- (', first + 1),
                                 text.find('\n@end', first + 1)) if i >= 0]
        need(bool(candidates), 'method_boundary')
        value = text[first:min(candidates)]
        need(value.rstrip().endswith('}'), 'method_ending')
        methods[name] = value.encode('utf-8')
    combined = b'\n'.join(methods.values()) + b'\n'
    return frame, combined, {name: fingerprint(value) for name, value in methods.items()}


def run_command(argv, folder, prefix, environment, timeout):
    stdout = folder / (prefix + '.stdout')
    stderr = folder / (prefix + '.stderr')
    timed_out = False
    with stdout.open('xb') as out, stderr.open('xb') as err:
        try:
            result = subprocess.run(argv, env=environment, stdout=out, stderr=err,
                                    timeout=timeout, check=False)
            status = result.returncode
        except subprocess.TimeoutExpired:
            timed_out = True
            status = None
    need(stdout.stat().st_size <= 1024 * 1024 and stderr.stat().st_size <= 1024 * 1024,
         prefix + '_output_limit')
    record = {'argv': [str(value) for value in argv], 'exit': status,
              'parent_wait_limit_seconds': timeout, 'parent_wait_timed_out': timed_out,
              'stdout': fingerprint(stdout.read_bytes()),
              'stderr': fingerprint(stderr.read_bytes())}
    with (folder / (prefix + '.receipt.json')).open('x') as stream:
        json.dump(record, stream, indent=2, sort_keys=True)
        stream.write('\n')
    need(not timed_out and status == 0, prefix + '_failed')
    return stdout.read_bytes()


def run(output, *, source=None, developer_dir='/Applications/Xcode.app/Contents/Developer'):
    here = Path(__file__).resolve().parent
    source = here / 'main.m' if source is None else Path(source)
    # Refuse unknown app bytes before creating files or starting any compiler.
    with source.open('rb') as stream:
        app = stream.read(65537)
    need(len(app) <= 65536, 'app_source_limit')
    frame, methods, identities = extract_profile(app)
    with (here / 'controller_state_harness.m').open('rb') as stream:
        template = stream.read(128 * 1024 + 1)
    need(len(template) <= 128 * 1024, 'harness_size')
    developer = Path(developer_dir).resolve(strict=True)
    compiler = developer / 'Toolchains/XcodeDefault.xctoolchain/usr/bin/clang'
    sdk = developer / 'Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk'
    need(compiler.is_file() and sdk.is_dir(), 'full_xcode_required')
    need(not os.environ.get('DYLD_INSERT_LIBRARIES'), 'injected_libraries_present')
    environment = dict(os.environ)
    environment.pop('SDKROOT', None)
    environment['DEVELOPER_DIR'] = str(developer)
    output = Path(output).absolute()
    output.mkdir(exist_ok=False)
    for name, raw in (('controller_frame.inc', frame), ('controller_methods.inc', methods),
                      ('controller_state_harness.m', template)):
        with (output / name).open('xb') as stream:
            stream.write(raw)
    manifest = {'schema': 'macws.controller-state-host-run.v2',
                'scope': 'host-copied-controller-v2-synthetic',
                'app_source': fingerprint(app), 'harness_source': fingerprint(template),
                'copied_methods': identities, 'copied_frame_and_event': fingerprint(frame),
                'device_acceptance': False, 'gpu_executed': False,
                'ui_lifecycle_observed': False, 'presentation_observed': False,
                'original_freeze_fixed': False, 'synthetic_inputs': True, 'ui_metadata_getters_executed': False,
                'excluded_app_methods': ['viewDidLoad', 'prepareMetal', 'snapshotAt:lifecycle:', 'shareReport:', 'PaletteView.drawRect:', 'AppDelegate'], 'variants': []}
    with (output / 'inputs.json').open('x') as stream:
        json.dump(manifest, stream, indent=2, sort_keys=True)
        stream.write('\n')
    for variant, name in ((0, 'device-api-branch'), (1, 'simulator-api-branch')):
        binary = output / name
        argv = [str(compiler), '-isysroot', str(sdk), '-fobjc-arc', '-fblocks',
                '-Wall', '-Wextra', '-Werror', '-mmacosx-version-min=13.0',
                '-DHOST_SIMULATOR_BRANCH=' + str(variant), '-I', str(output),
                '-framework', 'Foundation', '-framework', 'Metal', '-framework', 'QuartzCore',
                str(output / 'controller_state_harness.m'), '-o', str(binary)]
        run_command(argv, output, name + '-build', environment, 60)
        raw = run_command([str(binary)], output, name + '-run', environment, 20)
        try:
            report = json.loads(raw)
        except (ValueError, UnicodeError) as exc:
            raise Refused('invalid_native_summary') from exc
        need(type(report) is dict and
             report.get('schema') == 'macws.controller-state-native-summary.v2' and
             report.get('scope') == 'host-copied-controller-v2-synthetic' and
             report.get('synthetic_inputs') is True and report.get('variant') == name and
             report.get('passed') is True, 'wrong_summary_scope')
        cases = report.get('cases')
        need(type(cases) is list and len(cases) >= 10 and
             type(report.get('case_count')) is int and report['case_count'] == len(cases) and
             all(type(case) is dict and type(case.get('name')) is str and
                 case.get('passed') is True for case in cases) and
             len({case['name'] for case in cases}) == len(cases), 'native_cases_incomplete')
        for field in ('device_acceptance', 'gpu_executed', 'ui_lifecycle_observed',
                      'presentation_observed', 'original_freeze_fixed'):
            need(report.get(field) is False, 'acceptance_overclaim')
        manifest['variants'].append({'variant': name,
                                     'binary': fingerprint(binary.read_bytes()), 'summary': report})
    with (output / 'result.json').open('x') as stream:
        json.dump(manifest, stream, indent=2, sort_keys=True)
        stream.write('\n')
    return manifest


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output-dir', required=True, help='new directory; retained inputs and raw logs')
    parser.add_argument('--source', help='app source, restricted to the known v2 candidate hash')
    parser.add_argument('--developer-dir', default='/Applications/Xcode.app/Contents/Developer')
    args = parser.parse_args(argv)
    try:
        result = run(args.output_dir, source=args.source, developer_dir=args.developer_dir)
    except (OSError, Refused) as exc:
        print(json.dumps({'scope': 'host-copied-controller-v2-synthetic', 'completed': False,
                          'reason': str(exc) if isinstance(exc, Refused) else 'host_io_error',
                          'device_acceptance': False, 'gpu_executed': False,
                          'ui_lifecycle_observed': False, 'presentation_observed': False,
                          'original_freeze_fixed': False, 'synthetic_inputs': True}, sort_keys=True))
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main())
