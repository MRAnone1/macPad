# Presentation lifecycle comparison

Standalone Objective-C iOS application for comparing a UIKit presentation with a bounded MetalKit presentation using public APIs. The product is `MacWSPresentationCompare.app`, with bundle identifier `dev.macws.presentationcompare`, and supports iPhone and iPad on iOS/iPadOS 16.4 or later.

This project has no external dependencies, private frameworks, custom entitlements, or integration with the repository's installation scripts. Building it does not establish device display correctness, responsiveness, or performance. See the [dated evidence and acceptance record](../../docs/evidence/ipados-1641-presentation-comparison-20261122.md) for validation status and device-test limits.

## Build without installing

Use a full Xcode installation containing the required iOS SDK. Running a Simulator also requires an installed iOS Simulator runtime; compiling for a generic Simulator destination does not. The Command Line Tools installation alone is insufficient. Run these commands from this directory; adjust `DEVELOPER_DIR` if Xcode is installed elsewhere.

Simulator build:

```sh
env DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer \
  xcodebuild -project MacWSPresentationCompare.xcodeproj \
  -scheme MacWSPresentationCompare -configuration Debug \
  -destination 'generic/platform=iOS Simulator' \
  -derivedDataPath /tmp/macws-presentation-compare-simulator \
  CODE_SIGNING_ALLOWED=NO build
```

Unsigned device build for compile and link validation:

```sh
env DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer \
  xcodebuild -project MacWSPresentationCompare.xcodeproj \
  -scheme MacWSPresentationCompare -configuration Debug \
  -destination 'generic/platform=iOS' \
  -derivedDataPath /tmp/macws-presentation-compare-device \
  CODE_SIGNING_ALLOWED=NO build
```

These commands compile the app and do not install or launch it. An unsigned device product cannot be installed through the normal Xcode device workflow.

## Normal Apple signing and running

Open `MacWSPresentationCompare.xcodeproj` in Xcode, select the `MacWSPresentationCompare` scheme, and choose an iOS Simulator or an available device. For a device, configure your own development team under **Signing & Capabilities**. Automatic signing is the default; manual signing can instead be selected there with your own certificate and provisioning profile. No team, certificate, or profile is embedded in this project.

For a signed command-line build, use the device build command above, omit `CODE_SIGNING_ALLOWED=NO`, and supply `DEVELOPMENT_TEAM=YOUR_TEAM_ID`. Any account, profile creation, or device installation remains a normal Xcode operation. Record Simulator observations separately from physical-device acceptance.

## Finite paired trial

Physical-device acceptance remains pending. The [first user-supplied device reports on 28 December](../../docs/evidence/ipados-1641-presentation-device-20261228.md) include a completed UIKit record and a failed Metal return with a zero second presentation timestamp. The user reports visible fields and normal touch; identical frame contents cannot establish that the second drawable appeared. Keep this failure unchanged. When a further trial is prepared, use the same orientation, window size, charging state, and starting thermal state for both modes. The fixture has red and green above blue and yellow. The app uses application lifecycle notifications and permits one two-frame run per process launch.

1. Start with a fresh app process, select **UIKit**, and tap **Start**. The UIKit control does not initialize Metal.
2. When **Four colors visible** becomes available, inspect all four fields and tap it once. This records the first human confirmation.
3. Open Home and verify that Home and touch respond, then return to the app once. An actual `UIApplicationDidEnterBackgroundNotification` followed by becoming active permits frame 2; a brief inactive interruption alone does not.
4. Inspect the colors again, tap **Four colors visible** a second time, and select **Share report**. Save the UIKit report under a distinct name.
5. End that app process and launch a fresh one. Repeat the same sequence with **Metal** and save its report separately. Returning from Home resumes the existing run and does not create a fresh process.

There is no continuous renderer or automatic retry loop. Metal submits at most one command buffer for each of the two requested frames. The app has no automatic callback deadline. If a wait persists, use **Stop** while the app responds and share the incomplete report. Stop marks the run as stopped and prevents further frame submissions; it does not cancel a GPU command already committed. Late callback events may still be recorded. Record any Home or touch nonresponse and its time before considering another trial.

## Reading the report

The JSON report separates app events, GPU completion, drawable presentation, and human confirmation. A candidate completed trial needs `outcome: "two_frames_observed_and_confirmed"`, `dropped_events: 0`, one consistent run identifier, frame numbers 1 and 2, two `human_colors_visible` events, and the recorded background/active transition between frames. UIKit records `uikit_draw`; that draw callback alone does not establish visible output.

On a physical device, each Metal frame also requires a `command_completed` event with status 4 (`MTLCommandBufferStatusCompleted`) and `four_samples_match: true`, plus a `drawable_presented` event with a finite positive `presented_time` and `positive_presented_time: 1`. The drawable properties are read inside the presentation callback. A zero or nonfinite timestamp fails the run. Four interior BGRA samples establish the sampled texture contents; the separate human confirmations and Home/touch observations establish the visible and interactive part of this trial.

The Simulator build reports `target: "simulator"` and `presentation_callback_supported: 0`. Its SDK does not expose the device drawable presentation callback used here, so each Metal frame records `presentation_callback_unavailable` and permits human confirmation after GPU completion and pixel checks. It emits no substitute device presentation timestamp. A Simulator outcome can exercise the app flow and readback checks, but cannot satisfy the physical-device presentation requirement.

Reports retain at most 256 events and count later dropped events. Export refuses a JSON payload over 1 MiB. Review the OS/build metadata, target, mode, outcome, and event sequence before interpreting a report. A completed standalone trial does not establish that the original MacWS display stall is fixed; compare any reproduced symptom and system report by time in the dated acceptance record.

The unchanged v1 producer boxes three derived C expressions as `NSNumber` integers: `presentation_callback_supported` is `0/1`, and successful `pipeline_ready` and `positive_presented_time` are `1`. These are distinct from its genuine boolean fields such as `finished`, `human_review_required`, `low_power` and `four_samples_match`. The checker requires the exact corresponding JSON types. A local Foundation serialization witness and an arm64 iOS-target compiler AST confirm the boxing distinction; the user-supplied 28 December exports have the corresponding numeric and boolean types. This does not independently verify their installed producer. See the [23 November typing correction and host evidence](../../docs/evidence/ipados-1641-presentation-report-check-20261123.md).

## Local record check

`check_report.py` reads saved exports without changing them or contacting a device. It supports the published v1 schema and bundle version `1`. From this directory:

```sh
python3 check_report.py /path/to/PresentationComparison-UIKit.json
python3 check_report.py /path/to/PresentationComparison-UIKit.json /path/to/PresentationComparison-Metal.json
```

Supply UIKit first when checking a pair. Exit 0 means the completed records are internally consistent; exit 2 means refused, incomplete, unsupported, or unreadable input. The JSON result always has `device_acceptance: false`, `authenticity_verified: false`, `human_review_required: true`, and `original_freeze_fixed: false`. Even an entirely invented report can be internally consistent. This is not an authenticity check or a device acceptance gate.

The check requires both frame endpoints, both confirmations, a background/active transition, zero dropped events, exact typed fields, and matching pixel samples rather than trusting the summary flags alone. It permits either GPU/presentation callback order and does not sort event timestamps captured on different threads. Device presentations must have increasing positive times and drawable IDs across the two frames; IDs need not be adjacent. A later inactive/background transition invalidates an earlier return before frame 2. Input is bounded to 1 MiB, 256 events and 16 nesting levels. Unknown variants, duplicate JSON keys and nonfinite numbers are refused.

Simulator reports are refused by default. `--allow-simulator` permits checking their explicitly lower-capability record structure; it still grants no device acceptance. Pair checks compare reported target, machine, OS/build, bundle version, initial thermal state and low-power mode, and require distinct run UUIDs. These fields cannot prove report origin, installed app identity or fresh process launches. The current reports do not establish matching charging state, orientation, UIKit stage geometry, or Home/touch health; record and review those separately.

The [23 November host evidence](../../docs/evidence/ipados-1641-presentation-report-check-20261123.md) records synthetic negative tests and their limits. The [28 December captured-record regressions](../test_presentation_device_records.py) separately exercise run-ID-redacted user-supplied exports, keeping the failed Metal record refused even under counterfactual success flags or human-confirmation edits. Those in-memory counterfactuals are never device evidence. The [separate v2 candidate](../presentation_lifecycle_v2_preview/README.md) implements distinct frame contents and a one-variable return-trigger comparison with a new report schema. This v1 app and checker remain unchanged.

## Mac offscreen shader check

`host_palette_probe.m` is an explicit macOS command-line diagnostic using public Foundation and Metal. It compiles the frozen `palette-v1.metal` text through `newLibraryWithSource:options:nil:error:` and reads four interior pixels from one owned 64×64 BGRA texture. It creates no window or drawable. The frozen fixture is an exact 442-byte copy of the embedded v1 shader, SHA-256 `af321f16bea0209c1054a819bacd82dcd858eccc5a440b45621487e7b24ee379`. The probe refuses other input bytes. Recheck the current app source against this snapshot before applying the result to a later app revision.

From this directory, the tested build uses the full Xcode 26 SDK and linker together; adjust both paths for your installation:

```sh
/Applications/Xcode.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/bin/clang \
  -isysroot /Applications/Xcode.app/Contents/Developer/Platforms/MacOSX.platform/Developer/SDKs/MacOSX26.0.sdk \
  -fobjc-arc -Wall -Wextra -Werror -mmacosx-version-min=13.0 \
  -framework Foundation -framework Metal host_palette_probe.m \
  -o /tmp/macws_host_palette_probe
/tmp/macws_host_palette_probe palette-v1.metal valid
/tmp/macws_host_palette_probe palette-v1.metal invalid-source
/tmp/macws_host_palette_probe palette-v1.metal clear-only
```

The OS runtime compiler is used; the optional offline Xcode Metal Toolchain is not required. Ordinary Mac GPU access is required. In the tested Codex sandbox, Metal device creation returned nil; the same binary succeeded with ordinary host execution outside that sandbox.

Each mode is one process. Valid and clear-only submit one command buffer each; invalid-source submits none. Valid mode requires the four exact palette samples. Invalid-source appends fixed invalid syntax after checking the base fixture identity and requires a genuine Metal compile error. Its reported `shader_sha256` names the base fixture, not the deliberately modified compiler input. Clear-only requires four actual black samples and a failed palette comparison. Exit 0 means the selected mode produced its expected result, including the expected negative controls. It does not mean every mode rendered the palette.

A 15-second alarm covers work after the handler is installed in `main`; its handler exits directly without logging. Startup before that point is outside this timer. GPU completion has a separate eight-second wait; a parent may impose an additional launch/wait limit. Timing out does not cancel already committed GPU work. Samples are inspected only after successful completion. The report has a separate `macos-offscreen` scope and always keeps `device_acceptance`, `presentation_observed` and `original_freeze_fixed` false. The app report checker refuses this schema.

The [dated Mac runtime evidence](../../docs/evidence/ipados-1641-host-palette-runtime-20261123.md) includes actual GPU results, controls, deadline verification and the matched sandbox/host stock-test comparison. This establishes Mac shader/pipeline/readback behavior for the recorded source. iPad runtime compilation, MTKView lifecycle, drawable presentation, Home/touch response and the original freeze remain separate acceptance steps.

## Copied-controller state checks

`run_controller_state.py` copies twelve unchanged controller methods plus the original event helper and frame class from the reviewed v1 `main.m`. It refuses any other app-source SHA-256 before compiling or creating the output directory. The methods run on the Mac against explicit Foundation stand-ins for UIKit and the Metal objects they message. The helper does not change or rebuild the iPad app.

```sh
python3 run_controller_state.py --output-dir /tmp/macws-controller-state-new-attempt
```

The output directory must be new. It retains copied inputs, per-method hashes, compiler arguments, stdout/stderr, receipts and the combined result. Full Xcode is required; `--developer-dir` selects its Developer directory. An injected-library environment is refused. Builds use the matching compiler and SDK with ARC, blocks and warnings as errors. Each child has a ten-second in-main alarm; the parent bounds compile and run waits. Startup before the alarm is outside its scope.

Two host builds exercise the device and Simulator preprocessor branches. These are synthetic API variants, not device or Simulator executions. The current runs cover 17 and 15 cases: active-state start, one run, two requested frames, transient inactivity, missing confirmations, Stop, both callback orders, stale callbacks, bad status/prescribed pixels, missing resources, invalid presentation time and the event cap. Samples and callback times are supplied by stand-ins; no GPU or UIKit rendering happens here. The original async blocks still execute through the Mac main queue.

A getter sentinel records receiver access outside its synthetic callback lifetime. This is deliberately stricter than a general claim about real `MTLDrawable` getters. A test-only counterfactual adds a deferred getter access to a private copied include; the native cases then fail. This demonstrates test sensitivity, not reproduction of the archived iPad crash. The production app source remains unchanged.

Every output has scope `host-copied-controller-synthetic`; GPU execution, observed UI lifecycle, presentation, device acceptance and freeze-fix flags remain false. The app report checker refuses this schema. The [dated controller-state evidence](../../docs/evidence/ipados-1641-controller-state-20261226.md) records the copied-source identity, native cases and counterfactual. Real OS notification delivery, UIKit layout, driver lifetime and the visible iPad trial remain open.
