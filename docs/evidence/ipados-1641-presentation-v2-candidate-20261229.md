# Frame-distinct return-trigger diagnostic: offline candidate ready

29 December 2026, Europe/Zagreb. Scope: offline source review, retained build
verification, host tests and unsigned packaging. No iPad was contacted and no
new GPU or Simulator runtime trial was performed. The original MacWS freeze
remains unresolved and this iPadOS 16.4.1 port remains unverified.

## FACT — why a separate candidate

The [28 December reports](ipados-1641-presentation-device-20261228.md) preserve
a completed UIKit record and a Metal failure after return. Both Metal commands
completed with matching samples, but frame 2 had `presented_time: 0`. The user
separately reported normal touch and visible color fields. Because v1 drew the
same picture twice, that observation could not identify a new second frame.
The original exports, v1 app, checker and source-pin profile are unchanged.

The [new standalone source](../../misc/presentation_lifecycle_v2_preview/main.m)
uses bundle ID `dev.macws.presentationcompare.diagnostic2`, version 2, minimum
iOS 16.4 and report schema `macws.presentation-comparison.v2`. Its source
SHA-256 is `9a3bb0c44e3146bcb847d04ca3a2cd80a5ceff5dfe30b2be68a62e9f22ce0c29`.
It is a diagnostic candidate, not a native runtime patch or an accepted fix.

Both UIKit and Metal now draw red/green over blue/yellow in frame 1 and
blue/yellow over red/green in frame 2. Metal receives the frame number as a
real fragment argument; readback compares the corresponding exact BGRA values.
The confirmation button names the expected arrangement. No changing UIKit
overlay is substituted for actual second-frame Metal pixels.

Both trigger modes use this same fixture and guards. Immediate mode requests
frame 2 inside the qualifying becoming-active notification. The default manual
mode arms one button after returning; a single active, attached-window tap
requests frame 2. Each process permits one run, at most two frames/commands,
one qualifying return, and no timer, automatic retry or continuous renderer.
Positive presentation time, completed GPU status and exact samples remain
required. Stop prevents new submissions but cannot cancel committed GPU work.

## FACT — metadata, report guards and independent review

Finite main-thread snapshots immediately surround request/commit and lifecycle
events. They retain their own observation interval, application state, window
attachment, optional scene state, view/layer visibility and geometry. These
getters are not queried on GPU callback threads. Callback-owned drawable
properties are copied inside their callbacks. Snapshots are not atomic proof
of eligibility; a missing scene is null, not fabricated active state.

Review caught a candidate state issue: a transient interruption after manual
arming could re-enable a stale return. The source now fails that run. A further
independent challenge found the first checker could restore an old return
through an extra complete background cycle. The final checker uses durable
first-return tracking and refuses another departure while still awaiting frame
2, whether before or after arming and in either trigger mode. All six reproduced
UIKit/Metal sequences now refuse `return_interrupted_before_frame2`. A positive
control permits lifecycle events after completion. These are candidate contract
corrections, not evidence about the cause of the original device failure.

The [v2 checker](../../misc/presentation_lifecycle_v2_preview/check_report.py)
strictly checks new schema/version, event shapes/types, trigger/snapshot
association, arrangements and actual frame-specific samples. It then reuses the
unchanged, hash-pinned v1 endpoint/lifecycle/positive-time checks through a
private in-memory normalization. No input report is rewritten or normalized
report exported. Results hash original input and retain false authenticity,
device-acceptance and freeze-fix flags. The v1 checker refuses the new schema.

## FACT — builds, analysis and package

Retained 28 December builds use Xcode 27.3 with signing disabled. The final
device source pin matches the source above. The arm64 build/analyze exits zero;
its one analyzer plist has zero diagnostics and no app-source compiler warning
or error is reported. Stderr is nonempty and contains CoreSimulator-service and
generic-destination metadata diagnostics. The original earlier source build
and the corrected source build are retained separately.

The final arm64 program is 183,248 bytes, SHA-256
`51908484a62d3f702adf03e5c55edb4fb63431fc2faf6567cf19a628b47ccada`, UUID
`26A5C4F6-6A48-3722-9EC7-E14FA6AC2A8D`. The Simulator product contains arm64
and x86_64 slices. Its build/analyze exits zero; the retained Simulator analyzer
plist is for x86_64 and has zero diagnostics. Do not describe this as analyzer
coverage of every Simulator slice. No Simulator was launched.

On 29 December the verified device app was packaged into an unsigned IPA:
39,669 bytes, SHA-256
`98ed02288c74c58b9b516e46c278a11515c9a5baa7656e831170465e7edfe12c`.
The three ZIP entries match the product exactly, CRC checks pass, the executable
has Unix mode 0755 and plist/PkgInfo have mode 0644. No signature directory or
embedded profile is present. An initial packaging attempt is retained privately;
the final package explicitly preserves source Unix modes. No app bundle or
compiled package is added to Git. Normal Apple signing and installed-artifact
verification remain pending.

## FACT — host verification and limits

All 89 focused methods pass in both publication layouts: 47 synthetic v1 report
checks, five captured-record regressions, six v1 controller integrations,
25 synthetic v2 report checks and six v2 controller integrations. The latter
runner copies 14 exact candidate methods and executes 27 device-API plus 24
Simulator-API scenarios against Foundation stand-ins. The API labels are host
preprocessor variants, not device or Simulator executions. Initialisation,
pipeline/shader creation, actual UIKit drawing, metadata getters and export are
excluded. The synthetic snapshot stand-in and prescribed fake-blit pixels
cannot establish actual layout or GPU behavior. A deferred-getter counterfactual
still fails the native cases. Existing output and unknown source are refused.

The final checker-source mutation exercise retains 12,278 invented inputs:
11,056 refused, 1,222 internally consistent, zero unexpected exceptions. Some
mutations remain consistent; this is not an authenticity check. The final v3
manifest matches the current checker and test bytes. Earlier attempts remain
available and are not substituted for the final source.

Full suites run 1,568 methods in the guide and 1,564 in macPad. Each retains the
exact same multiset of 43 historical Metal failure records as 26 December,
with zero errors and 13 skips. No new failure is introduced. These existing
[environment-dependent results](ipados-1641-host-palette-runtime-20261123.md)
are retained, not hidden as passing full suites. Runtime-switch audits,
protocol compilation/run and whitespace checks pass. Shared files are compared
byte-for-byte. The private receipts and fingerprints are indexed in the JSON.

## THEORY and next device boundary

An immediate return-time presentation may be skipped, but neither the original
report nor these host tests proves its cause. The [diagnostic instructions](../../misc/presentation_lifecycle_v2_preview/README.md)
begin with a fresh UIKit/manual control and preserve every result before any
Metal comparison. Matching fixture/context and fresh processes are needed for
the two trigger modes. One successful manual run cannot establish causality.

Current device readiness, ordinary signing, installed identity, actual shader
compilation, frame-specific visible output, Home/touch observations, post-trial
thermals and crash checks remain open. No old jailbreak/trust/boot/ownership
receipt grants admission for a native control or patch. A standalone comparison
success would still not certify the original MacWS display path or an alpha.

[Machine-readable evidence](ipados-1641-presentation-v2-candidate-20261229.json)
