# Exact v2 shader compiled and read back on the Mac

29 December 2026, Europe/Zagreb. The user reports that the iPad is unavailable.
This pass uses only the Mac. It establishes bounded offscreen shader/pipeline
and sample behavior; no iPad, drawable, UIKit lifecycle or display endpoint is
tested. The prepared v2 IPA and both app versions remain unchanged.

## FACT — exact source and separate bounded tool

The frozen v2 app source remains SHA-256
`9a3bb0c44e3146bcb847d04ca3a2cd80a5ceff5dfe30b2be68a62e9f22ce0c29`.
Two independent extractions decoded its three NSString/C string literals into
the same 517-byte [shader fixture](../../misc/presentation_lifecycle_v2_preview/palette-v2.metal),
SHA-256 `5948c264ddbb03ee2591c0fd57581511e2f48138794f4092c21abf4b7e6a375f`.
A host regression compares those exact decoded bytes to the fixture and refuses
unknown app source. This is source extraction, not a reconstruction of an OS
binary or a change to its ABI.

The [new Mac-only probe](../../misc/presentation_lifecycle_v2_preview/host_palette_probe_v2.m)
refuses any other input length/hash before asking for a Metal device. It binds
the same size and uint32 frame-number fragment arguments as the app and renders
into its own 64x64 private BGRA texture. It copies four interior pixels into
an owned 1,024-byte shared buffer. Samples are read only after successful GPU
completion. No IOSurface, drawable, window or device connection is used.
The old v1 probe and its shader profile are unchanged.

Each process can submit at most one command. A direct `_Exit(124)` handler is
armed for 15 seconds in main, with a separate eight-second GPU wait. The parent
bounds each process to 20 seconds, including launch. Startup before main is
outside the in-main timer. Timeouts cannot cancel committed GPU work. No
automatic retry, repeated getter polling or continuous rendering is present.
All actual runs below completed before their limits, and the processes ended.

## FACT — actual Mac GPU observations

The probe compiles with the matching full Xcode 27.3 Mac compiler and SDK,
ARC, warnings as errors and minimum macOS 13. Compiler exit is zero and both
output streams are empty. The reviewed source and binary are fingerprinted in
the JSON. The finite runs execute with ordinary host GPU access, whose need was
already distinguished from the restricted test environment in the
[v1 host evidence](ipados-1641-host-palette-runtime-20261123.md).
No system protection or device setting was changed.

| Mode | Encoded / expected frame | Actual observation | GPU commands |
| --- | --- | --- | --- |
| frame1 | 1 / 1 | Original four palette samples match | 1 |
| frame2 | 2 / 2 | Row-swapped palette samples match | 1 |
| wrong-frame2 | 1 / 2 | Actual frame-1 samples; frame-2 comparison correctly fails | 1 |
| clear-only | 2 / 2, no draw | Four opaque-black samples; palette comparison correctly fails | 1 |
| invalid-source | none | Actual Metal compile failure; no GPU command submitted | 0 |

Each mode exits zero for its prescribed positive or negative result. All four
submitted commands complete with status 4 and empty GPU error. The exact
frame-1 BGRA samples are `[0,0,255,255]`, `[0,255,0,255]`, `[255,0,0,255]`,
`[0,255,255,255]`. Frame 2 produces the latter two samples followed by the first
two. The wrong-frame control requires real frame-1 samples, not merely any
mismatch. The clear control requires real opaque black, not an uninitialized
buffer. The readback buffer begins with a nonzero sentinel.

The invalid-source control appends fixed invalid syntax after validating the
base fixture. It receives `MTLLibraryErrorDomain`, compile-failure code 3.
The report separately fingerprints base shader and actual compiler-input bytes;
the invalid compiler input is not mislabeled as the base fixture. It submits
zero commands and records no successful GPU execution.

Reports use schema `macws.host-palette-probe.v2`, scope
`macos-offscreen-v2-shader`, and keep device, UI-lifecycle, presentation and
freeze-fix flags false. The actual five outputs are each refused by the v2 app
report checker with `report_keys`. They cannot fill the missing frame-2 iPad
presentation record or become a synthetic substitute for it.

## FACT — boundary tests and verification

Five new host methods validate exact extraction, unknown-mode refusal,
changed/truncated/oversized shader refusal before Metal access, rejection of
the probe report as an app report, and the installed signal handler. For the
last test, a waiting FIFO is provided and SIGALRM is explicitly delivered after
the input-phase marker. Exit 124 produces no further log or report. This checks
the handler, not automatic 15-second timer accuracy or Foundation's exact read
position. The ordinary unit tests never execute a GPU mode.

All 94 focused methods pass in both repositories. Full suites retain the exact
same 43 historical Metal failure records, zero errors and 13 skips; current
totals and stream fingerprints are in the JSON. Runtime-switch audits,
protocol build/run, whitespace and shared-file parity also pass. No new full
suite failure is hidden or relabeled as success. The Mac GPU observations are
separate explicit runs, not a change to the restricted test baseline.

## THEORY — what remains on the iPad

This rules out a demonstrated syntax, frame-argument or four-sample palette
error on the recorded Mac path. It does not prove behavior on the iPad's OS,
GPU driver, actual drawable size or return-time display path. No conclusion
about an iPadOS driver defect follows. The unchanged prepared IPA still needs
ordinary signing, current installed-identity verification and a fresh
UIKit/manual control before the bounded Metal trigger comparison.

The original MacWS freeze remains unresolved. The iPad stays unavailable;
there is no new device readiness or native trust/ownership admission.

[Machine-readable observations and receipts](ipados-1641-v2-host-shader-20261229.json)
