# Presentation diagnostic 2

Separately versioned offline candidate for the iPadOS 16.4.1 return-time
presentation investigation. Bundle identifier is
`dev.macws.presentationcompare.diagnostic2`, bundle version `2`, minimum iOS
16.4. The installed v1 app, its source and checker remain separate under
`../presentation_lifecycle_preview/`. A successful build or local record check
does not establish iPad display correctness or an original MacWS freeze fix.

The source and report checker have completed independent review. On 29 December
an unsigned IPA was packaged from the verified arm64 build, with CRC, exact entry
bytes and executable permissions checked. No signing, installation or device
execution was performed. Signed/installed artifact verification and a finite
physical trial remain pending. See the [dated candidate evidence](../../docs/evidence/ipados-1641-presentation-v2-candidate-20261229.md).

## Comparison and finite behavior

Choose UIKit or Metal and a second-frame trigger before Start. **Manual after
return** is the UI default. **On return** requests frame 2 immediately inside the
qualifying becoming-active notification. Manual mode only arms **Draw second
frame** after the first confirmed image and an actual background/active
transition. One active, window-attached tap then requests the second image.
The only A/B trigger difference is that immediate notification versus explicit
tap. Both modes use identical diagnostic image contents and guards.

Frame 1 has red/green above blue/yellow. Frame 2 has blue/yellow above red/green,
in the actual UIKit or Metal image rather than a label overlay. The Metal
fragment receives an explicit frame number; four readback samples are checked
against the corresponding arrangement. The confirmation button names the
expected arrangement. Each run needs its own fresh process.

At most two frames/command buffers may be requested. There is no retry, timer,
continuous rendering or drawable-getter polling. GPU completion, exact samples
and a finite positive presentation timestamp are all required before a physical
Metal frame can enable its confirmation. A zero timestamp remains a failed
observation. A transient inactivity after returning but before the manual
second draw fails the run; it does not rearm the button. A second background
cycle before frame 2 also fails. Early/duplicate manual taps cannot submit.

Stop prevents later submissions and success confirmations; it cannot cancel an
already committed GPU command. Failed and stopped runs remain shareable. As in
v1, late callback events can be retained without changing a finished or
different frame. Reports keep at most 256 events, count drops and refuse export
above 1 MiB. The app has no automatic callback deadline. Simulator compilation
uses the explicitly lower-capability branch without device presentation
callbacks and must never be assessed as physical-device presentation evidence.

## Report contract

The schema is `macws.presentation-comparison.v2`; reports are exported as
`PresentationComparison-v2.json`. The v1 checker refuses this schema. The new
checker must not rewrite old v1 reports or promote their failed outcomes.

All v1 top-level keys remain, plus `trigger` with string `immediate` or `manual`.
`app_ready.bundle_version` is `2`. All v1 event fields remain except:

- `run_started` adds `trigger`, matching the top-level selection.
- `frame_requested`, `uikit_draw` and `human_colors_visible` add `arrangement`:
  `red-green-blue-yellow` for frame 1 and `blue-yellow-red-green` for frame 2.
- `manual_frame_armed` and `manual_frame_requested` have only the ordinary base
  event keys. Both belong to frame 1; they precede the frame-2 request. They are
  absent in immediate mode.
- `ui_snapshot` adds the fields listed below. It immediately follows each
  lifecycle event, immediately precedes each `frame_requested`, and immediately
  precedes each Metal `command_commit`.

The ordinary base keys are `event`, `run`, `frame`, `wall_seconds` and
`uptime_seconds`. The presentation and completion callbacks copy only their
own callback-owned values before dispatching the event to the main queue; no
UIKit getters are queried on those callback threads.

`ui_snapshot` fields are:

| Field | Type/meaning |
| --- | --- |
| `point` | `request`, `commit` or `lifecycle` |
| `lifecycle_name` | Corresponding lifecycle event name, otherwise empty string |
| `observation_began_uptime_seconds`, `observation_ended_uptime_seconds` | Finite main-thread observation span; event time is captured separately afterwards |
| `application_state` | Integer UIKit application state |
| `window_attached` | JSON boolean |
| `scene_activation_state` | Integer scene state (including -1) or null when unavailable |
| `view_hidden`, `layer_hidden` | JSON booleans |
| `view_alpha`, `layer_opacity` | Finite numbers |
| `bounds_x`, `bounds_y` | Finite signed coordinates |
| `bounds_width`, `bounds_height` | Finite nonnegative extent |
| `drawable_width`, `drawable_height` | Finite extent, zero for UIKit |

An absent view before Metal preparation has no attached window and zero
geometry. These are bounded snapshots of properties, not atomic proof of
presentation eligibility. The app uses an AppDelegate window and may have no
window scene; null scene state must remain distinguishable from an active one.
Numeric derived flags retain the v1 Objective-C boxing distinction: capability
and positive-time flags are integer 0/1; genuinely typed BOOL fields remain
JSON booleans.

## Compile and analyze without installation

From this directory, with the full toolchain:

```sh
env DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer \
  xcodebuild -project MacWSPresentationCompare.xcodeproj \
  -scheme MacWSPresentationCompare -configuration Debug \
  -destination 'generic/platform=iOS' \
  -derivedDataPath /tmp/macws-presentation-v2-device \
  CODE_SIGNING_ALLOWED=NO build analyze
```

The private validation records preserve the first build and a second build
after review found and corrected a candidate manual-return state guard. The
final source-pin build/analyze succeeds for arm64 with no app compiler warnings
or analyzer diagnostics. Its stderr is not empty: Xcode emits CoreSimulator
service and generic-destination metadata diagnostics. This is compilation and
static analysis only; the embedded Metal shader is compiled by Metal at app
runtime and has not executed on an iPad here.

## Copied-controller host checks

`run_controller_state.py` accepts only this reviewed candidate's exact source
hash before creating output or invoking a compiler. It is a new v2 profile;
the v1 runner and its source pin are unchanged. It copies 14 methods plus the
actual event/arrangement helpers and frame class from `main.m`, then executes
them on the Mac with explicit Foundation stand-ins.

```sh
python3 run_controller_state.py --output-dir /tmp/macws-controller-v2-new-attempt
```

From the repository root, run the Python integration and report checks with
`python3 -m unittest misc.test_presentation_controller_state_v2 misc.test_presentation_lifecycle_v2_report -v`.

The device-API branch passes 27 synthetic cases; the Simulator-API branch
passes 24. Cases include immediate and manual sequencing, early/duplicate taps,
both callback orders, wrong first-frame samples on frame 2, interrupted and
repeated returns, detached windows, Stop, stale callbacks and zero presentation
time. Six Python integration methods check exact source slicing, refusal of
unknown source before compiler/output, native branch results and scope,
preservation of existing output, and a deferred-getter counterfactual.

Initialization, actual shader/pipeline creation, UIKit drawing, export and
`snapshotAt:lifecycle:` are excluded. The snapshot method is an explicit
synthetic stand-in. No real window/layer/scene getter or layout is tested.
The fake blit supplies prescribed CPU samples according to the actual frame
binding; it does not render the Metal shader. All outputs carry
`host-copied-controller-v2-synthetic` scope and false UI/GPU/presentation/device
and freeze-fix acceptance flags. A ten-second in-main alarm and bounded parent
waits protect the native run; startup before that alarm is outside its scope.
No output directory is overwritten. These checks cannot replace a finite
visible device trial and independent health observations.

## Offline report checking

From this directory, `python3 check_report.py REPORT.json` checks one completed
v2 export; two paths check UIKit then Metal with the same trigger and matching
reported context. Simulator reports are refused unless `--allow-simulator` is
explicit. These checks never grant authenticity, device acceptance or a freeze
fix, and are not a causal comparison of immediate versus manual Metal runs.

The helper requires the unchanged v1 checker at the sibling path
`../presentation_lifecycle_preview/check_report.py` with its pinned SHA-256.
It validates v2 trigger order, metadata shapes and association, arrangements,
and actual frame-specific pixels first. An internal, unexported in-memory
normalization then reuses the existing v1 endpoint, lifecycle, type and positive
timestamp guards. No source report is rewritten; results hash the original v2
bytes. New schema/version and malformed or failed reports remain refused.

## Mac-only exact shader check

`palette-v2.metal` is the exact 517-byte decoded shader from this pinned app
source, with SHA-256
`5948c264ddbb03ee2591c0fd57581511e2f48138794f4092c21abf4b7e6a375f`.
The separately scoped `host_palette_probe_v2.m` refuses other input bytes. With
the full Xcode compiler and matching Mac SDK, it can be built from this folder:

```sh
/Applications/Xcode.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/bin/clang \
  -isysroot /Applications/Xcode.app/Contents/Developer/Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk \
  -fobjc-arc -Wall -Wextra -Werror -mmacosx-version-min=13.0 \
  -framework Foundation -framework Metal host_palette_probe_v2.m \
  -o /tmp/macws_host_palette_probe_v2
/tmp/macws_host_palette_probe_v2 palette-v2.metal frame1
/tmp/macws_host_palette_probe_v2 palette-v2.metal frame2
/tmp/macws_host_palette_probe_v2 palette-v2.metal wrong-frame2
/tmp/macws_host_palette_probe_v2 palette-v2.metal clear-only
/tmp/macws_host_palette_probe_v2 palette-v2.metal invalid-source
```

Each mode is one explicit Mac process, at most one offscreen GPU command and
four pixel samples. `frame1` and `frame2` require their distinct expected
palettes. `wrong-frame2` binds frame 1 but compares against frame 2 and requires
that mismatch; `clear-only` requires opaque black and a failed palette match;
`invalid-source` requires a real Metal compile error and submits no command.
Exit 0 means that mode's prescribed positive or negative result was observed.

An in-main 15-second alarm and an eight-second GPU wait bound the work after
the handler is installed. Startup is outside that alarm; callers can impose a
parent launch/wait bound. Timeouts do not cancel committed GPU work. No window,
drawable, UIKit or iPad is used. Actual successful runs and scope limits are
recorded in the [dated Mac shader evidence](../../docs/evidence/ipados-1641-v2-host-shader-20261229.md).
These reports are deliberately refused by the app checker.

From the repository root, `python3 -m unittest misc.test_presentation_v2_host_shader -v`
checks extraction and refusal/deadline-handler boundaries without asking for
a Metal device. The actual GPU runs remain separate explicit observations.

## Next physical trial

Keep the installed v1 app and its reports. Install the separately identified
diagnostic through ordinary Apple signing. Before starting, establish the current
installed artifact and a responsive, unlocked, charging iPad; record orientation
and window size. Begin with UIKit and the default **Manual after return**:

1. Start a fresh process and confirm red/green above blue/yellow.
2. Open Home, verify Home/touch response and return once.
3. Tap **Draw second frame** once, then confirm blue/yellow above red/green.
4. Share the v2 report and record device health separately. A failed run should
   be preserved without retrying automatically.

Only after reviewing that control should the bounded Metal comparisons proceed,
with a fresh process and the same fixture/context for each trigger. A new
inactive interruption after return ends the run. Stop if needed while the app
responds and preserve the incomplete report. No repeated stress loop is part of
this diagnostic. A successful standalone result still does not establish the
original MacWS runtime's correctness.
