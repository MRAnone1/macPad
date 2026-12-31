# Presentation diagnostic 3: drawable-provider observations

This separate diagnostic preserves version 2's two-frame UIKit/Metal fixture,
immediate/manual return triggers, lifecycle guards, exact GPU samples and
positive-presentation-time verdict. Its bundle ID is
`dev.macws.presentationcompare.diagnostic3`, display name **Presentation Diagnostic
3**, bundle version `3`, minimum iOS 16.4. Version 1 and 2 sources, checkers,
reports and installed apps remain separate. This is diagnostic instrumentation,
not a fix for the original MacWS display/freeze problem.

31 December 2026: iOS build/analyze and Simulator compilation succeed; 121
focused methods pass per repository. Copied-controller cases are 30/25 and
metadata-only cases 23. An unsigned IPA is prepared with verified entry bytes
and executable mode. No signing, installation or v3 iPad run has occurred.
See the [dated candidate evidence](../../docs/evidence/ipados-1641-provider-diagnostic-candidate-20261231.md).

## What the new observation means

A Metal acquisition records `drawable_acquired` with its run/frame, drawable ID
and provider dictionary. The presentation callback still reads `presentedTime`
then `drawableID` in the original order, before copying provider metadata. It
adds that dictionary and `same_object_as_acquisition` to `drawable_presented`.
The latter is an address-equality observation within this frame, not persistent
object-generation identity. No address is exported or later dereferenced. The
callback captures a scalar comparison token, not its acquired drawable, so it
does not retain that drawable in its own handler.

The metadata helper reports concrete class, the nearest existing
`presentedTime` method's encoding/return type/argument count, implementation
image basename and its loaded Mach-O UUID. It uses public Objective-C method
lists and superclass traversal, not a convenience lookup that might invoke
dynamic resolution. Unknown or ambiguous metadata remains explicit null with
a lookup status. It never invokes a getter to discover its provider, reads
instructions, strips authenticated pointers, hooks methods or invents times.
Normal `dladdr` failure remains unknown.

Observations have their own process-uptime span. Acquisition adds one device
`drawableID` getter and metadata lookup before encoding, and the callback adds
metadata work after its original getters. This perturbs diagnostic timing. The
method metadata is sampled after those getters: concurrent runtime changes
could mean it does not identify the implementation that served an earlier
read. Loaded UUID is image identity metadata, not a file hash or code signature.
A copied-method list can allocate before its count is checked; the helper's
limits bound subsequent processing, not that runtime allocation. Loaded-header
parsing trusts the normal own-process mapped header from `dladdr`; its separate
supplied-byte parser validates a caller-supplied extent.

Simulator builds do not call the device-only drawable-ID or presentation API.
Their acquisition ID is null and there are no presentation callbacks. Explicit
lower-capability checks must not become physical-device evidence.

## Report contract

Schema: `macws.presentation-comparison.v3`. Export filename:
`PresentationComparison-v3.json`. UIKit has no provider events. Metal has one
acquisition per requested frame before commit; callbacks retain their original
timestamp, numeric positive flag and callback-owned ID. A zero second time
still produces `failed_or_stopped`, without enabling a second confirmation.
No automatic retry, timer or extra drawable/command submission is added.

Each `provider` dictionary has these exact keys:

| Key | Meaning |
| --- | --- |
| `lookup_status` | `object_unavailable`, `class_unavailable`, `method_unavailable`, `image_unavailable`, `uuid_unavailable` or `resolved` |
| `class_name` | Bounded concrete class name, or null |
| `selector` | Always `presentedTime` |
| `method_encoding`, `method_return_type`, `method_argument_count` | Bounded actual metadata, or null |
| `implementation_image` | Basename only, or null |
| `implementation_image_uuid` | Nonzero canonical loaded-image UUID, or null |
| `observation_began_uptime_seconds`, `observation_ended_uptime_seconds` | This metadata observation's non-atomic span |

A provider name or UUID does not establish a driver bug, scanout, latency,
report authenticity or the original freeze's cause. Wrong method ABI is
recorded without invocation by the helper and must not be silently treated as
compatible metadata by the checker.

The v3 checker pins the unchanged v2 checker, validates new fields and linkage,
and then uses a private in-memory bridge to its original state/time guards.
It hashes the original v3 bytes and never writes an altered report. V1 and v2
checkers refuse this new schema. Failed reports remain failed; their retained
raw fields may still guide manual analysis.

## Offline build and checks

Build/analyze the ordinary unsigned iOS target with the full Xcode toolchain:

```sh
env DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer \
  xcodebuild -project MacWSPresentationCompare.xcodeproj \
  -scheme MacWSPresentationCompare -configuration Debug \
  -destination 'generic/platform=iOS' \
  -derivedDataPath /tmp/macws-presentation-v3-device \
  CODE_SIGNING_ALLOWED=NO build analyze
```

`python3 run_controller_state.py --output-dir /tmp/macws-controller-v3-new`
refuses unknown app/helper source hashes before compiler invocation or output.
It copies 14 actual controller methods into explicit Foundation stand-ins and
compiles both API branches. This exercises the real instrumented callback code
and metadata helper, with prescribed CPU sample inputs rather than a GPU.
The separate metadata harness executes inherited/missing/ambiguous method and
UUID-parser boundaries, checking that getters and dynamic resolvers never run.
No UIKit window, real lifecycle, display or iPad is exercised by these harnesses.

The app has the same two-frame cap and 256-event/1-MiB export limits as v2.
The host harnesses have checked in-main deadlines plus parent waits; an app
callback that never arrives is not automatically retried or timed out by this
version. Stop remains shareable and cannot cancel an already committed command.

Before any physical trial, use ordinary Apple signing and verify the installed
artifact. Establish a fresh responsive/unlocked/charging baseline, preserve
orientation/window size, and review one finite control at a time. No device
execution or accepted original-freeze fix is established by an offline build.
