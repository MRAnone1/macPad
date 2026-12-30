# Both v2 Metal return triggers: visible row swap, missing timestamp

30 December 2026, Europe/Zagreb. Two explicitly requested finite v2 Metal runs
compare manual and immediate return triggers using the same app and diagnostic
fixture. Each report is retrieved directly over the selected USB connection.
No automatic retry, source patch or native control is used. These records do
not reproduce or fix the original MacWS freeze.

## FACT — controls and preserved reports

The [recovered UIKit/manual control](ipados-1641-v2-uikit-manual-20261230.md)
completes with separate confirmations of both arrangements. The user confirms
normal current operation, then performs one fresh-process Metal/manual run.
After its report is saved, the user performs one fresh-process Metal/On return
counter-run with the same requested orientation/window size. These are distinct
trigger experiments, not repeats intended to replace a failed record.

All three report contexts identify device iPad13,6, iPadOS 16.4.1 / 20E252,
bundle version 2, initial thermal state 0 and low-power mode false. UIKit and
both Metal modes report the same point bounds, 1154x240. The Metal request and
commit snapshots report app/scene active, window attached, unhidden view/layer,
alpha/opacity 1 and drawable size 2308x480 for both requested frames. These
separate snapshots are not atomic eligibility or panel-visibility proofs.
An intermediate drawable-size change during background transition is retained;
it is not attributed as a cause.

| Export | Events | Original bytes | Result |
| --- | --- | --- | --- |
| manual | 33 | 14,386 | Second presentation time zero; failed |
| immediate | 31 | 13,948 | Second presentation time zero; failed |

The [published fixtures](ipados-1641-v2-metal-return-20261230/README.md) replace
only run UUIDs and normalize serialization. Original bytes, receipts and hashes
remain privately retained. The unchanged completed-record checker refuses each
with exit 2, `run_incomplete`; UIKit/manual plus Metal/manual is likewise
refused. No fabricated success flags or human events are appended.

## FACT — GPU result and presentation callback

In each run, frame 1 completes with status 4, empty GPU error, exact original
palette samples, positive presentation time, drawable ID 0 and an in-app human
confirmation. Frame 2 also completes with status 4, empty error and exact
row-swapped BGRA samples:

```json
[[255,0,0,255],[0,255,255,255],[0,0,255,255],[0,255,0,255]]
```

This establishes actual iPad runtime compilation, pipeline execution and the
sampled contents of the second drawable texture for the recorded shader path.
It is not itself a scanout or presentation-time measurement. Each second
callback records `presented_time: 0`, `positive_presented_time: 0`, drawable
ID 1, followed by:

```text
Presentation callback has no positive presentation timestamp
```

Both outcomes remain `failed_or_stopped`, zero dropped events, with no second
in-app human-confirmation event. The timestamp gate is unchanged. The existing
[Apple contract](https://developer.apple.com/documentation/metal/mtldrawable/presentedtime)
does not make zero a positive presentation witness.

The manual frame-2 request is recorded about 7.464869 seconds after becoming
active; its commit about 7.467654 seconds after that event. The immediate
request is about 0.000587 seconds after becoming active and commit about
0.002911 seconds after it. These are differences between recorded process
event uptimes, not panel latency or isolated GPU execution duration. Their
contrast confirms that the immediate synchronous trigger is not necessary for
this zero-timestamp observation in v2. It does not prove that timing in general
is irrelevant or that the earlier v1 failure has the same cause.

## FACT — separate human observation

For manual, the user explicitly reports blue/yellow above red/green after the
second request and normal device operation. For immediate, the user likewise
reports the second arrangement visible and normal operation. This is stronger
visual differentiation than v1's identical first/second images. These human
observations remain separate from the failed machine timestamp records. They
do not cryptographically identify a particular drawable ID at a panel instant.

The evidence therefore supports a reported visible change alongside a missing
machine timestamp. It does not support calling these trials a reproduced
system freeze, silently accepting zero or declaring an Apple driver bug.

## FACT — post-trial health and validation

After both finite runs, a read-only public thermal query returns nominal twice.
A metadata-only scan of one selected CrashReporter directory examines 17 entries
and finds no recent filename matching the comparison app, SpringBoard,
backboardd or WindowServer since the chosen trial-time threshold. No report
contents are read. This is a scoped directory observation, not proof that the
entire system has no crashes or that a specific trigger is universally stable.
The SSH relay closes and no cleanup or service-control action is executed.

The existing source and checker remain unchanged. A captured-record regression
keeps both failed exports refused, including in-memory counterfactual success
flags and a forged second confirmation while the zero timestamp remains. Those
counterfactuals are tests only. Focused-test results and byte-identical shared
artifacts are indexed in the JSON. Earlier whole-suite failures remain separately
documented; no repeated full suite is needed for these data/fixture assertions.

## FACT — separate-process provider inventory

A metadata-only Python process loads Foundation, Metal, QuartzCore and MetalKit
without requesting a graphics device, drawable, getter invocation, debugger or
render. Registered classes include two `presentedTime` provider candidates:
`CAMetalDrawable` in QuartzCore and `MTKOffscreenDrawable` in MetalKit, both with
the observed double-return/two-argument Objective-C encoding. Loaded image
UUIDs and candidate-method image UUIDs are preserved in the JSON. These fill
part of the earlier direct-file identity gap for shared-cache frameworks.

This does **not** identify the class or implementation actually returned in the
app's callbacks. No code bytes are read, no pointer-authentication masking is
performed, and no getter is called on an object. The class name alone is not
a cause witness. An in-app class/provider observation is still needed before
selecting an exact implementation for further analysis or changing behavior.
The separate process exits normally with empty stderr and its USB relay closed.

The [next provider-observation specification](../ipados-1641-presentedtime-provider-observation.md)
preserves all rendering and timestamp guards while defining the missing actual
object/provider linkage. It is not implemented or a claimed fix in this pass.

## THEORY — next producing-layer distinction

Immediate-only scheduling is insufficient to explain the new manual witness.
The remaining boundary includes drawable presentation bookkeeping, callback
identity/property timing and background-related layer state. None is promoted
to cause. A foreground-only second-frame control would distinguish ordinary
second-frame behavior from the background transition. Provider identity is
needed before exact-binary analysis of a getter; no unknown private offset or
constant-return hook is justified by these records.

Device/port acceptance and the original freeze fix remain false. Further
graphics trials stop at this preserved comparison until the next controlled
diagnostic is prepared.

[Machine-readable comparison](ipados-1641-v2-metal-return-20261230.json)
