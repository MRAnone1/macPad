# First supplied iPad presentation reports: UIKit completes, Metal return is unproven

28 December 2026, Europe/Zagreb. Scope: offline preservation and analysis of
user-supplied standalone v1 app exports. No device connection, new app execution,
runtime patch or deployment was performed during this analysis. The iPadOS
16.4.1 port remains unverified; the original MacWS freeze is not fixed or
reproduced by this trial.

## FACT — provenance and limits

The user reports installing the prepared comparison with Sideloadly and running
the tests. Three exports were supplied: the original UIKit record, a later
re-export of the same UIKit run with additional lifecycle events, and a distinct
Metal run. Original bytes are retained privately. The [published fixtures](ipados-1641-presentation-device-20261228/README.md)
replace only nonempty run UUIDs and normalize JSON serialization. The associated
JSON lists both original and fixture fingerprints.

Both reports identify target `device`, iPad13,6, iPadOS 16.4.1 / 20E252, bundle
version 1, initial thermal state 0 and low-power mode false. Different app-ready
events and run IDs are consistent with fresh launches; they are not proof of
installed binary identity. The prepared source SHA-256 remains
`b75c5296347ef4c6a3d464ea667413dd3bd6a96d3c654f2d8b3a0062bbdba0e7`.
The installed signed binary/profile, signing entitlements and post-trial crash
reports were not independently copied or verified. The reports do not establish
matching orientation, charging state or window geometry across modes. No new
jailbreak/rootfs/trust inventory was captured here; the earlier inventory must
not be treated as fresh authority for a native control or patch.

## FACT — copied runtime witness

UIKit records two requested/drawn frames and separate human color confirmations,
with a real background/active transition in between. Zero events are dropped.
The unchanged completed-record checker returns exit 0, with all authenticity,
device-acceptance and freeze-fix flags false.

Metal records successful setup, then command completion status 4, empty error,
and the exact four BGRA samples for both frames. Frame 1 reports a positive
presentation time and an in-app human confirmation. The copied frame-2 callback
fields are:

```json
{"event":"drawable_presented","frame":2,"presented_time":0,"positive_presented_time":0,"drawable_id":1}
```

The next and final event is `run_failed`, with the exact reason:

```text
Presentation callback has no positive presentation timestamp
```

Outcome is `failed_or_stopped`, with zero dropped events. There is no frame-2
in-app confirmation. The unchanged checker refuses both Metal alone and the
UIKit/Metal pair with exit 2, reason `run_incomplete`. This top-level refusal
does not hide the copied callback: it is preserved above and in the fixture.
In-memory negative controls that falsely promote the outcome, add a human
confirmation or force the positive flag still refuse the zero timestamp with
`presentation_value`. Those counterfactuals are tests, never runtime evidence.

## FACT — separate human observation and API contract

After sharing the Metal report, the user confirmed that the iPad continued to
respond normally and that all four fields remained visible after returning.
These are human observations outside the app report. They support visible
content and reported responsiveness during this trial, not a frame-2 identity
or a system-wide stability guarantee.

Apple documents [presentedTime](https://developer.apple.com/documentation/metal/mtldrawable/presentedtime)
as zero when the drawable has not presented or its frame was dropped. Its
[presentation-handler example](https://developer.apple.com/documentation/metal/mtldrawable/addpresentedhandler(_:))
reads the timestamp inside the callback, as this v1 source does at
`main.m:331–345`. The local SDK's `MTLDrawable.h` describes the same zero case.
This contract supports retaining the positive-time gate; no acceptance rule
was relaxed and no timestamp was invented or replaced with callback time.

Both frames use the identical shader and exact color samples (`main.m:180–182`
and `358`). Therefore the visible four-color image could be retained frame-1
contents. The user's observation does not contradict a dropped second frame.
Earlier conversational wording suggesting only an overly strict test was too
strong: the test correctly preserves an unproven second presentation.

## THEORY — producer boundary, not a proven cause

The source requests frame 2 synchronously inside becoming-active notification
handling (`main.m:279–281`, then `234`). A presentation associated with that
transition may be skipped. This is a timing theory, not proof of a UIKit,
MetalKit, driver or hardware defect. The report lacks settled layer/scene
visibility witnesses and distinct frame contents. Changing timing or accepting
zero merely to turn the result green would suppress the symptom.

The [next diagnostic specification](../ipados-1641-next-presentation-diagnostic.md)
keeps v1 intact and proposes distinguishable frame contents, bounded visibility
metadata and an immediate-versus-manual foreground comparison. It is a design,
not an implemented, built or device-accepted fix. No further iPad trial is
requested until that candidate and its local checks are ready.

## Verification and remaining acceptance

Five captured-record regressions exercise the saved UIKit result, unchanged
Metal refusal and counterfactual promotions. The existing synthetic checker
suite remains separate; neither suite executes an iPad GPU. Retained test
receipts, hashes and repository parity checks are listed in the JSON record.
The production app, completed-record checker, native runtime and historical
captures are unchanged. No sampler, debugger or new device process was started.
The original display/freeze issue and this device/build's final acceptance
remain open.
