# UIKit/manual v2 control: recovered export is consistent

30 December 2026, Europe/Zagreb. This pass reads an existing export directly
from the iPad after the temporary Mac attachment became unavailable. It does
not launch the app, repeat a test, alter a device file or patch the runtime.
The exported run's recorded date is 29 December. The original MacWS freeze
remains unresolved.

## FACT — access failure and direct recovery

The Mac attachment initially reports 9,674 bytes but rejects direct reads with
EPERM. It later returns ENOENT. The subsequent file-location attachment is not
the JSON payload. The attempted Finder copy produced a file reference, not
report bytes; its ordinary URL resolution later fails. These are host access
failures, not test failures. The checker result `input_io_error` must not be
interpreted as an unsuccessful UIKit run.

A first direct USB read has no unique matching target, and a separate known-host
Wi-Fi SSH attempt fails. Neither produces a report or triggers a new workload.
After the user confirms reconnecting USB, one fresh USB-only SSH attempt uses
the existing strict host key, rechecks the uniquely matched iPad identity and
reads only the matching diagnostic app's existing
`tmp/PresentationComparison-v2.json`. Container metadata is used for selection;
other app contents are not read. The relay closes normally. Exit is zero,
stderr empty, with no automatic retry or app launch.

Exactly one data container matches and there are zero metadata errors. The
copied payload is 9,674 bytes, SHA-256
`babff0f6e2f2897914a5be7ab3c7775c01f8c5b5e22431a197f72cf534e6f95c`.
Transport-decoded bytes and the retained original match. The original clipboard
attachment's hash was never read: equal size alone does not establish byte
identity. The [public fixture](ipados-1641-v2-uikit-manual-20261230/README.md)
replaces only run UUIDs and normalizes serialization. No missing events are
inferred or added.

## FACT — actual control record

The unchanged checker returns exit 0 and `completed_record_consistent: true`
for mode UIKit, trigger manual, target device and bundle version 2. The report
identifies iPad13,6 / iPadOS 16.4.1 / 20E252, initial thermal state 0 and low-power
mode false. It has 22 events, zero dropped events, finished true and outcome
`two_frames_observed_and_confirmed`.

Frame 1 is requested and drawn with `red-green-blue-yellow`, then confirmed in
the app. A real background/foreground/active sequence follows. Manual arming
and the single manual request precede the frame-2 request and draw with
`blue-yellow-red-green`, followed by its own in-app confirmation. There is no
`run_failed`. This is a completed record for the frame-distinct UIKit control,
not a successful Metal return or a native MacWS display acceptance.

Seven snapshots record bounds `(0,0,1154,240)`, zero UIKit drawable dimensions,
window attachment, unhidden view/layer and alpha/opacity 1. Scene activation
states are integers, not null: active/inactive/background transitions are
recorded. In particular, the resign snapshot has application state 0 and scene
state 1. These are separately sampled, non-atomic properties; attachment and
visibility flags retained while backgrounded do not prove panel visibility.
The recorded visibility claims are the two in-app human confirmations, not
the draw callback alone.

## Verification and limits

Independent read-only review reruns the local checker and obtains the exact
saved assessment. A captured-record regression preserves the actual scene/
application-state combination and conservative output flags. The regression
does not execute UIKit or a GPU. Focused test receipts, fixture fingerprints
and shared-file checks are indexed in the JSON.

No app, checker or native runtime source changes. Earlier full-suite baseline
and Mac GPU evidence remain separate; they are not represented as a new iPad
Metal result. The checker keeps authenticity, device acceptance, physical Metal
presentation and original-freeze-fix flags false. Report origin is supported
by a direct read from the selected app container, not by cryptographic report
attestation. The earlier installed-code observation is dated separately.

At this control stage, the user confirms the iPad remains normal, unlocked and
charging. The subsequent finite Metal/manual and immediate runs are preserved
in the [separate comparison](ipados-1641-v2-metal-return-20261230.md), using the
same direct export-read path. They do not overwrite or relabel this recovered
UIKit witness as a Metal outcome.

[Machine-readable stage evidence](ipados-1641-v2-uikit-manual-20261230.json)
