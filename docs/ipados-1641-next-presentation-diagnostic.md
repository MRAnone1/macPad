# Proposed second presentation diagnostic

**29 December implementation status:** the [separate v2 candidate](evidence/ipados-1641-presentation-v2-candidate-20261229.md)
implements this design and has completed offline source, build and host-test
checks. It is unsigned and has no device acceptance. The original dated design
below is retained as its scope and motivation.

28 December 2026. Design only. This does not change or replace the installed v1
app, its report schema/checker, or the native MacWS runtime. It is motivated by
the [preserved return-time zero-timestamp report](evidence/ipados-1641-presentation-device-20261228.md),
not by a proven root cause or an accepted freeze fix.

## Question and one-variable comparison

Does a single new drawable obtain a positive presentation time when the second
draw is explicitly requested after the user has returned, compared with the
current immediate request inside becoming-active notification handling?

Use a separately versioned app/report. Keep frame content, pixel format,
geometry, pipeline, sampling and command/presentation guards identical across
the two comparison modes. Only the trigger for frame 2 changes:

1. Immediate: request once inside the qualifying becoming-active notification,
   reproducing the current trigger.
2. Manual: becoming active only arms a **Draw second frame** button. One user
   tap while active and window-attached requests exactly one second frame.
   Do not add a sleep, timer, display polling, repeated requests or auto-retry.

Each mode requires a fresh process, initial human color/marker confirmation,
one background/active transition and at most two command buffers. A successful
manual run alone cannot establish that the trigger caused the v1 failure.
Preserve unsuccessful runs and observed Home/touch health separately.

## Distinguishable actual pixels

Draw a different palette arrangement for frame 2 in the Metal shader itself.
For example, frame 1 uses red/green over blue/yellow; frame 2 uses blue/yellow
over red/green. Apply the same distinction to UIKit for its control. Sample
the expected four frame-specific BGRA values after successful GPU completion.
Record the expected arrangement and ask the user to confirm that arrangement.
A UIKit label or overlay changing alone cannot prove new Metal contents.

Use this same diagnostic fixture in both trigger modes, rather than comparing
a changed fixture/manual draw against the old identical-fixture app. It is a
new baseline; do not relabel old v1 reports as successes under new criteria.

## Finite metadata and state invariants

Snapshot bounded scalar metadata at the main-thread frame request/commit and
at lifecycle edges: application state, window attachment, scene activation when
available, view/layer visibility, bounds, drawable size and monotonic time.
At callbacks copy only callback-owned data, time, drawable ID, command status
and actual samples. Associate snapshots with exact run/frame IDs; do not query
UIKit from GPU callback threads or retain drawable objects for later polling.
Metadata snapshots do not atomically prove presentation eligibility.

Keep the existing finite event/byte caps, one-run guard, stale-callback guards,
Stop behavior and no automatic callback deadline. Stop prevents new submission;
it does not cancel committed GPU work. Require successful completion and exact
frame-specific samples plus a finite positive presentation time before enabling
the corresponding success confirmation. A zero timestamp remains unproven.
Preserve failed callback data without a retry and permit sharing the report.

## Before any installation

- Define a distinct report schema/version and checker that the v1 checker
  refuses. Preserve type distinctions between integer flags and JSON booleans.
- Exercise both trigger modes, both callback orders, failed/zero-time callbacks,
  wrong-frame pixels, premature/duplicate taps, early background, Stop and stale
  callbacks under host stand-ins. Mark all such outputs synthetic.
- Compile/analyze with the supported host toolchain, pin source and unsigned
  product identities, and package separately for ordinary Apple signing.
- Independently verify the signed/installed candidate where access permits.
  Obtain current readiness before a finite UIKit-first device trial, then the
  paired Metal trigger comparison. Copy reports and human observations; never
  reuse old device/trust/ownership tokens as admission.

No device or native code changes are authorized by success in the offline
checker alone. Further MacWS compatibility work still needs a fresh inventory
and an exact-binary or copied-runtime cause witness.
