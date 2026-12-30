# Existing UIKit/manual v2 export recovered directly

Recovered 30 December 2026 from the test app's existing temporary export. The
run's own wall-clock fields date it to 29 December. No app launch or test rerun
was requested to retrieve it.

`record.json` preserves all decoded fields and event ordering. Only nonempty
run UUIDs are replaced with one fixed placeholder; JSON serialization is
normalized. Original bytes and their hash are retained privately and indexed
in the [stage evidence](../ipados-1641-v2-uikit-manual-20261230.json).

There are 22 events, two frame-specific in-app human confirmations, one real
background/active transition and one manual arm/request for frame 2. The
unchanged v2 checker accepts completed-record consistency only. Device and
original-freeze acceptance remain false.

The expired clipboard attachment was 9,674 bytes, as is the recovered export.
Its original hash was never read, so byte identity with that attachment cannot
be established by matching size. This is the directly recovered existing app
export, not a reconstructed or silently altered report.
