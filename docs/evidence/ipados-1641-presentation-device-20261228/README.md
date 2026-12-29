# User-supplied v1 presentation records

28 December 2026. These two fixtures derive from exports attached by the user
after installing the standalone comparison through Sideloadly. They are saved
records, not new device runs, signature attestations or accepted port results.

Only nonempty event `run` identifiers are replaced with fixed UUID placeholders.
JSON whitespace/number spelling is normalized by parsing and re-encoding. All
other decoded values, event order and failed/successful outcomes are unchanged.
Original bytes, including a later re-export of the same UIKit run, are retained
privately. Original and fixture hashes are listed in the [dated evidence](../ipados-1641-presentation-device-20261228.json).

- `uikit-first.json`: 17 events, two UIKit draw callbacks and two in-app human
  confirmations around a background/active transition. Completed-record check
  succeeds without granting authenticity or device acceptance.
- `metal-return-zero.json`: 22 events. Both commands complete with matching
  pixel samples. Frame 1 has a positive presentation time and human confirmation.
  Frame 2 has presentation time zero and a terminal `run_failed`. It has no
  in-app frame-2 human-confirmation event. Completed-record and pair checks
  correctly refuse it.

The user's later chat confirmation of four visible fields and normal touch is
recorded separately in the evidence note. It is not inserted into these files.
Both frames draw the same fixture, so that observation cannot distinguish
retained frame-1 contents from a new frame-2 presentation.
