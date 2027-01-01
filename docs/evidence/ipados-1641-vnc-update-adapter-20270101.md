# Source-level VNC update prototype with persistent transaction ownership

1 January 2027, Europe/Zagreb. Offline continuation on the unverified iPad13,6 /
iPadOS 16.4.1 (20E252), Dopamine 3.0.10, Ventura 13.4 (22F66) port. No fresh
live inventory or device access is claimed; the last copied inventory remains
31 December. No server, GPU workload, debugger, installation or device mutation.

## FACT — ownership and failure boundary

The [previous exact candidate consumer witness](ipados-1641-vnc-owned-frame-20270101/consumer-disassembly.txt)
shows that a framebuffer pointer survives rectangle refresh and reaches the
encoder. Pinned upstream `df60d781812b2f36f21fc4037bad66638df3a7c1` adds two
source-confirmed lifecycle facts: `main.c:392–409` consumes the request and ignores
`rfbSendFramebufferUpdate`'s return value; `main.c:461–463` joins the output
thread before `rfbClientConnectionGone`, which frees the client at
`rfbserver.c:439`. A failed release cannot retain a stack/client-embedded receipt.
This is not a reproduction or attribution of the original device freeze.

`misc/vnc_update_adapter.h/.c` owns sixteen stable receipt slots independent of
client lifetime. Atomic free/reading/reaping/pending states serialize slot use.
Each runner performs a finite cleanup pass, acquires one frame and invokes one
synchronous callback. Callback success and failure both return through release.
A BUSY release remains in the backend-owned pending slot; it never dangles into
a returned stack frame or freed client. A pending slot cannot be reassigned.
Later run/publish/drain calls each attempt at most sixteen releases, without an
internal retry loop. Exhaustion refuses new work. Shutdown requires external
quiescence and successful cleanup; refusal preserves the owner and receipts.
The underlying [owned-copy store](ipados-1641-vnc-owned-frame-20270101.md), run/
format declaration limits, memory bounds and network-deadline obligations remain.

## FACT — actual upstream update body is adapted and compiled

`misc/vnc_source_update_profile.py` accepts only the pinned `rfbserver.c` hash
`44f7beabdfa826d66e256b9bae5e7b37e18e86840167112ef11bb2c1abb120f9`.
It prepares three new output files without editing the input or overwriting an
existing output directory. It does not build, sign, launch or contact a device.
Unknown/modified bytes refuse. Generated code retains the upstream GPL notices.

The explicitly selected `MACWS_VNC_OWNED_UPDATE_PROTOTYPE` compile-time profile:

- Wraps the actual upstream send body in the transaction runner. One immutable
  frame supplies every rectangle; rectangle-time capture mutation is removed.
  Both client pixel aliases are detached before the runner attempts release,
  on every normal return from that body. Acquisition refusal never invokes it.
- Closes the connection explicitly on refused acquisition or failed output,
  because returning FALSE alone would not arrange another upstream attempt.
- Requires fixed matching geometry, 32-bit little-endian true colour, RGB shifts
  16/8/0, scale 1, Raw encoding and no cursor/resize extensions. Initial client
  pixel pointers are empty rather than triggering capture there.
- Accepts exactly one Raw encoding declaration and an unchanged native pixel
  format, without mutating encoder/translator state during a send. Scaling
  messages close before division, buffer frees or alias changes.
- Checks all update rectangles before header/output side effects: positive area,
  nonnegative coordinates, within the leased frame, at most 4,096 rectangles and
  total area no greater than the visible frame. A review of the source request/
  encoder boundary prompted this additional guard; it is not a device-failure
  explanation. The initial local prototype was rebuilt after adding the guard.

The ordinary upstream branch is retained behind the compile-time selection.
The prototype has an explicit configure/unconfigure interface whose caller must
quiesce all clients and retain the borrowed adapter until detached. Upstream
startup does not call configure, discover a producer or feed frames. An absent
provider refuses updates. This is an update-path integration, not a complete
capture/startup profile. Original screen startup/resolution handling remains.

A separate source copy was exported from the pinned commit. Only generated
update files and the two C components were added there; the reference checkout
and original dirty project checkout were untouched. Native objects compile for
arm64 and arm64e. Xcode links the arm64 server with minimum macOS 13.4 and
`CODE_SIGNING_ALLOWED=NO`, using the previously recorded static JPEG input;
no dependency/setup scripts were run. The server was never executed.
The [prototype identity and refusal](ipados-1641-vnc-update-adapter-20270101/prototype-manifest.json)
records the final build. Adapter/configuration symbols are present in its nlist,
confirming that the prototype branch was compiled. The existing launch preflight
refuses this new identity as `unreviewed_candidate_identity`; no whitelist or
old installed hook offset was changed.

## Explicit acceptance limits and next work

A complete provider/run/route/format witness is still missing. The legacy file
reader cannot automatically feed this prototype. Startup capture/geometry,
ordinary runtime admission, remaining Ventura bindings and owned client/network
start/stop/deadline handling remain open. Callback reads must finish normally;
there is no cancellation/longjmp recovery or automatic network timeout here.
A slow callback can prevent newer publication; no fairness guarantee is claimed.
The selected installed hook remains incompatible and must not be injected into
this prototype. No executable rename, debug admission or signature workaround
is introduced. No RFB desktop/device acceptance or original-freeze fix is claimed.

## Verification and cleanup

55 focused VNC Python methods pass per repository. Five new methods cover the
adapter and exact source transform. Eight native C adapter scenarios exercise
acquisition refusal, normal/failed callbacks, pending cleanup after fake-client
free, all-slot exhaustion, release failure preservation and sixteen concurrent
callbacks. Five generated-source C scenarios compile the actual adapted send
body with fake transport/encoder functions: two distinct multi-rectangle frames,
encoder/final-flush failures, incompatible metadata, invalid rectangles/work
bounds, and release after client destruction. Strict and ASan/UBSan runs pass;
leak checking is disabled. Fake output is not network/RFB interoperability.
Input-message restrictions are source-asserted and compiled, not device-tested.
Modified source refuses, generation is deterministic, CLI outputs cannot replace
an existing directory, and the reference source remains unchanged.

Full suites finish at Guide 1,655 and companion 1,651 tests, with exactly the
same 43 historical Metal failure records, zero errors and 13 skips. They are
not fully green. Runtime-switch audits and protocol compile/run pass in both
repositories. Final staged whitespace, JSON, privacy, links and shared-source
parity are checked before publication. No new runtime environment switch exists.

Raw test/build/refusal logs, source export, generated profile, native objects and
unexecuted prototype are kept in the scoped private evidence archive. Agent C
scenario streams and root Python suite streams are retained; the root generated-
body harness captures/asserts C subprocess output rather than saving a separate
stream. No test was repeated solely to create a receipt. No device sampler,
listener, temporary app or debugger was started. Nothing is left running.
