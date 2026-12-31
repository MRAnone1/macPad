# Next diagnostic: bind drawable observations to their actual provider

31 December update: the [separate v3 candidate](evidence/ipados-1641-provider-diagnostic-candidate-20261231.md)
is now implemented, built and host-tested. It is unsigned and has not run on the
iPad. The original specification below records the earlier design stage; it is
not a claim that the actual callback provider has already been identified.

## Original specification, 30 December

30 December 2026. Specification only; no new app, deployment or fix is claimed.
The [manual/immediate v2 comparison](evidence/ipados-1641-v2-metal-return-20261230.md)
retains zero second presentation times despite changed GPU samples and separate
human reports of visible row swaps. A separate process found `CAMetalDrawable`
and `MTKOffscreenDrawable` provider candidates. The actual objects in the app's
callbacks remain unidentified. Do not select or patch a getter from its class
name alone.

The next separately versioned diagnostic should preserve v2 rendering,
frame-specific samples, lifecycle guards, submission cap and timestamp verdict.
Its only new behavior is bounded identity metadata, at drawable acquisition and
inside the existing presentation callback:

- Concrete class name via public Objective-C runtime metadata, without invoking
  the getter to discover its type or acquiring another drawable.
- The `presentedTime` method implementation's image name/UUID where normal
  runtime lookup provides them. Missing lookup/UUID remains explicit unknown.
- Linkage to the existing run/frame IDs and acquisition/callback drawable IDs.
  Read the existing callback timestamp/ID in their original order before extra
  diagnostic work. Do not retain a drawable in its own callback or read it later.
- The identity observation's own time; do not describe it as an atomic snapshot
  of scanout, UIKit state or a GPU completion time.

No instruction bytes, private object offsets, code hooks, pointer-authentication
masking, invented timestamps, repeated getter reads or automatic retries are
part of this observation. No provider class name can substitute for positive
presentation evidence. A zero timestamp must retain the failed/incomplete
machine-time verdict even when human visibility is recorded separately.

Before a device run: give app/report a distinct reviewed version, pin source
and unsigned product, test metadata/unknown-provider/callback-order handling
under explicit host stand-ins, build/analyze, and verify ordinary signed
installation. Preserve old app, exports, checker and source profiles. Existing
v2 checkers should refuse unreviewed report variants. Any format bridge must
check new fields before internally reusing the unchanged state guards, retain
the original input hash and never emit altered reports as runtime evidence.

An in-app provider binding can select the proper exact binary for later
analysis. It cannot itself prove why a frame has no timestamp or identify the
original MacWS freeze. A foreground-only second-frame control remains another
useful distinction; neither experiment is a reason to suppress the current
timestamp failure.
