# VNC owned-frame component: immutable pixels for a whole client update

1 January 2027, Europe/Zagreb. Offline continuation on the unverified iPad13,6 /
iPadOS 16.4.1 (20E252), Dopamine 3.0.10, Ventura 13.4 (22F66) port. This pass
does not contact the iPad or change its runtime. The last copied device inventory
is the dated 31 December record, not a claim about current device state.

## FACT — actual consumer boundary

Pinned upstream source `df60d781812b2f36f21fc4037bad66638df3a7c1`:
`main.c:337,409,417` holds a per-client update mutex around sending.
`rfbserver.c:1097–1112` saves one framebuffer pointer, updates rectangles, then
uses that saved pointer in scaling/encoding. Raw encoding at `1202–1230` may
flush its network buffer before it has consumed all rows. Scaling at
`1403–1454` also reads the saved pointer using global geometry/stride.
The mutex is per client and cannot protect shared pixels against other clients.

RE-confirmed via the exact candidate (SHA-256
`21e045e9f529efd422cb50ae46552c305bcd1c294549517ecc7b7a1e082e7b1e`,
UUID `B5914EC6-6459-3AA0-9F8E-EC4A28214176`):
`0x110c8` calls `rfbGetFramebuffer`, `0x110d0` retains its returned pointer in
the client record, `0x11164` calls the rectangle updater, and `0x11628` calls
the raw encoder later. `0x9454` locks a client mutex before the send at `0x957c`.
See [copied consumer instructions](ipados-1641-vnc-owned-frame-20270101/consumer-disassembly.txt).
This proves a lifetime boundary; it is not a reproduced device crash or proof
that this pointer explains the original freeze.

Source `main.c:753–769` declares true colour, maxima 255, RGB shifts 16/8/0,
and host byte order. In a little-endian 32-bit mode the explicit pixel contract
is B,G,R,ignored-X. This does not attest the legacy shared-file producer format.
The [six incompatible addresses](ipados-1641-vnc-scale-abi-20270101.md) still
prevent using the selected installed hook with this candidate.

## Narrow standalone implementation

`misc/vnc_owned_frame.h/.c` implements an owned-copy store, not a server patch.
Its fixed geometry accepts only an explicit BGRX8888 caller declaration, bounded
width/height/stride and at most 64 MiB per frame. An unknown format refuses.
No format conversion, producer discovery or attestation is performed.
A nonzero caller run token and a positive, even, strictly increasing publication
sequence are required. The token is metadata, not authenticated process identity.
Geometry changes require a separately created store after external lifecycle
coordination. No in-place geometry transition is supported.

One publication is an independent byte copy. At most sixteen clients may hold
read-only views of that same copy, each across its complete update. While any
view is live, publishing returns BUSY before allocating or reading input bytes.
There is no retired-frame queue. During a replacement, at most two bounded
pixel allocations coexist (128 MiB at the maximum setting), plus small metadata.
Failed publication preserves the old frame. A store begins empty; there is no
zero-filled fake framebuffer or stale-publication fallback.

Each release receipt is tied to its issuing store, stable receipt address,
slot and monotonically unique token. Copied/wrong-store/stale/double releases
refuse without retiring the actual live view. Token exhaustion refuses reuse.
All store locks are nonblocking trylocks, with no internal retry or sleep.
A BUSY release remains active and must be retained for later cleanup outside
the encoding loop. Caller-owned receipts require caller synchronization.
Destruction requires external quiescence of all API callers and no active views.
The code provides memory bounds, not an operating-system allocation deadline,
network timeout, fairness guarantee or a complete client cancellation policy.

Independent source review and the regression-test author found a release-copy
hazard in the initial draft: a copied bearer receipt could release before the
original. The issued-address check now closes this gap, and a regression covers
copy-before-original release as well as duplicate/stale release. The reviewer
reread the adjusted implementation. These were host development findings.

## THEORY — integration still required

A source adapter can acquire one view before assigning `cl->screenBuffer`,
keep it through all rectangle/scaling/encoding reads, and release through one
cleanup path on every success/error/disconnect route. It must not refresh shared
pixels rectangle by rectangle during an update. This is a proposed integration,
not code wired into the pinned server. Startup capture/format selection, client
geometry transitions and bounded cancellation must also be handled explicitly.

The legacy reader cannot automatically feed this store: its format and producer
run are not attested by that file header. Ordinary runtime admission, remaining
Ventura bindings and an owned launch/deadline/cleanup profile also remain open.
The existing launch preflight is unchanged and still refuses the current pair.
No server executable is built from a modified capture path, installed or run.
No RFB/desktop/device acceptance or original-freeze fix is claimed.

## Verification and cleanup

50 focused VNC Python methods pass per repository. Two new methods compile/run
11 named synthetic C scenarios in strict host and AddressSanitizer plus
UndefinedBehaviorSanitizer modes, with no reported sanitizer diagnostics (leak
checking is disabled). The scenarios include two distinct padded-row frames,
caller mutation after copy, two-client immutability, protected input never read
on BUSY, exact extent/run/geometry/format/sequence refusals, sixteen-view capacity,
copied-before-original/stale/double/wrong-store release, allocation failures,
token exhaustion, held-mutex contention, active-destroy refusal and bounded
concurrent readers/publisher. These are ownership tests, not rendered pixels.

Production objects compile for arm64 and arm64e; object architecture readback
matches each target. No server link or cross-architecture execution is claimed.
The first manual compile omitted the explicit SDK path and could not find a
system header; selecting the actual SDK fixes that build configuration. The
public harness discovers that SDK explicitly on macOS.

Full suites finish at Guide 1,650 and companion 1,646 tests, retaining exactly
the previous 43 historical Metal failure records, zero errors and 13 skips.
They are not fully green. Runtime-switch audits, protocol compile/run and
whitespace checks pass in both repositories. No new runtime switch is added.
Test executables/objects are confined to temporary directories or the private
evidence archive. There is no device sampler, service, network listener,
debugger or generated app to clean up. Both publication repositories retain
matching shared source and evidence; the original dirty checkout is untouched.
