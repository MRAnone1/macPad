# VNC backing-scale location: exact candidate witness

1 January 2027, Europe/Zagreb. Offline continuation of the VNC-first milestone.
No device access, workload, signing, installation or runtime patch in this pass.

## FACT — sixth incompatible address

The candidate is SHA-256
`21e045e9f529efd422cb50ae46552c305bcd1c294549517ecc7b7a1e082e7b1e`,
UUID `B5914EC6-6459-3AA0-9F8E-EC4A28214176`.
The selected hook is SHA-256
`bcd544a537fc81cbc16ec3fb8de2c7677708d35ada10c0caf044ba83f005340b`,
UUID `2552C7F2-0946-3525-9771-D6D48B44C0E9`.

RE-confirmed via candidate `_rfbScreenInit` at image offset `0xb00c`:
`adrp x20` at `0xb068` selects `0x100069000`; `str d0, [x20,#0xa40]`
at `0xb078` stores the `backingScaleFactor` result. The fallback at `0xb09c`
loads the double-1.0 bits, and `0xb0a0` stores to the same location.
`_rfbGetFramebuffer+0x84` (`0x9aa8`) loads the same double storage before its
scale comparison. Thus the candidate backing-scale storage is image-relative
`0x69a40`, eight bytes. The local/static symbol is absent from the retained
nlist names; absence of that name was not absence of storage.
See the [copied candidate instructions](ipados-1641-vnc-scale-abi-20270101/candidate-scale-disassembly.txt).

The [previously copied hook initializer](ipados-1641-vnc-preflight-20261231/initializer-excerpt.txt)
at `0xb940–0xb94c` instead constructs and retains `base+0x7a1e8`.
This adds a sixth known address mismatch to the five prior symbol comparisons.
No execution of this incompatible pair or attribution of the original freeze
is implied. Source `main.c:76,232–237,707` corroborates the storage as
`static CGFloat displayScale`, computed by `scalingFactor()`.

The screen fields used on this path also have direct instruction witnesses:
`0xb0b4` writes width at `rfbScreen+0`, `0xb0c0` writes height at `+8`,
`0xb0d8` stores depth 24 and the actual queried bitsPerPixel at `+12/+16`.
This is not a complete client/encoder ABI audit or proof of the capture format.

## Narrow diagnostic change

The read-only preflight now reports `backing_scale_comparison` and
`known_address_mismatch_count: 6` only after both whole-file identities pass.
It retains the five symbol comparisons separately. `backing_scale_layout_established`
remains false: locating one storage cell does not establish semantic compatibility,
all producer/consumer layouts, ownership or safe runtime replacement.
The preflight still exits 2 and refuses this pair unconditionally. These addresses
are evidence metadata, never patch instructions or an admitted profile.

## THEORY and remaining work

A source-level capture adapter with explicit geometry, format, frame lifetime
and update ownership may avoid this private-address dependency. This is a design
proposal. Neither the legacy-file reader nor these addresses establish a usable
backend. Remaining Ventura bindings, producer/run identity, a reviewed ordinary
launch/cleanup profile and fresh device/visible-frame acceptance remain open.
The original display/freeze issue remains unresolved. The iPad is not needed for
this completed offline investigation.

## Verification

48 focused VNC tests pass per repository. Full suites finish at Guide 1,648
and companion 1,644 tests, each retaining exactly the previous 43 historical
Metal failure records and zero errors. They are not fully green. Runtime-switch
audits and protocol compile/run pass in both repositories. New tests verify the
sixth mismatch, absence of witness claims for unknown bytes, owned report data
and continued refusal. The [updated refusal result](ipados-1641-vnc-scale-abi-20270101/preflight-result.json)
retains exit 2. No native runtime code or architecture build is changed.
