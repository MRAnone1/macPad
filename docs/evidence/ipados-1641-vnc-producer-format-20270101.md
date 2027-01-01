# Selected VNC producer-format routes: bounded static evidence

1 January 2027, Europe/Zagreb. Follow-up to the [owned-frame component](ipados-1641-vnc-owned-frame-20270101.md).
No device access, workload, new executable, runtime patch or acceptance in this
pass. Current runtime state is unknown; no live writer is identified here.

## FACT — exact selected binary observations

The retained hook still hashes to
`bcd544a537fc81cbc16ec3fb8de2c7677708d35ada10c0caf044ba83f005340b`,
UUID `2552C7F2-0946-3525-9771-D6D48B44C0E9`.
The [copied instruction excerpts](ipados-1641-vnc-producer-format-20270101/format-route-excerpts.txt)
provide these RE-confirmed, route-limited observations:

- Direct texture path: `pixelFormat` at `0x819a8`, compare with `0x50` at
  `0x819ac`, refusal branch at `0x819b0`. IOSurface base/stride are obtained
  at `0x819cc/0x819d8`. Registers pass that base, stride, width and height to
  `macws_vnc_mmap_publish_bgra_if_changed` at `0x81f14`. Its width-times-four
  extent at `0x83b8c` and row `memcpy` at `0x83eb0` preserve bytes rather than
  swizzling channels in the copied row loop.
- Inband completion path: `pixelFormat` at `0x73070`, compare with `0x50` at
  `0x73074`, refusal branch at `0x73078`. IOSurface base/stride are obtained
  at `0x730cc/0x730d8`; the copy loop at `0x733c8` publishes rows and commits
  at `0x733e0`.
- Final readback path, partial lineage: destination descriptor creation at
  `0x829e0` is passed format `0x50`; texture creation at `0x82a18` binds the
  selected IOSurface and stores the destination. Before readback, the bound
  surface comparison at `0x82b78` refuses a mismatch. Base address and stride
  are recorded at `0x82ba0/0x82bb0`; publication copies rows at `0x835a4` and
  commits at `0x835bc`. This does not constitute a complete control-flow,
  synchronization or all-writer proof.

The local Apple SDK declaration gives `MTLPixelFormatBGRA8Unorm = 80`.
Together these observations support BGRA8 byte ordering on the two guarded
paths and a BGRA8 destination request on the final path. They do not prove
that a live file came from one of those paths, or that its frame completed
correctly. BGRA8 ordering alone does not establish opaque alpha,
premultiplication semantics or colour space. BGRX consumers may ignore the fourth byte only after the producer
contract and route have been independently bound.

## Explicit unknowns and next witness

This bounded trace has not exhaustively audited indirect calls, every possible
writer or current runtime route. The filename, four-byte stride and publication
counter do not identify a producer or process generation. A different process,
a stale file or an unreviewed route cannot inherit this static profile.
`legacy_file_pixel_format_attested`, producer/run verification and device
acceptance therefore remain false. The file reader and launch preflight are
unchanged; no automatic path from the legacy file to the C store is enabled.

Next: bind the selected producer binary/run and chosen publication route in a
fresh bounded runtime witness, then verify format, geometry, completion and
sequence for the copied frame. Before any trial, the source-level VNC adapter,
remaining Ventura bindings, ordinary admission and owned start/stop/deadline
profile are still required. The original freeze is unresolved.

## Verification

The hook identity and every copied address range were checked during extraction.
JSON, local evidence links, privacy/whitespace and repository parity checks
cover this documentation-only follow-up. No code changed after the preceding
50 focused tests and full-suite comparison; those results are retained in the
owned-frame evidence and were not repeated solely for these notes.
