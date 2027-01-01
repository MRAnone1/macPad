# Legacy VNC frame snapshot reader: bounded file copy, host tests only

1 January 2027, Europe/Zagreb; preparation began 31 December. This pass adds a
standalone [file reader](../../misc/vnc_frame_snapshot.py) for the selected legacy
framebuffer transport. It is not linked into VNC or an injected runtime. No
live frame file, iPad, graphics API, VNC socket or new application is used.
The [incompatible VNC/adapter pair](ipados-1641-vnc-preflight-20261231.md) stays
refused and the original freeze remains unresolved.

## FACT — exact file-format witness

The selected hook bytes are SHA-256
`bcd544a537fc81cbc16ec3fb8de2c7677708d35ada10c0caf044ba83f005340b`,
UUID `2552C7F2-0946-3525-9771-D6D48B44C0E9`. The
[copied disassembly](ipados-1641-vnc-frame-reader-20270101/layout-excerpt.txt)
confirms the producer at `0x7fe68` and consumer at `0x2ee98` use a 16-byte header,
stride-times-height payload and trailing eight-byte publication counter.
Producer begin/commit code publishes odd/even counter transitions; consumer
code checks nonzero/even values. This supports the file contract, not all
possible producer behavior or a new runtime acceptance.

| Offset | Stored field |
| --- | --- |
| 0 | uint32 magic `0x564e4346` |
| 4 | uint32 width |
| 8 | uint32 height |
| 12 | uint32 stride |
| 16 | Four-byte-pixel rows, including row padding |
| `16 + stride * height` | uint64 publication counter |

Fields use the selected arm64 little-endian layout. The magic's actual first
four file bytes are `46 43 4e 56` (`FCNV`); source comments spelling `VNCF` are
not a byte-order specification. Pixel format and producer/run identity are
not carried in this header. They must be established separately.

## FACT — implemented narrow reader

The caller supplies an explicit file path. The reader opens it read-only,
refuses final symlinks/nonregular files, and uses a nonblocking shared lock.
It performs five bounded reads: header, first counter, pixel payload, second
counter and repeated header. File/path tokens, size, header and counter must
remain consistent. There is no persistent mapping, automatic retry, blocking
lock wait, synthetic image fallback or file write. A partial read is refused
rather than padded or retried.

Only nonzero/even counters newer than an explicitly supplied previous value
are accepted. Zero/odd/stale/regressed values, geometry/stride errors, truncation,
unknown trailing data, unaligned atomic-counter locations and changed file/path
identity refuse. The pixel budget is a conservative 64 MiB diagnostic cap, not
a universal producer limit. Width and stride remain distinct; row padding
must not become visible width. Returned pixels are an owned immutable byte copy.

The CLI installs a ten-second read/assessment alarm. Interpreter startup and
final output are outside that alarm; parent launch/output waits remain the
caller's responsibility. Library calls do not change process-wide signal
handlers and need their own parent deadline for filesystem stalls.

Use on an independently owned frame copy, from the repository root:

```sh
python3 misc/vnc_frame_snapshot.py OWNED_FRAME_COPY --previous-sequence 0
```

Exit 0 means these file checks passed; exit 2 is a refusal. The JSON reports
raw quarter-pixel bytes and a payload hash, with producer, process generation,
pixel-format attestation, physical presentation, VNC compatibility, device and
original-freeze acceptance all false. A file sequence has no run identifier:
positive or numerically increasing values alone cannot establish a fresh
WindowServer generation. Locks and token checks are consistency observations,
not global atomicity or source identity proofs. The lock is advisory:
`snapshot_consistent` records agreement of the checks, not proof that every
writer cooperated or that memory-mapped producer writes could never race.

## Verification

18 new methods pass in both repositories. They exercise complete and padded
frames, exact little-endian magic, every truncated prefix, geometry/stride/size
limits, odd/zero/stale counters, nonblocking busy-producer refusal, symlinks and
nonregular files, lock release, changed headers/counters/paths/metadata, short
reads and truncation during copying. All mutation scenarios are synthetic
host fixtures created by tests; the reader itself never writes them.

The [separate synthetic CLI reports](ipados-1641-vnc-frame-reader-20270101/synthetic-report.json)
preserve one valid file result and one stale-counter refusal, without altering
the fixture. They are not device evidence. The 46 focused VNC methods pass per
repository. Full suites finish at Guide 1,646 and companion 1,642 tests, keeping
exactly the same 43 historical Metal failures, zero errors and 13 skips. The
full suites are not green. Runtime-switch audits, protocol build/run and
whitespace checks pass. No native app/runtime source or binary is changed.

Independent read-only review found no blocking bounds/ownership/format defect
and reran all 18 methods successfully. Its receipt explicitly notes that the
reviewer did not retain separate raw streams; the main validation streams are
retained independently. No device or server execution occurred. Refusal output
has no image or format attestation; omitted optional fields are not positive
evidence.

## Remaining integration

This provides a bounded file-copy component for the version-scoped adapter;
it does not implement a VNC capture backend or remove the five proven offset
mismatches. Ordinary admission, verified producer/run ownership, remaining
Ventura bindings and an owned bounded start/stop path are still required before
one finite RFB/framebuffer trial. Do not treat a stale file, successful synthetic
copy or positive counter as macOS desktop acceptance.

[Machine-readable evidence](ipados-1641-vnc-frame-reader-20270101.json)
