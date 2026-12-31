# VNC preflight refuses the exact incompatible adapter pair

31 December 2026, Europe/Zagreb. Last requested pass of the year. The source
server build succeeded, but this pass establishes a separate static adapter
blocker before any VNC or WindowServer launch. No server, helper, GPU workload,
signing operation or old execution controller is run on the device. The
original freeze is neither reproduced nor fixed here.

## FACT — exact binary witness, not a source assumption

A retained arm64 hook matches the copied 31 December device inventory exactly:
SHA-256 `bcd544a537fc81cbc16ec3fb8de2c7677708d35ada10c0caf044ba83f005340b`,
UUID `2552C7F2-0946-3525-9771-D6D48B44C0E9`. Its constructor table names
`_InitStuff` at `0xb1e4`. The [copied initializer disassembly](ipados-1641-vnc-preflight-20261231/initializer-excerpt.txt)
shows a program-name match on `OSXvnc`, image selection and fixed-address
assignments/hooks. No UUID gate appears on this copied matching-name path.
This is RE-confirmed against those exact bytes, not inferred from the current
repository source or from process uptime.

The new candidate is SHA-256
`21e045e9f529efd422cb50ae46552c305bcd1c294549517ecc7b7a1e082e7b1e`,
UUID `B5914EC6-6459-3AA0-9F8E-EC4A28214176`. Its real nlist definitions give:

| Target | Installed hook assumes | Candidate symbol offset |
| --- | ---: | ---: |
| `refreshCallback` | `0xd114` | `0x9198` |
| `rfbGetFramebuffer` | `0xd9d4` | `0x9a24` |
| `rfbGetFramebufferUpdateInRect` | `0xdc28` | `0x9c68` |
| `rfbSendFramebufferUpdate` | `0x14e38` | `0x10dd4` |
| `rfbScreen` | `0x79bf8` | `0x69448` |

All five differ. The hook also assumes backing scale at `0x7a1e8`; the new
candidate's corresponding layout has not been established. A named symbol at
a different address does not validate the instruction or data layout at the
old address. This pair cannot use the unchanged adapter. No actual crash or
original-freeze attribution is claimed from this static mismatch.

## FACT — narrow refusal, no runtime patch

`misc/vnc_launch_preflight.py` verifies the reviewed candidate and selected hook
identities, records these five comparisons and returns `launch_allowed: false`,
exit 2, `adapter_layout_incompatible_or_unreviewed`. A separately reviewed
profile is required even if addresses happen to coincide. Unknown or modified
bytes also refuse. There is no launch, signing, debug-admission or force option.
The [retained result](ipados-1641-vnc-preflight-20261231/preflight-result.json)
is a refusal witness, not a successful device trial.

This preflight does not retrofit old launch scripts or make the legacy adapter
safe for arbitrary VNC builds. No offset transplant, executable rename, forced
runtime path, constant-return hook or signature-check workaround is introduced.
Historical execution controllers are not reused as a generic VNC launcher.

## FACT — startup and wrapper distinctions

Exact pinned upstream source shows that `-help` enters dynamic-bundle/startup
handling and usage queries real displays. It is not a graphics-free load probe;
no recognized early version option is established. Normal startup captures
before listening. Without an explicit port, its preliminary scan can bind all
interfaces even when a later local-only listener is intended. These are source
observations, not new runtime events. Future trials need an explicit endpoint
and an independently bounded, owned start/stop path.

The installed wrapper is copied read-only with its expected hash:
68,560 bytes, SHA-256
`e7f1d9e9966826022372248a308c2e28126758a97057ada43551c1a206549d20`.
The retained local file is 50,880 bytes with a different whole-file hash.
Both have UUID `bf207849-42b2-3a26-b431-a04b0f42818d`; all six file-backed
sections and load-dylib commands match. Other header fields/load commands match
except an added 16-byte code-signature command and linkedit sizes. Its signature
extent is 17,680 bytes at offset 50,880. This resolves the byte-correspondence
question for local code inspection. It does not attest signature trust, execute
the wrapper or approve its startup behavior.

## Verification and remaining boundary

149 focused methods pass in each repository, including 28 new metadata/parser/
refusal tests. Tests cover actual retained candidate/hook bytes, invalid command
and string/symbol bounds, reserved zero/Apple space string-table sentinels,
weak-reference flags, export-graph truncation/cycles/ambiguity, unchanged input
files, and arbitrary executable-shaped input treated only as data. The initial
reader incorrectly required a NUL-only sentinel; the actual linker bytes and
new regressions support the corrected metadata rule. The executable is unchanged.

Full suites finish at Guide 1,628 and companion 1,624 tests. Both retain exactly
the same 43 historical Metal failures, zero errors and 13 skips. The full suites
are not green. Runtime-switch audits, protocol build/run and whitespace checks
pass. No app/runtime architecture needs rebuilding for these Python-only tools.

The [copied Ventura export comparison](ipados-1641-vnc-cache-exports-20261231.md)
is separate partial availability evidence. It does not override this adapter
refusal. Next work is a verified adapter/capture contract and a separately owned
ordinary start/stop profile, followed by fresh device identity/health and one
finite RFB/framebuffer witness. Do not equate any of these static checks with
usable macOS desktop, input, device acceptance or a freeze fix.

[Machine-readable evidence](ipados-1641-vnc-preflight-20261231.json)
