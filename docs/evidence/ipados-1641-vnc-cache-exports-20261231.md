# Ventura export snapshot: partial static availability, no load

31 December 2026. One bounded USB-only SSH capture reads filesystem Mach-O
headers and export-trie bytes for all 13 direct dependency paths of the exact
VNC candidate. No framework is loaded, getter/resolver executed, server started
or device file changed. Strict existing host-key checks remain; exit is zero,
stderr empty, raw output saved before decoding, and the relay closes normally.

## FACT — bounded copied metadata

Known Ventura main cache UUID `7d9faa84-5c6b-3ef4-9379-faba64346673` and declared
subcache UUID `61cacec9-9ebc-369e-a153-fd2d158ed354` match. Image headers are read
twice; cache headers and file metadata are checked again. Boot identity stays
the same during the capture. There are 59 file reads totaling 1,232,383 bytes,
within the 256-call/8-MiB/eight-second reader budget. Individual image UUIDs,
header/export byte counts and hashes are retained in the JSON. They are
filesystem observations, not loaded-image or whole-framework code validation.

Host-side bounded parsers associate all 253 nlist imports with their direct
library ordinal and weak-reference flag. Export graphs validate bounds,
ULEB64/string encodings, child offsets, cycles, ambiguous edges and terminal
payloads before absence may be returned. Reexport/resolver fields remain data;
no encoded address is invoked. Malformed metadata refuses rather than becoming
an absent-symbol claim.

## FACT — result and explicit unknowns

106 imports have a matching static export through the copied image graph.
147 remain unknown because reexport targets or bindings are not established
in this 13-image snapshot. There is no claim of 147 missing symbols or a fully
resolved dependency closure. Static availability does not prove ABI, runtime
loader decisions, permissions, display capture or successful execution.

The three constant-collection class imports are present: `NSConstantArray` and
`NSConstantDictionary` in copied CoreFoundation exports, and
`NSConstantIntegerNumber` in Foundation. Their mere appearance in a modern-SDK
build is therefore not evidence of unavailable Ventura APIs. No compiler flag,
class stub or runtime behavior is changed on that hypothesis.

The separately [proven adapter mismatch](ipados-1641-vnc-preflight-20261231.md)
still blocks the current pair. No `-help` or load test is substituted for a
controlled graphics trial. The original freeze, current port acceptance and
usable VNC desktop remain unverified.

[Machine-readable metadata and hashes](ipados-1641-vnc-cache-exports-20261231.json)
