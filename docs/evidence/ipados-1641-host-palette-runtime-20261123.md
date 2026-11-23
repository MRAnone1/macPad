# Exact palette shader: Mac runtime and sandbox comparison

23 November 2026. The iPad was not ready and was not contacted. These are
Mac host observations with public APIs. They do not establish iPad acceptance
or a fix for the original display stall.

## FACT — source and executable identity

The new [explicit host probe](../../misc/presentation_lifecycle_preview/host_palette_probe.m)
uses a frozen [v1 shader fixture](../../misc/presentation_lifecycle_preview/palette-v1.metal).
The fixture exactly matches the 442 bytes extracted from the unchanged app's
Objective-C string literals. Its SHA-256 is
`af321f16bea0209c1054a819bacd82dcd858eccc5a440b45621487e7b24ee379`.
The probe refuses a different byte count or hash before Metal device creation.
The accompanying JSON records the app/probe/fixture source hashes, executable
hash and UUID, build inputs, raw output hashes and result summaries.

The first compile/link attempt mixed an Xcode 26 linker with an inherited
Command Line Tools 27 SDK. It failed on an unrecognized TBD architecture.
The final build explicitly selected the Xcode compiler and matching macOS 26.0
SDK, with ARC and warnings as errors. No SDK files or global developer selection
were changed. No runtime or compiler component was downloaded. The optional
offline Metal Toolchain remains absent; the OS Metal runtime compiler is a
separate working path for this host experiment.

## FACT — copied runtime witness

The first sandbox execution returned `metal_device_unavailable`, exit 2 and
zero command submissions. The exact binary outside the sandbox obtained an
Apple M1 Pro Metal device on macOS 27.0.1 (26A434). It runtime-compiled the
unmodified shader with `options:nil`, found both function names, built its
pipeline and completed one offscreen command with status 4 and no GPU error.
Four interior pixels matched the expected samples:

| Quadrant | Expected and observed BGRA |
| --- | --- |
| Top left, red | 0, 0, 255, 255 |
| Top right, green | 0, 255, 0, 255 |
| Bottom left, blue | 255, 0, 0, 255 |
| Bottom right, yellow | 0, 255, 255, 255 |

The final probe uses a private 64×64 BGRA8Unorm render texture, explicit clear
and store actions, sample count one, a full viewport and no culling. A shared
1,024-byte readback buffer starts with `0x5a`; the four one-pixel blits use
256-byte offsets and row pitch. CPU sampling occurs after a successful
completion callback. No window, MTKView, CAMetalDrawable, display presentation,
foreign surface, jailbreak component or device/rootfs operation is involved.

Three final independently reviewed modes returned exit 0 for their respective
expected results:

| Mode | Compiler result | GPU submissions | Result |
| --- | --- | --- | --- |
| `valid` | Success | 1 | Four palette samples match |
| `invalid-source` | Metal compile failure, error domain/code 3 | 0 | Expected compiler rejection |
| `clear-only` | Success | 1 | Four black samples, palette comparison rejects |

Invalid-source first verifies the base fixture, then appends fixed invalid
syntax. Its `shader_sha256` identifies the base input; the separately retained
modified-source file and hash identify what the compiler rejected. Clear-only
requires actual black BGRA values `0,0,0,255`, so untouched sentinel bytes do
not pass that control. Wrong-length and wrong-hash inputs also returned exit 2
before any GPU submission. No app shader change was needed.

## FACT — deadline and report boundaries

Independent review found that logging from a SIGALRM handler could block on
a full stderr sink. The final handler only calls `_Exit(124)`. With an owned
stderr pipe filled to 65,536 bytes and deliberately undrained, the final binary
exited itself with 124 after about 15.01 seconds. The parent's 20-second wait
did not have to kill it; stdout remained empty. This tests process termination,
not GPU cancellation.

The alarm covers work after installation in `main`; startup before that point
is outside its scope. A separate eight-second completion wait covers the
submitted command. The final three-mode parent runner also imposes a per-run
20-second subprocess wait. Timing out cannot cancel an already committed GPU
command. All normal runs and the owned deadline test completed.

The report has schema `macws.host-palette-probe.v1` and scope `macos-offscreen`.
Every mode retains `device_acceptance`, `presentation_observed` and
`original_freeze_fixed` as false. The existing app-report checker refused all
three real host outputs as a different schema. No app/drawable event stream
was fabricated from these samples.

## FACT — 43 historical host test failures narrowed

An independent source review scoped 11 existing stock Metal test methods. The
same command, sources and command-local compiler/SDK selection were used inside
and outside the sandbox. No injected library was present. Probe-owned buffers
and textures are bounded, native probes have ten-second alarms, and the Python
tests impose per-execution and compiler timeouts. Their writes are scoped
temporary files and ordinary framework/compiler caches. They do not contact
the iPad or network, create a UI window or change global preferences.

Inside the sandbox the 11 methods produced 43 failure records. Their multiset
exactly matches the 43 retained failures from the earlier full suite. Outside
the sandbox all 11 methods passed, including their subtest combinations and
the invalid-compiler-source control. Thus these historical Mac test failures
are reproduced at the execution-environment boundary for the recorded source
and host. This is not evidence about the iPad freeze or the optional Office
fixture, which these selected methods did not execute.

The accompanying JSON records the final full suites, audits and source parity.
Full suites run inside the sandbox still retain the expected 43 failures; the
focused host run is not a claim that a complete unsandboxed suite was run.
The protected original checkout and historical capture files were not edited.

## THEORY — remaining iPad distinction

The exact palette text and offscreen Mac pipeline now have runtime evidence.
This narrows a simple source-level shader mistake for this fixture. It does
not validate the iPad compiler/backend, MTKView lifecycle, drawable ownership,
foreground/Home transition or visible touch/display endpoint. The next physical
comparison still needs fresh read-only inventory and a ready, normally
responsive iPad, ordinary signing and separate UIKit/Metal observations.
The iPad13,6 / 20E252 port remains unverified. No native binary was patched.

[Machine-readable host runtime evidence](ipados-1641-host-palette-runtime-20261123.json)
