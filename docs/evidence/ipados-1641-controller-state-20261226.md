# Unchanged controller methods under synthetic host inputs

26 December 2026. The iPad was unavailable and was not contacted. No app or
native runtime was patched. This is Mac execution of copied Objective-C logic
under explicit stand-ins, not an iPad or Simulator lifecycle observation.

## FACT — copied implementation

The [runner](../../misc/presentation_lifecycle_preview/run_controller_state.py)
accepts only the reviewed v1 app source SHA-256
`b75c5296347ef4c6a3d464ea667413dd3bd6a96d3c654f2d8b3a0062bbdba0e7`.
It copies the exact original event function and frame class, then twelve
unchanged methods: record, mode change, start, frame request, UIKit draw
notification, frame observation, confirmation, lifecycle, fail, Stop,
Metal draw and drawable-size notification. Generated includes and per-method
hashes are retained. The known-source check precedes output creation and any
compiler process. It is not a general Objective-C parser or version adapter.

The [host template](../../misc/presentation_lifecycle_preview/controller_state_harness.m)
supplies Foundation stand-ins for UIKit controls, application state and the
subset of Metal messages used by these methods. Actual app initialization,
UIKit drawing/layout, shader/pipeline setup, export UI and AppDelegate are not
executed. The host prepare method supplies synthetic resources. Blits write
prescribed CPU samples. No real Metal device or GPU command is used.

Two Mac builds select the original device and Simulator conditional branches.
They do not run either OS target. The original asynchronous callback blocks
execute via the Mac main queue, with callback delivery controlled by the test.
This checks ordering and state guards; it does not exercise real concurrent
driver delivery or system notification timing.

## FACT — native synthetic cases and counterfactual

The final device-API branch passes 17 scenarios; the Simulator-API branch passes
15. They cover active start, one run, two requested frames, transient inactivity,
each frame's separate confirmation, early background, Stop, both callback
orders, partial observations, old-frame and post-stop callbacks, failed status,
wrong prescribed samples, missing drawable/encoder, invalid presentation time,
and the original 256-event cap with counted drops. Stale callbacks may append
events before the original identity/finished guards; cases check unchanged
state rather than incorrectly requiring no logging.

The stand-in drawable records getter access outside its synthetic callback
lifetime and returns a sentinel value. This is a deliberately strict host rule,
not evidence that every retained real drawable getter is invalid after its
callback. Its own control checks that an outside read is detected while an
inside read succeeds.

One private counterfactual adds a getter access in the copied presentation
callback's later main-queue block. The known base source is unchanged. The
mutated copied include has a separate hash. It compiles, then the native test
returns exit 1 and `passed: false` with reason `callback observation`. The
unmodified copied methods return exit 0. No crash, original iPad failure or
driver-lifetime fault is claimed from this counterfactual.

Six Python integration tests pass: source identity/slicing, refusal of unknown
source before any compiler/output, both native branches, refusal of synthetic
output as an app report, preservation of existing output, and detection of the
deferred-receiver counterfactual. Their source and retained focused log are
fingerprinted in the accompanying JSON. The new native cases run inside the
sandbox without GPU access. All outputs retain synthetic scope and false
device, GPU, UI-lifecycle, presentation and freeze-fix acceptance flags.

## FACT — verification and limits

Compiles use the matching full Xcode compiler/SDK, ARC, blocks and warnings as
errors. The native process installs a direct `_Exit(124)` alarm for ten seconds
in main. The parent bounds compilation and execution waits and preserves raw
stdout/stderr and status receipts. Startup before the native alarm is outside
its scope. The helper uses only a new output directory and refuses overwrite.

Full suites in both repositories retain exactly the same 43 historical Metal
failure records in the sandbox, with zero new errors and 13 skips. Their final
test totals and the audit/protocol results are in the JSON. These failures have
the previously measured [sandbox/host distinction](ipados-1641-host-palette-runtime-20261123.md).
No additional unsandboxed GPU run was needed for this state test. Historical
captures and the protected original checkout were not changed.

## THEORY — remaining physical distinction

The copied methods behave as expected under these synthetic sequences, including
the injected fault control. This narrows basic state-machine regressions in
the reviewed source. It cannot prove UIKit behavior, resource creation,
GPU completion, drawable presentation or touch responsiveness on iPadOS 16.4.1.
The stricter host getter sentinel does not reproduce or explain the archived
EXC_BAD_ACCESS. The original system UI stall remains unresolved. The port
remains unverified until a fresh read-only inventory and bounded, visible
device trial with independent observations are available.

[Machine-readable controller-state evidence](ipados-1641-controller-state-20261226.json)
