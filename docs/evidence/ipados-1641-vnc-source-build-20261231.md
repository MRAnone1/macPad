# VNC server source candidate builds for arm64/macOS 13.4

31 December 2026, Europe/Zagreb. Follow-up to the
[read-only device inventory](ipados-1641-vnc-readiness-20261231.md): the selected
standard VNC binary was absent. This pass builds a local source candidate only.
No server is executed on the Mac or iPad, no file is installed on the iPad, and
no WindowServer, VNC socket or GPU workload is started.

## FACT — reproducible inputs and build

The isolated [OSXvnc reference checkout](https://github.com/stweil/OSXvnc)
is pinned to `df60d781812b2f36f21fc4037bad66638df3a7c1`. Tracked source files
remain unmodified. Its GPL licensing file is retained with the checkout; no
third-party executable or source bundle is committed to these repositories.
Any later redistribution must retain the applicable source/license obligations.

The Mac already has an arm64 static libturbojpeg input under its installed
Homebrew jpeg-turbo prefix (observed prefix version 3.1.4.1). Library and four
header hashes are retained. The dependency is not downloaded, replaced or
installed by this pass. Its availability is a local observation, not an
attestation that it is compatible with every macOS 13 runtime.

Full Xcode builds only the `OSXvnc-server` scheme and its ordinary dependency,
configuration Deployment, arm64, minimum macOS 13.4, with Apple signing disabled.
Build and module caches remain in the task workspace. Header paths select the
existing JPEG headers; an explicit arm64 xcconfig selects the existing static
library and the source project's existing pre-login section declaration.
The final build returns zero. Legacy API and Xcode host-service warnings are
retained; no claim of warning-free compilation is made.

Two failed setup attempts are preserved. The first tried an unavailable host
cache location. The second reached linking but the arch-conditional setting
was parsed incorrectly on the command line. Moving that same setting into an
xcconfig resolves the command-format issue. No C/Objective-C/C++ source, API
check, protocol behavior or runtime guard is changed to make the build pass.

## FACT — static artifact observation

The resulting executable is 542,992 bytes, SHA-256
`21e045e9f529efd422cb50ae46552c305bcd1c294549517ecc7b7a1e082e7b1e`,
UUID `B5914EC6-6459-3AA0-9F8E-EC4A28214176`, architecture arm64.
Its build-version load command records macOS minimum 13.4 and SDK 27.3.
All 13 runtime dependency paths are system framework/library paths; no Homebrew
runtime path is present. JPEG code is linked statically. There are 253 recorded
undefined imports, which the host SDK link resolves. Full import text and its
hash remain in the private build archive.

A minimum-version load command and successful modern-SDK link do not establish
actual Ventura symbol availability, ABI compatibility, display capture, code
admission, RFB initialization, framebuffer content or input. This binary has
not been admitted or executed in the iPad's chroot. The current native runtime
and old diagnostic apps are unchanged.

## THEORY — next device boundary

This removes the source-build prerequisite from the
[VNC-first plan](ipados-1641-vnc-readiness-20261231.md), not the runtime acceptance
gates. Next: verify this exact candidate's imports/capture requirements against
the actual Ventura runtime, prepare its ordinary admission and a bounded owned
start/stop path, then use a fresh device health/identity check for one finite
trial. A real RFB initialization and fresh window pixels are required; a
successful build or banner is insufficient. Preserve failure and cleanup
witnesses. The original freeze is still unresolved, and a usable VNC desktop
is not yet accepted.

[Machine-readable build and input fingerprints](ipados-1641-vnc-source-build-20261231.json)

Later year-end review: the [exact adapter preflight](ipados-1641-vnc-preflight-20261231.md)
refuses this successfully built candidate with the selected installed hook.
The build result above is preserved; it is not a launch approval.
