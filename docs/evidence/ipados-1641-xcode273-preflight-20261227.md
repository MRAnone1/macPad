# Xcode 27.3 build succeeds; direct iPadOS 16 device route is unsupported

27 December 2026, Europe/Zagreb. This is updated-host preparation for the
unchanged standalone presentation comparison. It does not reproduce or fix the
MacWS display freeze. No app was signed, installed or launched on the iPad.

## FACT — updated tools and exact build

Xcode 27.3 / 27C47 opens normally. Its version, first-launch status check and SDK
listing all exited zero without stderr. No first-launch installation, license
acceptance or global developer-directory change was requested.

The private trial copy still matches all four reviewed source/project files.
`main.m` remains SHA-256
`b75c5296347ef4c6a3d464ea667413dd3bd6a96d3c654f2d8b3a0062bbdba0e7`.
A fresh generic-device Debug build and static analysis used Xcode 27.3 with
`CODE_SIGNING_ALLOWED=NO`, a new output directory and no install/run action.
Both succeeded in 7.810 seconds. No source file changed during the build;
compiler warnings/errors and static-analysis diagnostics were zero.

The 164,152-byte arm64 executable is SHA-256
`62913920a4ecd491a322282855d75bfe0c53e1d456e63dd560ebf2c69dda2d44`,
Mach-O UUID `477c2ba8-d59d-3571-b765-916df4723bbd`. Its build-version command
records minimum iOS 16.4 and SDK 27.3. Bundle ID/version remain
`dev.macws.presentationcompare` / `1`. It is unsigned and has no embedded
profile. Build stdout/stderr were preserved before assessment. Stderr is not
empty: it contains two generic-destination placeholder metadata diagnostics,
with no compiler warning/error. The exact analysis plist has zero diagnostics.

The user completed Xcode sign-in and the Personal Team option is visible.
The agent did not select that team, create a certificate/profile, request
registration or perform signing. Account names, IDs, keychain identity labels,
private paths and device identifiers are not published.

## FACT — USB presence differs from current Xcode device support

The updated `xcdevice list` query exited zero with empty stderr but listed only
the local Mac, with zero matching iPad rows. Device Hub also showed an empty
sidebar, including after choosing All Devices. A separate bounded read of
Apple's local USB service found exactly one USB device whose lockdown product
query reports iPad13,6. No pairing, SSH connection, shell command, installation
or launch was requested in that presence check. Its saved plist is a structured
observation re-serialized by the helper, not the original USB wire bytes.

Apple's [Xcode support matrix](https://developer.apple.com/xcode/system-requirements/)
separates deployment targets from device installation/debugging support.
Xcode 27.3 permits building for iOS/iPadOS 15–27, but its supported on-device
installation/debugging range begins at iOS 17. The installed iPadOS 16.4.1
therefore falls outside the direct supported device route. The
[27.3 release notes](https://developer.apple.com/documentation/xcode-release-notes/xcode-27_3-release-notes)
also state the iOS 17 minimum for on-device debugging. The prior Xcode 26
legacy DeviceSupport files are absent after the update; their older existence
is not current support evidence.

This explains the supported-range mismatch, not the original display stall.
It does not prove that the physical USB link or jailbreak is broken. The
agent should have checked the new device-support range before requesting
account sign-in; sign-in alone could not resolve this compatibility gate.

## THEORY — isolated legacy command-line preparation

Only the current MacBook is available. No second Xcode package/archive was
found in the checked Applications, Downloads or project work directory.
Available host space was about 34.26 GiB at the observation. Apple provides
[Xcode 26.6 / 17F113](https://developer.apple.com/news/releases/release-20260625a/),
whose documented device range includes iOS 16, but whose documented host range
is macOS 26. Whether its command-line tools can work safely alongside Xcode 27
on this macOS 27 host is unverified. Do not present this as a supported solution.
The earlier Xcode 26.0 CLI worked on this host; that historical observation is
not acceptance of another toolchain or its current shared frameworks.

The next investigation may obtain the original Apple package in isolated
storage and first check its signature, identities, space and read-only device
queries. There is no approval or implementation here for compatibility edits,
replacement of shared developer frameworks, new trust admission, certificate
creation, device registration or automatic deployment. Keep the current Xcode
and iPadOS unchanged. Ordinary signing/profile and exact signed-artifact checks
remain prerequisites before the UIKit-first visible trial.

Only evidence and the handoff change in Git. Source, runtime switches and
production/native binaries remain unchanged. The new build/analysis and the
evidence JSON, shared-file parity, private-token and whitespace checks cover
this increment; the historical full regression suites were not rerun or
promoted to green. No GPU or actual iPad lifecycle was exercised.

[Machine-readable evidence](ipados-1641-xcode273-preflight-20261227.json) ·
[Earlier USB inventory](ipados-1641-usb-inventory-20261227.md)
