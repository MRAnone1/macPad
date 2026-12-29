# Isolated Xcode 26.6 qualification and AltServer preparation

28 December 2026, Europe/Zagreb. This pass prepares installation of the unchanged
standalone UIKit/Metal comparison. It is not a MacWS display-failure reproduction
or fix. No signed test app, iPad installation, visible trial or device acceptance
is confirmed. The existing native runtime is unchanged.

Later the same day the user reported installing through Sideloadly and supplied
UIKit/Metal exports. That later result is recorded in the [separate device-report
evidence](ipados-1641-presentation-device-20261228.md). The preparation statements
below describe their original stage; they do not override the later user-reported
installation or imply independent signed-artifact verification.

## FACT — original Apple package and isolated tools

The downloaded Apple-silicon Xcode 26.6 archive is 2,318,258,791 bytes, SHA-256
`06384762f286fb4d20440f7a67ba40cdf79bedb1cbee9e5111e3030a53a6cb81`.
A private APFS clone matched the original streamed hash and stable file token.
`pkgutil --check-signature` exited zero and reported signed Apple Software.
Normal XIP expansion into a fresh private directory exited zero in 79.179
seconds. Its stdout explicitly says signing-certificate validation was not
attempted; the successful extraction is not presented as that validation.
Separate deep/strict bundle and strict primary-tool signature checks all passed,
with the Apple signing authorities observed. Original streams remain private.

The bundle reports Xcode 26.6 / 17F113, minimum macOS 26.2, and contains iPhoneOS
SDK 26.5 plus legacy 16.4 device-image files. Its version command works on this
macOS 27 host. Its first-launch check returned 69 with empty output and stopped
the original qualification sequence before device discovery. A separate
closed-input licence check returned zero without accepting anything.

## FACT — exact first-launch witness; separate build failure

A copied existing unified-log event from the exact isolated xcodebuild process
identifies election of `XcodeSystemResources.pkg` because of `tv.devicechrome`.
The event at 10:58:05.910161+0100 matches both on-disk process and sender Mach-O
UUIDs. The packaged TV-frame component version is 381.1; installed metadata
reports 377. Exact-binary disassembly records the package-selection predicate
and the first-launch exit branches. Receipt versions alone are not the cause
analysis. This package election does not establish a cause for any iPad freeze.

No setup package or TV component was installed, and no global framework was
replaced. The old devicectl wrapper was not called: it would invoke first-launch
setup for its expected CoreDevice 518.33 versus the observed 699.4. Unchanged
hashes cover two scoped shared/current-Xcode metadata files, not all global
state. There is no blanket qualification of the old Xcode installation.

The old tool's separate read-only discovery first ran while a fresh USB query
found zero devices. After the user reconnected the iPad, a new USB/product
observation and old xcdevice query each identified exactly one iPad13,6. The
latter reported USB, available, iPadOS 16.4.1 / 20E252, no target error, quiet
exit zero. This observation does not grant signing/deployment or runtime
admission and does not replace future physical responsiveness checks.

A separate generic unsigned build exited 70 because its destination/platform
layer considered iOS 26.5 uninstalled. An explicit SDK-path/arm64 attempt also
exited 70 with no eligible build destination. SDK headers, linker stubs and
16.4 target metadata are present. Exact IDEFoundation disassembly identifies
the error producer; the underlying platform-state defect remains unproven.
No relationship to the TV component or a missing simulator runtime is asserted.
Both original failed attempts are retained. The source files are unchanged.

## FACT — prepared app and user-approved alternative signing client

The successful Xcode 27.3 app was packaged into a 34,739-byte unsigned IPA,
SHA-256 `43410d79adff7a27a240cb3bf584c59c7979bfc720ab3ff987c63f641d088b4c`.
Its three ZIP entries match the built app byte-for-byte; CRC checks pass. Bundle
ID/version remain `dev.macws.presentationcompare` / `1`, minimum iOS 16.4.
It contains no embedded profile or signature. The original source SHA-256 is
`b75c5296347ef4c6a3d464ea667413dd3bd6a96d3c654f2d8b3a0062bbdba0e7`.
Packaging is not an installation or an acceptance result.

The user explicitly chose AltServer after being told that this adds a signing
client, can create a development certificate/profile, and can send the iPad
identifier to Apple. The publisher's [official download](https://altstore.io/)
yielded AltServer 1.8.7 / 106. Deep/strict signing and Gatekeeper assessment
passed. The new installed copy matches the staged binary and Info bytes; its
primary binary SHA-256 is
`024bdd697e3f0a2b9710617bfcd2b965b84d4800ffe665c2a7877457337cc24a`.
The publisher documents [direct IPA signing/installation](https://github.com/altstoreio/FAQ/blob/main/release-notes/altserver.md)
and macOS 27 authentication fixes in the preceding 1.8.6 release. This is not
a claim of successful authentication or installation with 1.8.7 on this device.

AltServer opened its initial update-preference prompt. User interaction
interrupted automation, so no preference choice is inferred. Later app-window
queries timed out, while a process observation found the installed app running.
That is a UI-access limitation, not proof the app crashed. The generated
extracted duplicate app was removed after verifying the installed copy and
retaining the original ZIP and all checks; it is restorable from that archive.
No agent-entered credentials, certificate/profile creation or test-app install
is recorded. The next step is opening its menu and selecting the prepared IPA,
then the user performs Apple authentication directly in the application.

The final attempted opening of macOS status-menu UI was not executed: automatic
approval review could not complete because of a usage limit. This was not a
safety rejection. No alternate UI-control mechanism was used to bypass it.
Manual menu interaction is therefore pending. No new system trust override,
security-setting change, forced setup or compatibility patch was applied.

## Later authentication result — user report

The user reached Apple sign-in through AltServer and reported error -20970,
whose dialog says the account information was entered incorrectly. The user
states the password is correct. The agent received no password or verification
code. Authentication, signing and installation remain unconfirmed.

Current user reports in the publisher's repository describe the same error
with AltServer 1.8.7, including accounts that sign in successfully through
Apple's websites: [report 1922](https://github.com/altstoreio/AltStore/issues/1922)
and [report 1924](https://github.com/altstoreio/AltStore/issues/1924). This match
supports treating the dialog as a client/service failure candidate rather than
proof of a wrong password. It does not establish this account's exact cause.
No confirmed official AltServer fix was found in the checked material on this
date. No credential, attestation or client-identity override, security-setting
change, account reset or automatic repeated login was performed. The unsigned
IPA remains ready; normal authentication/signing is blocked pending resolution.

## Limits and local validation

This increment changes evidence and the handoff only. The original app source,
runtime switches and production/native binaries are unchanged. Raw stream
fingerprints, IPA content checks, JSON/schema parsing, shared-file byte parity,
private-token scanning and whitespace checks cover the change. The historical
full regression suites were not rerun or promoted to green. Generic setup and
legacy destination failures remain failures. The original MacWS freeze still
needs a bounded runtime witness before an invariant-based native fix.

The public evidence is a local draft in both repositories. Commit/push remain
pending; no synchronization to a new remote head is claimed in this record.

[Machine-readable evidence](ipados-1641-isolated-signing-preparation-20261228.json) ·
[Prior Xcode 27.3 result](ipados-1641-xcode273-preflight-20261227.md)
