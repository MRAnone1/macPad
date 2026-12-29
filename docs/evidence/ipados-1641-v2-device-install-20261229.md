# Fresh USB inventory and ordinary installation of diagnostic v2

29 December 2026, Europe/Zagreb. The user now confirms the iPad is connected by
USB, unlocked, charging and normally responsive to touch. This supersedes the
earlier same-day unavailability observation. It is a pre-trial human report,
not evidence of a successful v2 presentation or of a fixed MacWS freeze.

## FACT — read-only baseline

USB discovery identifies exactly one attached iPad13,6. One SSH connection over
a unique-device local USB relay uses the existing strict host-key check. No
pairing, password fallback, Wi-Fi route, trust mutation or control is requested.
The frozen inventory payload is unchanged from 27 December. It returns exit 0,
empty stderr and 91,385 bytes of private stdout in about 0.54 seconds. Its relay
closes and no automatic retry occurs.

The captured identity remains iPadOS 16.4.1 / 20E252, Darwin 22.4.0, Dopamine
3.0.10 and a Ventura 13.4 / 22F66 rootfs directory. Nine directly readable
binary hash/UUID records match 27 December; five direct file paths remain
missing, which says nothing about shared-cache frameworks. Both containing
filesystem queries report 87,279,939,584 bytes available and writable. No
separate rootfs mount is claimed. The boot is stable within the capture and
matches the earlier capture; old boot/ownership receipts still confer no new
native control admission. The reported trust set is now 99 entries, previously
81. That difference alone is not an explanation or qualification of a workload.

Two coarse public thermal samples are nominal. The process snapshot contains
several older MacWS preview processes and the earlier comparison executable;
no new v2 frame result follows from their presence. The user is instructed to
close old test apps using the ordinary app switcher before the next trial.
No root PID-based termination, cleanup callback or service stop is performed.

The inventory requests a 28-second remote alarm and bounded subprocess waits,
with a separate SSH/relay wait. Some original file reads and subprocess capture
are not hard memory/byte caps; nominal file-size gates and later truncation are
not described as such. A local SSH timeout would not independently prove remote
process cancellation. This actual attempt completed normally. Raw boot/path,
trust and process information remains private; only whitelisted facts are shared.

## FACT — normal signing/installation workflow

Sideloadly 0.80 is visibly targeted at the USB iPad. The prepared v2 IPA is
selected and Start is invoked through its ordinary Apple-account workflow.
No password or verification code is requested in chat or entered by the agent.
The UI progresses through team lookup and returns to its loaded-package state.
This alone is not treated as proof of installation; a fresh read-only package
inspection supplies that proof below. No bypass, re-pairing, trust override,
certificate revocation or native patch is requested.

The selected unsigned IPA remains 39,669 bytes, SHA-256
`98ed02288c74c58b9b516e46c278a11515c9a5baa7656e831170465e7edfe12c`.
It is a separately identified app and does not replace the v1 report history.
The advanced/history UI did not expose additional option details through the
automation interface; no non-default injection setting is inferred from it.

## FACT — installed artifact and profile observations

A second read-only USB inspection scans only application-package metadata to
find version 2 with the diagnostic bundle prefix, then copies that matching
package's Info, program and embedded profile. It reads no app data and launches
no app. Exactly one match is found with display name `Presentation Diagnostic 2`
and version 2, with zero metadata errors. The original raw bytes are private.

The installed program is 193,168 bytes, SHA-256
`d240b6acd48f9a395030b2e6de5c728ccd18b1e3dc74218e3f0787ae1b0518d5`.
Its UUID is `26A5C4F6-6A48-3722-9EC7-E14FA6AC2A8D`. All 29 file-backed Mach-O
sections match the unsigned product exactly, including code and constants.
All eight import commands, rpaths, platform/SDK and main-entry commands also
match; there is no embedded dyld-environment load command. The installed
program has a nonempty code-signature command. The whole-file hash differs
after signing, so equality of signed and unsigned whole-file hashes is not
required or fabricated. This comparison does not attest the live process or
global jailbreak/tweak environment.

The 12,385-byte embedded profile is retained privately. The restricted local
`security cms -D` invocation returns exit 1 with a certificate-import decoder
error. A separate normal-host invocation of the same default decoder returns
exit 0 and empty stderr, without any verification-skip option. Its decoded
profile lists iOS, the current USB iPad, an expiration date in the future and
development `get-task-allow`; its application identifier matches the installed
bundle identifier. Team/account/device identifiers and certificates are not
published. These are profile-content observations, not an independent Apple
trust-chain or complete bundle-signature attestation. The failed decoder
attempt is preserved rather than replaced by the successful record.

## Pending visible control

No v2 test is explicitly launched and no completed presentation report is
claimed in this pass. This stage adds metadata/code/profile observations only;
it does not establish current process code identity, visible pixels, panel
timing, post-trial health or the original freeze's cause.

The next finite trial starts a fresh v2 process in UIKit / Manual after return:
confirm red/green above blue/yellow; open Home and return once; request one
second frame; confirm blue/yellow above red/green; share its v2 JSON. Preserve
any failed report without an automatic retry. Review this control and the
independent visible/touch observation before any Metal trigger comparison.

No app/native source changed. JSON validity, privacy, shared-file equality and
whitespace are checked for these evidence files. The already recorded app and
host tests are not rerun for a documentation-only change.

[Machine-readable stage evidence](ipados-1641-v2-device-install-20261229.json)
