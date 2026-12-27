# Fresh USB inventory; iPadOS 16.4.1 port remains unverified

27 December 2026, Europe/Zagreb. This pass re-established USB SSH and collected
a fresh read-only inventory. It started no app, GPU workload, diagnostic control,
cleanup or trust admission, and applied no native patch. It did not reproduce
the display failure or establish a usable alpha.

## FACT — transport and preserved attempts

Apple's local USB service exposed exactly one matching USB iPad. SSH used the
existing project key and strict verification of the already trusted host key.
No new pairing, package installation, Wi-Fi fallback or SSH setting change was
requested. Every one-shot relay was closed. Endpoints, keys, serial/boot IDs,
process generations, rootless tokens and original streams remain private.

Two early login queries encountered a missing `sysctl` executable. The first
shell's final `id` returned zero despite the earlier error; it is not a complete
inventory. The second stopped with exit 127. Separate preserved attempts then
confirmed `uname`/root login, discovered available tools, and ran the exact
reviewed port payload through the absolute iOS Python path with `-B`.
Unexpected inherited injection would refuse before the payload was run.
There was no automatic retry of any attempt.

The final port capture exited zero in 0.531 seconds, with 77,276 stdout bytes,
empty stderr, no timeout and no relay error. The original streams were saved
and flushed before parsing; their lengths and SHA-256 values were independently
checked. The companion JSON records fingerprints without publishing the raw
device tokens. The payload's own elapsed measurement was about 0.150 seconds.

## FACT — current filesystem and runtime snapshot

- Hardware is iPad13,6 / J518AP, with eight physical CPUs and 7,896,825,856
  reported memory bytes. iPadOS is 16.4.1 / 20E252, Darwin 22.4.0.
- The existing macOS rootfs reports Ventura 13.4 / 22F66. Both rootfs directory
  spellings are present. No separate rootfs mount row was observed; the
  containing filesystem reports writable and 87,165,206,528 available bytes
  (about 81.18 GiB). `/var/jb/usr/macOS` remains absent.
- The rootless jailbreak reports Dopamine 3.0.10. The installed `jbctl` was
  directly hashed, with arm64 and arm64e Mach-O slices. Its read-only trustcache
  query completed and reported 81 entries, versus 147 on 9 November: 76 common,
  71 old-only and five new-only. This difference is not a diagnosis or proof
  of candidate admission, jailbreak health or a trust-related display failure.
- All requested direct sysctl reads returned status zero. Nonempty valid boot
  UUID observations matched before and after the short inventory; the observed
  boot differs from 9 November. No historical boot/UI/ownership token is reused.
- Nine direct whole-file hashes, byte counts and Mach-O architecture/UUID
  records match 9 November exactly. Five direct paths still return
  `FileNotFoundError`. All fourteen rows are recorded in the JSON. A missing
  framework file is not proof that its shared-cache image is unavailable.
  Shared-cache identities and loaded-image identities were not refreshed.
- The captured process and job snapshots contain no WindowServer, MacWS or
  launchdchroot match. SpringBoard and backboardd each appear once. No running
  macOS surface is established by this capture. Two coarse public thermal-state
  samples report nominal; the seven listed diagnostic markers are absent.

The five embedded mount/trust/process/job/registry commands all returned zero,
with empty stderr and no reported truncation. The payload's separate absolute
`/usr/bin/uname` query returned `FileNotFoundError`; the earlier successful
`uname` query and direct sysctl fields are distinct evidence. Exit zero for the
outer payload therefore does not mean every inventory field was collected.

## Limits, THEORY and next acceptance

This inventory changes none of the earlier freeze conclusions. A working USB
connection, unchanged file hashes, a reported trust set, nominal thermal state
and existing rootfs do not prove physical touch responsiveness, an unlocked
screen, charging, application presentation or reliable lifecycle recovery.
Current human readiness confirmation is still required before a visible trial.

The read-only payload imports Python modules before arming its 28-second alarm.
Its six attempted utility queries have four-second per-command timeouts and
post-buffer output slices. File hash budgets are checked before reading, so
growth can exceed those nominal limits before refusal. A userspace alarm or
host disconnect does not guarantee cancellation of blocked kernel work or
descendant utilities. These limits are retained rather than overstated as a
hard whole-device safety guarantee.

**THEORY — paired presentation comparison remains the next isolation test.**
After current readiness and the remaining native prerequisites are established,
compare the unchanged standalone app's static UIKit frame with a finite Metal
frame, including one Home/foreground return and separate visible confirmations.
No such trial ran in this pass. The original display freeze still requires an
exact-binary or copied runtime witness for its failing invariant before a fix.
No retained control, old cleanup capability or trust action is admitted here.

An experimental GitHub progress report can accurately show the historical
rendering demonstrations, host tests and these limitations. A usable alpha for
this build still needs repeated device evidence that a defined application can
start, display, accept input and close without leaving the system unresponsive.
No release date or alpha acceptance follows from this inventory.

This is a documentation-only increment. The evidence JSON, cross-repository
byte parity and whitespace were checked; production sources and runtime
switches are unchanged. The 26 December full suites retained their 43 known
environment-dependent failures; they were not repeated or promoted to green.

[Machine-readable evidence](ipados-1641-usb-inventory-20261227.json) ·
[Prior inventory and freeze witnesses](ipados-1641-inventory-and-freeze-20261116.md) ·
[Unchanged controller host checks](ipados-1641-controller-state-20261226.md)


## Later 27 December — ordinary app deployment preflight

The user now confirms that the iPad is unlocked, charging and responding
normally. This is a human observation, not an inference from SSH or Xcode.
The host's normal Xcode device listing independently identifies the exact
physical iPad13,6 / 16.4.1 (20E252) as available over USB. CoreDevice's separate
list does not establish app-install/launch capabilities for this legacy target;
its unidentified placeholder must not be relabeled as the target.

A normal host keychain read sees three signing identities, none with a standard
Apple/iPhone development label. Their suitability for ordinary iOS deployment
is unproven. Neither standard local provisioning-profile directory exists.
The earlier restricted-process zero-identity result was a visibility limitation
and is not the normal host count. No certificate, account, profile or signing
setting was created or changed. The existing 164,152-byte device build is
unsigned and has no embedded profile; it cannot substitute for a signed app.

The Xcode 26.0 GUI opening attempt returned LaunchServices' incompatible-version
error. The user reports that Xcode is being updated because that version is
incompatible with the current OS. All further Xcode probes/builds are paused
while the update runs. Installed command-line tools had reported 26.0 / 17A324;
the post-update version, device support and signing route must be checked anew.
No compatibility setting, application bundle or global developer path was edited.

A private trial working copy now contains four byte-verified source/project
files from the unchanged standalone app. Its original source pin is retained;
no team, custom entitlement or jailbreak signing route was added. Personal
Xcode signing configuration can remain in that copy rather than the published
project. No signing, iPad installation or app launch occurred. After the update,
ordinary development signing/profile and the actual signed artifact remain
prerequisites. UIKit comes first; a separate fresh-process Metal trial follows
only after the corresponding visible observations are obtained. The original
freeze remains unresolved.
