# VNC-first milestone: current device inventory, no launch

31 December 2026, Europe/Zagreb. The user asks for an earlier macOS desktop via
VNC and confirms the iPad is USB-connected, unlocked, charging and responsive.
One bounded USB-only SSH capture reads metadata/files; it starts no WindowServer,
VNC server, diagnostic app or GPU workload. The existing strict SSH host key is
used. Raw output is saved before decoding, exit is zero, stderr empty, and the
relay closes normally. No retry, pairing or device mutation occurs.

## FACT — current readiness

The device remains iPad13,6 / iPadOS 16.4.1 / 20E252 with Ventura 13.4 / 22F66
files present. Two public coarse thermal queries are nominal. The process
snapshot succeeds without truncation and has no WindowServer, OSXvnc or
launchdchroot match. This is a dated snapshot, not an uptime/stability proof.

The expected `/var/mnt/rootfs/usr/local/bin/OSXvnc-server` is absent, as are the
selected standard `macos_gui.sh` paths and one selected preflight plist path.
This is not a search of every possible location. The existing stock and
selected arm64 WindowServer and selected wrapper are readable and fingerprinted
in the JSON. Rootfs files being present does not establish a ready chroot GUI
session. No RFB connection is attempted. The selected `netstat` tools are absent,
so listener state remains unknown rather than being inferred from empty output.

The historical finite test-window results are not a current full Aqua/VNC
acceptance. Likewise, the recent standalone v2 palette results do not prove
that WindowServer is now running. The original MacWS freeze remains unresolved.

## FACT — isolated source reference

The public [OSXvnc source](https://github.com/stweil/OSXvnc) is downloaded into a
separate local reference checkout at commit
`df60d781812b2f36f21fc4037bad66638df3a7c1`. Its source README describes native Intel
and arm64 Mac builds and a libjpeg-turbo submodule. No dependency script,
submodule build, server binary, installation or service launch is executed in
this pass. This is a source candidate, not an approved replacement for any
MacWS-specific capture/input implementation. Source licensing must be retained
with any later distribution.

A later [source-build pass](ipados-1641-vnc-source-build-20261231.md) now produces
an arm64 candidate. The inventory above remains the earlier no-launch capture;
no runtime VNC acceptance is added by that build.

## THEORY — route and next bounded witness

VNC may avoid the native iPad consumer/presentation path, but it still needs a
functioning macOS producer/capture session. It cannot be assumed to bypass the
original freeze. There is no reliable completion-date estimate until that
boundary is tested.

The next preparation should build an isolated, ordinarily identified arm64 VNC
candidate from pinned source and dependencies, compare its imports and capture
requirements against the actual Ventura runtime, and establish an exact
bounded start/stop path. Preserve the existing runtime and job identities.
Do not invoke the broad production GUI helper merely because it exists in the
repository: its standard installed path is absent here and its behavior exceeds
this first witness.

Only after those prerequisites and a fresh health/identity check: one owned,
bounded WindowServer plus VNC attempt, carried over a local USB/SSH transport,
without native Preview/Host submissions. First require a real RFB initialization
and one fresh framebuffer update; then assess visible macOS window contents.
A banner alone is not a desktop. Input acceptance is a later separate check.
Preserve any failure, stop only owned jobs, prove cleanup and recheck device
health. No fixed retry loop, global process kill, runtime bypass or new rendering
patch is justified by this inventory.

The [provider-diagnostic candidate](ipados-1641-provider-diagnostic-candidate-20261231.md)
is ready offline and separate from this VNC milestone. It need not be installed
before preparing VNC. Neither path is a claim of a usable alpha or an accepted
original-freeze fix.

[Machine-readable inventory](ipados-1641-vnc-readiness-20261231.json)
