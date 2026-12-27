# P0-07 headless SELinux package selection

Hosted [run 46593079477](https://github.com/ThirdKeyAI/symbi-os/actions/runs/46593079477)
passed on 1 December 2026 at source commit
`e9ffee2ae8491dc38eb4de5b3272f98d3e420f9a`. The manual
`headless-selinux` profile authenticated and downloaded the nine-package Fedora
GCC delta for the exact reviewed securecore child without installing a package.
The selected RPM payload is 69,922,840 bytes. Every RPM has its filename,
NEVRA, size, SHA-256, Fedora vendor, licence and full Fedora 45 signing-key
fingerprint bound in the live selection. Missing-key and altered-RPM controls
both rejected their inputs.

The review bound workflow `430800151`, job `142455460349`, run attempt 1, the
source commit, current requirements and trust bytes, the complete discovery
manifest, and both hosted artifacts. The RPM candidate artifact `15460341686`
is 69,947,147 bytes with archive SHA-256
`2d6b8644acd4bd70cdc1fc88b737a5209bb4991a9df9021a96231044b094f1b0`
and expires at `2026-12-15T06:48:59Z`. Streaming review found exactly the nine
bound RPMs plus the embedded result; every RPM size and digest matched and the
embedded result byte matched the retained guest result. The evidence artifact
`15459727977` is 103,176 bytes with archive SHA-256
`cfc49ce8cf98133569cdf1644c6e10a865cded044a950f8bd9bd232722fd8ce7`
and expires at `2026-12-15T06:48:58Z`. Its 153 regular members exactly matched
the reviewed extracted inventory. The compact machine-readable record is
[`record.json`](record.json); raw logs remain in the hosted evidence artifact.

The guest resolver stayed within its 2 GiB, zero-swap, one-CPU and 128-task
boundary. It peaked at 600,244,224 bytes and recorded no memory-limit, socket
throttle or OOM event. The enclosing 4 GiB unit experienced memory pressure:
its accounted peak was 4,307,181,568 bytes, 12,214,272 bytes above
`memory.max`, with 10,020 `memory.max` events. Swap use and all OOM, OOM-kill
and OOM-group-kill counters remained zero. Cleanup confirmed no remaining
helper process, private container state, mount, loop device or backing file,
and restored the host container path normally.

This evidence selects authenticated build inputs only. No RPM was installed;
no compiler, SELinux policy or launcher build ran; no SELinux artifact was
produced. Build, artifact selection, compatibility, image, boot, update,
rollback, OS and release qualification all remain false. The hosted artifacts
are time-limited until their exact bytes are copied to durable protected
storage and reverified against the lock.
