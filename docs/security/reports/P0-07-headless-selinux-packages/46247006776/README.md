# P0-07 headless SELinux package selection

**Historical evidence:** this run selected inputs for launcher source hash
`450d2959d7671b7bf92badd88a9c031b37a208512a4dd007980e7303eab554ba`.
The live requirements now bind the corrected launcher, and the live RPM and
execution contracts bind newer run 46593079477. This report and its record do
not authorize the current production path.

Hosted [run 46247006776](https://github.com/ThirdKeyAI/symbi-os/actions/runs/46247006776)
passed on 29 November 2026 at source commit
`cc5bb05958cb27739668ae1669a845c5389dd470`. The manual
`headless-selinux` profile authenticated and downloaded the nine-package Fedora
GCC delta for the exact reviewed securecore child without installing a package.
The selected RPM payload is 69,922,840 bytes. Every RPM has its filename,
NEVRA, size, SHA-256, Fedora vendor, licence and full Fedora 45 signing-key
fingerprint bound in the historical selection. Missing-key
and altered-RPM controls both rejected their inputs.

The historical lock bound workflow `430800151`, job `141296309955`, run
attempt 1, the source commit, then-current requirements and trust bytes, the
complete discovery manifest, and both GitHub artifacts. The RPM candidate artifact
`15304217892` has archive SHA-256
`a4b8028fe3e01e827216f5f199efece1829ba5049450cf131fbd7bed9004fb7a`
and expires at `2026-12-13T09:23:46Z`. The evidence artifact `15304821326`
has archive SHA-256
`acb959e85c8e10abaf080c905a56b3311d9d49db43c64e29bd132e7bf10e47ad`
and expires at `2026-12-13T09:23:44Z`. The compact machine-readable record is
[`record.json`](record.json); raw logs remain in the hosted evidence artifact.

The guest resolver stayed within its 2 GiB, zero-swap, one-CPU and 128-task
boundary. It peaked at 551,522,304 bytes and recorded no memory-limit or OOM
events. The enclosing 4 GiB unit experienced severe memory pressure: its
accounted peak was 4,314,144,768 bytes, 19,177,472 bytes above `memory.max`,
with 11,779 `memory.max` events and two socket-throttle events. Swap use and all
OOM, OOM-kill and OOM-group-kill counters remained zero. Cleanup confirmed no
remaining helper process, private container state, mount, loop device or
backing file, and restored the host container path normally.

This evidence selects authenticated build inputs only. No RPM was installed;
no compiler, SELinux policy or launcher build ran; no SELinux artifact was
produced. Build, image, boot, update, rollback, OS and release qualification all
remain false. The hosted artifacts are time-limited until their exact bytes are
copied to durable protected storage and reverified against the lock.
