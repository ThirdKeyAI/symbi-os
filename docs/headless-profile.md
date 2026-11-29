# Headless host profile

> **HIGHLY EXPERIMENTAL:** this profile is in preparation. No headless image has
> been built, booted, signed, or published.

The headless profile is a separate Symbi OS product for machines that host the
Symbiont runtime and governed agent workers without a graphical environment. It
is not a third hardware variant of the desktop product. It has its own base
pin, release repository, installed trust policy, build identity, evidence and
qualification gates so a valid signature for one profile cannot authorize a
rebase to the other.

## Initial payload boundary

The first development image is intended to retain Fedora CoreOS and secureblue
server hardening, bootc updates and rollback, SELinux, the pinned Symbiont
runtime and sandbox supervisor, and the minimum reviewed runtime dependency
closure. It omits Hyprland, Waybar, Walker, Elephant, display managers, Wayland
and X11 sessions, portals, browser policy, fonts, media tools, Tolaria, Yazi,
Glum, Tootles and every other desktop application.

The selected development candidate is secureblue's maintained
`securecore-main-hardened` server image. Its mutable discovery tag is recorded
only to resolve an immutable digest. Hosted run 46203360035 verified the
publisher signature on the tag and exact digest. The recipe still refuses that
digest until a separate hosted compatibility job checks the exact base. The
desktop runtime RPM closure is not reusable because it is bound to a different
base digest.

## Authority boundary

The current security model mints grants from physical input delivered to a
trusted compositor surface. A headless node has no such surface. The first
headless release therefore must not create, widen or extend grants locally.
SSH, serial consoles and BMC interfaces are administration channels and cannot
approve agent work. A node may consume only exact, pre-authorized policy or a
single-use receipt from a separately qualified trusted device. A future remote
approval protocol requires its own model, deliberate fault checks, trace
conformance and human review before it can change this rule.

P1-14 later lets an operator select one exact signed task profile only as the
intersection of its template and pre-authorized signed policy. Selection cannot
create or widen a grant. Work inside that fence remains Gate-checked and
journaled but creates no approval prompt. Until a remote trusted path is
separately qualified, every crossing is a fixed denial rather than an approval
request. `symbi scope show`
and `symbi scope show --json` report the profile and instance digests,
generation, actual class, isolation, model route, egress, expiry, outputs and
stable denial reason. SSH, serial, BMC and administration APIs cannot change or
resolve that state. The worker receives the same secret-free session manifest
through a runtime-owned, read-only directory with an acknowledged generation;
it is informational and cannot widen enforcement.

## Provisioning and remote administration

The unprovisioned image has locked root, no default account, no password, no
authorized key, no baked host key and no network listener. SSH service and
socket activation remain disabled until an offline Ignition/Butane provision
creates one named non-root administrator, installs bounded public keys,
generates per-machine host keys and marks the transaction complete. Missing or
malformed input must leave SSH disabled. Provisioning must not add passwordless
privilege delegation or expose a grant endpoint.

Before remote administration is accepted, fresh-VM tests must inspect effective
`sshd -T` output, IPv4 and IPv6 listeners, firewall rules, host-key uniqueness,
root/password/keyboard-interactive refusal, forwarding and tunnel refusal, and
failure rollback. Public evidence may contain key fingerprints but never key
bytes, credentials or host private material.

## Release and qualification gates

The headless repository is `ghcr.io/thirdkeyai/symbiont-os-headless`. Its signing
key and key-rotation sequence remain pending; desktop release trust is not
inherited. Release requires an old-key to dual-trust to new-key rotation design,
SBOM and provenance subjects bound to the headless profile, and negative tests
for unsigned, wrong-key, wrong-repository, altered-manifest and correctly signed
desktop images.

Native qualification must cover two clean boots, `multi-user.target`, SELinux
enforcing, an empty graphical payload, no listener before provisioning, exact
runtime loader and CLI probes, Landlock and managed container routes, journal
durability, signed update and rollback, and the applicable escape suite. OCI
inspection and host tests do not satisfy those gates.

## Future microVM workers

After the basic headless release is qualified, P5-08 adds microVM workers by
qualifying the upstream managed Firecracker host service instead of creating a
parallel agent runtime. A signed P1-14 profile instance backed by existing
authority may require that tier, but absence
must fail before launch and can never fall back. The milestone covers a pinned
signed guest root image, KVM capability,
per-worker cgroup and network isolation, broker-only egress, journal-before-
effect behavior, the bounded profile/result and signed-report channels, clean
teardown and secret erasure, update/rollback, and escape and side-channel
testing. It cannot assume nested virtualization and is outside the first
headless release.
