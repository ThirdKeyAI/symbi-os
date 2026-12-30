"""Assemble live media from authenticated, frozen inputs on the hosted runner."""
import json
import os
import re
from pathlib import Path
import shutil
import socket
import stat
import uuid

from image.atomic.contract import directory_source, installer_policy, publish_controller_inputs, unpack_oci
from image.live.contract import validate_packages, discovery_summary
from image.toolchain.reuse import digest, unique_json


def commit_tools(podman, run, record):
    image = run("snapshot-live-tools", podman+["commit", "symbi-live-root"], 600).stdout.strip()
    if re.fullmatch(r"[a-f0-9]{64}", image):
        image = "sha256:"+image
    if not re.fullmatch(r"sha256:[a-f0-9]{64}", image):
        raise ValueError("Unexpected private packaging-tool image identity")
    record["packaging_tool_image"] = image
    return image


def handoff_candidate(candidate, artifact):
    """Give the capability-free boot process private read access to the intake."""
    names = {"symbi-os-experimental-live.iso", "SHA256SUMS", "media.json"}
    if candidate.resolve() != candidate or not candidate.is_dir() or artifact.exists() or artifact.is_symlink():
        raise ValueError("Unexpected retained media path")
    directory = os.open(candidate, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        if set(os.listdir(directory)) != names:
            raise ValueError("Unexpected retained media inventory")
        os.chown(directory, os.geteuid(), os.getegid())
        os.fchmod(directory, 0o700)
        for name in names:
            descriptor = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
            try:
                info = os.fstat(descriptor)
                if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                    raise ValueError("Retained media must be private regular files")
                os.chown(descriptor, os.geteuid(), os.getegid())
                os.fchmod(descriptor, 0o600)
            finally:
                os.close(descriptor)
        candidate.rename(artifact)
    finally:
        os.close(directory)


def build(root, group, podman, image_id, archive, storage, inputs, output, run, record):
    lock = unique_json((root/"image/live/packages.lock.json").read_bytes())
    trust = unique_json((root/"image/hyprland/fedora-package-trust.json").read_bytes())
    requirements = unique_json((root/"image/live/requirements.json").read_bytes())
    rows = validate_packages(lock["discovery"], requirements, trust["key"]["fingerprint"])
    if lock["image_id"] != image_id:
        raise ValueError("Frozen live package delta belongs to another desktop image")
    frozen = root/".cache/live-frozen-packages"
    if (digest(frozen/"manifest.json") != lock["manifest_sha256"]
            or discovery_summary(unique_json((frozen/"manifest.json").read_bytes())) != lock["discovery"]):
        raise ValueError("Live package manifest changed after intake")
    (inputs/"rpms").mkdir()
    for row in rows:
        source = frozen/"rpms"/row["filename"]
        if source.is_symlink() or source.stat().st_size != row["bytes"] or digest(source) != row["sha256"]:
            raise ValueError("Frozen live RPM changed")
        os.link(source, inputs/"rpms"/row["filename"], follow_symlinks=False)
    (inputs/"packages.lock.json").write_text(json.dumps(lock["discovery"])+"\n")
    for name in ("rootfs.py", "guest_build.py", "make_iso.sh", "installer.py", "installer.policy", "installer.desktop",
                 "persistence.py", "persistence.policy", "persistence.desktop", "usb.py", "welcome.py", "pack_root.py"):
        shutil.copyfile(root/"image/live"/name, inputs/name)
    manifest_digest = record["image_digest"]
    parent = "/"+str(group.relative_to("/sys/fs/cgroup"))
    common = ["--pull=never", "--network=none", "--pid=private", "--cgroup-parent="+parent,
              "--env=LANG=C.UTF-8", "--env=PYTHONDONTWRITEBYTECODE=1"]
    artifact = root/".cache/live-artifact"
    if (root/"image/live/candidate.lock.json").is_file():
        from image.live.candidate_input import validate_candidate
        candidate = root/".cache/live-candidate"
        receipt = unique_json((candidate/"media.json").read_bytes())
        selected = unique_json((root/"image/live/candidate.lock.json").read_bytes())
        validate_candidate(receipt, selected, image_id, manifest_digest, digest(root/"image/live/packages.lock.json"))
        iso = candidate/receipt["filename"]
        if iso.is_symlink() or iso.stat().st_size != receipt["bytes"] or digest(iso) != receipt["sha256"]:
            raise ValueError("Retained ISO changed after intake")
        handoff_candidate(candidate, artifact)
        run("prepare-storage-tools", podman+["run", "--name=symbi-live-root", *common,
            "--memory=3g", "--memory-swap=3g", "--cpus=1", "--pids-limit=192",
            "--mount", f"type=bind,src={inputs},dst=/inputs,ro",
            "--mount", f"type=bind,src={output},dst=/output",
            "--entrypoint=/usr/bin/python3", image_id, "/inputs/guest_build.py", "--storage-tools-only"], 1500)
        tools_image = commit_tools(podman, run, record)
        qualify(root, podman, image_id, storage, run, record, receipt, artifact, common, tools_image)
        return
    # Keep the original OCI blobs opaque. Signing authenticates this development
    # media's local transfer, not a ThirdKey release or a registry update.
    unpack_oci(archive, storage/"oci", manifest_digest, image_id)
    directory_source(storage/"oci", storage/"signed", manifest_digest)
    signer = storage/"signer-input"
    signer.mkdir(mode=0o755)
    for name in ("sign.py", "contract.py"):
        shutil.copyfile(root/"image/atomic"/name, signer/name)
    shutil.copyfile(root/"image/launcher/probes/bounded_process.py", signer/"bounded_process.py")
    shutil.copyfile(storage/"signed/manifest.json", signer/"manifest.json")
    (signer/"sign.json").write_text(json.dumps({"manifest_digest": manifest_digest})+"\n")
    publish_controller_inputs(signer, ("sign.py", "contract.py", "bounded_process.py", "manifest.json", "sign.json"))
    signed = storage/"signer-output"
    signed.mkdir(mode=0o700)
    os.chown(signed, 10001, 10001)
    run("sign-install-source", podman+["run", "--rm", "--name=symbi-live-signer", *common,
        "--read-only", "--user=10001:10001", "--cap-drop=ALL", "--security-opt=no-new-privileges",
        "--memory=1g", "--memory-swap=1g", "--cpus=1", "--pids-limit=64",
        "--mount", f"type=bind,src={signer},dst=/inputs,ro",
        "--mount", f"type=bind,src={signed},dst=/output", "--env=HOME=/output",
        "--entrypoint=/usr/bin/python3", image_id, "/inputs/sign.py"], 600)
    auth = unique_json((signed/"evidence/result.json").read_bytes())
    if (auth.get("passed") is not True or auth.get("release_qualified") is not False
            or auth.get("private_keys_removed") is not True
            or auth.get("source_manifest_digest") != manifest_digest
            or auth.get("positive_policy_control") is not True
            or auth.get("negative_controls") != {name: True for name in
                ("unsigned", "wrong-key", "wrong-reference", "altered-signature")}
            or digest(signed/"good-public.asc") != auth.get("public_key_sha256")
            or digest(signed/"signature-1") != auth.get("signature_sha256")):
        raise ValueError("Local installer source authentication failed")
    record["source_authentication"] = auth
    shutil.copyfile(signed/"signature-1", storage/"signed/signature-1")
    # Copy the installed enforcing policy out of a stopped source container.
    run("create-source", podman+["create", "--name=symbi-live-source", *common,
        "--entrypoint=/usr/bin/false", image_id])
    run("copy-source-policy", podman+["cp", "symbi-live-source:/etc/containers/policy.json",
        str(inputs/"original-policy.json")])
    original = unique_json((inputs/"original-policy.json").read_bytes())
    policy = installer_policy(original, (signed/"good-public.asc").read_bytes(), manifest_digest)
    install_path = "/run/initramfs/live/InstallOS/source"
    policy["transports"]["dir"][install_path] = policy["transports"]["dir"].pop("/inputs/signed")
    (inputs/"install-policy.json").write_text(json.dumps(policy)+"\n")
    (inputs/"interactive-defaults.ks").write_text(
        "# HIGHLY EXPERIMENTAL. Interactive storage and account choices are required.\n"
        "bootc --stateroot=symbi --source-imgref=dir:"+install_path+
        " --target-imgref=ghcr.io/thirdkeyai/symbiont-os@"+manifest_digest+"\n"
        "rootpw --lock\n")
    run("prepare-live-root", podman+["run", "--name=symbi-live-root", *common,
        "--privileged", "--memory=3g", "--memory-swap=3g", "--cpus=1", "--pids-limit=192",
        "--mount", f"type=bind,src={inputs},dst=/inputs,ro",
        "--mount", f"type=bind,src={output},dst=/output",
        "--entrypoint=/usr/bin/python3", image_id, "/inputs/guest_build.py"], 2400)
    tools_image = commit_tools(podman, run, record)
    mounted = Path(run("mount-live-root", podman+["mount", "symbi-live-root"]).stdout.strip())
    if not mounted.is_relative_to(storage/"root") or not mounted.is_dir():
        raise ValueError("Live root is outside private container storage")
    try:
        # SELinux xattrs are included in SquashFS, with the image's own policy.
        root_common = ["run", "--rm", *common,
                       "--memory=3g", "--memory-swap=3g", "--cpus=1", "--pids-limit=128",
                       "--read-only"]
        run("label-live-root", podman+root_common+[
            "--privileged", "--mount", f"type=bind,src={mounted},dst=/source",
            "--entrypoint=/usr/sbin/setfiles", tools_image, "-F", "-r", "/source",
            "/source/etc/selinux/targeted/contexts/files/file_contexts", "/source"], 600)
        # Check the symlink on its own, independently of the recursive walk's
        # inode cache. A label on the real shared library alone is insufficient.
        run("label-live-libssh-link", podman+root_common+[
            "--privileged", "--mount", f"type=bind,src={mounted},dst=/source",
            "--entrypoint=/usr/sbin/setfiles", tools_image, "-F", "-r", "/source",
            "/source/etc/selinux/targeted/contexts/files/file_contexts", "/source/usr/lib64/libssh.so.4"], 60)
        run("compress-live-root", podman+root_common+[
            "--cap-drop=ALL", "--cap-add=DAC_READ_SEARCH", "--security-opt=no-new-privileges",
            "--mount", f"type=bind,src={mounted},dst=/source,ro",
            "--mount", f"type=bind,src={output},dst=/output",
            "--mount", f"type=bind,src={inputs},dst=/inputs,ro",
            "--entrypoint=/usr/bin/python3", tools_image, "/inputs/pack_root.py"], 3600)
        install_source = output/"iso/InstallOS/source"
        install_source.parent.mkdir(parents=True)
        shutil.move(str(storage/"signed"), install_source)
        run("assemble-live-iso", podman+root_common+[
            "--cap-drop=ALL", "--security-opt=no-new-privileges",
            "--mount", f"type=bind,src={output},dst=/output",
            "--mount", f"type=bind,src={inputs},dst=/inputs,ro",
            "--entrypoint=/usr/bin/bash", tools_image, "/inputs/make_iso.sh"], 1200)
    finally:
        run("unmount-live-root", podman+["unmount", "symbi-live-root"])
    iso = output/"symbi-os-experimental-live.iso"
    size = iso.stat().st_size
    if iso.is_symlink() or not 0 < size < 12*1024**3:
        raise ValueError("Live media is invalid or leaves too little space on a 16 GB USB")
    artifact.mkdir(mode=0o700)
    shutil.move(iso, artifact/iso.name)
    receipt = {"schema": 1, "source_commit": record["source_commit"], "image_id": image_id,
               "image_digest": manifest_digest, "filename": iso.name, "bytes": size,
               "sha256": digest(artifact/iso.name), "boot_test_passed": False,
               "installer_test_passed": False, "persistence_test_passed": False,
               "release_qualified": False, "signature_scope": "Ephemeral development transfer only",
               "package_lock_sha256": digest(root/"image/live/packages.lock.json")}
    (artifact/"media.json").write_text(json.dumps(receipt, indent=2)+"\n")
    (artifact/"SHA256SUMS").write_text(receipt["sha256"]+"  "+iso.name+"\n")
    record["media"] = receipt
    qualify(root, podman, image_id, storage, run, record, receipt, artifact, common, tools_image)


def boot_command(common, image_id, inputs, artifact, output, x_socket, display, private=None):
    # The Xvfb cookie is keyed by the runner hostname. Share only its one
    # socket, and keep each offline QEMU invocation in its own UTS namespace.
    command = ["run", "--rm", "--name=symbi-live-boot", *common,
               "--hostname="+socket.gethostname(), "--read-only", "--cap-drop=ALL",
               "--security-opt=no-new-privileges", "--memory=5g", "--memory-swap=5g",
               "--cpus=2", "--pids-limit=128",
               "--mount", f"type=bind,src={inputs},dst=/inputs,ro",
               "--mount", f"type=bind,src={artifact},dst=/live-media,ro",
               "--mount", f"type=bind,src={output},dst=/output",
               "--mount", f"type=bind,src={x_socket},dst={x_socket},ro",
               "--env=DISPLAY="+display, "--env=XAUTHORITY=/inputs/xauthority"]
    if private is not None:
        command += ["--mount", f"type=bind,src={private},dst=/private"]
    return command+["--entrypoint=/usr/bin/python3", image_id, "/inputs/boot_test.py"]


def require_observation(observed, expected):
    """A partial diagnostic from a failed desktop must never qualify the media."""
    required = {"hyprland", "uefi", "selinux_enforcing", "live_boot", "no_internal_disk_mount",
                "kitty_font", "desktop_settings", "source_manifest", "branding"}
    phase = expected.get("persistence_phase")
    if expected.get("installer_interface") is True and phase is None:
        required.update({"installer_backend", "installer_browser_unprivileged", "installer_keeps_selinux_enforcing"})
    elif expected.get("installer_interface") is False and phase in ("first", "second"):
        required.update({"skipped_unlock_keeps_locked", "wrong_password_no_mapping", "data_mount_restricted",
                         "host_fixture_data_retained", "user_file_hash", "explicit_lock_closes_mapping",
                         "wrong_volume_binding_rejected"})
        if phase == "second":
            required.update({"user_file_survives_reboot", "live_system_state_not_restored"})
    else:
        raise ValueError("Unknown live-media observation phase")
    checks = observed.get("checks")
    if (observed.get("passed") is not True or observed.get("internal_sentinel_unchanged") is not True
            or any(observed.get(key) != expected[key] for key in ("nonce", "source_commit", "iso_sha256"))
            or not isinstance(checks, dict) or set(checks) != required
            or any(value is not True for value in checks.values())):
        raise ValueError("Live boot evidence incomplete or bound to a different test")


def qualify(root, podman, image_id, storage, run, record, receipt, artifact, common, tools_image):
    receipt.update(boot_test_passed=False, installer_test_passed=False, persistence_test_passed=False,
                   installer_interface_passed=False, verification_commit=record["source_commit"])
    for key in ("boot_evidence_sha256", "persistence_evidence_sha256"):
        receipt.pop(key, None)
    (artifact/"media.json").write_text(json.dumps(receipt, indent=2)+"\n")
    record["media"] = receipt
    root_common = ["run", "--rm", *common,
                   "--memory=3g", "--memory-swap=3g", "--cpus=1", "--pids-limit=128",
                   "--read-only"]
    # Observe this exact ISO under UEFI. Firmware credentials add only a
    # transient test observer, never changes to the delivered ISO filesystem.
    boot_inputs = storage/"boot-inputs"
    boot_inputs.mkdir(mode=0o700)
    for name in ("boot_test.py", "guest_probe.py", "l.service", "storage_test.py", "usb.py", "persistence_probe.py", "installer_probe.py"):
        shutil.copyfile(root/"image/live"/name, boot_inputs/name)
    from image.preview.hosted import _hosted_display
    display, x_socket, authority = _hosted_display()
    shutil.copyfile(authority, boot_inputs/"xauthority")
    (boot_inputs/"xauthority").chmod(0o600)
    expected = {"nonce": uuid.uuid4().hex, "source_commit": record["source_commit"],
                "image_digest": receipt["image_digest"], "iso_sha256": receipt["sha256"], "installer_interface": True}
    # Run the private storage checks independently of installer startup.
    # The USB writer and positive receipt still require all three guest runs.
    private = root/".cache/live-private"
    private.mkdir(mode=0o700)
    try:
        run("native-encrypted-storage", podman+root_common+[
            "--privileged", "--mount", f"type=bind,src={boot_inputs},dst=/inputs,ro",
            "--mount", f"type=bind,src={artifact},dst=/live-media,ro",
            "--mount", f"type=bind,src={private},dst=/private",
            "--entrypoint=/usr/bin/python3", tools_image, "/inputs/storage_test.py"], 1800)
    finally:
        if (private/"storage-result.json").is_file():
            shutil.copyfile(private/"storage-result.json", root/".cache/live-evidence/storage-result.json")
    storage_result = unique_json((private/"storage-result.json").read_bytes())
    if storage_result.get("passed") is not True or storage_result.get("iso_sha256") != receipt["sha256"]:
        raise ValueError("Native encrypted-storage checks failed")
    try:
        for phase in ("first", "second"):
            usb_expected = dict(expected, nonce=uuid.uuid4().hex, persistence_phase=phase, installer_interface=False)
            (boot_inputs/"expected.json").write_text(json.dumps(usb_expected)+"\n")
            phase_output = root/".cache/live-evidence"/("persistence-"+phase)
            phase_output.mkdir(mode=0o700)
            command = boot_command(common, image_id, boot_inputs, artifact, phase_output, x_socket, display, private)
            run("boot-persistent-usb-"+phase, podman+command, 1680)
            require_observation(unique_json((phase_output/"result.json").read_bytes()), usb_expected)
    finally:
        (private/"test-passphrase").unlink(missing_ok=True)
    (boot_inputs/"expected.json").write_text(json.dumps(expected)+"\n")
    boot_output = root/".cache/live-evidence/boot"
    boot_output.mkdir(mode=0o700)
    run("boot-live-iso", podman+boot_command(common, image_id, boot_inputs, artifact,
                                             boot_output, x_socket, display), 1680)
    require_observation(unique_json((boot_output/"result.json").read_bytes()), expected)
    receipt["boot_test_passed"] = True
    receipt["installer_interface_passed"] = True
    receipt["boot_evidence_sha256"] = digest(boot_output/"result.json")
    shutil.copyfile(boot_output/"result.json", artifact/"boot-evidence.json")
    shutil.copyfile(root/"image/live/usb.py", artifact/"symbi-usb.py")
    for phase in ("first", "second"):
        shutil.copyfile(root/".cache/live-evidence"/("persistence-"+phase)/"result.json",
                        artifact/("persistence-"+phase+".json"))
    shutil.copyfile(private/"storage-result.json", artifact/"storage-evidence.json")
    receipt["persistence_test_passed"] = True
    receipt["persistence_evidence_sha256"] = digest(artifact/"persistence-second.json")
    (artifact/"media.json").write_text(json.dumps(receipt, indent=2)+"\n")
