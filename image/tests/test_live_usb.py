"""Live-media input gates; these tests do not qualify an ISO or real device."""
import copy
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
import zipfile
from unittest.mock import patch

from image.live.contract import validate_packages, validate_preparation
from image.live.rootfs import brand_os_release, GRUB
from image.live import candidate_input, rootfs, pack_root
from image.live import boot_test, build, guest_probe, persistence, persistence_probe, usb
from image.live.installer import media_disk
from image.live.usb import validate_device, data_start, validate_receipt, save_receipt
from image.live.persistence import validate_binding
from image.live.candidate_input import validate_candidate
from image.live.pack_root import require_stopped_mounts


class LiveInputs(unittest.TestCase):
    @unittest.skipUnless(all(shutil.which(tool) for tool in ("xorriso", "sgdisk", "sfdisk")),
                         "Requires the ISO/GPT fixture tools")
    def test_data_partition_preserves_xorriso_padding_and_backup_table(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            tree, iso, disk = base/"tree", base/"mini.iso", base/"usb.raw"
            tree.mkdir()
            (tree/"test").write_bytes(b"x"*1024)
            efi = base/"efi"
            efi.write_bytes(b"e"*65536)
            def run(*args):
                return subprocess.run(args, capture_output=True, check=True, timeout=20).stdout
            run("xorriso", "-as", "mkisofs", "-V", "SYMBI_LIVE", "-partition_offset", "16",
                "-appended_part_as_gpt", "-append_partition", "2", "C12A7328-F81F-11D2-BA4B-00A0C93EC93B",
                efi, "-iso_mbr_part_type", "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7", "-o", iso, tree)
            def table(path):
                return json.loads(run("sfdisk", "--json", path))["partitiontable"]
            original = table(iso)
            self.assertEqual([p["name"] for p in original["partitions"]], ["ISO9660", "Appended2", "Gap1"])
            size = 16_000_000_000
            start, end = usb.data_start(iso.stat().st_size), usb.data_end(size)
            self.assertEqual((end+1) % 2048, 0)
            self.assertLessEqual(end, size//512-64)
            guid = "12345678-1234-1234-1234-123456789012"
            with disk.open("xb") as stream:
                stream.truncate(size)
            for attempt in range(2):
                with disk.open("r+b") as stream:
                    stream.write(iso.read_bytes())
                run(*usb.partition_command(disk, start, end, guid))
                current = table(disk)
                self.assertEqual(len(current["partitions"]), 4)
                for before, after in zip(original["partitions"], current["partitions"]):
                    for key in ("start", "size", "uuid", "type", "name"):
                        self.assertEqual(before[key], after[key])
                row = current["partitions"][3]
                self.assertEqual((row["start"], row["size"], row["uuid"].lower()), (start, end-start+1, guid))
                self.assertLessEqual(end, current["lastlba"])
                self.assertIn(b"No problems found", run("sgdisk", "--verify", disk))

    def test_storage_observations_cannot_release_media_if_installer_fails(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name in ("image/live", ".cache/live-evidence", "storage", "artifact"):
                (root/name).mkdir(parents=True)
            for name in ("boot_test.py", "guest_probe.py", "l.service", "storage_test.py", "usb.py",
                         "persistence_probe.py", "installer_probe.py"):
                (root/"image/live"/name).write_text("fixture")
            auth = root/"auth"
            auth.write_bytes(b"fixture")
            calls = []
            media = {"sha256": "1"*64, "image_digest": "sha256:"+"2"*64}
            def run(name, command, timeout):
                calls.append(name)
                if name == "boot-live-iso":
                    raise RuntimeError("installer failed")
                if name == "native-encrypted-storage":
                    path = root/".cache/live-private/storage-result.json"
                else:
                    phase = name.split("-")[-1]
                    path = root/".cache/live-evidence"/("persistence-"+phase)/"result.json"
                path.write_text(json.dumps({"passed": True, "iso_sha256": media["sha256"]}))
            with patch("image.preview.hosted._hosted_display", return_value=(":1", root/"socket", auth)), \
                 patch.object(build, "require_observation"):
                with self.assertRaisesRegex(RuntimeError, "installer failed"):
                    build.qualify(root, ["podman"], "image", root/"storage", run, {"source_commit": "a"*40},
                                  media, root/"artifact", ["--network=none"], "tools")
            self.assertEqual(calls, ["native-encrypted-storage", "boot-persistent-usb-first",
                                     "boot-persistent-usb-second", "boot-live-iso"])
            receipt = json.loads((root/"artifact/media.json").read_bytes())
            self.assertFalse(receipt["boot_test_passed"])
            self.assertFalse(receipt["persistence_test_passed"])
            self.assertFalse((root/"artifact/symbi-usb.py").exists())

    def test_live_vm_reserves_memory_for_graphics_and_emulation(self):
        args = boot_test.machine_arguments()
        self.assertEqual(args[args.index("-m")+1], "2816M")
        self.assertEqual(args[args.index("-accel")+1], "tcg,thread=multi,tb-size=256")
        self.assertEqual(args[args.index("-smp")+1], "2")
        self.assertEqual(args[args.index("-net")+1], "none")
        command = build.boot_command(["--network=none"], "image", "/inputs", "/media",
                                     "/out", "/tmp/.X11-unix/X1", ":1")
        self.assertIn("--memory=5g", command)
        self.assertIn("--memory-swap=5g", command)

    def test_failed_capture_keeps_the_last_successful_frame(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            (output/"boot-screen.ppm").write_bytes(b"last")
            boot_test.capture(output)
            self.assertEqual((output/"boot-screen.ppm").read_bytes(), b"last")

    def test_live_library_checks_the_link_and_target_separately(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            lib = root/"usr/lib64"
            lib.mkdir(parents=True)
            link = lib/"libssh.so.4"
            target = lib/"libssh.so.4.12.0"
            target.write_bytes(b"fixture")
            link.symlink_to(target.name)
            def context(path, key, *, follow_symlinks):
                self.assertFalse(follow_symlinks)
                self.assertEqual(key, "security.selinux")
                return b"system_u:object_r:unlabeled_t:s0" if path == bad else b"system_u:object_r:lib_t:s0\0"
            with patch("os.getxattr", side_effect=context):
                bad = None
                pack_root.verify_library_labels(root)
                for bad in (link, target):
                    with self.assertRaises(ValueError):
                        pack_root.verify_library_labels(root)
                bad = None
                link.unlink()
                link.symlink_to("../../outside")
                with self.assertRaises(ValueError):
                    pack_root.verify_library_labels(root)

    def test_live_services_require_vendor_library_labels_before_start(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root/"usr/lib/modprobe.d").mkdir(parents=True)
            (root/"usr/lib/os-release").write_text('NAME=Fedora\nPRETTY_NAME=Fedora\n')
            (root/"usr/lib/modprobe.d/secureblue.conf").write_text("install squashfs /bin/false\n")
            rootfs.configure(root)
            for consumer in ("sddm", "NetworkManager"):
                unit = (root/f"etc/systemd/system/{consumer}.service.d/10-live-labels.conf").read_text()
                self.assertIn("Requires=symbi-live-labels.service", unit)
                self.assertIn("After=symbi-live-labels.service", unit)
            service = (root/"usr/lib/systemd/system/symbi-live-labels.service").read_text()
            self.assertIn("ConditionKernelCommandLine=rd.live.image", service)
            self.assertIn("restorecon /usr/lib64/libssh.so.4", service)
            self.assertIn("matchpathcon -V /usr/lib64/libssh.so.4", service)
            self.assertNotIn("setenforce", service)

    def test_boot_records_sentinel_result_even_on_desktop_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            sentinel = output/"sentinel"
            sentinel.write_bytes(b"disk")
            before = boot_test.digest(sentinel)
            for changed in (False, True):
                if changed:
                    sentinel.write_bytes(b"different")
                self.assertEqual(boot_test.verify_sentinel(output, sentinel, before), not changed)
                evidence = json.loads((output/"sentinel.json").read_text())
                self.assertEqual(evidence["unchanged"], not changed)

    def test_desktop_diagnostics_are_bounded_and_read_only(self):
        calls = []
        def observe(args, **options):
            calls.append(args)
            self.assertLessEqual(options["timeout"], 30)
            return type("Result", (), {"stdout": "x"*10000, "stderr": ""})()
        with patch.object(guest_probe.subprocess, "run", side_effect=observe):
            evidence = guest_probe.desktop_diagnostics()
        self.assertLess(len(json.dumps(evidence)), 5700)
        self.assertTrue({"journalctl", "matchpathcon", "ls"}.issubset({args[0] for args in calls}))
        self.assertTrue(all(args[0] in {"journalctl", "matchpathcon", "ls", "systemctl", "ausearch"}
                            for args in calls))
        self.assertTrue(any("/usr/lib64/libssh.so.4" in args for args in calls))
        self.assertTrue(any("avc" in " ".join(args).lower() for args in calls))

    def test_font_probe_keeps_the_family_check_with_a_cold_cache(self):
        with patch.object(guest_probe.subprocess, "run") as run:
            run.return_value.stdout = "JetBrainsMono Nerd Font"
            self.assertTrue(guest_probe.has_kitty_font())
            self.assertGreater(run.call_args.kwargs["timeout"], 15)
            run.return_value.stdout = "DejaVu Sans"
            self.assertFalse(guest_probe.has_kitty_font())

    def test_retained_media_handoff_is_private_and_rejects_links(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            candidate, artifact = root/"input", root/"media"
            candidate.mkdir()
            names = ("symbi-os-experimental-live.iso", "SHA256SUMS", "media.json")
            for name in names:
                (candidate/name).write_bytes(b"fixture")
            outside = root/"outside"
            outside.hardlink_to(candidate/names[0])
            with self.assertRaises(ValueError):
                build.handoff_candidate(candidate, artifact)
            self.assertFalse(artifact.exists())
            outside.unlink()
            with patch("image.live.build.os.chown", wraps=os.chown) as chown:
                build.handoff_candidate(candidate, artifact)
                self.assertEqual(chown.call_count, len(names)+1)
            self.assertFalse(candidate.exists())
            for path in (artifact, *artifact.iterdir()):
                self.assertEqual(path.stat().st_uid, os.geteuid())
                self.assertEqual(path.stat().st_mode & 0o777, 0o700 if path == artifact else 0o600)

    def test_only_boot_probes_get_the_bound_private_display(self):
        for private in (None, Path("/case/private")):
            with patch("socket.gethostname", return_value="runner-example"):
                args = build.boot_command(["--pull=never", "--network=none"], "test-image",
                                          Path("/case/inputs"), Path("/case/media"), Path("/case/out"),
                                          Path("/tmp/.X11-unix/X33"), ":33", private)
            self.assertIn("--hostname=runner-example", args)
            self.assertIn("--env=DISPLAY=:33", args)
            self.assertIn("--env=XAUTHORITY=/inputs/xauthority", args)
            self.assertIn("type=bind,src=/tmp/.X11-unix/X33,dst=/tmp/.X11-unix/X33,ro", args)
            self.assertIn("type=bind,src=/case/media,dst=/live-media,ro", args)
            self.assertEqual("type=bind,src=/case/private,dst=/private" in args, private is not None)
            for option in ("--network=none", "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges"):
                self.assertIn(option, args)
            self.assertNotIn("--privileged", args)

    def test_observer_must_report_checks_for_the_requested_boot(self):
        expected = {"nonce": "1"*32, "iso_sha256": "2"*64, "source_commit": "3"*40, "installer_interface": True}
        checks = dict.fromkeys(("hyprland", "uefi", "selinux_enforcing", "live_boot", "no_internal_disk_mount",
                               "kitty_font", "desktop_settings", "source_manifest", "branding", "installer_backend",
                               "installer_browser_unprivileged", "installer_keeps_selinux_enforcing"), True)
        observation = {**expected, "checks": checks, "internal_sentinel_unchanged": True, "passed": True}
        build.require_observation(observation, expected)
        for key in checks:
            with self.assertRaises(ValueError):
                build.require_observation(dict(observation, checks={**checks, key: False}), expected)
        for key in ("nonce", "source_commit", "iso_sha256", "checks", "internal_sentinel_unchanged"):
            with self.assertRaises(ValueError):
                build.require_observation(dict(observation, **{key: None}), expected)
        data_checks = {k: v for k, v in checks.items() if not k.startswith("installer_")}
        data_checks.update(dict.fromkeys(("skipped_unlock_keeps_locked", "wrong_password_no_mapping",
                                          "data_mount_restricted", "host_fixture_data_retained", "user_file_hash",
                                          "explicit_lock_closes_mapping", "wrong_volume_binding_rejected"), True))
        for phase in ("first", "second"):
            usb_expected = dict(expected, installer_interface=False, persistence_phase=phase)
            with self.assertRaises(ValueError):
                build.require_observation(observation, usb_expected)
            if phase == "second":
                with self.assertRaises(ValueError):
                    build.require_observation(dict(observation, checks=data_checks), usb_expected)
                data_checks.update(user_file_survives_reboot=True, live_system_state_not_restored=True)
            build.require_observation(dict(observation, checks=data_checks), usb_expected)

    def test_usb_queries_request_partition_hierarchy(self):
        disk = {"type": "disk", "tran": "usb", "ro": False, "serial": "SYMBI-PERSIST-TEST",
                "model": "USB", "size": 16_000_000_000, "log-sec": 512,
                "path": "/dev/sdb", "maj:min": "8:16", "mountpoints": [None]}
        part = {"type": "part", "path": "/dev/sdb1", "mountpoints": [None]}
        def check_request(command):
            self.assertEqual(command[0], "lsblk")
            self.assertIn("--tree", command)
        with patch.object(usb, "run") as run:
            run.return_value.stdout = json.dumps({"blockdevices": [dict(disk, children=[part])]})
            self.assertEqual(usb.inventory("/dev/sdb")["serial"], disk["serial"])
            check_request(run.call_args.args[0])
            part["mountpoints"] = ["/boot"]
            run.return_value.stdout = json.dumps({"blockdevices": [dict(disk, children=[part])]})
            with self.assertRaises(ValueError):
                usb.inventory("/dev/sdb")
        for module, read in ((persistence, lambda: persistence.boot_disk(part["path"])),
                             (persistence_probe, persistence_probe.fixture_disk)):
            with patch.object(module, "run") as run:
                run.return_value.stdout = json.dumps({"blockdevices": [dict(disk, children=[part])]})
                self.assertEqual(read()["children"], [part])
                check_request(run.call_args.args[0])

    def test_uefi_does_not_mix_boot_order_with_usb_bootindex(self):
        optical = boot_test.media_arguments("/live-media/test.iso", False)
        self.assertIn("order=d", optical)
        self.assertIn("readonly=on", " ".join(optical))
        persistent = boot_test.media_arguments("/live-media/test.iso", True)
        self.assertNotIn("-boot", persistent)
        self.assertEqual(sum("bootindex=1" in arg for arg in persistent), 1)
        self.assertIn("serial=SYMBI-PERSIST-TEST", " ".join(persistent))

    def setUp(self):
        self.requirements = {"schema": 1, "packages": ["dracut-live"]}
        self.result = {
            "passed": True, "os_qualified": False,
            "requirements": self.requirements,
            "installed_packages_unchanged": True,
            "negative_controls": {"missing_key_rejected": True, "tampered_package_rejected": True},
            "packages": [{"filename": "dracut-live-1-1.fc45.x86_64.rpm", "bytes": 100,
                          "sha256": "a" * 64, "signature_verified": True,
                          "key_fingerprint": "B" * 40, "nevra": "dracut-live-1-1.fc45.x86_64"}],
        }

    def test_authenticated_candidates(self):
        self.assertEqual(len(validate_packages(self.result, self.requirements, "B" * 40)), 1)

    def test_fedora_caret_version_is_an_ordinary_filename(self):
        self.result["packages"][0]["filename"] = "flatpak-libs-1.19.0^really1.18.6-1.fc45.x86_64.rpm"
        self.assertEqual(len(validate_packages(self.result, self.requirements, "B" * 40)), 1)

    def test_changed_or_unauthenticated_candidate_rejected(self):
        for field, value in (("signature_verified", False), ("key_fingerprint", "C" * 40),
                             ("filename", "../package.rpm"), ("sha256", "bad"),
                             ("bytes", 3 * 1024**3)):
            with self.subTest(field=field):
                result = copy.deepcopy(self.result)
                result["packages"][0][field] = value
                with self.assertRaises(ValueError):
                    validate_packages(result, self.requirements, "B" * 40)

    def test_incomplete_discovery_rejected(self):
        for field, value in (("passed", False), ("installed_packages_unchanged", False),
                             ("negative_controls", {}), ("requirements", {})):
            result = copy.deepcopy(self.result)
            result[field] = value
            with self.assertRaises(ValueError):
                validate_packages(result, self.requirements, "B" * 40)

    def test_duplicate_payload_rejected(self):
        self.result["packages"] *= 2
        with self.assertRaises(ValueError):
            validate_packages(self.result, self.requirements, "B" * 40)

    def test_preparation_bound_to_this_source_and_image_lock(self):
        prepared = {"passed": True, "source_commit": "a" * 40, "variant": "generic",
                    "lock_sha256": "b" * 64, "verified_archive": {"sha256": "c" * 64}}
        validate_preparation(prepared, "a" * 40, "b" * 64, {"sha256": "c" * 64})
        for field in ("source_commit", "lock_sha256", "verified_archive", "variant"):
            changed = dict(prepared, **{field: "changed"})
            with self.assertRaises(ValueError):
                validate_preparation(changed, "a" * 40, "b" * 64, {"sha256": "c" * 64})

    def test_branding_preserves_distribution_and_update_identity(self):
        source = 'NAME="secureblue"\nPRETTY_NAME="secureblue"\nID=secureblue\nID_LIKE=fedora\nVERSION_ID=45\n'
        changed = brand_os_release(source)
        self.assertIn('NAME="Symbi OS"', changed)
        self.assertEqual(source.splitlines()[2:], changed.splitlines()[2:])
        with self.assertRaises(ValueError):
            brand_os_release(source + 'NAME="ambiguous"\n')

    def test_boot_defaults_to_try_and_preserves_selinux(self):
        self.assertTrue(GRUB.startswith("set default=0\n"))
        self.assertNotIn("inst.ks=", GRUB)
        self.assertNotIn("rd.live.ram", GRUB)
        commands = [line for line in GRUB.splitlines() if line.strip().startswith("linux ")]
        self.assertEqual(len(commands), 3)
        for line in commands:
            self.assertIn("selinux=1 enforcing=1", line)
            self.assertIn("rd.live.image", line)

    def test_installer_excludes_actual_media_not_a_matching_label(self):
        tree = {"blockdevices": [
            {"name": "nvme0n1", "path": "/dev/nvme0n1", "type": "disk", "label": "SYMBI_LIVE"},
            {"name": "sdb", "path": "/dev/sdb", "type": "disk", "children": [
                {"name": "sdb1", "path": "/dev/sdb1", "type": "part"}]}]}
        self.assertEqual(media_disk(tree, "/dev/sdb1"), "sdb")
        with self.assertRaises(ValueError):
            media_disk(tree, "/dev/missing")
        tree["blockdevices"].append(tree["blockdevices"][1])
        with self.assertRaises(ValueError):
            media_disk(tree, "/dev/sdb1")

    def test_usb_writer_rejects_internal_mounted_and_unidentified_devices(self):
        disk = {"type": "disk", "tran": "usb", "ro": False, "serial": "example",
                "model": "USB", "size": 16_000_000_000, "log-sec": 512,
                "path": "/dev/sdb", "maj:min": "8:16", "mountpoints": [None]}
        self.assertEqual(validate_device(disk)["serial"], "example")
        for field, value in (("tran", "nvme"), ("serial", ""), ("ro", True),
                             ("mountpoints", ["/"]), ("log-sec", 4096)):
            with self.assertRaises(ValueError):
                validate_device(dict(disk, **{field: value}))
        with self.assertRaises(ValueError):
            validate_device(dict(disk, children=[{"type": "part", "mountpoints": ["/home"]}]))
        with self.assertRaises(ValueError):
            validate_device(dict(disk, children=[{"type": "part", "children": [
                {"type": "raid1", "mountpoints": [None]}]}]))

    def test_media_reservation_never_overlaps_iso(self):
        for size in (1, 5*1024**3, 8*1024**3, 11*1024**3):
            self.assertGreater(data_start(size)*512, size)
        with self.assertRaises(ValueError):
            data_start(12*1024**3)

    def test_persistence_rejects_wrong_device_volume_and_partition_bounds(self):
        disk = {"path": "/dev/sdb", "type": "disk", "tran": "usb", "log-sec": 512,
                "serial": "physical-stick", "model": "USB", "size": 16_000_000_000}
        guid = "12345678-1234-1234-1234-123456789012"
        luks = "12345678-1234-1234-1234-123456789013"
        start, end = 8*1024**3//512, usb.data_end(16_000_000_000)
        receipt = {"schema": 1, "device": disk.copy(), "data_partuuid": guid,
                   "luks_uuid": luks, "data_start_sector": start, "data_end_sector": end}
        part = {"path": "/dev/sdb4", "type": "part", "fstype": "crypto_LUKS",
                "partuuid": guid, "uuid": luks, "start": start, "size": (end-start+1)*512,
                "parttype": "ca7d7ccb-63ed-4c53-861c-1742536059cc"}
        self.assertEqual(validate_binding(receipt, disk, [part]), "/dev/sdb4")
        for field, value in (("path", "/dev/sda3"), ("uuid", guid), ("fstype", "ext4"),
                             ("start", start+1), ("size", part["size"]-512), ("partuuid", None)):
            with self.assertRaises(ValueError):
                validate_binding(receipt, disk, [dict(part, **{field: value})])
        with self.assertRaises(ValueError):
            validate_binding(receipt, dict(disk, serial="another-stick"), [part])
        with self.assertRaises(ValueError):
            validate_binding(receipt, disk, [part, part])

    def test_recovery_requires_exact_device_and_reserved_data_region(self):
        device = {"model": "USB", "serial": "test-stick", "size": 16_000_000_000}
        receipt = {"schema": 1, "device": device, "data_start_sector": 8*1024**3//512,
                   "data_end_sector": usb.data_end(device["size"]),
                   "data_partuuid": "12345678-1234-1234-1234-123456789012",
                   "luks_uuid": "12345678-1234-1234-1234-123456789013"}
        validate_receipt(receipt, device)
        with self.assertRaises(ValueError):
            validate_receipt(dict(receipt, data_end_sector=device["size"]//512-34), device)
        for field, value in (("data_start_sector", 1), ("data_end_sector", device["size"]//512),
                             ("data_partuuid", "../../sda"), ("luks_uuid", None)):
            with self.assertRaises(ValueError):
                validate_receipt(dict(receipt, **{field: value}), device)
        with self.assertRaises(ValueError):
            validate_receipt(receipt, dict(device, serial="another-stick"))

    def test_interrupted_receipt_update_keeps_previous_recovery_coordinates(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)/"usb.json"
            before = {"data_start_sector": 16777216, "luks_uuid": "previous"}
            save_receipt(path, before, initial=True)
            with self.assertRaises(FileExistsError):
                save_receipt(path, {}, initial=True)
            with patch("image.live.usb.os.replace", side_effect=OSError("interrupted")):
                with self.assertRaises(OSError):
                    save_receipt(path, {"luks_uuid": "new"})
            self.assertEqual(json.loads(path.read_text()), before)
            self.assertEqual(list(Path(directory).iterdir()), [path])
            save_receipt(path, {"luks_uuid": "new"})
            self.assertEqual(json.loads(path.read_text()), {"luks_uuid": "new"})
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_retained_iso_selection_is_bound_to_the_local_package_lock(self):
        root = Path(__file__).resolve().parents[1]/"live"
        selection = root/"candidate.lock.json"
        if not selection.is_file():
            self.skipTest("No retained ISO selected for this build")
        lock = json.loads(selection.read_text())
        packages = (root/"packages.lock.json").read_bytes()
        media = lock["media"]
        self.assertEqual(lock["artifact"]["name"], "live-media-candidate")
        self.assertGreater(lock["artifact"]["bytes"], media["bytes"])
        self.assertRegex(lock["artifact"]["sha256"], r"^[a-f0-9]{64}$")
        validate_candidate(media, lock, json.loads(packages)["image_id"], media["image_digest"],
                           hashlib.sha256(packages).hexdigest())

    def test_reused_iso_stays_bound_to_its_producer_and_current_inputs(self):
        media = {"schema": 1, "filename": "symbi-os-experimental-live.iso", "bytes": 100,
                 "sha256": "a"*64, "source_commit": "b"*40, "image_id": "sha256:"+"c"*64,
                 "image_digest": "sha256:"+"d"*64, "package_lock_sha256": "e"*64,
                 "release_qualified": False}
        selected = {"tested_commit": "b"*40, "media": media.copy()}
        validate_candidate(media, selected, media["image_id"], media["image_digest"], "e"*64)
        for field, value in (("source_commit", "c"*40), ("image_id", "sha256:"+"e"*64),
                             ("package_lock_sha256", "f"*64), ("sha256", "b"*64),
                             ("filename", "../media.iso"), ("bytes", 12*1024**3)):
            with self.assertRaises(ValueError):
                validate_candidate(dict(media, **{field: value}), selected,
                                   media["image_id"], media["image_digest"], "e"*64)

    def test_candidate_intake_never_republishes_previous_checks_or_tools(self):
        payload = b"test-only ISO contents"
        checksum = hashlib.sha256(payload).hexdigest()
        media = {"schema": 1, "filename": "symbi-os-experimental-live.iso", "bytes": len(payload),
                 "sha256": checksum, "source_commit": "b"*40, "image_id": "sha256:"+"c"*64,
                 "image_digest": "sha256:"+"d"*64, "package_lock_sha256": "e"*64,
                 "release_qualified": False, "boot_test_passed": True, "persistence_test_passed": True,
                 "boot_evidence_sha256": "f"*64}
        selected = {"tested_commit": media["source_commit"], "media": media}
        with tempfile.TemporaryDirectory() as directory:
            archive = Path(directory)/"candidate.zip"
            output = Path(directory)/"input"
            with zipfile.ZipFile(archive, "w") as source:
                source.writestr(media["filename"], payload)
                source.writestr("media.json", json.dumps(media))
                source.writestr("SHA256SUMS", "previous checksum file")
                source.writestr("boot-evidence.json", "previous evidence")
                source.writestr("symbi-usb.py", "previous writer")
            candidate_input.unpack(archive, output, selected, "e"*64)
            self.assertEqual({f.name for f in output.iterdir()}, {media["filename"], "media.json", "SHA256SUMS"})
            received = json.loads((output/"media.json").read_bytes())
            self.assertIs(received["boot_test_passed"], False)
            self.assertIs(received["persistence_test_passed"], False)
            self.assertNotIn("boot_evidence_sha256", received)
            self.assertEqual((output/"SHA256SUMS").read_text(), checksum+"  "+media["filename"]+"\n")
            with zipfile.ZipFile(archive, "a") as source:
                source.writestr("../outside", b"untrusted")
            with self.assertRaises(ValueError):
                candidate_input.unpack(archive, Path(directory)/"bad", selected, "e"*64)
            self.assertFalse((Path(directory)/"outside").exists())

    def test_packaging_refuses_runtime_mounts_inside_source(self):
        require_stopped_mounts("1 2 0:1 / /source ro - overlay overlay ro\n"
                              "2 3 0:2 / /proc rw - proc proc rw\n")
        for path in ("/source/proc", "/source/sys", "/source/source", "/source/etc/hosts"):
            with self.assertRaises(ValueError):
                require_stopped_mounts("1 2 0:1 / "+path+" ro - overlay overlay ro\n")
        for inventory in ("", "1 2 0:1 / /source rw - overlay overlay rw\n",
                          "1 2 0:1 / /source ro - overlay overlay ro\n"*2):
            with self.assertRaises(ValueError):
                require_stopped_mounts(inventory)

    def test_live_root_owns_the_only_account_setup(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root/"usr/lib/modprobe.d").mkdir(parents=True)
            (root/"usr/lib/os-release").write_text('NAME=Fedora\nPRETTY_NAME=Fedora\nID=fedora\n')
            (root/"usr/lib/modprobe.d/secureblue.conf").write_text(
                "install squashfs /bin/false\ninstall cramfs /bin/false\n")
            rootfs.configure(root)
            for unit in ("livesys.service", "livesys-late.service"):
                self.assertEqual((root/"etc/systemd/system"/unit).readlink(), Path("/dev/null"))
            self.assertIn("install cramfs /bin/false", (root/"usr/lib/modprobe.d/secureblue.conf").read_text())
            self.assertIn("usermod --lock symbi-live", (root/"usr/libexec/symbi-live-session").read_text())

    def test_live_efi_uses_only_matching_vendor_media_binaries(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            shim = root/"usr/lib/efi/shim/16.1-7/EFI/fedora"
            grub = root/"usr/lib/efi/grub2/1:2.12-84.fc45/EFI/fedora"
            shim.mkdir(parents=True)
            grub.mkdir(parents=True)
            (shim/"shimx64.efi").write_bytes(b"shim")
            (shim/"mmx64.efi").write_bytes(b"mok")
            (grub/"grubx64.efi").write_bytes(b"installed")
            with self.assertRaises(ValueError):
                rootfs.stage_efi(root, root/"missing")
            (grub/"gcdx64.efi").write_bytes(b"optical")
            rootfs.stage_efi(root, root/"iso")
            boot = root/"iso/EFI/BOOT"
            self.assertEqual((boot/"BOOTX64.EFI").read_bytes(), b"shim")
            self.assertEqual((boot/"grubx64.efi").read_bytes(), b"optical")
            self.assertEqual((boot/"mmx64.efi").read_bytes(), b"mok")
            (grub/"gcdx64.efi").unlink()
            (grub/"gcdx64.efi").symlink_to("grubx64.efi")
            with self.assertRaises(ValueError):
                rootfs.stage_efi(root, root/"linked")

    @unittest.skipUnless(shutil.which("mksquashfs") and shutil.which("unsquashfs"), "SquashFS tools unavailable")
    def test_stopped_root_round_trip_and_reject_populated_api_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)/"source"
            for name in ("proc", "sys", "dev"):
                (root/name).mkdir(parents=True)
            for name in ("etc/shadow", "etc/gshadow", "usr/lib/os-release", "etc/containers/policy.json",
                         "usr/libexec/symbi-live-installer", "usr/libexec/symbi-persistence"):
                (root/name).parent.mkdir(parents=True, exist_ok=True)
                (root/name).write_bytes(name.encode())
            output = Path(directory)/"squashfs.img"
            (root/"proc/meminfo").touch()
            with self.assertRaises(ValueError):
                pack_root.compress(root, output)
            self.assertFalse(output.exists())
            (root/"proc/meminfo").unlink()
            pack_root.compress(root, output)
            self.assertGreater(output.stat().st_size, 0)


if __name__ == "__main__":
    unittest.main()
