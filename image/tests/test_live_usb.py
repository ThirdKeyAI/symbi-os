"""Live-media input gates; these tests do not qualify an ISO or real device."""
import copy
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from image.live.contract import validate_packages, validate_preparation
from image.live.rootfs import brand_os_release, GRUB
from image.live.installer import media_disk
from image.live.usb import validate_device, data_start, validate_receipt, save_receipt
from image.live.persistence import validate_binding


class LiveInputs(unittest.TestCase):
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
        start, end = 8*1024**3//512, 16_000_000_000//512-34
        receipt = {"schema": 1, "device": disk.copy(), "data_partuuid": guid,
                   "luks_uuid": luks, "data_start_sector": start, "data_end_sector": end}
        part = {"path": "/dev/sdb3", "type": "part", "fstype": "crypto_LUKS",
                "partuuid": guid, "uuid": luks, "start": start, "size": (end-start+1)*512,
                "parttype": "ca7d7ccb-63ed-4c53-861c-1742536059cc"}
        self.assertEqual(validate_binding(receipt, disk, [part]), "/dev/sdb3")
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
                   "data_end_sector": device["size"]//512-34,
                   "data_partuuid": "12345678-1234-1234-1234-123456789012",
                   "luks_uuid": "12345678-1234-1234-1234-123456789013"}
        validate_receipt(receipt, device)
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


if __name__ == "__main__":
    unittest.main()
