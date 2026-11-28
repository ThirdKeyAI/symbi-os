"""Compact desktop controller inputs retain every later image predicate."""
import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from image.desktop.controller_inputs import (
    CONTEXT_PATHS,
    derive_controller_inputs,
    load_controller_inputs,
    parse_controller_inputs,
    render_controller_inputs,
    validate_installed_package_inventory,
)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


class ControllerInputs(unittest.TestCase):
    def sources(self, context=True):
        preparation = {
            "passed": True,
            "os_qualified": False,
            "source_commit": "c" * 40,
            "variant": "generic",
            "base": "ghcr.io/secureblue/sericea-main-hardened@sha256:" + "a" * 64,
            "payload": {
                "etc/containers/policy.json": {
                    "sha256": "1" * 64, "bytes": 10, "mode": 0o644,
                },
                "usr/bin/example": {"link": "../lib/example"},
            },
            "overlay": {
                "usr/lib/example": {"sha256": "2" * 64, "bytes": 11, "mode": 0o755},
            },
            "fonts": {
                "development_included": True,
                "selected_for_release": False,
                "os_qualified": False,
                "font_count": 1,
                "font_paths": [
                    "/usr/share/fonts/symbi-nerd-fonts/Test/Test-Regular.ttf",
                ],
            },
            "context": ({name: {"sha256": str(index + 3) * 64}
                         for index, name in enumerate(CONTEXT_PATHS)} if context else {}),
        }
        rows = [
            "bootc\t0\t1.2.3\t1.fc45\tx86_64",
            "kernel-core\t0\t7.3.4\t1.fc45\tx86_64",
            "sddm\t0\t0.21.0\t1.fc45\tx86_64",
            "sddm-wayland-sway\t0\t0.4.3\t1.fc45\tnoarch",
            "waybar\t0\t0.16.0\t1.fc45\tx86_64",
            "zlib-ng-compat\t0\t2.2.5\t1.fc45\tx86_64",
        ]
        preparation_raw = (json.dumps(preparation, indent=2) + "\n").encode()
        inventory_raw = ("\n".join(rows) + "\n").encode()
        return preparation, preparation_raw, rows, inventory_raw

    def test_derivation_keeps_file_context_font_and_complete_package_commitments(self):
        preparation, preparation_raw, rows, inventory_raw = self.sources()
        value = derive_controller_inputs(preparation_raw, inventory_raw)
        raw = render_controller_inputs(value)
        self.assertLess(len(raw), 256 * 1024)
        self.assertEqual(value["preparation_sha256"], sha(preparation_raw))
        self.assertEqual(value["payload"], preparation["payload"])
        self.assertEqual(value["overlay"], preparation["overlay"])
        self.assertEqual(set(value["context"]), set(CONTEXT_PATHS))
        self.assertEqual(value["package_inventory"]["entries"], len(rows))
        self.assertEqual(value["package_inventory"]["raw_sha256"], sha(inventory_raw))
        self.assertEqual(parse_controller_inputs(raw), value)

    def test_context_subset_supports_old_evidence_but_unknown_context_is_refused(self):
        _, preparation_raw, _, inventory_raw = self.sources(context=False)
        value = derive_controller_inputs(preparation_raw, inventory_raw)
        self.assertEqual(value["context"], {})
        value["context"]["image/atomic/selinux/unreviewed.te"] = {"sha256": "f" * 64}
        with self.assertRaises(ValueError):
            render_controller_inputs(value)

    def test_complete_package_set_digest_is_order_independent_and_fail_closed(self):
        _, preparation_raw, rows, inventory_raw = self.sources()
        expected = derive_controller_inputs(preparation_raw, inventory_raw)["package_inventory"]
        self.assertEqual(validate_installed_package_inventory(list(reversed(rows)), expected),
                         len(rows))
        cases = []
        changed = rows.copy()
        changed[-1] = changed[-1].replace("2.2.5", "2.2.6")
        cases.append(changed)
        changed = rows.copy()
        changed[-1] = changed[0]
        cases.append(changed)
        changed = rows.copy()
        changed[0] = changed[0].replace("1.2.3", "1.2.4")
        cases.append(changed)
        for changed in cases:
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                validate_installed_package_inventory(changed, expected)

    def test_schema_rejects_duplicate_keys_overlap_and_changed_file_identity(self):
        _, preparation_raw, _, inventory_raw = self.sources()
        value = derive_controller_inputs(preparation_raw, inventory_raw)
        raw = render_controller_inputs(value)
        duplicate = raw.replace(b'"schema": 1', b'"schema": 1, "schema": 1', 1)
        with self.assertRaises(ValueError):
            parse_controller_inputs(duplicate)
        changed = copy.deepcopy(value)
        changed["overlay"]["usr/bin/example"] = changed["payload"]["usr/bin/example"]
        with self.assertRaises(ValueError):
            render_controller_inputs(changed)
        changed = copy.deepcopy(value)
        changed["payload"]["etc/containers/policy.json"]["sha256"] = "bad"
        with self.assertRaises(ValueError):
            render_controller_inputs(changed)
        changed = copy.deepcopy(value)
        changed["overlay"]["etc//containers/policy.json"] = \
            changed["payload"]["etc/containers/policy.json"]
        with self.assertRaises(ValueError):
            render_controller_inputs(changed)
        changed = copy.deepcopy(value)
        changed["fonts"]["font_paths"][0] = (
            "/usr/share/fonts/symbi-nerd-fonts/Test/../Test-Regular.ttf")
        with self.assertRaises(ValueError):
            render_controller_inputs(changed)

    def test_loader_uses_only_canonical_direct_lock_bound_bytes(self):
        _, preparation_raw, _, inventory_raw = self.sources()
        value = derive_controller_inputs(preparation_raw, inventory_raw)
        raw = render_controller_inputs(value)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            report = root / "docs/security/reports/P0-03-desktop/7"
            report.mkdir(parents=True)
            path = report / "controller-inputs.json"
            path.write_bytes(raw)
            selected = {
                "tested_commit": "c" * 40,
                "run_id": 7,
                "controller_inputs": {
                    "bytes": len(raw), "sha256": sha(raw),
                    "producer_bound": True,
                },
            }
            lock = {"images": {"generic": selected}}
            manifest = {
                "base": value["base"],
                "preparation_sha256": value["preparation_sha256"],
                "controller_inputs_sha256": sha(raw),
            }
            self.assertEqual(load_controller_inputs(root, lock, manifest, "generic"), value)

            manifest["controller_inputs_sha256"] = "0" * 64
            with self.assertRaises(ValueError):
                load_controller_inputs(root, lock, manifest, "generic")
            manifest.pop("controller_inputs_sha256")
            with self.assertRaises(ValueError):
                load_controller_inputs(root, lock, manifest, "generic")
            manifest["controller_inputs_sha256"] = sha(raw)
            selected["controller_inputs"]["producer_bound"] = False
            with self.assertRaises(ValueError):
                load_controller_inputs(root, lock, manifest, "generic")
            selected["controller_inputs"]["producer_bound"] = True
            selected["controller_inputs"]["bytes"] += 1
            with self.assertRaises(ValueError):
                load_controller_inputs(root, lock, manifest, "generic")

            selected["controller_inputs"]["bytes"] = len(raw)
            path.unlink()
            target = report / "elsewhere.json"
            target.write_bytes(raw)
            path.symlink_to(target)
            with self.assertRaises(ValueError):
                load_controller_inputs(root, lock, manifest, "generic")

    def test_every_current_selected_variant_has_direct_compact_inputs(self):
        root = Path(__file__).resolve().parents[2]
        lock = json.loads((root / "image/desktop-images.lock.json").read_text())
        for variant, selected in lock["images"].items():
            with self.subTest(variant=variant):
                value = load_controller_inputs(
                    root, lock, selected["manifest"], variant)
                self.assertEqual(value["variant"], variant)
                self.assertEqual(value["source_commit"], selected["tested_commit"])
                self.assertEqual(value["preparation_sha256"],
                                 selected["manifest"]["preparation_sha256"])
                self.assertGreater(value["package_inventory"]["entries"], 0)


if __name__ == "__main__":
    unittest.main()
