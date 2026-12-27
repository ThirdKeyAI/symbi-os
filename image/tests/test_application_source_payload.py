"""Exact destination and source bindings for source-built application payloads."""
import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
import zipfile

from image.default_apps.inputs import load_inputs
from image.default_apps.provenance import digest
from image.default_apps.source_payload import TERMINAL_FILES, terminal_layout, stage_verified_archive

ROOT = Path(__file__).resolve().parents[2]


class SourceApplicationPayload(unittest.TestCase):
    def fixture(self):
        sources = load_inputs()
        manifest = {"schema": 1, "phase": "build", "passed": True, "compiled": True,
                    "source_commit": "1" * 40, "image_installed": False,
                    "os_qualified": False, "security_qualified": False,
                    "source_inputs_sha256": digest(ROOT / "image/default_apps/source-inputs.json"),
                    "applications": {}}
        for name, paths in TERMINAL_FILES.items():
            app = sources["applications"][name]
            files = {}
            for path in paths:
                pinned = app["source"]["required_files"].get(path, {"bytes": 4, "sha256": "2" * 64})
                files[path] = {**pinned, "mode": 0o755 if path == name else 0o644}
            manifest["applications"][name] = {"revision": app["revision"], "version": app["version"],
                "source_archive_sha256": app["source"]["sha256"], "files": files,
                "cargo_lock_sha256": app["source"]["required_files"]["Cargo.lock"]["sha256"]}
        return manifest, {"source_commit": "1" * 40}

    def test_closed_layout_uses_source_built_glum_and_no_download_helper(self):
        manifest, selected = self.fixture()
        layout = terminal_layout(manifest, selected, ROOT)
        self.assertEqual(len(layout), 15)
        self.assertEqual(layout["tootles/tootles"]["destination"], "usr/libexec/symbi-tootles")
        self.assertFalse(any(row["destination"] == "usr/bin/ya" for row in layout.values()))
        for mutation in ("revision", "lock", "license", "extra", "setuid"):
            bad = copy.deepcopy(manifest)
            app = bad["applications"]["glum"]
            if mutation == "revision": app["revision"] = "0" * 40
            if mutation == "lock": app["cargo_lock_sha256"] = "0" * 64
            if mutation == "license": app["files"]["LICENSE"]["sha256"] = "0" * 64
            if mutation == "extra": app["files"]["updater"] = app["files"]["glum"]
            if mutation == "setuid": app["files"]["glum"]["mode"] = 0o4755
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                terminal_layout(bad, selected, ROOT)

    def test_copy_rejects_unlisted_or_modified_bytes_and_existing_destination(self):
        raw = b"bounded fixture"
        layout = {"tool": {"destination": "usr/bin/tool", "bytes": len(raw),
                            "sha256": hashlib.sha256(raw).hexdigest(), "mode": 0o755}}
        with tempfile.TemporaryDirectory() as d:
            root = Path(d); archive = root / "app.zip"; payload = root / "payload"; payload.mkdir()
            with zipfile.ZipFile(archive, "w") as z:
                z.writestr("manifest.json", json.dumps({})); z.writestr("tool", raw); z.writestr("extra", b"x")
            with self.assertRaises(ValueError): stage_verified_archive(archive, layout, payload)
            self.assertEqual(list(payload.iterdir()), [])
            with zipfile.ZipFile(archive, "w") as z:
                z.writestr("manifest.json", json.dumps({})); z.writestr("tool", raw)
            stage_verified_archive(archive, layout, payload)
            self.assertEqual((payload / "usr/bin/tool").read_bytes(), raw)
            with self.assertRaises(ValueError): stage_verified_archive(archive, layout, payload)
            (payload / "usr/bin/tool").unlink()
            layout["tool"]["sha256"] = "0" * 64
            with self.assertRaises(ValueError): stage_verified_archive(archive, layout, payload)


if __name__ == "__main__": unittest.main()
