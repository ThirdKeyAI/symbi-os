"""The experimental desktop tool bundle must remain an exact Fedora-only subset."""
import copy
import hashlib
import json
from pathlib import Path
import stat
import tempfile
import unittest
import warnings
import zipfile

from image.desktop_packages.tool_inputs import (
    BASE_PRESENT_NAMES,
    BASE_PRESENT_ROWS,
    EXCLUDED_NAMES,
    SELECTED_NAMES,
    require_tool_lock,
    unpack_selected_tool_rpms,
)
from image.desktop.install import RUNTIME_NAMES, require_combined_lock


FEDORA = "4F50A6114CD5C6976A7F1179655A4B02F577861E"
FUSION = "E9A491A3DE247814E7E067EAE06F8ECDD651FF2E"


class DesktopToolInputs(unittest.TestCase):
    def fixture(self, root, change=None):
        names = sorted(SELECTED_NAMES | EXCLUDED_NAMES)
        packages = []
        members = []
        for index, name in enumerate(names):
            payload = (name + "-signed-fixture").encode()
            row = {
                "name": name,
                "epoch": "0",
                "version": "1.0",
                "release": "1.fc45",
                "arch": "noarch" if name.endswith("terminfo") else "x86_64",
                "nevra": f"{name}-1.0-1.fc45." + ("noarch" if name.endswith("terminfo") else "x86_64"),
                "vendor": "RPM Fusion" if name in {"mplayer", "mplayer-common"} else "Fedora Project",
                "license": "MIT",
                "source_rpm": f"{name}-1.0-1.fc45.src.rpm",
                "filename": f"{name}-1.0-1.fc45." + ("noarch" if name.endswith("terminfo") else "x86_64") + ".rpm",
                "bytes": len(payload),
                "sha256": hashlib.sha256(payload).hexdigest(),
                "signature_verified": True,
                "key_fingerprint": FUSION if name in {"mplayer", "mplayer-common"} else FEDORA,
            }
            packages.append(row)
            members.append(("rpms/" + row["filename"], payload))
        requirements = {"schema": 1, "packages": sorted(BASE_PRESENT_NAMES | {
            "kitty", "mplayer", "mpv", *[name for name in SELECTED_NAMES if name not in {
                "compat-lua-libs", "jemalloc", "libgit2_1.9", "libluv", "libtree-sitter",
                "libutempter", "libvterm", "llhttp", "lua5.1-lpeg", "luajit",
                "luajit2.1-luv", "unibilium", "yyjson"}]}),
            "packages_selected": False}
        trust = {"schema": 1, "release": "45", "architecture": "x86_64",
                 "base": "example@sha256:" + "b" * 64,
                 "keys": [{"fingerprint": FEDORA}, {"fingerprint": FUSION}]}
        negative = {key: {"missing_key_rejected": True, "wrong_key_rejected": True,
                          "tampered_package_rejected": True} for key in (FEDORA, FUSION)}
        manifest = {
            "schema": 1,
            "passed": True,
            "os_qualified": False,
            "packages_selected": False,
            "security_qualified": False,
            "requirements": requirements,
            "trust": trust,
            "packages": packages,
            "negative_controls": negative,
            "scope": "Signed candidate discovery only",
            "installed_packages_unchanged": True,
            "installed_inventory_sha256": "c" * 64,
            "limits": {},
            "commands": [],
            "cgroup_final": {},
        }
        encoded = json.dumps(manifest, separators=(",", ":")).encode()
        members.append(("evidence/result.json", encoded))
        if change:
            members, manifest, packages = change(members, manifest, packages)
        archive = root / "candidates.zip"
        with zipfile.ZipFile(archive, "w") as output:
            for name, payload in members:
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore", UserWarning)
                    output.writestr(name, payload)
        base_rows = sorted(BASE_PRESENT_ROWS)
        compact = {name: manifest[name] for name in (
            "schema", "passed", "os_qualified", "packages_selected", "security_qualified",
            "requirements", "trust", "negative_controls", "scope",
            "installed_packages_unchanged", "installed_inventory_sha256")}
        selected = [row for row in packages if row["name"] in SELECTED_NAMES]
        excluded = [row for row in packages if row["name"] in EXCLUDED_NAMES]
        lock = {
            "schema": 1,
            "scope": "Experimental image tools; no qualification",
            "producer": {"repository": "ThirdKeyAI/symbi-os", "workflow_id": 1,
                         "workflow_path": ".github/workflows/desktop-packages.yml",
                         "workflow_sha256": "d" * 64, "run_id": 2, "run_attempt": 1,
                         "head_sha": "e" * 40, "head_tree": "f" * 40,
                         "head_branch": "card/example", "status": "completed",
                         "conclusion": "success"},
            "artifact": {"id": 3, "name": "symbiont-desktop-rpm-candidates",
                         "bytes": archive.stat().st_size, "sha256": self.digest(archive),
                         "expires_at": "2099-01-01T00:00:00Z"},
            "manifest_sha256": hashlib.sha256(encoded).hexdigest(),
            "manifest": compact,
            "packages": packages,
            "base_inventory": {"variant": "generic", "base": trust["base"],
                               "sha256": "a" * 64, "present_roots": base_rows},
            "selected_roots": sorted({"bat", "btop", "eza", "fastfetch", "fd-find",
                                      "lazygit", "neovim", "pamixer", "ripgrep", "tmux", "zoxide"}),
            "selected_packages": selected,
            "excluded_packages": excluded,
            "development_image_included": True,
            "packages_selected": False,
            "security_qualified": False,
            "os_qualified": False,
            "release_qualified": False,
        }
        return archive, lock

    @staticmethod
    def digest(path):
        with path.open("rb") as stream:
            return hashlib.file_digest(stream, "sha256").hexdigest()

    def test_exact_bundle_stages_only_the_selected_fedora_subset(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            archive, lock = self.fixture(root)
            require_tool_lock(lock)
            result = unpack_selected_tool_rpms(archive, lock, root / "selected")
            self.assertEqual({row["name"] for row in result["selected_packages"]}, SELECTED_NAMES)
            staged = {path.name for path in (root / "selected/rpms").iterdir()}
            self.assertEqual(staged, {row["filename"] for row in lock["selected_packages"]})
            self.assertFalse(staged & {row["filename"] for row in lock["excluded_packages"]})

    def test_partition_counts_flags_and_fedora_origin_are_fixed(self):
        with tempfile.TemporaryDirectory() as directory:
            _, lock = self.fixture(Path(directory))
            cases = []
            bad = copy.deepcopy(lock); bad["security_qualified"] = True; cases.append(bad)
            bad = copy.deepcopy(lock); bad["excluded_packages"].pop(); cases.append(bad)
            bad = copy.deepcopy(lock); bad["selected_packages"][0]["vendor"] = "RPM Fusion"; cases.append(bad)
            bad = copy.deepcopy(lock); bad["base_inventory"]["present_roots"].pop(); cases.append(bad)
            bad = copy.deepcopy(lock); bad["packages"].append(copy.deepcopy(bad["packages"][0])); cases.append(bad)
            for value in cases:
                with self.subTest(value=value), self.assertRaises(ValueError):
                    require_tool_lock(value)

    def test_combined_transaction_requires_exact_six_plus_twenty_four_partition(self):
        tool_lock = json.loads((Path(__file__).parents[1] /
                                "desktop_packages/desktop-tools.lock.json").read_text())
        runtime = [{"filename": name + "-1.fc45.x86_64.rpm",
                    "nevra": name + "-1.fc45.x86_64"} for name in sorted(RUNTIME_NAMES)]
        combined = {
            "schema": 2, "qualified": False, "packages_selected": False,
            "security_qualified": False, "os_qualified": False,
            "release_qualified": False, "development_image_included": True,
            "runtime_packages": runtime,
            "development_packages": tool_lock["selected_packages"],
            "packages": runtime + tool_lock["selected_packages"],
            "required_base_packages": tool_lock["base_inventory"]["present_roots"],
        }
        self.assertEqual(require_combined_lock(combined)[:2],
                         (runtime, tool_lock["selected_packages"]))
        for change in ("partition", "extra", "claim"):
            bad = copy.deepcopy(combined)
            if change == "partition": bad["development_packages"].pop()
            elif change == "extra": bad["packages"].append(copy.deepcopy(bad["packages"][-1]))
            else: bad["packages_selected"] = True
            with self.subTest(change=change), self.assertRaises(ValueError):
                require_combined_lock(bad)

    def test_archive_manifest_member_and_payload_tampering_is_refused_without_output(self):
        changes = [
            lambda rows: rows[:-1],
            lambda rows: rows + [("rpms/extra.rpm", b"extra")],
            lambda rows: rows + [("../escape", b"escape")],
            lambda rows: rows + [rows[0]],
        ]
        for mutate in changes:
            with self.subTest(mutate=mutate), tempfile.TemporaryDirectory() as directory:
                root = Path(directory); archive, lock = self.fixture(root)
                with zipfile.ZipFile(archive) as source:
                    rows = [(item, source.read(item)) for item in source.namelist()]
                rows = mutate(rows)
                with zipfile.ZipFile(archive, "w") as output:
                    for name, payload in rows:
                        with warnings.catch_warnings():
                            warnings.simplefilter("ignore", UserWarning)
                            output.writestr(name, payload)
                lock["artifact"].update(bytes=archive.stat().st_size, sha256=self.digest(archive))
                with self.assertRaises(ValueError):
                    unpack_selected_tool_rpms(archive, lock, root / "out")
                self.assertFalse((root / "out").exists())

    def test_linked_special_or_preexisting_destinations_are_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); archive, lock = self.fixture(root)
            destination = root / "out"; destination.mkdir()
            with self.assertRaises(ValueError):
                unpack_selected_tool_rpms(archive, lock, destination)

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); archive, lock = self.fixture(root)
            with zipfile.ZipFile(archive) as source:
                rows = [(item, source.read(item)) for item in source.namelist()]
            info = zipfile.ZipInfo(rows[0][0]); info.create_system = 3
            info.external_attr = (stat.S_IFLNK | 0o777) << 16
            rows[0] = (info, rows[0][1])
            with zipfile.ZipFile(archive, "w") as output:
                for name, payload in rows: output.writestr(name, payload)
            lock["artifact"].update(bytes=archive.stat().st_size, sha256=self.digest(archive))
            with self.assertRaises(ValueError):
                unpack_selected_tool_rpms(archive, lock, root / "out")


if __name__ == "__main__":
    unittest.main()
