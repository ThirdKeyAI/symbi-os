"""Offline regressions for the authenticated Syft release bootstrap."""
import hashlib
import io
import json
import os
from pathlib import Path
import tarfile
import tempfile
import unittest

from image.toolchain import bootstrap_syft


class SyftBootstrapTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.binary = b"inert syft fixture\n"
        self.archive = self.root / "syft.tar.gz"
        with tarfile.open(self.archive, "w:gz") as output:
            for name, payload in {
                "CHANGELOG.md": b"changes\n",
                "LICENSE": b"license\n",
                "README.md": b"readme\n",
                "syft": self.binary,
            }.items():
                member = tarfile.TarInfo(name)
                member.size = len(payload)
                member.mode = 0o755 if name == "syft" else 0o644
                output.addfile(member, io.BytesIO(payload))
        self.pins = {
            "name": "syft",
            "bytes_maximum": 1024,
            "sha256": hashlib.sha256(self.binary).hexdigest(),
        }

    def extract(self, archive=None):
        destination = self.root / "installed"
        bootstrap_syft._extract_binary(archive or self.archive, destination,
                                       {"binary": self.pins})
        return destination

    def test_extracts_only_the_hash_bound_binary(self):
        destination = self.extract()
        self.assertEqual(destination.read_bytes(), self.binary)
        self.assertEqual(destination.stat().st_mode & 0o777, 0o700)

    def test_changed_binary_and_extra_or_linked_members_fail_closed(self):
        bad_pins = dict(self.pins, sha256="0" * 64)
        with self.assertRaisesRegex(ValueError, "hash mismatch"):
            bootstrap_syft._extract_binary(
                self.archive, self.root / "bad-hash", {"binary": bad_pins})

        for name, kind in (("extra", tarfile.REGTYPE), ("syft", tarfile.SYMTYPE)):
            with self.subTest(name=name, kind=kind):
                archive = self.root / f"bad-{name}-{kind!r}.tar.gz"
                with tarfile.open(archive, "w:gz") as output:
                    for member_name, payload in {
                        "CHANGELOG.md": b"changes\n", "LICENSE": b"license\n",
                        "README.md": b"readme\n", "syft": self.binary,
                    }.items():
                        member = tarfile.TarInfo(member_name)
                        member.size = len(payload)
                        if member_name == name:
                            member.type = kind
                            if kind == tarfile.SYMTYPE:
                                member.linkname = "/bin/true"
                                member.size = 0
                                payload = b""
                        output.addfile(member, io.BytesIO(payload))
                    if name == "extra":
                        member = tarfile.TarInfo("extra")
                        member.size = 1
                        output.addfile(member, io.BytesIO(b"x"))
                with self.assertRaisesRegex(ValueError, "Unsafe|unexpected"):
                    bootstrap_syft._extract_binary(
                        archive, self.root / f"out-{name}-{kind!r}",
                        {"binary": self.pins})

    def test_pin_parser_requires_exact_release_asset_set(self):
        pins_path = self.root / "image/toolchain/syft.json"
        pins_path.parent.mkdir(parents=True)
        pins = {
            "schema": 1,
            "version": "v1.57.2",
            "source_revision": "1" * 40,
            "release_identity": (
                "https://github.com/anchore/syft/.github/workflows/"
                "release.yaml@refs/heads/main"
            ),
            "release_repository": "anchore/syft",
            "oidc_issuer": "https://token.actions.githubusercontent.com",
            "assets": [
                {"name": "syft_1.57.2_checksums.txt", "bytes": 1,
                 "sha256": "1" * 64},
                {"name": "syft_1.57.2_checksums.txt.sigstore.json", "bytes": 1,
                 "sha256": "2" * 64},
                {"name": "syft_1.57.2_linux_amd64.tar.gz", "bytes": 1,
                 "sha256": "3" * 64},
            ],
            "binary": self.pins,
        }
        pins_path.write_text(json.dumps(pins))
        _, loaded = bootstrap_syft._pins(self.root)
        self.assertEqual(set(bootstrap_syft._asset_map(loaded)), {
            "syft_1.57.2_checksums.txt",
            "syft_1.57.2_checksums.txt.sigstore.json",
            "syft_1.57.2_linux_amd64.tar.gz",
        })
        loaded["assets"].pop()
        with self.assertRaisesRegex(ValueError, "Exactly three"):
            bootstrap_syft._asset_map(loaded)

    def test_local_bootstrap_refuses_before_network_or_execution(self):
        with unittest.mock.patch.dict(os.environ, {}, clear=True):
            with self.assertRaisesRegex(ValueError, "hosted runner"):
                bootstrap_syft.bootstrap(self.root, self.root, self.root / "cosign")


if __name__ == "__main__":
    unittest.main()
