"""Live-media input gates; these tests do not qualify an ISO or real device."""
import copy
import unittest

from image.live.contract import validate_packages, validate_preparation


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


if __name__ == "__main__":
    unittest.main()
