"""Offline headless-profile contracts; these are not image or boot qualification."""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
HEADLESS = ROOT / "image/headless"


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class HeadlessRecipe(unittest.TestCase):
    def setUp(self):
        self.recipe = load("headless_recipe", HEADLESS / "recipe.py")
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / "image/keys").mkdir(parents=True)
        self.key = self.root / "image/keys/base.pub"
        self.key.write_text("fixture public key\n")
        self.config = {
            "schema": 1,
            "profile": "headless",
            "status": "verified-compatible-base-awaiting-image-qualification",
            "variants": {"generic": {
                "discovery_reference": "ghcr.io/secureblue/securecore-main-hardened:latest",
                "image": "ghcr.io/secureblue/securecore-main-hardened@sha256:" + "a" * 64,
                "public_key": "image/keys/base.pub",
                "public_key_sha256": hashlib.sha256(self.key.read_bytes()).hexdigest(),
            }},
            "signature_verified": True,
            "compatibility_verified": True,
            "os_qualified": False,
        }

    def test_committed_authenticated_candidate_cannot_render_before_compatibility(self):
        candidate = json.loads((HEADLESS / "base-images.json").read_text())
        with self.assertRaisesRegex(ValueError, "not a verified"):
            self.recipe.render(candidate, "generic", ROOT)

    def test_verified_recipe_is_separate_and_contains_no_desktop_overlay(self):
        rendered = self.recipe.render(self.config, "generic", self.root)
        self.assertEqual(rendered["metadata"]["name"], "symbiont-os-headless")
        self.assertEqual(rendered["base"]["image"]["digest"], "sha256:" + "a" * 64)
        snippets = "\n".join(rendered["modules"][0]["snippets"])
        self.assertIn("image/headless/overlay", snippets)
        self.assertIn("image/headless/harden-image.sh", snippets)
        self.assertNotIn("image/overlay/", snippets)
        self.assertNotIn("image/harden-image.sh", snippets)
        for desktop in ("Hyprland", "walker", "elephant", "portal", "font", "media"):
            self.assertNotIn(desktop, snippets)

    def test_mutable_wrong_repository_or_changed_key_is_rejected(self):
        for image in ("ghcr.io/secureblue/securecore-main-hardened:latest",
                      "ghcr.io/example/securecore-main-hardened@sha256:" + "a" * 64,
                      "ghcr.io/secureblue/securecore-main-hardened@sha256:" + "0" * 64):
            with self.subTest(image=image):
                config = copy.deepcopy(self.config)
                config["variants"]["generic"]["image"] = image
                with self.assertRaises(ValueError):
                    self.recipe.render(config, "generic", self.root)
        self.key.write_text("changed\n")
        with self.assertRaisesRegex(ValueError, "key hash"):
            self.recipe.render(self.config, "generic", self.root)

    def test_status_signature_qualification_and_variant_fail_closed(self):
        for field, value in (("status", "discovered-awaiting-hosted-signature-verification"),
                             ("signature_verified", False), ("compatibility_verified", False),
                             ("os_qualified", True)):
            with self.subTest(field=field):
                config = copy.deepcopy(self.config)
                config[field] = value
                with self.assertRaises(ValueError):
                    self.recipe.render(config, "generic", self.root)
        with self.assertRaises(ValueError):
            self.recipe.render(self.config, "nvidia", self.root)


class HeadlessBaseCandidate(unittest.TestCase):
    def setUp(self):
        self.verifier = load("headless_base_verifier", HEADLESS / "verify_base.py")

    def test_candidate_is_exact_and_authenticated_but_not_compatible(self):
        config, pin, key = self.verifier.load_candidate(ROOT)
        self.assertEqual(config["status"], self.verifier.AUTHENTICATED)
        self.assertIs(config["signature_verified"], True)
        self.assertIs(config["compatibility_verified"], False)
        self.assertIs(config["os_qualified"], False)
        self.assertRegex(pin["image"], r"@sha256:[0-9a-f]{64}$")
        self.assertEqual(pin["discovery_reference"], self.verifier.EXPECTED_TAG)
        self.assertTrue(key.is_file())

    def test_only_coherent_discovery_and_authenticated_states_are_accepted(self):
        promoted = json.loads((HEADLESS / "base-images.json").read_text())
        self.assertEqual(self.verifier.require_candidate_state(promoted),
                         self.verifier.AUTHENTICATED)
        discovery = copy.deepcopy(promoted)
        discovery["status"] = self.verifier.DISCOVERED
        discovery["signature_verified"] = False
        self.assertEqual(self.verifier.require_candidate_state(discovery),
                         self.verifier.DISCOVERED)
        for field, value in (("signature_verified", False),
                             ("signature_verified", 1),
                             ("compatibility_verified", True),
                             ("compatibility_verified", 0),
                             ("os_qualified", True),
                             ("os_qualified", 0),
                             ("status", self.verifier.DISCOVERED)):
            with self.subTest(field=field, value=value):
                invalid = copy.deepcopy(promoted)
                invalid[field] = value
                with self.assertRaisesRegex(ValueError, "incoherent"):
                    self.verifier.require_candidate_state(invalid)

    def test_signature_subject_must_bind_repository_and_digest(self):
        image = "ghcr.io/secureblue/securecore-main-hardened@sha256:" + "a" * 64
        valid = [{"critical": {"type": "cosign container image signature",
                  "identity": {"docker-reference": "ghcr.io/secureblue/securecore-main-hardened"},
                  "image": {"docker-manifest-digest": "sha256:" + "a" * 64}}}]
        self.verifier.require_signatures(valid, image)
        for mutation in ([], [{}], [{"critical": {"type": "wrong",
                "identity": {"docker-reference": "ghcr.io/secureblue/securecore-main-hardened"},
                "image": {"docker-manifest-digest": "sha256:" + "a" * 64}}}],
                [{"critical": {"type": "cosign container image signature",
                "identity": {"docker-reference": "ghcr.io/secureblue/other"},
                "image": {"docker-manifest-digest": "sha256:" + "a" * 64}}}]):
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                self.verifier.require_signatures(mutation, image)


class HeadlessPolicy(unittest.TestCase):
    def test_release_repository_is_profile_scoped(self):
        headless = json.loads((HEADLESS / "release-trust.json").read_text())
        desktop = json.loads((ROOT / "image/release-trust.json").read_text())
        self.assertEqual(headless["profile"], "headless")
        self.assertEqual(headless["status"], "repository-selected-signing-key-pending")
        self.assertEqual(set(headless["repositories"]), {"generic"})
        self.assertNotIn(headless["repositories"]["generic"], desktop["repositories"].values())
        self.assertIsNone(headless["public_key"])
        self.assertIsNone(headless["public_key_sha256"])
        self.assertEqual(headless["rotation_policy"], "pending")

    def test_pending_headless_trust_cannot_render_or_cross_with_desktop(self):
        signing = load("headless_signing_contract", ROOT / "image/signing.py")
        headless = json.loads((HEADLESS / "release-trust.json").read_text())
        bases = json.loads((HEADLESS / "base-images.json").read_text())
        with self.assertRaises(ValueError):
            signing.render(headless, bases, ROOT)
        desktop = json.loads((ROOT / "image/base-images.json").read_text())
        candidate = copy.deepcopy(headless)
        candidate["public_key"] = "image/keys/thirdkey-os-2026.pub"
        candidate["public_key_sha256"] = hashlib.sha256(
            (ROOT / candidate["public_key"]).read_bytes()).hexdigest()
        with self.assertRaisesRegex(ValueError, "profiles must match"):
            signing.render(candidate, desktop, ROOT)

    def test_ssh_is_key_only_but_inactive_until_machine_provisioning(self):
        ssh = (HEADLESS / "overlay/etc/ssh/sshd_config.d/40-symbi-headless.conf").read_text()
        for directive in ("AuthenticationMethods publickey", "PasswordAuthentication no",
                          "KbdInteractiveAuthentication no", "PermitRootLogin no",
                          "AllowAgentForwarding no", "AllowTcpForwarding no", "PermitTunnel no"):
            self.assertIn(directive, ssh)
        condition = (HEADLESS / "overlay/usr/lib/systemd/system/sshd.service.d/40-symbi-provisioning.conf").read_text()
        self.assertIn("ConditionPathExists=/etc/symbi/headless-provisioned", condition)
        socket_condition = (HEADLESS / "overlay/usr/lib/systemd/system/sshd.socket.d/40-symbi-provisioning.conf").read_text()
        self.assertEqual(socket_condition, condition)

    def test_overlay_contains_no_baked_identity_or_desktop_payload(self):
        forbidden_names = {"authorized_keys", "shadow", "passwd"}
        for path in (HEADLESS / "overlay").rglob("*"):
            if path.is_file():
                self.assertNotIn(path.name, forbidden_names)
                text = path.read_text()
                for token in ("PRIVATE KEY", "ssh-rsa ", "ssh-ed25519 ", "Hyprland", "walker", "elephant"):
                    self.assertNotIn(token, text, str(path))

    def test_hardener_requires_exact_securecore_identity_and_selinux_build_inputs(self):
        script = (HEADLESS / "harden-image.sh").read_text()
        for field in ("ID:-} == secureblue", 'ID_LIKE:-} " == *" fedora "*',
                      "VERSION_ID:-} == 45",
                      "VARIANT_ID:-} == securecore-main-hardened",
                      "IMAGE_ID:-} == securecore-main-hardened"):
            self.assertIn(field, script)
        for executable in ("bootc", "semodule", "sesearch", "matchpathcon",
                           "sshd", "gcc", "make"):
            self.assertIn(executable, script)
        self.assertIn("/usr/share/selinux/devel/Makefile", script)


if __name__ == "__main__":
    unittest.main()
