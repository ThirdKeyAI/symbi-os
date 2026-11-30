"""Keep expensive hosted image work off ordinary feature-branch pushes."""
import unittest
from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parents[2]
HEAVY = {
    "assembly-inputs.yml", "atomic-boot.yml", "atomic-preflight.yml",
    "desktop-image.yml", "desktop-packages.yml", "elephant-build.yml",
    "elephant-packages.yml", "elephant-runtime.yml", "fedora-base.yml",
    "fedora-packages.yml", "font-intake.yml", "graphics-cloud-boot.yml",
    "graphics-preflight.yml", "hyprland-build.yml",
    "gvisor-intake.yml", "hyprland-runtime-packages.yml", "hyprland-runtime.yml",
    "headless-base.yml", "image-tools.yml",
    "kitty-bundle.yml", "launcher-packages.yml", "portal-build.yml",
    "portal-consent.yml", "portal-packages.yml", "portal-runtime.yml",
    "runtime-packages.yml", "walker-build.yml", "walker-packages.yml",
}


class WorkflowScopeTests(unittest.TestCase):
    def test_heavy_workflows_are_main_or_manual(self):
        root = ROOT / ".github/workflows"
        for name in sorted(HEAVY):
            with self.subTest(workflow=name):
                document = yaml.safe_load((root / name).read_text())
                triggers = document[True]
                self.assertIn("workflow_dispatch", triggers)
                self.assertEqual(triggers["push"]["branches"], ["main"])

    def test_heavy_workflows_run_trusted_prs_and_refuse_forks(self):
        root = ROOT / ".github/workflows"
        expected = (
            "github.event_name != 'pull_request' || "
            "github.event.pull_request.head.repo.full_name == github.repository"
        )
        covered = set()
        for name in sorted(HEAVY):
            with self.subTest(workflow=name):
                document = yaml.safe_load((root / name).read_text())
                if "pull_request" not in document[True]:
                    continue
                covered.add(name)
                self.assertEqual(document["jobs"][next(iter(document["jobs"]))]["if"],
                                 expected)
        self.assertEqual(len(covered), 25)
        self.assertIn("headless-base.yml", covered)

    def test_workspace_checks_cover_main_integration_and_pull_requests(self):
        document = yaml.safe_load(
            (ROOT / ".github/workflows/ci.yml").read_text())
        triggers = document[True]
        self.assertEqual(
            triggers["push"]["branches"],
            ["main", "card/P0-integration-next"],
        )
        self.assertIn("pull_request", triggers)
        self.assertIn("workflow_dispatch", triggers)
        self.assertEqual(document["permissions"], {"contents": "read"})

    def test_headless_base_tracks_all_imported_verifier_inputs(self):
        document = yaml.safe_load(
            (ROOT / ".github/workflows/headless-base.yml").read_text())
        triggers = document[True]
        required = {
            "image/__init__.py",
            "image/headless/__init__.py",
            "image/headless/base-images.json",
            "image/headless/base-contract.json",
            "image/headless/bounded_process.py",
            "image/headless/guest_inventory.py",
            "image/headless/verify_base.py",
            "image/toolchain/bootstrap_cosign.py",
            "image/toolchain/cosign.json",
            "image/toolchain/reuse.py",
            "scripts/check-headless-base.sh",
        }
        for event in ("push", "pull_request"):
            self.assertTrue(required <= set(triggers[event]["paths"]))
        self.assertEqual(triggers["push"]["branches"], ["main"])
        self.assertEqual(
            document["jobs"]["verify"]["if"],
            "github.event_name != 'pull_request' || "
            "github.event.pull_request.head.repo.full_name == github.repository",
        )

    def test_headless_compatibility_resources_are_explicit_and_bounded(self):
        workflow = yaml.safe_load(
            (ROOT / ".github/workflows/headless-base.yml").read_text())
        self.assertEqual(workflow["jobs"]["verify"]["timeout-minutes"], 50)
        self.assertEqual(workflow["concurrency"],
                         {"group": "headless-base-${{ github.ref }}",
                          "cancel-in-progress": True})
        script = (ROOT / "scripts/check-headless-base.sh").read_text()
        for value in ("MemoryMax=2G", "MemorySwapMax=0", "CPUQuota=100%",
                      "TasksMax=256", "DelegateSubgroup=supervisor",
                      "PrivateMounts=yes", "UMask=0077", "RuntimeMaxSec=40min",
                      "RuntimeMaxSec=3min"):
            self.assertIn(value, script)
        controller = (ROOT / "image/headless/verify_base.py").read_text()
        self.assertIn('"/usr/lib/systemd/systemd"', controller)
        self.assertNotIn('"/usr/bin/systemd"', controller)
        for value in ('"--read-only"', '"--network=none"', '"--user=10001:10001"',
                      '"--cap-drop=ALL"', '"--security-opt=no-new-privileges"',
                      '"--memory=512m"', '"--memory-swap=512m"', '"--cpus=0.5"',
                      '"--pids-limit=64"',
                      '"--tmpfs=/tmp:rw,noexec,nodev,nosuid,size=16m,mode=1777,notmpcopyup"'):
            self.assertIn(value, controller)
        self.assertNotRegex(controller, r'"--tmpfs=[^"]*(?:uid|gid)=')
        self.assertIn('"--events-backend=none"', controller)
        self.assertIn('"CONTAINERS_CONF"', controller)
        self.assertLess(420, 40 * 60)

    def test_headless_private_storage_has_a_real_ceiling_and_exact_backstop(self):
        controller = (ROOT / "image/headless/verify_base.py").read_text()
        for value in ("STORAGE_BYTES = 8 * 1024**3", "mkfs.ext4", "losetup",
                      "nodev,nosuid", "PrivateMounts", "post_unit_cleanup",
                      '"--associated"', '"--detach"',
                      'HOST_CONTAINERS = Path("/var/lib/containers")',
                      '"--make-rprivate"', '"--bind"', '"XDG_CACHE_HOME"',
                      "release_private_host_state"):
            self.assertIn(value, controller + (ROOT / "scripts/check-headless-base.sh").read_text())
        self.assertNotIn('losetup", "--detach-all', controller)


if __name__ == "__main__":
    unittest.main()
