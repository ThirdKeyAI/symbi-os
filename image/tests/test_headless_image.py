"""Offline headless-profile contracts; these are not image or boot qualification."""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock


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
        for source, _target in self.recipe.CONSUMER_SOURCE_MOUNTS:
            path = self.root / source
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("fixture source\n")

    def test_committed_authenticated_candidate_cannot_render_before_compatibility(self):
        candidate = json.loads((HEADLESS / "base-images.json").read_text())
        with self.assertRaisesRegex(ValueError, "not a verified"):
            self.recipe.render(candidate, "generic", ROOT)

    def test_verified_recipe_is_separate_and_contains_no_desktop_overlay(self):
        selected_lock = {"state": "selected", "profile":
                         "headless-selinux-artifact-selection"}
        with mock.patch.object(
                self.recipe.selinux_artifact_selection,
                "validate_staged_output",
                return_value=(selected_lock, "b" * 64)):
            rendered = self.recipe.render(self.config, "generic", self.root)
        self.assertEqual(rendered["metadata"]["name"], "symbiont-os-headless")
        self.assertEqual(rendered["base"]["image"]["digest"], "sha256:" + "a" * 64)
        snippets = "\n".join(rendered["modules"][0]["snippets"])
        self.assertIn("image/headless/overlay", snippets)
        self.assertIn("image/headless/harden-image.sh", snippets)
        self.assertIn("build-inputs/headless-selinux-selected", snippets)
        for source, target in self.recipe.CONSUMER_SOURCE_MOUNTS:
            self.assertIn(
                "--mount=type=bind,source=" + source.as_posix()
                + ",target=" + target.as_posix() + ",ro", snippets)
        self.assertIn(
            "--mount=type=tmpfs,target=/run/symbi-empty-repos", snippets)
        self.assertNotIn("COPY image/atomic/selinux/ ", snippets)
        self.assertNotIn("source=image,target=/run/symbi-src/image", snippets)
        for source in ("symbi-atomic-update.c", "symbi-bootc-transition.c",
                       "symbi_atomic_update.te", "symbi_atomic_update.fc",
                       "build_artifact.py"):
            self.assertIn("source=image/atomic/selinux/" + source,
                          snippets)
            self.assertNotIn("COPY image/atomic/selinux/" + source,
                             snippets)
            self.assertIn("-name " + source, snippets)
        self.assertIn("SYMBI_SELINUX_SELECTION_SHA256=", snippets)
        self.assertIn("SYMBI_SELINUX_CONTRACT_SHA256=" + "b" * 64,
                      snippets)
        self.assertIn("bash /run/symbi-harden-image.sh", snippets)
        self.assertEqual(rendered["modules"][0]["snippets"][-1],
                         "RUN /usr/bin/bootc container lint")
        self.assertNotIn("image/overlay/", snippets)
        self.assertNotIn("image/harden-image.sh", snippets)
        for desktop in ("Hyprland", "walker", "elephant", "portal", "font", "media"):
            self.assertNotIn(desktop, snippets)

    def test_recipe_rejects_missing_or_linked_consumer_source(self):
        source = self.root / self.recipe.CONSUMER_SOURCE_MOUNTS[0][0]
        source.unlink()
        with mock.patch.object(
                self.recipe.selinux_artifact_selection,
                "validate_staged_output",
                return_value=({"state": "selected"}, "b" * 64)):
            with self.assertRaises((OSError, ValueError)):
                self.recipe.render(self.config, "generic", self.root)
            target = self.root / "linked-source"
            target.write_text("fixture\n")
            source.symlink_to(target)
            with self.assertRaises((OSError, ValueError)):
                self.recipe.render(self.config, "generic", self.root)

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
        self.image = "ghcr.io/secureblue/securecore-main-hardened@sha256:" + "a" * 64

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
        verified = copy.deepcopy(promoted)
        verified["status"] = self.verifier.VERIFIED
        verified["compatibility_verified"] = True
        self.assertEqual(self.verifier.require_candidate_state(verified),
                         self.verifier.VERIFIED)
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
        image = self.image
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

    def test_authenticated_state_never_consults_mutable_tag(self):
        self.assertEqual(self.verifier.authentication_references(
            self.verifier.AUTHENTICATED, self.image), (self.image,))
        self.assertEqual(self.verifier.authentication_references(
            self.verifier.DISCOVERED, self.image),
            (self.verifier.EXPECTED_TAG, self.image))
        self.assertEqual(self.verifier.authentication_references(
            self.verifier.VERIFIED, self.image), (self.image,))
        with self.assertRaises(ValueError):
            self.verifier.authentication_references(
                self.verifier.AUTHENTICATED, self.verifier.EXPECTED_TAG)

    def test_exact_index_selects_one_linux_amd64_child(self):
        child = "sha256:" + "b" * 64
        index = {"schemaVersion": 2,
                 "mediaType": "application/vnd.oci.image.index.v1+json",
                 "manifests": [
                     {"mediaType": "application/vnd.oci.image.manifest.v1+json",
                      "digest": child, "size": 100,
                      "platform": {"os": "linux", "architecture": "amd64"}},
                     {"mediaType": "application/vnd.oci.image.manifest.v1+json",
                      "digest": "sha256:" + "c" * 64, "size": 100,
                      "platform": {"os": "linux", "architecture": "arm64"}}]}
        selected = self.verifier.select_child_manifest(
            index, self.image, {"os": "linux", "architecture": "amd64"})
        self.assertEqual(selected["child_digest"], child)
        self.assertTrue(selected["index"])
        index["manifests"].append(copy.deepcopy(index["manifests"][0]))
        with self.assertRaisesRegex(ValueError, "exactly one"):
            self.verifier.select_child_manifest(
                index, self.image, {"os": "linux", "architecture": "amd64"})

    def test_loaded_child_identity_platform_and_repository_are_exact(self):
        child = "sha256:" + "b" * 64
        reference = "ghcr.io/secureblue/securecore-main-hardened@" + child
        rows = [{"Id": "sha256:" + "c" * 64, "Architecture": "amd64",
                 "Os": "linux", "Digest": child, "RepoDigests": [reference]}]
        self.assertEqual(self.verifier.validate_image_inspect(rows, reference, child),
                         "sha256:" + "c" * 64)
        for field, value in (("Architecture", "arm64"), ("Digest", "sha256:" + "d" * 64),
                             ("RepoDigests", [])):
            changed = copy.deepcopy(rows)
            changed[0][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.verifier.validate_image_inspect(changed, reference, child)

    def test_base_contract_and_complete_inventory_fail_closed(self):
        contract, path, digest = self.verifier.load_contract(ROOT)
        self.assertEqual(contract["platform"], {"os": "linux", "architecture": "amd64"})
        self.assertEqual(digest, hashlib.sha256(path.read_bytes()).hexdigest())
        self.assertEqual(contract["build_only_tools"], ["/usr/bin/gcc", "/usr/bin/make"])
        self.assertEqual(contract["build_only_paths"],
                         ["/usr/share/selinux/devel/Makefile"])
        def identity(name, executable=False):
            return {"present": True, "usable": True, "path": name,
                    "resolved": name, "bytes": 1, "sha256": "a" * 64,
                    "mode": 0o755 if executable else 0o644}
        commands = [["/usr/bin/bootc", "--version"],
            ["/usr/bin/bootc", "install", "print-configuration"],
            ["/usr/bin/bootc", "install", "print-configuration", "--all"],
            ["/usr/bin/bootc", "install", "to-disk", "--help"],
            ["/usr/bin/bootc", "container", "lint", "--help"]]
        row = "bootc\t0\t1.0\t1.fc45\tx86_64"
        report = {"schema": 1, "profile": "headless", "platform": contract["platform"],
            "os_release": {"ID": "secureblue", "ID_LIKE": "fedora",
                           "VERSION_ID": "45", "VARIANT_ID": "securecore-main-hardened",
                           "IMAGE_ID": "securecore-main-hardened"},
            "isolation": {"uid": 10001, "gid": 10001, "groups": [],
                          "limits": self.verifier.INNER_LIMITS,
                          "capabilities": {name: "0" * 16 for name in
                                           self.verifier.CAPABILITY_FIELDS},
                          "no_new_privileges": "1", "root_readonly": True,
                          "interfaces": ["lo"]},
            "tools": {name: identity(name, True) for name in
                      contract["required_tools"] + contract["build_only_tools"]},
            "build_only_paths": {name: identity(name) for name in contract["build_only_paths"]},
            "bootc": {"commands": [{"command": command, "exit_code": 0,
                                      "stdout": "{}" if index in (1, 2) else "",
                                      "stderr": "", "duration_ms": 1,
                                      **({"stdout_json_unique": True}
                                         if index in (1, 2) else {})}
                                     for index, command in enumerate(commands)],
                      "install_options": sorted(contract["bootc"]["install_options"])},
            "default_target": {"target": identity(contract["bootc"]["target_path"]),
                               "default_path": "/usr/lib/systemd/system/default.target",
                               "default_resolved": contract["bootc"]["target_path"],
                               "default_target": "multi-user.target"},
            "selinux": {"config": contract["selinux"]["config"],
                        "policies": [identity("/etc/selinux/targeted/policy/policy.45")],
                        "bootc_context": {"exit_code": 0,
                            "stdout": "system_u:object_r:install_exec_t:s0\n",
                            "stderr": "", "duration_ms": 1,
                            "command": ["/usr/sbin/matchpathcon", "-n",
                                        "/usr/bin/bootc"]}},
            "forbidden_desktop": {"executables": [], "session_directories": []},
            "ssh_host_private_keys": [],
            "rpm_inventory": {"entries": [row], "count": 1,
                              "sha256": hashlib.sha256((row + "\n").encode()).hexdigest(),
                              "command": ["/usr/bin/rpm", "-qa", "--qf",
                                          "%{NAME}\t%{EPOCHNUM}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\\n"],
                              "duration_ms": 1},
            "compatibility_blockers": [], "contract_satisfied": True,
            "resource_final": {"memory.peak": "1", "memory.events":
                "low 0\nhigh 0\nmax 0\noom 0\noom_kill 0\noom_group_kill 0\n",
                "cpu.stat": "usage_usec 1\n"}, "os_qualified": False,
            "scope": "Read-only exact-base compatibility inventory; no build, boot, image or release qualification"}
        self.assertEqual(self.verifier.validate_inventory(report, contract), [])
        primary_group = copy.deepcopy(report)
        primary_group["isolation"]["groups"] = [10001]
        self.assertEqual(self.verifier.validate_inventory(primary_group, contract), [])
        compiler_free_base = copy.deepcopy(report)
        for name in contract["build_only_tools"]:
            compiler_free_base["tools"][name] = {"present": False}
        for name in contract["build_only_paths"]:
            compiler_free_base["build_only_paths"][name] = {"present": False}
        self.assertEqual(
            self.verifier.validate_inventory(compiler_free_base, contract), [])
        session_entry = copy.deepcopy(report)
        session_entry["forbidden_desktop"]["session_directories"] = [
            "/usr/share/wayland-sessions/unexpected.desktop"]
        session_entry["compatibility_blockers"] = ["desktop-sessions"]
        session_entry["contract_satisfied"] = False
        self.assertEqual(self.verifier.validate_inventory(session_entry, contract),
                         ["desktop-sessions"])
        escaped_session = copy.deepcopy(session_entry)
        escaped_session["forbidden_desktop"]["session_directories"] = [
            "/tmp/unexpected.desktop"]
        with self.assertRaisesRegex(ValueError, "escaped the contract"):
            self.verifier.validate_inventory(escaped_session, contract)
        extra_group = copy.deepcopy(report)
        extra_group["isolation"]["groups"] = [0]
        with self.assertRaisesRegex(ValueError, "isolation changed"):
            self.verifier.validate_inventory(extra_group, contract)
        for capability in self.verifier.CAPABILITY_FIELDS:
            changed = copy.deepcopy(report)
            changed["isolation"]["capabilities"][capability] = "1" + "0" * 15
            with self.subTest(capability=capability), self.assertRaisesRegex(
                    ValueError, "isolation changed"):
                self.verifier.validate_inventory(changed, contract)
        changed = copy.deepcopy(report)
        changed["tools"]["/usr/bin/bootc"].pop("sha256")
        with self.assertRaisesRegex(ValueError, "incomplete file identity"):
            self.verifier.validate_inventory(changed, contract)
        changed = copy.deepcopy(report)
        changed["default_target"]["default_resolved"] = "/usr/lib/systemd/system/rescue.target"
        with self.assertRaisesRegex(ValueError, "conclusion"):
            self.verifier.validate_inventory(changed, contract)
        changed = copy.deepcopy(report)
        changed["selinux"]["policies"][0]["resolved"] = "/usr/bin/bootc"
        with self.assertRaisesRegex(ValueError, "escaped the contract"):
            self.verifier.validate_inventory(changed, contract)
        changed = copy.deepcopy(report)
        policy = changed["selinux"]["policies"][0]
        policy["path"] = policy["resolved"] = "/etc/selinux/targeted/policy/policy.45/extra"
        with self.assertRaisesRegex(ValueError, "escaped the contract"):
            self.verifier.validate_inventory(changed, contract)
        report["ssh_host_private_keys"] = ["/etc/ssh/ssh_host_ed25519_key"]
        with self.assertRaisesRegex(ValueError, "conclusion"):
            self.verifier.validate_inventory(report, contract)
        changed = copy.deepcopy(report)
        changed["ssh_host_private_keys"] = []
        changed["release_qualified"] = True
        with self.assertRaisesRegex(ValueError, "inventory schema"):
            self.verifier.validate_inventory(changed, contract)
        changed = copy.deepcopy(report)
        changed["ssh_host_private_keys"] = []
        changed["bootc"]["unexpected"] = True
        with self.assertRaisesRegex(ValueError, "bootc inventory schema"):
            self.verifier.validate_inventory(changed, contract)

    def test_all_capability_sets_and_full_file_identity_are_required(self):
        contract, _, _ = self.verifier.load_contract(ROOT)
        identity = {"present": True, "usable": True, "path": "/usr/bin/bootc",
                    "resolved": "/usr/bin/bootc", "bytes": 10,
                    "sha256": "a" * 64, "mode": 0o755}
        self.verifier.validate_file_identity(identity, "/usr/bin/bootc",
                                             executable=True)
        for field in ("resolved", "bytes", "mode", "sha256"):
            changed = copy.deepcopy(identity)
            changed.pop(field)
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.verifier.validate_file_identity(
                    changed, "/usr/bin/bootc", executable=True)
        expected = {name: "0" * 16 for name in self.verifier.CAPABILITY_FIELDS}
        self.assertEqual(set(expected), {"CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"})
        self.assertEqual(contract["bootc"]["target_path"],
                         "/usr/lib/systemd/system/multi-user.target")

    def test_duplicate_command_json_keys_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "duplicate JSON key"):
            self.verifier.unique_json_output('{"value":1,"value":2}')

    def test_guest_compiled_selinux_policy_identity_rejects_symlinks(self):
        guest = load("headless_guest_inventory", HEADLESS / "guest_inventory.py")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            policy = root / "policy.45"
            policy.write_bytes(b"compiled-policy")
            linked = root / "policy.46"
            linked.symlink_to(policy)
            self.assertIs(guest.file_identity(
                str(policy), maximum=128 * 1024**2, direct=True)["usable"], True)
            self.assertEqual(guest.file_identity(
                str(linked), maximum=128 * 1024**2, direct=True),
                {"present": True, "usable": False})

    def test_guest_records_entries_and_unsafe_session_directories(self):
        guest = load("headless_guest_session_inventory", HEADLESS / "guest_inventory.py")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            missing = root / "missing"
            empty = root / "empty"
            empty.mkdir()
            self.assertEqual(
                guest.forbidden_session_entries([str(missing), str(empty)]), [])
            entry = empty / "unexpected.desktop"
            entry.write_text("[Desktop Entry]\n")
            self.assertEqual(
                guest.forbidden_session_entries([str(empty)]), [str(entry)])
            linked = root / "linked"
            linked.symlink_to(empty, target_is_directory=True)
            regular = root / "regular"
            regular.write_text("not a directory\n")
            self.assertEqual(guest.forbidden_session_entries(
                [str(linked), str(regular)]), sorted([str(linked), str(regular)]))

    def test_cleanup_refuses_to_delete_images_until_containers_are_absent(self):
        with tempfile.TemporaryDirectory() as directory:
            evidence = Path(directory)
            with mock.patch.object(self.verifier, "bounded_run") as bounded, \
                    mock.patch.object(self.verifier, "run_json") as run_json:
                stopped = mock.Mock(returncode=0)
                stopped.record.return_value = {"exit_code": 0}
                bounded.return_value = stopped
                run_json.return_value = ([{"Id": "blocked"}], {"exit_code": 0})
                with self.assertRaisesRegex(ValueError, "still contains a container"):
                    self.verifier.cleanup_private_store(
                        ["podman"], {"TMPDIR": "/bounded"}, "fixture", evidence)
                self.assertEqual(bounded.call_count, 1)
                self.assertEqual(bounded.call_args.kwargs["env"],
                                 {"TMPDIR": "/bounded"})

    def test_storage_tool_inventory_never_starts_podman_before_private_setup(self):
        observed = mock.Mock()
        observed.record.return_value = {"exit_code": 0}
        with mock.patch.object(self.verifier, "_host_binary_identity",
                                  side_effect=lambda path: {"path": path}), \
                mock.patch.object(self.verifier, "bounded_run",
                                  return_value=observed) as bounded:
            tools = self.verifier.host_storage_tool_identities(Path("unused"))
        self.assertNotIn("podman", tools)
        self.assertTrue(bounded.call_args_list)
        self.assertTrue(all("podman" not in call.args[0][0]
                            for call in bounded.call_args_list))

    def test_private_host_bind_rejects_a_substituted_target(self):
        with tempfile.TemporaryDirectory() as directory:
            mountpoint = Path(directory).resolve()
            source = mountpoint / "containers-root"
            source.mkdir()
            storage = {"mountpoint": mountpoint, "loop": Path("/dev/loop7"),
                       "host_containers_bind": {
                           "source": source, "target": source,
                           "source_identity": self.verifier._directory_identity(source),
                           "target_identity": self.verifier._directory_identity(source)}}
            row = {"source": "/dev/loop7[/containers-root]", "target": str(source),
                   "fstype": "ext4", "vfs-options": "rw,nosuid,nodev",
                   "fs-options": "rw"}
            self.verifier._verify_private_host_bind(row, storage)

            replacement = mountpoint / "replacement"
            replacement.mkdir()
            storage["host_containers_bind"]["target"] = replacement
            changed = {**row, "target": str(replacement)}
            with self.assertRaisesRegex(ValueError, "bind identity changed"):
                self.verifier._verify_private_host_bind(changed, storage)

    def test_private_host_bind_rejects_missing_symlink_and_shared_target(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "containers-root"
            source.mkdir()
            storage = {"mountpoint": root, "host_containers_source": source,
                       "host_containers_bind": None}
            with mock.patch.object(self.verifier, "HOST_CONTAINERS",
                                   root / "missing"), \
                    mock.patch.object(self.verifier, "bounded_run") as bounded:
                with self.assertRaises(FileNotFoundError):
                    self.verifier.bind_private_host_state(storage, root)
                bounded.assert_not_called()
            target = root / "target"
            target.mkdir()
            linked = root / "linked"
            linked.symlink_to(target, target_is_directory=True)
            with mock.patch.object(self.verifier, "HOST_CONTAINERS", linked), \
                    mock.patch.object(self.verifier, "bounded_run") as bounded:
                with self.assertRaisesRegex(ValueError, "directory identity changed"):
                    self.verifier.bind_private_host_state(storage, root)
                bounded.assert_not_called()

            shared = {"filesystems": [{"target": "/", "propagation": "shared"}]}
            with mock.patch.object(self.verifier, "run_json",
                                   return_value=(shared, {"exit_code": 0})):
                with self.assertRaisesRegex(ValueError, "propagation is unsafe"):
                    self.verifier._require_private_mount_propagation(
                        target, root, "shared-propagation")

    def test_mount_namespace_is_made_recursively_private_before_storage(self):
        before = {"filesystems": [{"target": "/", "propagation": "shared,slave"}]}
        after = {"filesystems": [{"target": "/", "propagation": "private"}]}
        changed = mock.Mock()
        changed.record.return_value = {"exit_code": 0}
        with mock.patch.object(self.verifier.os, "readlink",
                               side_effect=["mnt:[2]", "mnt:[1]"]), \
                mock.patch.object(self.verifier, "run_json",
                                  side_effect=[(before, {}), (after, {})]), \
                mock.patch.object(self.verifier, "bounded_run",
                                  return_value=changed) as bounded:
            result = self.verifier.privatize_mount_namespace(Path("unused"))
        self.assertEqual(result["before"]["propagation"], ["shared", "slave"])
        self.assertEqual(result["after"]["propagation"], ["private"])
        self.assertEqual(bounded.call_args.args[0],
                         ["/usr/bin/mount", "--make-rprivate", "/"])
        changed.check_returncode.assert_called_once_with()

    def test_mount_namespace_privatization_fails_closed(self):
        unsafe = {"filesystems": [{"target": "/", "propagation": "shared,slave"}]}
        with mock.patch.object(self.verifier.os, "readlink",
                               side_effect=["mnt:[1]", "mnt:[1]"]), \
                mock.patch.object(self.verifier, "bounded_run") as bounded:
            with self.assertRaisesRegex(ValueError, "lacks a private mount namespace"):
                self.verifier.privatize_mount_namespace(Path("unused"))
        bounded.assert_not_called()

        changed = mock.Mock()
        with mock.patch.object(self.verifier.os, "readlink",
                               side_effect=["mnt:[2]", "mnt:[1]"]), \
                mock.patch.object(self.verifier, "run_json",
                                  side_effect=[(unsafe, {}), (unsafe, {})]), \
                mock.patch.object(self.verifier, "bounded_run",
                                  return_value=changed):
            with self.assertRaisesRegex(ValueError, "propagation remained unsafe"):
                self.verifier.privatize_mount_namespace(Path("unused"))
        changed.check_returncode.assert_not_called()

    def test_bind_records_verified_state_before_reported_mount_failure(self):
        source_identity = {"device": 7, "inode": 11, "mode": 0o700,
                           "uid": 0, "gid": 0}
        target_identity = {"device": 1, "inode": 2, "mode": 0o755,
                           "uid": 0, "gid": 0}
        storage = {"mountpoint": Path("/private"),
                   "host_containers_source": Path("/private/containers-root"),
                   "host_containers_bind": None}
        mounted = mock.Mock()
        mounted.check_returncode.side_effect = ValueError("reported mount failure")
        row = {"source": "/dev/loop7[/containers-root]",
               "target": "/host/containers", "fstype": "ext4",
               "vfs-options": "rw,nodev,nosuid", "fs-options": "rw"}
        with mock.patch.object(self.verifier, "HOST_CONTAINERS",
                               Path("/host/containers")), \
                mock.patch.object(self.verifier, "_directory_identity",
                                  side_effect=[source_identity, target_identity]), \
                mock.patch.object(self.verifier, "_require_private_mount_propagation",
                                  return_value={"mount": {}, "record": {}}), \
                mock.patch.object(self.verifier, "_find_mount",
                                  side_effect=[(None, {}), (row, {})]), \
                mock.patch.object(self.verifier, "_verify_private_host_bind",
                                  return_value={"source": row["source"]}), \
                mock.patch.object(self.verifier, "bounded_run",
                                  return_value=mounted):
            with self.assertRaisesRegex(ValueError, "reported mount failure"):
                self.verifier.bind_private_host_state(storage, Path("unused"))
        self.assertIs(storage["host_containers_bind"]["verified"], True)

    def test_host_bind_cleanup_refuses_unknown_mount_and_demotes_lazy_recovery(self):
        binding = {"verified": True, "target": Path("/host/containers"),
                   "prior_mount": None}
        storage = {"host_containers_bind": binding}
        unknown = {"source": "/dev/unknown", "target": "/host/containers",
                   "fstype": "ext4", "vfs-options": "rw", "fs-options": "rw"}
        with mock.patch.object(self.verifier, "bounded_run") as bounded, \
                mock.patch.object(self.verifier, "_find_mount",
                                  return_value=(unknown, {})), \
                mock.patch.object(self.verifier, "_verify_private_host_bind",
                                  side_effect=ValueError("unknown replacement")):
            with self.assertRaisesRegex(ValueError, "unknown replacement"):
                self.verifier.release_private_host_state(storage, Path("unused"))
        bounded.assert_not_called()

        normal = mock.Mock()
        normal.record.return_value = {"exit_code": 1}
        normal.check_returncode.side_effect = ValueError("ordinary unmount failed")
        lazy = mock.Mock()
        lazy.record.return_value = {"exit_code": 0}
        exact = {"source": "/dev/loop7[/containers-root]",
                 "target": "/host/containers", "fstype": "ext4",
                 "vfs-options": "rw,nodev,nosuid", "fs-options": "rw"}
        with mock.patch.object(self.verifier, "revalidate_private_host_state",
                               return_value={"identity": "expected"}), \
                mock.patch.object(self.verifier, "bounded_run",
                                  side_effect=[normal, lazy]) as bounded, \
                mock.patch.object(self.verifier, "_find_mount",
                                  return_value=(exact, {})), \
                mock.patch.object(self.verifier, "_verify_private_host_bind",
                                  return_value={"identity": "expected"}), \
                mock.patch.object(self.verifier, "confirm_private_host_state_restored",
                                  return_value={"target_identity": "original"}):
            result = self.verifier.release_private_host_state(storage, Path("unused"))
        self.assertIs(result["restored"], True)
        self.assertIs(result["normal_unmount"], False)
        self.assertEqual(bounded.call_count, 2)
        self.assertIn("--lazy", bounded.call_args_list[1].args[0])

    def test_cleanup_marker_is_not_written_before_host_state_restoration(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            evidence = root / ".cache" / "evidence"
            evidence.mkdir(parents=True)
            with mock.patch.object(
                    self.verifier, "confirm_private_host_state_restored",
                    side_effect=ValueError("not restored")):
                with self.assertRaisesRegex(ValueError, "not restored"):
                    self.verifier.write_cleanup_marker(
                        root, evidence, {}, "123", "1", "a" * 40)
            self.assertFalse((evidence / "container-absence-confirmed.json").exists())

    def test_podman_store_is_exact_and_rejects_escape_or_config_mutation(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            mountpoint = root / "store"
            paths = {
                "graph_root": mountpoint / "root",
                "run_root": mountpoint / "run",
                "image_copy_tmp": mountpoint / "tmp",
                "volume_path": mountpoint / "root/volumes",
                "static_dir": mountpoint / "root/libpod",
                "libpod_tmp": mountpoint / "tmp/libpod",
                "home": mountpoint / "home",
                "config_home": mountpoint / "config",
                "data_home": mountpoint / "data",
                "cache_home": mountpoint / "cache",
                "hooks": mountpoint / "hooks",
                "host_containers_source": mountpoint / "containers-root",
            }
            for path in paths.values():
                path.mkdir(parents=True, exist_ok=True)
            storage_config = mountpoint / "storage.conf"
            storage_config.write_text("fixture\n")
            containers_conf = mountpoint / "containers.conf"
            containers_conf.write_text("[engine]\nevents_logger = \"none\"\n")
            auth = mountpoint / "auth.json"
            auth.write_text("{}\n")
            direct = self.verifier._direct_regular
            storage = {"mountpoint": mountpoint, **paths,
                "storage_config": storage_config,
                "storage_config_identity": direct(storage_config),
                "storage_config_sha256": self.verifier.sha256(storage_config),
                "containers_conf": containers_conf,
                "containers_conf_identity": direct(containers_conf),
                "containers_conf_sha256": self.verifier.sha256(containers_conf),
                "auth": auth, "auth_identity": direct(auth),
                "auth_sha256": self.verifier.sha256(auth)}
            podman_env = self.verifier.podman_environment(storage)
            self.assertTrue(Path(podman_env["XDG_CACHE_HOME"]).is_relative_to(mountpoint))
            self.assertTrue(Path(podman_env["XDG_DATA_HOME"]).is_relative_to(mountpoint))
            info = {"host": {"eventLogger": "none"},
                "store": {"graphDriverName": "overlay",
                "transientStore": False,
                "graphRoot": str(paths["graph_root"]),
                "runRoot": str(paths["run_root"]),
                "imageCopyTmpDir": str(paths["image_copy_tmp"]),
                "volumePath": str(paths["volume_path"]),
                "configFile": str(storage_config),
                "containerStore": {"number": 0},
                "imageStore": {"number": 0}}}

            # Production files are root-owned; retain every other identity check
            # while making this fixture portable to an unprivileged test process.
            with mock.patch.object(self.verifier, "_direct_regular",
                                   side_effect=lambda path, **_: direct(path)):
                observed = self.verifier.validate_podman_store(info, storage)
                self.assertEqual(observed["imageCopyTmpDir"],
                                 str(paths["image_copy_tmp"]))

                escaped = copy.deepcopy(info)
                escaped["store"]["imageCopyTmpDir"] = str(root / "outside")
                with self.assertRaisesRegex(ValueError, "escaped"):
                    self.verifier.validate_podman_store(escaped, storage)

                journaled = copy.deepcopy(info)
                journaled["host"]["eventLogger"] = "journald"
                with self.assertRaisesRegex(ValueError, "escaped"):
                    self.verifier.validate_podman_store(journaled, storage)

                storage_config.write_text("changed\n")
                with self.assertRaisesRegex(ValueError, "configuration identity"):
                    self.verifier.validate_podman_store(info, storage)
                storage_config.write_text("fixture\n")
                containers_conf.write_text("changed\n")
                with self.assertRaisesRegex(ValueError, "configuration identity"):
                    self.verifier.validate_podman_store(info, storage)

    def test_cleanup_marker_rejects_unknown_fields_and_backing_substitution(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cache = root / ".cache"
            evidence = cache / "evidence"
            evidence.mkdir(parents=True)
            backing = cache / "headless-base-storage.ext4"
            backing.write_bytes(b"original")
            backing.chmod(0o600)
            source_commit = "a" * 40
            evidence_identity = self.verifier._directory_identity(evidence)
            marker = {"schema": 2, "container_absence_confirmed": True,
                "run_id": "123", "run_attempt": "1",
                "source_commit": source_commit, "backing": str(backing),
                "backing_identity": self.verifier._direct_regular(backing),
                "filesystem_uuid": "12345678-1234-1234-1234-123456789abc",
                "mountpoint": "/run/symbi-headless-base-123-1",
                "cache_identity": self.verifier._directory_identity(cache),
                "evidence_identity": evidence_identity,
                "oci_cache_confinement_confirmed": True,
                "oci_cache_target": "/var/lib/containers",
                "oci_cache_source_relative": "containers-root",
                "oci_cache_target_identity": evidence_identity,
                "oci_cache_prior_mount": None}
            self.assertIs(self.verifier._validate_marker_value(
                marker, "123", "1", source_commit, evidence_identity), marker)

            unknown = copy.deepcopy(marker)
            unknown["unexpected"] = True
            with self.assertRaisesRegex(ValueError, "cleanup marker"):
                self.verifier._validate_marker_value(
                    unknown, "123", "1", source_commit, evidence_identity)

            stale = copy.deepcopy(marker)
            stale["schema"] = 1
            with self.assertRaisesRegex(ValueError, "does not bind"):
                self.verifier._validate_marker_value(
                    stale, "123", "1", source_commit, evidence_identity)

            replacement = cache / "replacement.ext4"
            replacement.write_bytes(b"original")
            replacement.chmod(0o600)
            replacement.replace(backing)
            with self.assertRaisesRegex(ValueError, "differs from the confirmed"):
                self.verifier._open_recovery_backing(cache, backing, marker)

    def test_loop_inventory_rejects_multiplicity_wrong_backing_and_autoclear(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            backing = root / "storage.ext4"
            other = root / "other.ext4"
            backing.write_bytes(b"storage")
            other.write_bytes(b"other")
            row = {"name": "/dev/loop7", "back-file": str(backing),
                   "offset": 0, "sizelimit": 0, "autoclear": True,
                   "ro": False}
            self.assertEqual(self.verifier._verify_loop(row, backing),
                             Path("/dev/loop7"))
            with self.assertRaisesRegex(ValueError, "unbounded"):
                self.verifier._loop_rows({"loopdevices": [row, row]})
            wrong = {**row, "back-file": str(other)}
            with self.assertRaisesRegex(ValueError, "loop identity"):
                self.verifier._verify_loop(wrong, backing)
            no_autoclear = {**row, "autoclear": False}
            with self.assertRaisesRegex(ValueError, "loop identity"):
                self.verifier._verify_loop(no_autoclear, backing)
            self.assertEqual(self.verifier._verify_loop(
                no_autoclear, backing, require_autoclear=False), Path("/dev/loop7"))

    def test_find_mount_does_not_treat_diagnostic_failure_as_absence(self):
        observed = mock.Mock(failure=None, returncode=1, stdout="",
                             stderr="findmnt diagnostic\n")
        observed.record.return_value = {"exit_code": 1}
        observed.check_returncode.side_effect = ValueError("findmnt failed")
        with mock.patch.object(self.verifier, "bounded_run", return_value=observed):
            with self.assertRaisesRegex(ValueError, "findmnt failed"):
                self.verifier._find_mount(
                    Path("/run/missing"), Path("."), "missing-mount",
                    must_exist=False)
        observed.check_returncode.assert_called_once_with()

    def test_final_gate_demotes_cleanup_timeout_and_oom_failures(self):
        limits = self.verifier.OUTER_LIMITS
        final = {**limits, "memory.events":
                 "low 0\nhigh 0\nmax 0\noom 0\noom_kill 0\noom_group_kill 0\n",
                 "memory.peak": "1", "cpu.stat": "usage_usec 1\n"}
        self.assertTrue(self.verifier.final_gate(True, final, limits, True, True, True))
        for values in ((False, True, True), (True, False, True), (True, True, False)):
            with self.subTest(values=values):
                self.assertFalse(self.verifier.final_gate(
                    True, final, limits, *values))
        oom = copy.deepcopy(final)
        oom["memory.events"] = oom["memory.events"].replace("oom_kill 0", "oom_kill 1")
        self.assertFalse(self.verifier.final_gate(True, oom, limits, True, True, True))

    def test_global_deadlines_reserve_cleanup_and_report_time(self):
        cleanup_budget = (self.verifier.PRIMARY_RUNTIME_SECONDS
                          - self.verifier.PRIMARY_WORK_SECONDS
                          - self.verifier.REPORT_RESERVE_SECONDS)
        self.assertGreaterEqual(cleanup_budget, 20 * self.verifier.CLEANUP_TIMEOUT)
        post_budget = (self.verifier.POST_UNIT_RUNTIME_SECONDS
                       - self.verifier.REPORT_RESERVE_SECONDS)
        self.assertGreaterEqual(post_budget, 9 * self.verifier.CLEANUP_TIMEOUT)
        with mock.patch.object(self.verifier, "_COMMAND_DEADLINE", 100), \
                mock.patch.object(self.verifier.time, "monotonic", return_value=90), \
                mock.patch.object(self.verifier, "run_bounded") as run:
            run.return_value = mock.Mock()
            self.verifier.bounded_run(["true"], 30, Path("."), "deadline")
            self.assertEqual(run.call_args.args[3], 10)
        with mock.patch.object(self.verifier, "_COMMAND_DEADLINE", 100), \
                mock.patch.object(self.verifier.time, "monotonic", return_value=101):
            with self.assertRaises(TimeoutError):
                self.verifier.bounded_run(["true"], 30, Path("."), "deadline")


class BoundedProcessTests(unittest.TestCase):
    def setUp(self):
        self.runner = load("headless_bounded_process", HEADLESS / "bounded_process.py")
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.evidence = Path(self.temp.name)

    def test_concurrent_outputs_and_bounded_stdin_are_exact(self):
        source = self.evidence / "input"
        source.write_bytes(b"bounded-input")
        result = self.runner.run_bounded(
            [sys.executable, "-c",
             "import sys; data=sys.stdin.buffer.read(); "
             "sys.stdout.buffer.write(data); sys.stderr.write('diagnostic')"],
            self.evidence, "streams", 5, stdout_limit=64, stderr_limit=64,
            stdin_path=source, stdin_limit=64)
        result.check_returncode()
        self.assertEqual(result.stdout_bytes(), b"bounded-input")
        self.assertEqual(result.stderr_bytes(), b"diagnostic")

    def test_first_output_excess_kills_and_waits_for_process_group(self):
        result = self.runner.run_bounded(
            [sys.executable, "-c",
             "import os,time; os.write(1,b'x'*1024); time.sleep(30)"],
            self.evidence, "overflow", 5, stdout_limit=32, stderr_limit=32)
        self.assertEqual(result.failure, "stdout-limit")
        self.assertIsNotNone(result.returncode)
        self.assertEqual(len(result.stdout_bytes()), 32)

    def test_timeout_kills_and_waits_for_process_group(self):
        result = self.runner.run_bounded(
            [sys.executable, "-c", "import time; time.sleep(30)"],
            self.evidence, "timeout", 0.05, stdout_limit=32, stderr_limit=32)
        self.assertEqual(result.failure, "timeout")
        self.assertIsNotNone(result.returncode)

    def test_stderr_excess_is_bounded_and_kills_the_process(self):
        result = self.runner.run_bounded(
            [sys.executable, "-c",
             "import os,time; os.write(2,b'x'*1024); time.sleep(30)"],
            self.evidence, "stderr-overflow", 5,
            stdout_limit=32, stderr_limit=32)
        self.assertEqual(result.failure, "stderr-limit")
        self.assertIsNotNone(result.returncode)
        self.assertEqual(len(result.stderr_bytes()), 32)

    def test_invalid_utf8_is_rejected_when_output_is_consumed_as_text(self):
        result = self.runner.run_bounded(
            [sys.executable, "-c", "import os; os.write(1, bytes([255]))"],
            self.evidence, "invalid-utf8", 5,
            stdout_limit=32, stderr_limit=32)
        result.check_returncode()
        with self.assertRaises(UnicodeDecodeError):
            result.stdout_text()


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
        ssh = (HEADLESS / "overlay/etc/ssh/sshd_config.d/00-symbi-headless.conf").read_text()
        for directive in ("AuthenticationMethods publickey", "PasswordAuthentication no",
                          "KbdInteractiveAuthentication no", "PermitRootLogin no",
                          "AllowAgentForwarding no", "AllowTcpForwarding no",
                          "AllowStreamLocalForwarding no", "DisableForwarding yes",
                          "PermitTunnel no",
                          "AuthorizedKeysFile .ssh/authorized_keys.d/ignition",
                          "AuthorizedKeysCommand none",
                          "AuthorizedKeysCommandUser nobody",
                          "TrustedUserCAKeys none", "AllowUsers symbi-admin",
                          "HostKeyAgent none", "StrictModes yes", "UseDNS no"):
            self.assertIn(directive, ssh)
        provision = (HEADLESS / "overlay/usr/lib/systemd/system/"
                     "symbi-headless-provision.service").read_text()
        self.assertIn("Wants=sshd-keygen.target", provision)
        self.assertIn("After=local-fs.target sshd-keygen.target", provision)
        self.assertNotIn("ssh-keygen -A", provision)
        condition = (HEADLESS / "overlay/usr/lib/systemd/system/sshd.service.d/40-symbi-provisioning.conf").read_text()
        self.assertIn("ConditionPathExists=/etc/symbi/headless-provisioned", condition)
        self.assertIn("Requires=symbi-headless-provision.service", condition)
        self.assertIn("Wants=sshd-keygen.target", condition)
        self.assertIn("After=sshd-keygen.target symbi-headless-provision.service",
                      condition)
        socket_condition = (HEADLESS / "overlay/usr/lib/systemd/system/sshd.socket.d/40-symbi-provisioning.conf").read_text()
        self.assertIn("ConditionPathExists=/etc/symbi/headless-provisioned",
                      socket_condition)
        self.assertIn("Requires=symbi-headless-provision.service", socket_condition)
        template_condition = (HEADLESS / "overlay/usr/lib/systemd/system/"
                              "sshd@.service.d/40-symbi-provisioning.conf").read_text()
        self.assertIn("ConditionPathExists=/etc/symbi/headless-provisioned",
                      template_condition)
        self.assertIn("Requires=symbi-headless-provision.service",
                      template_condition)
        generator = (HEADLESS / "overlay/etc/systemd/system-generators/"
                     "systemd-ssh-generator")
        self.assertTrue(generator.is_symlink())
        self.assertEqual(generator.readlink(), Path("/dev/null"))

    def test_overlay_contains_no_baked_identity_or_desktop_payload(self):
        forbidden_names = {"authorized_keys", "shadow", "passwd"}
        for path in (HEADLESS / "overlay").rglob("*"):
            if path.is_file():
                self.assertNotIn(path.name, forbidden_names)
                text = path.read_text()
                for token in ("PRIVATE KEY", "ssh-rsa ", "ssh-ed25519 ", "Hyprland", "walker", "elephant"):
                    self.assertNotIn(token, text, str(path))

    def test_hardener_requires_exact_securecore_identity_and_prebuilt_inputs(self):
        script = (HEADLESS / "harden-image.sh").read_text()
        for field in ("ID:-} == secureblue", 'ID_LIKE:-} " == *" fedora "*',
                      "VERSION_ID:-} == 45",
                      "VARIANT_ID:-} == securecore-main-hardened",
                      "IMAGE_ID:-} == securecore-main-hardened"):
            self.assertIn(field, script)
        for executable in ("bootc", "semodule", "sesearch", "matchpathcon",
                           "sshd", "ssh-keygen", "dnf5", "find", "stat"):
            self.assertIn(executable, script)
        self.assertIn("image.atomic.selinux.prebuilt", script)
        self.assertIn("image.headless.selinux_artifact_build", script)
        self.assertIn("SYMBI_SELINUX_SELECTION_SHA256", script)
        self.assertIn("SYMBI_SELINUX_CONTRACT_SHA256", script)
        self.assertIn("/run/symbi-artifacts", script)
        self.assertIn("/run/symbi-empty-repos", script)
        self.assertIn("--remove-final-image-build-inputs", script)
        self.assertNotIn("/tmp/symbi-atomic-update-prebuilt", script)
        self.assertNotIn("sshd -T -f /etc/ssh/sshd_config", script)
        self.assertNotIn("sshd -t -f /etc/ssh/sshd_config", script)

    def test_hardener_behaviorally_rejects_a_forbidden_desktop_executable(self):
        script = HEADLESS / "harden-image.sh"
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            absent = subprocess.run(
                ["/bin/bash", "-c",
                 'source "$1"; PATH="$2"; reject_forbidden_desktop_executables',
                 "fixture", str(script), str(path)],
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, timeout=5, check=False)
            self.assertEqual(absent.returncode, 0, absent.stderr.decode())

            for name in ("Hyprland", "hyprctl", "waybar", "walker", "elephant",
                         "foot"):
                with self.subTest(name=name):
                    forbidden = path / name
                    forbidden.write_text("#!/bin/sh\nexit 0\n")
                    forbidden.chmod(0o755)
                    present = subprocess.run(
                        ["/bin/bash", "-c",
                         ('source "$1"; PATH="$2"; '
                          'reject_forbidden_desktop_executables'),
                         "fixture", str(script), str(path)],
                        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE, timeout=5, check=False)
                    self.assertNotEqual(present.returncode, 0)
                    self.assertIn(
                        f"Forbidden desktop executable is present: {name}".encode(),
                        present.stderr)
                    forbidden.unlink()


if __name__ == "__main__":
    unittest.main()
