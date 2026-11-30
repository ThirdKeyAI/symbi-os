"""Contracts for discovering the headless SELinux GCC package delta."""
import ast
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import textwrap
import unittest
from unittest import mock

import yaml

from image.atomic.selinux import artifact
from image.tests import headless_selinux_historical as historical


ROOT = Path(__file__).resolve().parents[2]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class HeadlessSelinuxPackageTests(unittest.TestCase):
    def setUp(self):
        self.inventory = load(
            "headless_selinux_package_inventory",
            ROOT / "image/hyprland/package_inventory.py")
        self.resolver = load(
            "headless_selinux_package_resolver",
            ROOT / "image/hyprland/resolve_packages.py")

    def test_profile_binds_headless_base_requirements_and_trust(self):
        relative = self.inventory.requirements_input(ROOT, "headless-selinux")
        self.assertEqual(
            relative, "image/headless/selinux-build-requirements.json")
        requirements = json.loads((ROOT / relative).read_text())
        with tempfile.TemporaryDirectory() as directory:
            retained_root = historical.materialize(directory, ROOT)
            artifact.validate_requirements(
                requirements, root=retained_root)
        self.assertEqual(self.resolver.package_specs(requirements), ["gcc"])

        trust = json.loads(
            (ROOT / "image/headless/fedora-package-trust.json").read_text())
        bases = json.loads((ROOT / "image/headless/base-images.json").read_text())
        self.assertEqual(
            trust["source"]["index"], bases["variants"]["generic"]["image"])
        self.assertEqual(trust["source"]["child"], requirements["base"]["child"])
        self.assertEqual(
            trust["source"]["rpm_inventory"],
            requirements["base"]["rpm_inventory"])
        self.assertEqual(
            trust["source"]["path"],
            "/usr/share/pki/rpm-gpg/RPM-GPG-KEY-fedora-45-primary")
        self.assertEqual(trust["key"]["fingerprint"],
                         "4F50A6114CD5C6976A7F1179655A4B02F577861E")
        self.assertIs(trust["packages_selected"], False)
        self.assertIs(trust["rpm_signatures_verified"], False)
        self.assertIs(trust["qualified"], False)
        self.assertIs(trust["os_qualified"], False)

    def test_headless_uses_slirp_without_host_loopback_or_published_ports(self):
        self.assertEqual(
            self.inventory.package_network_mode("headless-selinux"),
            "slirp4netns:allow_host_loopback=false,enable_ipv6=false")
        self.assertEqual(
            self.inventory.package_network_mode("container-runtime"),
            "bridge")
        mode = self.inventory.HEADLESS_NETWORK_MODE
        self.assertTrue(mode.startswith("slirp4netns:"))
        self.assertFalse(mode.startswith(("host", "pasta", "bridge")))
        self.assertIn("allow_host_loopback=false", mode)
        self.assertIn("enable_ipv6=false", mode)
        self.assertNotIn("--dns", mode)
        self.assertNotIn("publish", mode)
        source = (ROOT / "image/hyprland/resolve_packages.py").read_text()
        self.assertLess(
            source.index("run('dns-preflight'"),
            source.index("run('resolve-download'"))

    def test_slirp_helper_must_be_direct_exact_and_feature_complete(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            helper = root / "slirp4netns"
            helper.write_bytes(b"bounded helper")
            helper.chmod(0o755)
            identity = self.inventory.inspect_slirp4netns(
                helper, expected_uid=os.getuid(), expected_gid=os.getgid())
            self.assertEqual(identity["path"], str(helper))
            self.assertEqual(
                identity["sha256"],
                hashlib.sha256(b"bounded helper").hexdigest())

            alias = root / "helper-link"
            alias.symlink_to(helper)
            with self.assertRaises(ValueError):
                self.inventory.inspect_slirp4netns(
                    alias, expected_uid=os.getuid(), expected_gid=os.getgid())

            helper.chmod(0o775)
            with self.assertRaises(ValueError):
                self.inventory.inspect_slirp4netns(
                    helper, expected_uid=os.getuid(), expected_gid=os.getgid())

            helper.chmod(0o755)
            proc = root / "proc"
            process = proc / "123"
            process.mkdir(parents=True)
            (process / "exe").symlink_to(helper)
            fields = ["S", *(["0"] * 18), "456"]
            (process / "stat").write_text("123 (slirp4netns) " +
                                           " ".join(fields) + "\n")
            self.assertEqual(
                self.inventory.slirp4netns_processes(identity, proc),
                [{"pid": 123, "start_time_ticks": 456}])

            info = {"host": {"slirp4netns": {
                "executable": "/usr/bin/slirp4netns",
                "package": "slirp4netns-test",
                "version": "slirp4netns version 1.3.3",
            }}, "version": {
                "Version": "5.7.0",
                "APIVersion": "5.7.0",
                "BuildOrigin": "Ubuntu",
                "OsArch": "linux/amd64",
            }}

            class Result:
                returncode = 0
                stderr = ""

                def __init__(self, stdout):
                    self.stdout = stdout

                def check_returncode(self):
                    return None

            def bounded(command, _timeout, _evidence, _name):
                if command[-1] == "--version":
                    return Result("slirp4netns version 1.3.3\n")
                return Result(
                    "--disable-host-loopback --enable-sandbox "
                    "--enable-seccomp\n")

            with mock.patch.object(
                    self.inventory, "inspect_slirp4netns",
                    return_value=identity):
                qualified = self.inventory.qualify_slirp4netns(
                    info, root, bounded)
            self.assertEqual(
                qualified["required_features"],
                ["--disable-host-loopback", "--enable-sandbox",
                 "--enable-seccomp"])
            self.assertEqual(
                qualified["podman_semantics"]["version"], "5.7.0")

            changed_info = copy.deepcopy(info)
            changed_info["version"]["Version"] = "5.8.0"
            with mock.patch.object(
                    self.inventory, "inspect_slirp4netns",
                    return_value=identity), self.assertRaises(ValueError):
                self.inventory.qualify_slirp4netns(
                    changed_info, root, bounded)

            def missing_feature(command, _timeout, _evidence, _name):
                if command[-1] == "--version":
                    return Result("slirp4netns version 1.3.3\n")
                return Result("--disable-host-loopback --enable-sandbox\n")

            with mock.patch.object(
                    self.inventory, "inspect_slirp4netns",
                    return_value=identity), self.assertRaises(ValueError):
                self.inventory.qualify_slirp4netns(
                    info, root, missing_feature)

            with mock.patch.object(
                    Path, "read_text", side_effect=PermissionError), \
                    self.assertRaises(PermissionError):
                self.inventory.slirp4netns_processes(identity, proc)

    def test_guest_network_context_is_bounded_and_explicit(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            resolver = root / "resolv.conf"
            nsswitch = root / "nsswitch.conf"
            mountinfo = root / "mountinfo"
            resolver.write_text("nameserver 10.0.2.3\n")
            nsswitch.write_text("hosts: files dns\n")
            mountinfo.write_text(
                "1 2 0:1 / /etc/resolv.conf rw - tmpfs tmpfs rw\n")
            context = self.resolver.network_context(
                resolver, nsswitch, mountinfo)
            self.assertEqual(context["schema"], 1)
            self.assertEqual(
                context["files"]["resolv.conf"]["content"],
                "nameserver 10.0.2.3\n")
            self.assertEqual(len(context["resolv_mounts"]), 1)
            actual = root / "actual-resolv.conf"
            actual.write_text("nameserver 10.0.2.4\n")
            resolver.unlink()
            resolver.symlink_to(actual)
            context = self.resolver.network_context(
                resolver, nsswitch, mountinfo)
            self.assertEqual(
                context["files"]["resolv.conf"]["kind"], "symlink")
            self.assertEqual(
                context["files"]["resolv.conf"]["symlink_target"],
                str(actual))
            resolver.unlink()
            resolver.write_bytes(b"x" * 65537)
            with self.assertRaises(ValueError):
                self.resolver.network_context(
                    resolver, nsswitch, mountinfo)
            resolver.unlink()
            os.mkfifo(resolver)
            with self.assertRaises(ValueError):
                self.resolver.network_context(
                    resolver, nsswitch, mountinfo)

    def test_image_owned_key_must_be_direct_regular_and_exact(self):
        reviewed = b"reviewed Fedora key\n"
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            direct = root / "direct.asc"
            direct.write_bytes(reviewed)
            direct.chmod(0o644)
            expected_sha256 = hashlib.sha256(reviewed).hexdigest()
            result = self.resolver.inspect_image_owned_key(
                direct, reviewed, expected_sha256,
                expected_uid=os.getuid(), expected_gid=os.getgid())
            self.assertEqual(result, {
                "schema": 1,
                "path": str(direct),
                "kind": "regular",
                "bytes": len(reviewed),
                "uid": os.getuid(),
                "gid": os.getgid(),
                "mode": 0o644,
                "links": 1,
                "sha256": expected_sha256,
                "matches_reviewed": True,
                "passed": True,
            })

            alias = root / "alias.asc"
            alias.symlink_to(direct)
            self.assertEqual(
                self.resolver.inspect_image_owned_key(
                    alias, reviewed, expected_sha256,
                    expected_uid=os.getuid(),
                    expected_gid=os.getgid())["kind"],
                "symlink")
            self.assertFalse(
                self.resolver.inspect_image_owned_key(
                    alias, reviewed, expected_sha256,
                    expected_uid=os.getuid(),
                    expected_gid=os.getgid())["passed"])

            direct_directory = root / "direct-directory"
            direct_directory.mkdir()
            linked_parent = root / "linked-parent"
            linked_parent.symlink_to(direct_directory, target_is_directory=True)
            (direct_directory / "key.asc").write_bytes(reviewed)
            parent_result = self.resolver.inspect_image_owned_key(
                linked_parent / "key.asc", reviewed, expected_sha256,
                expected_uid=os.getuid(), expected_gid=os.getgid())
            self.assertEqual(
                parent_result["kind"], "linked-or-nondirectory-parent")
            self.assertFalse(parent_result["passed"])

            direct.write_bytes(b"different key\n")
            changed = self.resolver.inspect_image_owned_key(
                direct, reviewed, expected_sha256,
                expected_uid=os.getuid(), expected_gid=os.getgid())
            self.assertEqual(changed["kind"], "regular")
            self.assertFalse(changed["matches_reviewed"])
            self.assertFalse(changed["passed"])

            missing = self.resolver.inspect_image_owned_key(
                root / "missing.asc", reviewed, expected_sha256,
                expected_uid=os.getuid(), expected_gid=os.getgid())
            self.assertEqual(missing["kind"], "missing")
            self.assertFalse(missing["passed"])

            direct.write_bytes(reviewed)
            direct.chmod(0o600)
            wrong_mode = self.resolver.inspect_image_owned_key(
                direct, reviewed, expected_sha256,
                expected_uid=os.getuid(), expected_gid=os.getgid())
            self.assertEqual(wrong_mode["mode"], 0o600)
            self.assertFalse(wrong_mode["passed"])

    def test_shared_discovery_accepts_only_bound_headless_result(self):
        requirements = json.loads(
            (ROOT / "image/headless/selinux-build-requirements.json").read_text())
        trust = json.loads(
            (ROOT / "image/headless/fedora-package-trust.json").read_text())
        result = {
            "schema": 1,
            "passed": True,
            "installed_packages_unchanged": True,
            "os_qualified": False,
            "requirements": requirements,
            "base": requirements["base"],
            "scope": ("Candidate RPM download and signature verification; "
                      "no package install or build"),
            "limits": {
                "memory.max": "2147483648",
                "memory.swap.max": "0",
                "cpu.max": "100000 100000",
                "pids.max": "128",
            },
            "commands": [{
                "name": "installed-before",
                "command": ["rpm", "-qa"],
                "exit_code": 0,
            }],
            "base_inventory_verified": True,
            "inherited_base_nevras": {
                "checkpolicy": "checkpolicy-3.11-2.fc45.x86_64",
                "m4": "m4-1.4.21-3.fc45.x86_64",
                "make": "make-1:4.4.1-13.fc45.x86_64",
                "policycoreutils-devel":
                    "policycoreutils-devel-3.11-2.fc45.x86_64",
                "selinux-policy-devel":
                    "selinux-policy-devel-45.24-1.fc45.noarch",
            },
            "key": trust["key"],
            "packages": [{
                "filename": "gcc.rpm",
                "bytes": 1,
                "sha256": "8" * 64,
                "name": "gcc",
                "nevra": "gcc-15.2.1-1.fc45.x86_64",
                "vendor": "Fedora Project",
                "license": "GPL-3.0-or-later",
                "signature_verified": True,
                "key_fingerprint":
                    "4F50A6114CD5C6976A7F1179655A4B02F577861E",
            }],
            "requested_root_nevras": {
                "gcc": "gcc-15.2.1-1.fc45.x86_64"},
            "negative_controls": {
                "missing_key_rejected": True,
                "tampered_package_rejected": True,
            },
        }
        self.assertIs(
            self.inventory.validate_discovery_result(
                "headless-selinux", result),
            result)
        self.assertIs(
            self.inventory.validate_headless_host_bindings(
                result, requirements, trust),
            result)
        for field, replacement in (
                ("base", {**requirements["base"], "child":
                          "ghcr.io/secureblue/securecore-main-hardened@sha256:" +
                          "9" * 64}),
                ("requirements", {**requirements, "packages": ["clang"]}),
                ("base_inventory_verified", False),
                ("requested_root_nevras", {"gcc": "gcc-changed"})):
            changed = dict(result)
            changed[field] = replacement
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.inventory.validate_discovery_result(
                    "headless-selinux", changed)
        with self.assertRaises(ValueError):
            self.inventory.validate_discovery_result(
                "headless-selinux",
                {**result, "offline_closure_verified": True})
        with self.assertRaises(ValueError):
            self.inventory.validate_discovery_result(
                "headless-selinux", {**result, "unexpected": True})
        changed = copy.deepcopy(result)
        changed["packages"][0]["unexpected"] = True
        with self.assertRaises(ValueError):
            self.inventory.validate_discovery_result(
                "headless-selinux", changed)
        source = (ROOT / "image/hyprland/package_inventory.py").read_text()
        self.assertIn("result = unique_json_output(result_bytes)", source)
        for label, mutate in (
                ("requirements-scope",
                 lambda value: value["requirements"].__setitem__(
                     "scope", "forged result scope")),
                ("source-hash",
                 lambda value: value["requirements"]["source_sha256"].__setitem__(
                     "image/atomic/selinux/artifact.py", "0" * 64)),
                ("build-boundary",
                 lambda value: value["requirements"]["build"].__setitem__(
                     "network", "bridge")),
                ("key-path",
                 lambda value: value["key"].__setitem__(
                     "path", "image/unreviewed.asc")),
                ("key-hash",
                 lambda value: value["key"].__setitem__(
                     "sha256", "0" * 64))):
            changed = copy.deepcopy(result)
            mutate(changed)
            with self.subTest(label=label), self.assertRaises(ValueError):
                self.inventory.validate_headless_host_bindings(
                    changed, requirements, trust)

    def test_resolver_binds_canonical_inventory_and_inherited_tools(self):
        rows = [
            "checkpolicy\t0\t3.11\t2.fc45\tx86_64",
            "m4\t0\t1.4.21\t3.fc45\tx86_64",
            "make\t1\t4.4.1\t13.fc45\tx86_64",
            "policycoreutils-devel\t0\t3.11\t2.fc45\tx86_64",
            "selinux-policy-devel\t0\t45.24\t1.fc45\tnoarch",
        ]
        inventory = self.resolver.canonical_rpm_inventory(rows)
        requirements = {
            "profile": "headless-selinux-build-requirements",
            "base": {"rpm_inventory": inventory},
            "inherited_removal_nevras": [
                "checkpolicy-3.11-2.fc45.x86_64",
                "m4-1.4.21-3.fc45.x86_64",
                "make-1:4.4.1-13.fc45.x86_64",
                "policycoreutils-devel-3.11-2.fc45.x86_64",
                "selinux-policy-devel-45.24-1.fc45.noarch",
            ],
        }
        inherited = self.resolver.validate_headless_base(requirements, rows)
        self.assertEqual(sorted(inherited.values()),
                         sorted(requirements["inherited_removal_nevras"]))
        for changed in (
                [*rows, "gcc\t0\t15.2.1\t1.fc45\tx86_64"],
                rows[:-1],
                list(reversed(rows))):
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                self.resolver.validate_headless_base(requirements, changed)

    def test_exact_candidate_copy_rejects_non_manifest_or_aliased_inputs(self):
        content = b"synthetic signed RPM candidate\n"

        def row(name="gcc-15.2.1-1.fc45.x86_64.rpm"):
            return {
                "filename": name,
                "bytes": len(content),
                "sha256": hashlib.sha256(content).hexdigest(),
            }

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "rpms"
            source.mkdir()
            package = source / row()["filename"]
            package.write_bytes(content)
            destination = root / "retained"
            copied = self.inventory.copy_exact_candidate_rpms(
                source, destination, [row()])
            self.assertEqual(copied, {"files": 1, "bytes": len(content)})
            retained = destination / package.name
            self.assertEqual(retained.read_bytes(), content)
            self.assertFalse(retained.is_symlink())
            self.assertEqual(retained.stat().st_nlink, 1)

        def rejected(label, prepare, packages=None):
            with self.subTest(label=label), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                source = root / "rpms"
                source.mkdir()
                prepare(root, source)
                with self.assertRaises((OSError, ValueError)):
                    self.inventory.copy_exact_candidate_rpms(
                        source, root / "retained",
                        [row()] if packages is None else packages)

        rejected(
            "extra-file",
            lambda _root, source: (
                (source / row()["filename"]).write_bytes(content),
                (source / "unmanifested.rpm").write_bytes(content))),
        rejected(
            "symlink",
            lambda root, source: (
                (root / "outside.rpm").write_bytes(content),
                (source / row()["filename"]).symlink_to(root / "outside.rpm"))),

        def hardlink(root, source):
            package = source / row()["filename"]
            package.write_bytes(content)
            os.link(package, root / "second-link.rpm")

        rejected("hardlink", hardlink)
        rejected(
            "nested-directory",
            lambda _root, source: (
                (source / row()["filename"]).write_bytes(content),
                (source / "nested").mkdir()))
        rejected("missing-file", lambda _root, _source: None)
        rejected(
            "duplicate-manifest-name",
            lambda _root, source:
                (source / row()["filename"]).write_bytes(content),
            [row(), row()])
        rejected(
            "unsafe-manifest-name",
            lambda _root, source:
                (source / row()["filename"]).write_bytes(content),
            [row("../escaped.rpm")])
        rejected(
            "wrong-size",
            lambda _root, source:
                (source / row()["filename"]).write_bytes(content),
            [{**row(), "bytes": len(content) + 1}])
        rejected(
            "wrong-digest",
            lambda _root, source:
                (source / row()["filename"]).write_bytes(content),
            [{**row(), "sha256": "0" * 64}])

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            direct = root / "direct"
            direct.mkdir()
            (direct / row()["filename"]).write_bytes(content)
            source = root / "rpms"
            source.symlink_to(direct, target_is_directory=True)
            with self.assertRaises((OSError, ValueError)):
                self.inventory.copy_exact_candidate_rpms(
                    source, root / "retained", [row()])

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "rpms"
            source.mkdir()
            package = source / row()["filename"]
            package.write_bytes(content)
            real_read = os.read
            changed = False

            def append_during_copy(descriptor, maximum):
                nonlocal changed
                value = real_read(descriptor, maximum)
                if value and not changed:
                    changed = True
                    with package.open("ab") as stream:
                        stream.write(b"appended")
                return value

            destination = root / "retained"
            with mock.patch.object(
                    self.inventory.os, "read", side_effect=append_during_copy), \
                    self.assertRaisesRegex(
                        ValueError, "Candidate RPM grew while copying"):
                self.inventory.copy_exact_candidate_rpms(
                    source, destination, [row()])
            partial = destination / package.name
            self.assertLessEqual(partial.stat().st_size, len(content))

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "rpms"
            source.mkdir()
            package = source / row()["filename"]
            package.write_bytes(content)
            real_read = os.read
            changed = False

            def mutate_during_copy(descriptor, maximum):
                nonlocal changed
                value = real_read(descriptor, maximum)
                if value and not changed:
                    changed = True
                    package.write_bytes(content + b"replacement")
                return value

            with mock.patch.object(
                    self.inventory.os, "read", side_effect=mutate_during_copy), \
                    self.assertRaises((OSError, ValueError)):
                self.inventory.copy_exact_candidate_rpms(
                    source, root / "retained", [row()])

    def test_bounded_evidence_copy_rejects_links_and_growth(self):
        content = b"bounded guest evidence\n"
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "evidence"
            nested = source / "nested"
            nested.mkdir(parents=True)
            (source / "result.json").write_bytes(content)
            (nested / "command.log").write_bytes(b"ok\n")
            copied = self.inventory.copy_bounded_evidence(
                source, root / "retained")
            self.assertEqual(copied, {
                "directories": 2,
                "files": 2,
                "bytes": len(content) + 3,
            })
            self.assertEqual(
                (root / "retained/result.json").read_bytes(), content)
            self.assertEqual(
                (root / "retained/nested/command.log").read_bytes(), b"ok\n")

        def rejected(label, prepare):
            with self.subTest(label=label), \
                    tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                source = root / "evidence"
                source.mkdir()
                prepare(root, source)
                with self.assertRaises((OSError, ValueError)):
                    self.inventory.copy_bounded_evidence(
                        source, root / "retained")

        rejected(
            "symlink",
            lambda root, source: (
                (root / "outside").write_bytes(content),
                (source / "result.json").symlink_to(root / "outside")))

        def hardlink(root, source):
            evidence = source / "result.json"
            evidence.write_bytes(content)
            os.link(evidence, root / "second-link")

        rejected("hardlink", hardlink)
        rejected("fifo", lambda _root, source: os.mkfifo(source / "stream"))

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "evidence"
            source.mkdir()
            evidence = source / "result.json"
            evidence.write_bytes(content)
            real_read = os.read
            changed = False

            def append_during_copy(descriptor, maximum):
                nonlocal changed
                value = real_read(descriptor, maximum)
                if value and not changed:
                    changed = True
                    with evidence.open("ab") as stream:
                        stream.write(b"appended")
                return value

            with mock.patch.object(
                    self.inventory.os, "read",
                    side_effect=append_during_copy), \
                    self.assertRaisesRegex(
                        ValueError, "Guest evidence grew while copying"):
                self.inventory.copy_bounded_evidence(
                    source, root / "retained")

    def test_legacy_summary_finalization_preserves_exact_schema(self):
        summary = {
            "passed": False,
            "base": "example.invalid/base@sha256:" + "1" * 64,
            "source_commit": "2" * 40,
            "profile": "container-runtime",
            "requirements_sha256": "3" * 64,
            "repository_configuration_sha256": "4" * 64,
            "input_bindings_sha256": "5" * 64,
            "packages": 1,
            "rpm_manifest_sha256": "6" * 64,
            "os_qualified": False,
            "scope": "candidate",
            "installed_root_nevras": {"moby-engine": "moby-engine-1"},
            "downloaded_root_nevras": ["moby-engine-1"],
            "offline_closure_verified": True,
        }
        finalized = self.inventory.finalize_legacy_summary(
            "container-runtime", summary, True)
        self.assertEqual(set(finalized), set(summary))
        self.assertIs(finalized["passed"], True)
        self.assertIs(summary["passed"], False)
        for extra in (
                "candidate_completed", "guest_evidence", "resource_final"):
            changed = {**summary, extra: {}}
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                self.inventory.finalize_legacy_summary(
                    "container-runtime", changed, True)

    def test_headless_success_gate_requires_every_cleanup_and_resource_proof(self):
        limits = {
            "memory.max": "4294967296",
            "memory.swap.max": "0",
            "cpu.max": "200000 100000",
            "pids.max": "256",
        }
        final = {
            **limits,
            "memory.peak": "1048576",
            "memory.current": "0",
            "memory.swap.current": "0",
            "memory.events": (
                "low 0\nhigh 0\nmax 0\noom 0\noom_kill 0\n"
                "oom_group_kill 0\n"),
            "cpu.stat": "usage_usec 1\n",
        }
        arguments = {
            "candidate_passed": True,
            "final": final,
            "limits": limits,
            "cleanup_confirmed": True,
            "host_state_restored": True,
            "host_state_normal_unmount": True,
            "storage_teardown_confirmed": True,
            "backing_absent": True,
            "evidence_retained": True,
            "network_helper_cleanup_confirmed": True,
        }
        passed, blockers = self.inventory.headless_final_gate(**arguments)
        self.assertTrue(passed)
        self.assertEqual(blockers, [])
        for name in (
                "candidate_passed", "cleanup_confirmed",
                "host_state_restored", "host_state_normal_unmount",
                "storage_teardown_confirmed", "backing_absent",
                "evidence_retained", "network_helper_cleanup_confirmed"):
            changed = dict(arguments)
            changed[name] = False
            with self.subTest(missing=name):
                passed, blockers = self.inventory.headless_final_gate(**changed)
                self.assertFalse(passed)
                self.assertTrue(blockers)
        for name, value in (
                ("memory.swap.current", "1"),
                ("memory.max", "1"),
                ("memory.events",
                 final["memory.events"].replace("oom_kill 0", "oom_kill 1"))):
            changed = dict(arguments)
            changed["final"] = {**final, name: value}
            with self.subTest(resource=name):
                passed, blockers = self.inventory.headless_final_gate(**changed)
                self.assertFalse(passed)
                self.assertTrue(blockers)

    def test_private_host_state_wraps_every_rootful_podman_phase(self):
        source = (ROOT / "image/hyprland/package_inventory.py").read_text()
        tree = ast.parse(source)
        main = next(node for node in tree.body
                    if isinstance(node, ast.FunctionDef) and node.name == "main")

        def calls(name):
            return sorted(
                node.lineno for node in ast.walk(main)
                if isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id == name)

        podman = sorted(
            node.lineno for node in ast.walk(main)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id in {"bounded_run", "run_json"}
            and node.args and "podman" in ast.unparse(node.args[0]))
        bind = calls("bind_private_host_state")
        revalidate = calls("revalidate_private_host_state")
        cleanup = calls("cleanup_private_store")
        retain = calls("copy_bounded_evidence")
        release = calls("release_private_host_state")
        teardown = calls("teardown_storage")
        self.assertEqual(len(bind), 1)
        self.assertTrue(podman)
        self.assertTrue(revalidate)
        self.assertLess(bind[0], podman[0])
        self.assertGreater(revalidate[0], bind[0])
        self.assertEqual(len(cleanup), 1)
        self.assertEqual(len(retain), 1)
        self.assertEqual(len(release), 1)
        self.assertEqual(len(teardown), 1)
        self.assertLess(cleanup[0], retain[0])
        self.assertLess(retain[0], release[0])
        self.assertLess(release[0], teardown[0])

        def contains(statements, name):
            return any(
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id == name
                for statement in statements for node in ast.walk(statement))

        for guarded_call in (
                "copy_bounded_evidence", "cleanup_private_store",
                "release_private_host_state", "teardown_storage"):
            self.assertTrue(any(
                node.handlers and contains(node.body, guarded_call)
                for node in ast.walk(main) if isinstance(node, ast.Try)),
                guarded_call + " failure must not bypass later finalization")

        final_gate_nodes = [
            node for node in ast.walk(main)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "headless_final_gate"]
        final_gate = sorted(node.lineno for node in final_gate_nodes)
        self.assertEqual(len(final_gate_nodes), 2)
        self.assertTrue(all(
            len(node.args) == 10 and not node.keywords
            for node in final_gate_nodes))
        result_writes = sorted(
            node.lineno for node in ast.walk(main)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "write_text"
            and "result.json" in ast.unparse(node.func.value))
        self.assertTrue(final_gate)
        self.assertLess(teardown[0], final_gate[0])
        self.assertTrue(any(line > final_gate[0] for line in result_writes),
                        "passing evidence must be published after final gate")

    def _run_wrapper(self, primary_status, recovery_status,
                     observation_status=0, tee_fail_at=0, tee_status=47,
                     evidence_failure=""):
        temporary = tempfile.TemporaryDirectory()
        root = Path(temporary.name)
        fake_bin = root / "bin"
        fake_bin.mkdir()
        log = root / "sudo-events.jsonl"
        count = root / "systemd-run-count"
        tee_count = root / "tee-count"
        (fake_bin / "git").write_text(textwrap.dedent("""\
            #!/usr/bin/env python3
            import os
            print(os.environ["FAKE_ROOT"])
            """))
        (fake_bin / "sudo").write_text(textwrap.dedent("""\
            #!/usr/bin/env python3
            import json
            import os
            from pathlib import Path
            import sys

            args = sys.argv[1:]
            with Path(os.environ["FAKE_SUDO_LOG"]).open("a") as stream:
                stream.write(json.dumps(args) + "\\n")
            command = next((Path(value).name for value in args
                            if Path(value).name in
                            {"systemd-run", "systemctl", "chown"}), "")
            if command == "systemd-run":
                counter = Path(os.environ["FAKE_RUN_COUNT"])
                number = int(counter.read_text()) + 1 if counter.exists() else 1
                counter.write_text(str(number))
                if number == 1:
                    cache = Path(os.environ["FAKE_ROOT"]) / ".cache"
                    (cache / "fedora-package-output" / "rpms").mkdir(
                        parents=True, exist_ok=True)
                    print("synthetic primary output")
                    raise SystemExit(int(os.environ["FAKE_PRIMARY_STATUS"]))
                if os.environ["FAKE_EVIDENCE_FAILURE"] == "unit-status":
                    evidence = Path(os.environ["FAKE_ROOT"]) / ".cache/fedora-package-evidence"
                    (evidence / "unit-status.txt").mkdir(
                        parents=True, exist_ok=True)
                print("synthetic recovery output")
                raise SystemExit(int(os.environ["FAKE_RECOVERY_STATUS"]))
            if command == "systemctl":
                if os.environ["FAKE_EVIDENCE_FAILURE"] == "systemd-result":
                    evidence = Path(os.environ["FAKE_ROOT"]) / ".cache/fedora-package-evidence"
                    (evidence / "systemd-result.txt").mkdir(
                        parents=True, exist_ok=True)
                status = int(os.environ["FAKE_OBSERVATION_STATUS"])
                if status != 0:
                    raise SystemExit(status)
                if any("LoadState" in value for value in args):
                    print("not-found")
                else:
                    print("LoadState=not-found")
                raise SystemExit(0)
            raise SystemExit(0)
            """))
        (fake_bin / "tee").write_text(textwrap.dedent("""\
            #!/usr/bin/env python3
            import os
            from pathlib import Path
            import sys

            counter = Path(os.environ["FAKE_TEE_COUNT"])
            number = int(counter.read_text()) + 1 if counter.exists() else 1
            counter.write_text(str(number))
            content = sys.stdin.buffer.read()
            Path(sys.argv[-1]).write_bytes(content)
            sys.stdout.buffer.write(content)
            if number == int(os.environ["FAKE_TEE_FAIL_AT"]):
                raise SystemExit(int(os.environ["FAKE_TEE_STATUS"]))
            """))
        for command in (fake_bin / "git", fake_bin / "sudo", fake_bin / "tee"):
            command.chmod(0o755)
        environment = {
            **os.environ,
            "PATH": str(fake_bin) + ":/usr/bin:/bin",
            "FAKE_ROOT": str(root),
            "FAKE_SUDO_LOG": str(log),
            "FAKE_RUN_COUNT": str(count),
            "FAKE_TEE_COUNT": str(tee_count),
            "FAKE_PRIMARY_STATUS": str(primary_status),
            "FAKE_RECOVERY_STATUS": str(recovery_status),
            "FAKE_OBSERVATION_STATUS": str(observation_status),
            "FAKE_TEE_FAIL_AT": str(tee_fail_at),
            "FAKE_TEE_STATUS": str(tee_status),
            "FAKE_EVIDENCE_FAILURE": evidence_failure,
            "GITHUB_ACTIONS": "true",
            "RUNNER_ENVIRONMENT": "github-hosted",
            "GITHUB_SHA": "1" * 40,
            "GITHUB_RUN_ID": "123456",
            "GITHUB_RUN_ATTEMPT": "7",
        }
        result = subprocess.run(
            ["bash", str(ROOT / "scripts/check-fedora-packages.sh"),
             "headless-selinux"],
            env=environment, text=True, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, timeout=10, check=False)
        events = [json.loads(line) for line in log.read_text().splitlines()]
        return temporary, root, result, events

    def test_wrapper_recovers_before_restoring_both_artifact_trees(self):
        temporary, root, result, events = self._run_wrapper(17, 0)
        self.addCleanup(temporary.cleanup)
        self.assertEqual(result.returncode, 17)
        systemd = [index for index, event in enumerate(events)
                   if any(Path(value).name == "systemd-run" for value in event)]
        self.assertEqual(len(systemd), 2)
        self.assertLess(systemd[0], systemd[1])
        recovery = " ".join(events[systemd[1]])
        self.assertIn("--post-unit-cleanup", recovery)
        self.assertIn("123456", recovery)
        self.assertIn("7", recovery)
        chowns = [(index, event) for index, event in enumerate(events)
                  if any(Path(value).name == "chown" for value in event)]
        self.assertTrue(chowns)
        for chown_index, chown in chowns:
            self.assertGreater(chown_index, systemd[1])
            self.assertTrue("--recursive" in chown or "-R" in chown)
            self.assertTrue("--no-dereference" in chown or "-h" in chown)
        chown_arguments = [value for _index, event in chowns for value in event]
        self.assertIn(
            str(root / ".cache/fedora-package-evidence"), chown_arguments)
        self.assertIn(
            str(root / ".cache/fedora-package-output"), chown_arguments)

    def test_wrapper_timeout_and_recovery_failure_remain_fail_closed(self):
        temporary, _root, result, events = self._run_wrapper(124, 0)
        self.addCleanup(temporary.cleanup)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(sum(
            any(Path(value).name == "systemd-run" for value in event)
            for event in events), 2)

    def test_wrapper_failure_precedence_includes_observation(self):
        for primary, recovery, observation, expected in (
                (17, 0, 23, 17),
                (0, 31, 23, 31),
                (0, 0, 23, 23)):
            with self.subTest(
                    primary=primary, recovery=recovery,
                    observation=observation):
                temporary, _root, result, events = self._run_wrapper(
                    primary, recovery, observation)
                self.addCleanup(temporary.cleanup)
                self.assertEqual(result.returncode, expected)
                self.assertEqual(sum(
                    any(Path(value).name == "systemd-run" for value in event)
                    for event in events), 2)

    def test_wrapper_rejects_tee_and_evidence_write_failures(self):
        for label, arguments, expected in (
                ("primary-tee", {"tee_fail_at": 1, "tee_status": 41}, 41),
                ("cleanup-tee", {"tee_fail_at": 2, "tee_status": 42}, 42),
                ("unit-status", {"evidence_failure": "unit-status"}, 1),
                ("systemd-result",
                 {"evidence_failure": "systemd-result"}, 1)):
            with self.subTest(label=label):
                temporary, _root, result, _events = self._run_wrapper(
                    0, 0, **arguments)
                self.addCleanup(temporary.cleanup)
                self.assertEqual(result.returncode, expected)

        for primary, recovery, expected in ((17, 31, 17), (0, 31, 31)):
            with self.subTest(
                    primary=primary, recovery=recovery,
                    evidence="primary-tee", observation=23):
                temporary, _root, result, _events = self._run_wrapper(
                    primary, recovery, 23, tee_fail_at=1, tee_status=41)
                self.addCleanup(temporary.cleanup)
                self.assertEqual(result.returncode, expected)

        temporary, _root, result, events = self._run_wrapper(0, 23)
        self.addCleanup(temporary.cleanup)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(sum(
            any(Path(value).name == "systemd-run" for value in event)
            for event in events), 2)

    def test_existing_workflow_exposes_manual_headless_profile(self):
        document = yaml.safe_load(
            (ROOT / ".github/workflows/fedora-packages.yml").read_text())
        choices = document[True]["workflow_dispatch"]["inputs"]["profile"]
        self.assertEqual(
            choices["options"],
            ["hyprland", "container-runtime", "headless-selinux"])
        command = document["jobs"]["packages"]["steps"][1]["run"]
        self.assertIn("hyprland|container-runtime|headless-selinux", command)
        names = [step.get("with", {}).get("name")
                 for step in document["jobs"]["packages"]["steps"]]
        rendered = "\n".join(str(name) for name in names)
        self.assertIn("headless-selinux-fedora-package-evidence", rendered)
        self.assertIn("headless-selinux-rpm-candidates", rendered)
        self.assertNotIn(
            "card/P0-07-headless-image", document[True]["push"]["branches"])
        self.assertFalse(any(
            str(path).startswith("image/headless/")
            for path in document[True]["push"]["paths"]))
        wrapper = (ROOT / "scripts/check-fedora-packages.sh").read_text()
        self.assertIn("headless-selinux", wrapper)
        for boundary in (
                "PrivateMounts=yes", "MemorySwapMax=0",
                '"GITHUB_RUN_ID=$GITHUB_RUN_ID"',
                '"GITHUB_RUN_ATTEMPT=$GITHUB_RUN_ATTEMPT"'):
            self.assertIn(boundary, wrapper)
        self.assertIn("memory_max=3G", wrapper)
        self.assertIn("memory_max=4G", wrapper)
        self.assertIn('[[ "$profile" == headless-selinux ]]', wrapper)
        source = (ROOT / "image/hyprland/package_inventory.py").read_text()
        for boundary in (
                "create_storage(", "validate_podman_store(",
                "cleanup_private_store(", "teardown_storage(",
                "memory.swap.current", "oom_group_kill"):
            self.assertIn(boundary, source)


if __name__ == "__main__":
    unittest.main()
