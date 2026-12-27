"""Acceptance tests for offline headless SELinux artifact production."""
import ast
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock
import warnings
import zipfile

from image.atomic.selinux import artifact
from image.atomic.selinux.policy import (
    FORBIDDEN_EXPANSION,
    INSTALL_TRANSITION_INVENTORY,
    REQUIRED_EXPANSION,
)
from image.headless import selinux_artifact_build as build
from image.headless import selinux_package_inputs as package_inputs
from image.headless import recipe as headless_recipe
from image.tests import headless_selinux_historical as historical


ROOT = Path(__file__).resolve().parents[2]


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def runtime_fixture(root):
    root = Path(root)
    root.mkdir(parents=True)
    paths = []
    for index, installed in enumerate(build.FINAL_IMAGE_REQUIRED_EXECUTABLES):
        path = root / f"{index:02d}-{Path(installed).name}"
        target = (path.with_name(path.name + ".target")
                  if Path(installed).name == "python3" else path)
        target.write_bytes(f"retained runtime {index}\n".encode("ascii"))
        target.chmod(0o755)
        if target != path:
            path.symlink_to(target.name)
        paths.append(str(path))
    return tuple(paths)


def runtime_contract(paths):
    mapping = dict(zip(build.FINAL_IMAGE_REQUIRED_EXECUTABLES, paths,
                       strict=True))
    probes = tuple(
        (mapping[command[0]], *command[1:])
        for command in build.FINAL_IMAGE_RUNTIME_PROBES)
    return mapping[build.FINAL_IMAGE_REMOVE_TOOL], \
        mapping[build.FINAL_IMAGE_RPM_TOOL], probes


def runtime_semantic_commands(paths, rpm_tool, probes):
    commands = [list(command) for command in probes]
    for path in paths:
        for target in dict.fromkeys((path, str(Path(path).resolve()))):
            commands.append([
                rpm_tool, "-qf", "--qf", "%{NEVRA}\\n", target,
            ])
    return commands


def storage_observation(path):
    info = Path(path).stat()
    return {
        "path": str(path), "device": info.st_dev, "inode": info.st_ino,
        "mode": stat.S_IMODE(info.st_mode), "uid": info.st_uid,
        "gid": info.st_gid, "capacity_bytes": 8 * 1024**3,
        "free_bytes": 6 * 1024**3,
    }


def semantics():
    return {
        "schema": 2,
        "policy": "symbi_atomic_update",
        "install_transition_inventory": copy.deepcopy(
            INSTALL_TRANSITION_INVENTORY),
        "required": copy.deepcopy(REQUIRED_EXPANSION),
        "forbidden": copy.deepcopy(FORBIDDEN_EXPANSION),
    }


class HeadlessSelinuxBuildTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory()
        cls.repository, cls.lock, cls.selection = (
            historical.materialize_current_state(
                cls.temporary.name, ROOT))
        original_load_lock = package_inputs.load_lock
        original_build_selection = package_inputs.build_selection

        def load_lock(root):
            if Path(root).resolve(strict=True) == ROOT:
                return original_load_lock(root)
            return copy.deepcopy(cls.lock)

        def build_selection(lock, *, root):
            if Path(root).resolve(strict=True) == ROOT:
                return original_build_selection(lock, root=root)
            return copy.deepcopy(cls.selection)

        cls.load_lock_patch = mock.patch.object(
            package_inputs, "load_lock", side_effect=load_lock)
        cls.build_selection_patch = mock.patch.object(
            package_inputs, "build_selection", side_effect=build_selection)
        cls.load_lock_patch.start()
        cls.build_selection_patch.start()

    @classmethod
    def tearDownClass(cls):
        cls.build_selection_patch.stop()
        cls.load_lock_patch.stop()
        cls.temporary.cleanup()

    def fake_bundle(self, root):
        packages = []
        members = {}
        for index, name in enumerate(("gcc-a.rpm", "gcc-b.rpm")):
            raw = ("signed rpm " + str(index) + "\n").encode()
            members["rpms/" + name] = raw
            packages.append({
                "filename": name,
                "bytes": len(raw),
                "sha256": sha(raw),
                "name": "gcc" if index == 0 else "cpp",
                "nevra": ("gcc" if index == 0 else "cpp") + "-1-1.x86_64",
                "vendor": "Fedora Project",
                "license": "GPL-3.0-or-later",
                "signature_verified": True,
                "key_fingerprint": "A" * 40,
            })
        result = {"schema": 1, "packages": copy.deepcopy(packages)}
        result_raw = (json.dumps(result, sort_keys=True, indent=2) + "\n").encode()
        members[build.PRODUCER_RESULT_PATH] = result_raw
        archive = root / "candidate.zip"
        with zipfile.ZipFile(archive, "w", zipfile.ZIP_STORED) as bundle:
            for name, raw in members.items():
                info = zipfile.ZipInfo(name)
                info.external_attr = (stat.S_IFREG | 0o600) << 16
                bundle.writestr(info, raw)
        binding = {
            "bytes": archive.stat().st_size,
            "sha256": build.hash_direct_file(archive, archive.stat().st_size),
        }
        return archive, binding, packages, result_raw

    def test_selected_run_binding_precedes_archive_materialization(self):
        with tempfile.TemporaryDirectory() as directory:
            temporary = Path(directory)
            destination = temporary / "materialized"
            with self.assertRaises(ValueError) as caught:
                build.consume_selected_archive(
                    ROOT, temporary / "absent.zip", {}, {}, destination)
            self.assertEqual(
                str(caught.exception),
                "headless SELinux producer run metadata is not selected")
            self.assertFalse(destination.exists())

    def test_live_execution_contract_selects_inputs_not_outputs(self):
        contract = build.load_execution_contract(ROOT)
        lock = package_inputs.load_lock(ROOT)
        selection = package_inputs.build_selection(lock, root=ROOT)
        self.assertEqual(
            contract["inputs"]["selection_sha256"],
            sha(artifact.canonical_bytes(selection)))
        self.assertEqual(contract["inputs"]["rpm_lock"], {
            "path": str(package_inputs.LOCK_PATH),
            "sha256": package_inputs.REVIEWED_LOCK_SHA256,
        })
        self.assertTrue(all(
            value is False for value in contract["claims"].values()))

    def tool_nevras(self):
        return {
            **self.selection["tool_nevras"],
            **{name: name + "-1-1.x86_64"
               for name in build.SEMANTIC_TOOL_PATHS},
        }

    def host_record(self, command=None, exit_code=0):
        return {
            "command": command or ["/usr/bin/podman", "version"],
            "exit_code": exit_code, "stdout_bytes": 0, "stderr_bytes": 0,
            "stdout_sha256": sha(b""), "stderr_sha256": sha(b""),
        }

    def builder_receipt(self):
        base_id = "sha256:" + "2" * 64
        builder_id = "sha256:" + "1" * 64
        storage = Path("/private-store")
        workspace = storage / "workspace"
        selected = workspace / "selected-intake"
        engine_base = ["/usr/bin/podman"]
        runtime = Path("/usr/bin/runc")
        unpinned = build._private_engine_args(storage, engine_base)
        engine = build._private_engine_args(
            storage, engine_base, runtime=runtime)
        paths = build._private_engine_paths(storage)
        directory_names = (
            "graph_root", "run_root", "image_copy_tmp", "libpod_tmp",
            "static_dir", "volume_path", "home", "config_home",
            "data_home", "cache_home", "xdg_runtime", "hooks")
        setup = {
            "directories": {
                name: {
                    "path": str(paths[name]), "device": 1, "inode": index,
                    "mode": 0o700, "uid": 0, "gid": 0,
                }
                for index, name in enumerate(directory_names, 1)
            },
            "files": {},
        }
        setup["directories"]["workspace"] = {
            "path": str(workspace), "device": 1, "inode": 100,
            "mode": 0o700, "uid": 0, "gid": 0,
        }
        for index, (name, raw) in enumerate(
                build._private_config_bytes(storage).items(), 200):
            setup["files"][name] = {
                "path": str(paths[name]), "device": 1, "inode": index,
                "mode": 0o600, "uid": 0, "gid": 0, "links": 1,
                "bytes": len(raw), "sha256": sha(raw),
            }
        runtime_receipt = {
            "requested": str(runtime), "path": str(runtime),
            "device": 2, "inode": 3, "mode": 0o755,
            "uid": 0, "gid": 0, "links": 1, "bytes": 4096,
            "sha256": "3" * 64,
            "version": self.host_record([str(runtime), "--version"]),
        }
        runtime_receipt["version"].update({
            "stdout_bytes": len(b"runc fixture\n"),
            "stdout_sha256": sha(b"runc fixture\n"),
        })
        engine_context = {
            "engine": engine,
            "environment": build._host_environment(storage),
            "layout": setup,
            "podman_info": {
                "record": self.host_record([
                    *unpinned, "info", "--format=json"]),
                "observation": {
                    "graph_driver": "overlay", "transient_store": False,
                    "graphRoot": str(paths["graph_root"]),
                    "runRoot": str(paths["run_root"]),
                    "imageCopyTmpDir": str(paths["image_copy_tmp"]),
                    "volumePath": str(paths["volume_path"]),
                    "configFile": str(paths["storage_config"]),
                    "container_count": 0, "image_count": 1,
                    "event_logger": "none", "service_is_remote": False,
                    "runtime_reported": {
                        "name": "runc", "path": str(runtime),
                        "version": "fixture"},
                },
            },
            "runtime": runtime_receipt,
        }
        pair = build._inventory_commands(engine)
        inventory_commands = [
            *pair, *pair, *pair, *pair, *pair, *pair,
            [*engine, "rmi", "--force", builder_id], *pair,
        ]
        return {
            "schema": 1, "profile": build.BUILDER_RECEIPT_PROFILE,
            "selection_sha256": sha(
                artifact.canonical_bytes(self.selection)),
            "base_reference": self.selection["base"]["child"],
            "base_image_id": base_id,
            "builder_reference": build.builder_reference(self.selection),
            "builder_image_id": builder_id,
            "containerfile_sha256": sha(build.builder_containerfile(
                self.selection, self.lock)),
            "base_inspect": self.host_record([
                *engine, "image", "inspect", self.selection["base"]["child"]]),
            "builder_absent": self.host_record([
                *engine, "image", "exists",
                build.builder_reference(self.selection)], exit_code=1),
            "build": self.host_record(build._builder_command_args(
                self.repository, selected, self.selection, engine)),
            "builder_inspect": self.host_record([
                *engine, "image", "inspect",
                build.builder_reference(self.selection)]),
            "engine_base": engine_base, "engine_context": engine_context,
            "workspace": str(workspace),
            "selected_intake": str(selected),
            "storage": {
                "path": str(storage),
                "initial_observation": {
                    "path": str(storage), "device": 1, "inode": 500,
                    "mode": 0o700, "uid": 0, "gid": 0,
                    "capacity_bytes": 8 * 1024**3,
                    "free_bytes": 6 * 1024**3,
                },
                "repository_device": 2,
                "capacity_bytes": 8 * 1024**3,
                "free_before_bytes": 6 * 1024**3,
                "minimum_free_bytes": 5 * 1024**3,
                "sampled_maximum_used_bytes": 3 * 1024**3,
                "initial_images": [base_id], "final_images": [base_id],
                "inventory_records": [
                    self.host_record(command) for command in inventory_commands],
            },
            "cleanup": {
                "all_containers_absent": True,
                "builder_image_removed": True,
                "initial_images_restored": True,
            },
        }

    def test_bundle_is_materialized_through_exact_no_follow_descriptors(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            archive, binding, packages, result_raw = self.fake_bundle(root)
            output = root / "intake"
            record = build.materialize_verified_bundle(
                archive, binding, packages, sha(result_raw), output,
                lambda raw: json.loads(raw))
            self.assertEqual(record["package_count"], 2)
            self.assertEqual(record["package_bytes"],
                             sum(row["bytes"] for row in packages))
            self.assertEqual(
                build.validate_materialized_bundle(
                    output, packages, sha(result_raw))["package_count"], 2)
            self.assertEqual(
                {path.name for path in (output / "rpms").iterdir()},
                {row["filename"] for row in packages})
            self.assertEqual((output / "producer-result.json").read_bytes(),
                             result_raw)

            linked = root / "linked.zip"
            linked.symlink_to(archive)
            with self.assertRaises((OSError, ValueError)):
                build.materialize_verified_bundle(
                    linked, binding, packages, sha(result_raw), root / "linked",
                    lambda raw: json.loads(raw))

    def test_new_directory_is_failure_atomic_after_mkdir(self):
        for failure in ("open", "fstat"):
            with self.subTest(failure=failure), \
                    tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                parent = build._open_directory(root)
                opened = []
                real_open = os.open

                def tracked_open(*args, **kwargs):
                    descriptor = real_open(*args, **kwargs)
                    opened.append(descriptor)
                    return descriptor

                try:
                    if failure == "open":
                        patches = [mock.patch.object(
                            build.os, "open", side_effect=OSError(
                                "injected directory open failure"))]
                    else:
                        patches = [
                            mock.patch.object(
                                build.os, "open", side_effect=tracked_open),
                            mock.patch.object(
                                build.os, "fstat", side_effect=OSError(
                                    "injected directory identity failure")),
                        ]
                    with patches[0]:
                        if len(patches) == 1:
                            with self.assertRaises(OSError):
                                build._new_directory(parent, "candidate")
                        else:
                            with patches[1], self.assertRaises(OSError):
                                build._new_directory(parent, "candidate")
                    self.assertFalse((root / "candidate").exists())
                    for descriptor in opened:
                        with self.assertRaises(OSError):
                            os.fstat(descriptor)
                finally:
                    os.close(parent)

    def test_bundle_fsync_failure_removes_published_destination(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            archive, binding, packages, result_raw = self.fake_bundle(root)
            output = root / "intake"
            renamed = [False]
            publication_failed = [False]
            cleanup_syncs = [0]
            real_rename = build._rename_noreplace
            real_fsync = os.fsync

            def rename(*args, **kwargs):
                real_rename(*args, **kwargs)
                renamed[0] = True

            def fsync(descriptor):
                if renamed[0]:
                    renamed[0] = False
                    publication_failed[0] = True
                    raise OSError("injected publication fsync failure")
                if publication_failed[0]:
                    cleanup_syncs[0] += 1
                return real_fsync(descriptor)

            with mock.patch.object(
                    build, "_rename_noreplace", side_effect=rename), \
                    mock.patch.object(build.os, "fsync", side_effect=fsync):
                with self.assertRaisesRegex(OSError, "publication fsync"):
                    build.materialize_verified_bundle(
                        archive, binding, packages, sha(result_raw), output,
                        lambda raw: json.loads(raw))
            self.assertFalse(output.exists())
            self.assertFalse(any(
                path.name.startswith(".headless-selinux-intake-")
                for path in root.iterdir()))
            self.assertEqual(cleanup_syncs[0], 1)

    def test_bundle_rejects_duplicate_extra_oversized_and_changed_members(self):
        mutations = ("extra", "duplicate", "changed", "special")
        for mutation in mutations:
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                archive, _binding, packages, result_raw = self.fake_bundle(root)
                source = zipfile.ZipFile(archive).infolist()
                changed = root / "changed.zip"
                with zipfile.ZipFile(changed, "w", zipfile.ZIP_STORED) as bundle:
                    for row in source:
                        raw = zipfile.ZipFile(archive).read(row)
                        if mutation == "changed" and row.filename.startswith("rpms/"):
                            raw += b"tamper"
                        info = zipfile.ZipInfo(row.filename)
                        info.external_attr = row.external_attr
                        if mutation == "special" and row.filename.startswith("rpms/"):
                            info.external_attr = (stat.S_IFLNK | 0o777) << 16
                        bundle.writestr(info, raw)
                    if mutation == "extra":
                        bundle.writestr("extra", b"x")
                    elif mutation == "duplicate":
                        with warnings.catch_warnings():
                            warnings.simplefilter("ignore", UserWarning)
                            bundle.writestr(source[0].filename, b"duplicate")
                binding = {
                    "bytes": changed.stat().st_size,
                    "sha256": build.hash_direct_file(
                        changed, changed.stat().st_size),
                }
                with self.assertRaises((OSError, ValueError, zipfile.BadZipFile)):
                    build.materialize_verified_bundle(
                        changed, binding, packages, sha(result_raw),
                        root / "output", lambda raw: json.loads(raw))
                self.assertFalse((root / "output").exists())
                self.assertFalse(any(
                    path.name.startswith(".headless-selinux-intake-")
                    for path in root.iterdir()))

    def test_large_materialized_member_is_hashed_without_capture(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            raw = b"x" * (build.MAX_RESULT_BYTES + 1)
            path = root / "large.rpm"
            path.write_bytes(raw)
            path.chmod(0o400)
            descriptor = build._open_directory(root)
            try:
                captured, value = build._read_regular_at(
                    descriptor, path.name, len(raw), capture=False)
                self.assertIsNone(captured)
                self.assertEqual(value, sha(raw))
                with self.assertRaises(ValueError):
                    build._read_regular_at(descriptor, path.name, len(raw))
            finally:
                os.close(descriptor)

    def test_selected_intake_snapshot_is_atomic_and_uid_readable(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            intake = root / "intake"
            rpms = intake / "rpms"
            rpms.mkdir(parents=True)
            packages = []
            for name, raw in (("one.rpm", b"one\n"),
                              ("two.rpm", b"two\n")):
                path = rpms / name
                path.write_bytes(raw)
                path.chmod(0o400)
                packages.append({
                    "filename": name, "bytes": len(raw), "sha256": sha(raw),
                })
            producer_raw = artifact.canonical_bytes({"schema": 1})
            producer = intake / "producer-result.json"
            producer.write_bytes(producer_raw)
            producer.chmod(0o400)
            lock = {
                "packages": packages,
                "bindings": {"rpm_manifest_sha256": sha(producer_raw)},
            }
            destination = root / "snapshot"
            with mock.patch.object(
                    package_inputs, "load_lock", return_value=lock), \
                    mock.patch.object(
                        build, "_validate_producer_result",
                        return_value={}):
                record = build.snapshot_selected_intake(
                    self.repository, intake, destination)
            self.assertEqual(record["package_count"], 2)
            self.assertEqual(
                stat.S_IMODE(destination.stat().st_mode), 0o555)
            self.assertEqual(
                stat.S_IMODE((destination / "rpms").stat().st_mode), 0o555)
            for row in packages:
                path = destination / "rpms" / row["filename"]
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o444)
                self.assertEqual(path.read_bytes(),
                                 (intake / "rpms" / row["filename"]).read_bytes())
            self.assertEqual(
                stat.S_IMODE(
                    (destination / "producer-result.json").stat().st_mode),
                0o444)
            self.assertFalse(any(
                path.name.startswith(".headless-selinux-snapshot-")
                for path in root.iterdir()))

    def test_snapshot_final_validation_failure_removes_publication(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            intake = root / "intake"
            rpms = intake / "rpms"
            rpms.mkdir(parents=True)
            raw = b"one\n"
            rpm = rpms / "one.rpm"
            rpm.write_bytes(raw)
            rpm.chmod(0o400)
            producer_raw = artifact.canonical_bytes({"schema": 1})
            producer = intake / "producer-result.json"
            producer.write_bytes(producer_raw)
            producer.chmod(0o400)
            lock = {
                "packages": [{
                    "filename": "one.rpm", "bytes": len(raw),
                    "sha256": sha(raw),
                }],
                "bindings": {"rpm_manifest_sha256": sha(producer_raw)},
            }
            destination = root / "snapshot"
            real_validate = build.validate_selected_intake
            real_fsync = os.fsync
            validation_failed = [False]
            cleanup_syncs = [0]

            def validate(check_root, path, **kwargs):
                if Path(path) == destination:
                    validation_failed[0] = True
                    raise ValueError("injected final snapshot validation failure")
                return real_validate(check_root, path, **kwargs)

            def fsync(descriptor):
                if validation_failed[0]:
                    cleanup_syncs[0] += 1
                return real_fsync(descriptor)

            with mock.patch.object(
                    package_inputs, "load_lock", return_value=lock), \
                    mock.patch.object(
                        build, "_validate_producer_result", return_value={}), \
                    mock.patch.object(
                        build, "validate_selected_intake", side_effect=validate), \
                    mock.patch.object(
                        build.os, "fsync", side_effect=fsync):
                with self.assertRaisesRegex(ValueError, "final snapshot"):
                    build.snapshot_selected_intake(
                        self.repository, intake, destination)
            self.assertFalse(destination.exists())
            self.assertFalse(any(
                path.name.startswith(".headless-selinux-snapshot-")
                for path in root.iterdir()))
            self.assertEqual(cleanup_syncs[0], 1)

    def test_selected_metadata_and_container_boundary_are_exact(self):
        run_metadata = {
            "id": self.lock["run"]["id"],
            "run_attempt": self.lock["run"]["attempt"],
            "event": self.lock["run"]["event"],
            "head_sha": self.lock["run"]["head_sha"],
            "head_branch": self.lock["run"]["head_branch"],
            "status": self.lock["run"]["status"],
            "conclusion": self.lock["run"]["conclusion"],
            "workflow_id": self.lock["workflow"]["id"],
            "path": self.lock["workflow"]["path"],
            "repository": copy.deepcopy(self.lock["repository"]),
            "head_repository": copy.deepcopy(self.lock["repository"]),
        }
        self.assertIs(
            build.validate_selected_run_metadata(run_metadata, self.lock),
            run_metadata)
        for field, value in (("run_attempt", 2), ("workflow_id", 1),
                             ("head_sha", "0" * 40)):
            changed = copy.deepcopy(run_metadata)
            changed[field] = value
            with self.subTest(run_field=field), self.assertRaises(ValueError):
                build.validate_selected_run_metadata(changed, self.lock)
        forked = copy.deepcopy(run_metadata)
        forked["head_repository"]["id"] = 1
        with self.assertRaises(ValueError):
            build.validate_selected_run_metadata(forked, self.lock)

        metadata = {
            "id": self.lock["artifacts"]["candidate"]["id"],
            "name": self.lock["artifacts"]["candidate"]["name"],
            "size_in_bytes": self.lock["artifacts"]["candidate"]["bytes"],
            "digest": "sha256:" +
                      self.lock["artifacts"]["candidate"]["sha256"],
            "expired": False,
            "workflow_run": {
                "id": self.lock["run"]["id"],
                "head_sha": self.lock["run"]["head_sha"],
                "repository_id": self.lock["repository"]["id"],
                "head_repository_id": self.lock["repository"]["id"],
            },
        }
        self.assertIs(
            build.validate_selected_artifact_metadata(metadata, self.lock),
            metadata)
        for field, value in (("id", 1), ("expired", True),
                             ("digest", "sha256:" + "0" * 64)):
            changed = copy.deepcopy(metadata)
            changed[field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                build.validate_selected_artifact_metadata(changed, self.lock)

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name in ("intake", "output"):
                (root / name).mkdir()
            containerfile = build.builder_containerfile(
                self.selection, self.lock).decode()
            self.assertIn("FROM " + self.selection["base"]["child"],
                          containerfile)
            self.assertIn("USER 10001:10001", containerfile)
            self.assertIn("HEALTHCHECK NONE", containerfile)
            self.assertIn("/usr/bin/rpmkeys --checksig", containerfile)
            self.assertIn("/usr/bin/rm -rf -- /tmp/headless-selinux-rpms",
                          containerfile)
            for row in self.lock["packages"]:
                self.assertIn(row["filename"], containerfile)
                self.assertIn(row["nevra"], containerfile)
            with mock.patch.object(
                    build, "validate_selected_intake", return_value={}):
                builder = build.builder_command(
                    self.repository, root / "intake", self.selection,
                    engine="/usr/bin/podman")
                command = build.container_command(
                    self.repository, root / "intake", root / "output",
                    self.selection,
                    "pass-a", "sha256:" + "1" * 64,
                    "a" * 64, "symbi-selinux-pass-a-" + "a" * 16,
                    engine="/usr/bin/podman")
            for expected in (
                    "build", "--pull=never", "--network=none", "--no-cache",
                    "--layers=false", "--cpus=1", "--memory=1073741824",
                    "--memory-swap=1073741824", "--pids-limit=64",
                    "--tag=" + build.builder_reference(self.selection),
                    "--file=-"):
                self.assertIn(expected, builder)
            rendered = " ".join(command)
            for expected in (
                    "create", "--name=symbi-selinux-pass-a-" + "a" * 16,
                    "--pull=never", "--network=none", "--cpus=1",
                    "--pid=private", "--ipc=private", "--uts=private",
                    "--memory=1073741824", "--memory-swap=1073741824",
                    "--pids-limit=64", "--read-only", "--user=10001:10001",
                    "--read-only-tmpfs=false",
                    "--log-driver=none",
                    "--no-healthcheck",
                    "--cap-drop=ALL", "--security-opt=no-new-privileges",
                    "--security-opt=label=disable",
                    "--tmpfs=/tmp:rw,nosuid,nodev,noexec,size=16777216,mode=1777",
                    "--entrypoint=/usr/bin/python3",
                    "sha256:" + "1" * 64):
                self.assertIn(expected, command)
            self.assertEqual(command[-5:], [
                "sha256:" + "1" * 64, "-m",
                "image.headless.selinux_artifact_build",
                "--execute-pass", "pass-a"])
            self.assertNotIn(build.builder_reference(self.selection), command)
            self.assertNotIn("--privileged", command)
            self.assertIn(str(root / "intake") + ":/inputs/packages:ro", rendered)
            self.assertIn(str(root / "output") + ":/work/pass-a:rw", rendered)
            self.assertIn("--workdir=/work/pass-a", command)
            self.assertIn(
                str(self.repository) + ":/repository:ro", rendered)

    def test_pass_execution_enforces_uid_limits_commands_and_semantics(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            output = root / "pass-a"
            output.mkdir()
            calls = []

            def runner(command, **kwargs):
                calls.append((command, kwargs))
                work = Path(kwargs["cwd"])
                if command == artifact.INTERPRETER_COMMAND:
                    (work / "symbi-atomic-python3").write_bytes(
                        b"\x7fELF interpreter\n")
                elif command[-1].endswith("symbi-atomic-update.c"):
                    (work / "symbi-atomic-update").write_bytes(
                        b"\x7fELF update\n")
                elif command[-1].endswith("symbi-bootc-transition.c"):
                    (work / "symbi-bootc-transition").write_bytes(
                        b"\x7fELF bridge\n")
                elif "symbi_atomic_update.pp" in command:
                    (work / "symbi_atomic_update.pp").write_bytes(b"policy\n")
                    if command[0] == "/usr/bin/make":
                        (work / "tmp").mkdir()
                        (work / "tmp/intermediate").write_bytes(b"discard\n")
                for name, mode in (("symbi-atomic-update", 0o755),
                                   ("symbi-atomic-python3", 0o755),
                                   ("symbi-bootc-transition", 0o755),
                                   ("symbi_atomic_update.pp", 0o644)):
                    path = work / name
                    if path.exists():
                        path.chmod(mode)
                return mock.Mock(returncode=0, stdout=b"", stderr=b"")

            report = build.execute_build_pass(
                self.repository, output, self.selection, "pass-a",
                runner=runner,
                policy_deriver=lambda _path: (semantics(), []),
                tool_observer=lambda _selection: self.tool_nevras(),
                builder_image_id="sha256:" + "1" * 64,
                execution_id="a" * 64, network_verified=True,
                euid=10001, egid=10001,
                cgroup=copy.deepcopy(artifact.EXPECTED_LIMITS))
            self.assertEqual(report["execution"], {
                "uid": 10001, "gid": 10001, "network": "none",
                "limits": artifact.EXPECTED_LIMITS,
            })
            self.assertEqual(report["expanded_policy"], semantics())
            self.assertEqual(
                sorted(path.name for path in output.iterdir()),
                sorted(artifact.ARTIFACTS))
            self.assertEqual(len(calls), 8)
            self.assertTrue(all(call[1]["env"] == artifact.EXPECTED_ENVIRONMENT
                                for call in calls))
            for field, value in (("euid", 0), ("egid", 0)):
                arguments = {"euid": 10001, "egid": 10001}
                arguments[field] = value
                with self.subTest(field=field), self.assertRaises(ValueError):
                    build.execute_build_pass(
                        self.repository, root / ("bad-" + field),
                        self.selection,
                        "pass-b", runner=runner,
                        policy_deriver=lambda _path: (semantics(), []),
                        tool_observer=lambda _selection: self.tool_nevras(),
                        builder_image_id="sha256:" + "1" * 64,
                        execution_id="b" * 64, network_verified=True,
                        cgroup=copy.deepcopy(artifact.EXPECTED_LIMITS),
                        **arguments)
            changed = copy.deepcopy(artifact.EXPECTED_LIMITS)
            changed["memory.swap.max"] = "1"
            with self.assertRaises(ValueError):
                build.execute_build_pass(
                    self.repository, root / "bad-limits", self.selection,
                    "pass-b",
                    runner=runner,
                    policy_deriver=lambda _path: (semantics(), []),
                    tool_observer=lambda _selection: self.tool_nevras(),
                    builder_image_id="sha256:" + "1" * 64,
                    execution_id="b" * 64, network_verified=True,
                    euid=10001, egid=10001, cgroup=changed)

    def test_live_command_output_ceiling_kills_the_process(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(ValueError):
                build._run_bounded(
                    subprocess.run,
                    [sys.executable, "-c",
                     "import sys; sys.stdout.buffer.write(b'x' * 65537)"],
                    cwd=Path(directory), environment={"PATH": os.environ["PATH"]})

    def test_semantics_are_derived_from_a_private_expanded_policy_image(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "selinux"
            policy = source / "targeted/policy/policy.33"
            policy.parent.mkdir(parents=True)
            policy.write_bytes(b"base policy fixture\n")
            store = root / "store"
            module = store / "targeted/active/modules/100/base/cil"
            module.parent.mkdir(parents=True)
            module.write_bytes(b"base module fixture\n")
            output = root / "output"
            output.mkdir()
            (output / "symbi_atomic_update.pp").write_bytes(b"module\n")
            calls = []
            queried = []

            def runner(command, **_kwargs):
                calls.append(command)
                if command[0] == "/usr/bin/cp":
                    shutil.copytree(Path(command[-2]), Path(command[-1]))
                return mock.Mock(returncode=0, stdout=b"", stderr=b"")

            def collector(path):
                queried.append(Path(path))
                return semantics()

            with mock.patch.dict(
                    build.SEMANTIC_BOUNDARY,
                    {"sources": [
                        {"path": str(source), "target": "etc/selinux"},
                        {"path": str(store), "target": "var/lib/selinux"},
                    ]}, clear=False):
                evidence, observations = build.derive_expanded_policy(
                    output, runner=runner, collector=collector)
            self.assertEqual(evidence, semantics())
            self.assertEqual(len(observations), 3)
            self.assertEqual([command[0] for command in calls],
                             ["/usr/bin/cp", "/usr/bin/cp",
                              "/usr/sbin/semodule"])
            self.assertTrue(all(
                "--no-dereference" in command and "--preserve=mode" in command
                for command in calls[:2]))
            self.assertIn("-S", calls[-1])
            self.assertEqual(len(queried), 1)
            self.assertIn(".expanded-policy/etc/selinux/targeted/policy",
                          queried[0].as_posix())
            self.assertFalse((output / ".expanded-policy").exists())

    def populate_pass(self, directory, name, marker,
                      builder_image_id="sha256:" + "1" * 64):
        payload = directory / "payload"
        payload.mkdir(parents=True)
        rows = {
            "symbi-atomic-update": (b"\x7fELF update\n", 0o755),
            "symbi-atomic-python3": (b"\x7fELF interpreter\n", 0o755),
            "symbi-bootc-transition": (b"\x7fELF bridge\n", 0o755),
            "symbi_atomic_update.pp": (b"policy\n", 0o644),
        }
        for filename, (raw, mode) in rows.items():
            path = payload / filename
            path.write_bytes(raw)
            path.chmod(mode)
        report = build.pass_report(
            name, marker, builder_image_id,
            artifact.artifact_identities(payload), semantics(), self.selection,
            self.tool_nevras())
        work = Path("/work") / name / "payload/.build-work"
        commands = build._command_sequence(self.selection) + [
            ["/usr/bin/cp", "-R", "--no-dereference", "--preserve=mode",
             "--", "/etc/selinux",
             str(work / ".expanded-policy/etc/selinux")],
            ["/usr/bin/cp", "-R", "--no-dereference", "--preserve=mode",
             "--", "/var/lib/selinux",
             str(work / ".expanded-policy/var/lib/selinux")],
            ["/usr/sbin/semodule", "-p", str(work / ".expanded-policy"),
             "-n", "-X", "400", "-S",
             str(work / ".expanded-policy/var/lib/selinux"), "-i",
             str(work / "symbi_atomic_update.pp")],
        ]
        report["commands"] = [{
            "command": command, "exit_code": 0,
            "stdout_sha256": sha(b""), "stderr_sha256": sha(b""),
        } for command in commands]
        report_path = directory / "pass-result.json"
        report_path.write_bytes(artifact.canonical_bytes(report))
        report_path.chmod(0o644)
        payload.chmod(0o555)
        return directory

    def make_pass(self, root, name, marker):
        directory = root / name
        directory.mkdir()
        return self.populate_pass(directory, name, marker)

    def pass_receipt(self, builder, report, identities, pass_name, serial):
        container_id = serial * 64
        container_name = (
            "symbi-selinux-pass-" + pass_name[-1] + "-" + serial * 16)
        engine = builder["engine_context"]["engine"]
        output = str(Path(builder["workspace"]) / pass_name)
        process = {
            "path": "/usr/bin/python3",
            "args": ["-m", "image.headless.selinux_artifact_build",
                     "--execute-pass", pass_name],
            "entrypoint": ["/usr/bin/python3"],
            "command": ["-m", "image.headless.selinux_artifact_build",
                        "--execute-pass", pass_name],
        }
        common = {
            "container_id": container_id,
            "container_name": container_name,
            "builder_image_id": builder["builder_image_id"],
            "effective_process": process,
            "user": "10001:10001", "working_directory": "/work/" + pass_name,
            "network": "none", "read_only": True, "cpu_count": 1,
            "pid_namespace": "private", "ipc_namespace": "private",
            "uts_namespace": "private", "privileged": False,
            "capabilities": "none", "no_new_privileges": True,
            "selinux_labeling": "disabled", "log_driver": "none",
            "healthcheck": "disabled", "tmpfs_bytes": 16777216,
            "memory_bytes": 1073741824,
            "memory_swap_bytes": 1073741824, "pids_limit": 64,
            "oom_killed": False,
        }
        create = build._container_command_args(
            self.repository, Path(builder["selected_intake"]), Path(output),
            self.selection, pass_name, builder["builder_image_id"],
            report["execution_id"], container_name, engine)
        return {
            "schema": 1, "profile": build.PASS_RECEIPT_PROFILE,
            "pass": pass_name, "execution_id": report["execution_id"],
            "container_name": container_name, "container_id": container_id,
            "builder_image_id": builder["builder_image_id"],
            "create": self.host_record(create),
            "inspect_before": self.host_record(
                [*engine, "container", "inspect", container_id]),
            "start": self.host_record(
                [*engine, "start", "--attach", container_id]),
            "inspect_after": self.host_record(
                [*engine, "container", "inspect", container_id]),
            "remove": self.host_record(
                [*engine, "rm", "--force", container_id]),
            "observed_before": {**common, "exit_code": None},
            "observed_after": {**common, "exit_code": 0},
            "pass_result_sha256": sha(artifact.canonical_bytes(report)),
            "artifacts": copy.deepcopy(identities),
            "cleanup": {"container_removed": True,
                        "all_containers_absent": True},
            "selected_intake": builder["selected_intake"],
            "output_directory": output,
        }

    def verified_manifest(self, root):
        first = self.make_pass(root, "pass-a", "a" * 64)
        second = self.make_pass(root, "pass-b", "b" * 64)
        builder = self.builder_receipt()
        intake_record = {
            "selection_lock_sha256": package_inputs.REVIEWED_LOCK_SHA256,
            "run": copy.deepcopy(self.lock["run"]),
            "artifact": copy.deepcopy(self.lock["artifacts"]["candidate"]),
            "producer_result_sha256":
                self.lock["bindings"]["rpm_manifest_sha256"],
            "package_count": self.lock["package_count"],
            "package_bytes": self.lock["package_bytes"],
        }
        package_input = build.package_input_record(
            self.repository, intake_record, builder)
        requirements = json.loads(
            (self.repository / package_inputs.REQUIREMENTS_PATH).read_text())
        manifest = build.finalize_two_pass_build(
            self.repository, first, second, self.selection, package_input,
            requirements=requirements)
        receipts = [
            self.pass_receipt(builder, manifest["passes"][0],
                              manifest["artifacts"], "pass-a", "c"),
            self.pass_receipt(builder, manifest["passes"][1],
                              manifest["artifacts"], "pass-b", "d"),
        ]
        timing = {
            "timeout_seconds": 1800, "cleanup_reserve_seconds": 360,
            "elapsed_milliseconds": 1000, "completed_before_deadline": True,
        }
        manifest["host_execution"] = build._validated_host_execution(
            self.repository, self.selection, builder, receipts, package_input,
            manifest["passes"],
            [manifest["artifacts"], manifest["artifacts"]], timing)
        manifest["byte_comparison"]["independent_builds_verified"] = True
        return manifest

    def test_two_independent_passes_emit_only_verified_artifacts(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            first = self.make_pass(root, "pass-a", "a" * 64)
            second = self.make_pass(root, "pass-b", "b" * 64)
            intake_record = {
                "selection_lock_sha256":
                    package_inputs.REVIEWED_LOCK_SHA256,
                "run": copy.deepcopy(self.lock["run"]),
                "artifact": copy.deepcopy(
                    self.lock["artifacts"]["candidate"]),
                "producer_result_sha256":
                    self.lock["bindings"]["rpm_manifest_sha256"],
                "package_count": self.lock["package_count"],
                "package_bytes": self.lock["package_bytes"],
            }
            package_input = build.package_input_record(
                self.repository, intake_record, self.builder_receipt())
            manifest = build.finalize_two_pass_build(
                self.repository, first, second, self.selection,
                package_input,
                requirements=json.loads(
                    (self.repository /
                     package_inputs.REQUIREMENTS_PATH).read_text()))
            self.assertTrue(manifest["byte_comparison"]["byte_identical"])
            self.assertFalse(
                manifest["byte_comparison"]["independent_builds_verified"])
            self.assertFalse(manifest["host_execution"]["verified"])
            self.assertIsNone(manifest["host_execution"]["timing"])
            self.assertTrue(manifest["semantic_comparison"]["contract_verified"])
            self.assertFalse(manifest["consumable"])
            self.assertFalse(manifest["os_qualified"])
            self.assertEqual(
                set(manifest["artifacts"]), set(artifact.ARTIFACTS))
            self.assertFalse(
                manifest["payload_boundary"]["build_tools_copied"])
            self.assertFalse(
                manifest["payload_boundary"]["final_image_absence_verified"])
            with self.assertRaises(TypeError):
                build.finalize_two_pass_build(
                    self.repository, first, second, self.selection,
                    package_input,
                    requirements=json.loads(
                        (self.repository /
                         package_inputs.REQUIREMENTS_PATH).read_text()),
                    host_evidence=object())

            (second / "payload/symbi-atomic-update").write_bytes(b"changed")
            with self.assertRaises(ValueError):
                build.finalize_two_pass_build(
                    self.repository, first, second, self.selection,
                    manifest["package_input"],
                    requirements=json.loads(
                        (self.repository /
                         package_inputs.REQUIREMENTS_PATH).read_text()))

    def test_consumer_manifest_revalidates_complete_retained_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            manifest = self.verified_manifest(Path(directory))
            self.assertEqual(
                build.validate_consumer_manifest(
                    manifest, root=self.repository), manifest)
            mutations = {
                "schema-type": lambda value: value.__setitem__("schema", True),
                "producer-run": lambda value: value["package_input"][
                    "producer_run"].__setitem__("id", 1),
                "pass-command": lambda value: value["passes"][0][
                    "commands"][0].__setitem__("exit_code", 1),
                "pass-tools": lambda value: value["passes"][1][
                    "tool_nevras"].__setitem__("python3", "changed-1.x86_64"),
                "host-receipt": lambda value: value["host_execution"][
                    "passes"][0]["cleanup"].__setitem__(
                        "container_removed", False),
                "payload-boundary": lambda value: value[
                    "payload_boundary"]["inherited_build_only_nevras"].pop(),
                "selection": lambda value: value["selection"][
                    "build"].__setitem__("passes", 1),
                "claim": lambda value: value.__setitem__("consumable", True),
            }
            for name, mutate in mutations.items():
                changed = copy.deepcopy(manifest)
                mutate(changed)
                with self.subTest(name=name), self.assertRaises(ValueError):
                    build.validate_consumer_manifest(
                        changed, root=self.repository)

    def test_final_image_removal_is_exact_offline_and_equation_checked(self):
        requirements = json.loads(
            (self.repository /
             package_inputs.REQUIREMENTS_PATH).read_text())
        contract = json.loads(
            (self.repository / build.EXECUTION_CONTRACT_PATH).read_text())
        trust = json.loads(
            (self.repository / package_inputs.TRUST_PATH).read_text())
        expected_inputs = {
            *(Path(path) for path in artifact.SOURCE_PATHS),
            *(Path(row["path"]) for row in contract["inputs"]["sources"]),
            Path("image/atomic/selinux/prebuilt.py"),
            package_inputs.LOCK_PATH,
            package_inputs.REQUIREMENTS_PATH,
            package_inputs.TRUST_PATH,
            build.EXECUTION_CONTRACT_PATH,
            Path(trust["key"]["path"]),
        }
        self.assertEqual(
            set(headless_recipe.CONSUMER_REPOSITORY_INPUTS), expected_inputs)
        inherited = requirements["inherited_removal_nevras"]
        inherited_rows = [
            {"name": nevra.rsplit("-", 2)[0], "nevra": nevra}
            for nevra in inherited]
        survivors = [
            {"name": "bash", "nevra": "bash-5.3.0-2.fc45.x86_64"},
            # This package is not the exact forbidden `gcc` package.  Exact
            # NAME fields avoid the old unsafe NEVRA-prefix approximation.
            {"name": "gcc-libs",
             "nevra": "gcc-libs-16.2.1-3.fc45.x86_64"},
        ]
        before = [*reversed(inherited_rows), *reversed(survivors)]
        after = list(reversed(survivors))
        calls = []
        query_count = [0]
        probe_outputs = {}
        runtime_rpm_tool = [None]

        def encoded(rows):
            return ("".join(
                row["name"] + "\t" + row["nevra"] + "\n" for row in rows)
                    .encode("ascii"))

        def runner(command, **kwargs):
            calls.append(list(command))
            if tuple(command) == build.FINAL_IMAGE_RPM_QUERY:
                rows = before if query_count[0] == 0 else after
                query_count[0] += 1
                return subprocess.CompletedProcess(
                    command, 0, stdout=encoded(rows), stderr=b"")
            if tuple(command) in probe_outputs:
                return subprocess.CompletedProcess(
                    command, 0, stdout=probe_outputs[tuple(command)],
                    stderr=b"")
            if (runtime_rpm_tool[0] is not None
                    and command[:4] == [runtime_rpm_tool[0], "-qf", "--qf",
                                        "%{NEVRA}\\n"]):
                return subprocess.CompletedProcess(
                    command, 0,
                    stdout=b"bash-5.3.0-2.fc45.x86_64\n",
                    stderr=b"")
            return subprocess.CompletedProcess(
                command, 0, stdout=b"", stderr=b"")

        with tempfile.TemporaryDirectory() as directory:
            mounted = Path(directory) / "mounted-repository"
            for source in headless_recipe.CONSUMER_REPOSITORY_INPUTS:
                candidate = self.repository / source
                if not candidate.exists():
                    candidate = ROOT / source
                target = mounted / source
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(candidate, target)
            imported = subprocess.run(
                [sys.executable, "-c",
                 "import image.atomic.selinux.prebuilt; "
                 "import image.headless.selinux_artifact_build"],
                cwd=directory, stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                timeout=30, check=False,
                env={"LANG": "C.UTF-8", "LC_ALL": "C.UTF-8",
                     "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
                     "PYTHONDONTWRITEBYTECODE": "1",
                     "PYTHONPATH": str(mounted)})
            self.assertEqual(imported.returncode, 0, imported.stderr)
            runtime_paths = runtime_fixture(Path(directory) / "runtime")
            remove_tool, rpm_tool, runtime_probes = runtime_contract(
                runtime_paths)
            runtime_rpm_tool[0] = rpm_tool
            probe_outputs.update({
                command: ("probe " + command[0] + "\n").encode("ascii")
                for command in runtime_probes
            })
            semantic_commands = runtime_semantic_commands(
                runtime_paths, rpm_tool, runtime_probes)
            with (mock.patch.object(
                    build, "FINAL_IMAGE_REQUIRED_EXECUTABLES", runtime_paths),
                  mock.patch.object(
                    build, "FINAL_IMAGE_REMOVE_TOOL", remove_tool),
                  mock.patch.object(
                    build, "FINAL_IMAGE_RPM_TOOL", rpm_tool),
                  mock.patch.object(
                    build, "FINAL_IMAGE_RUNTIME_PROBES", runtime_probes)):
                result = build.remove_final_image_build_inputs(
                    mounted, runner=runner,
                    path_exists=lambda _path: False)
                expected_remove = [
                    remove_tool, "--assumeyes", "--cacheonly",
                    "--disable-plugin=*",
                    "--setopt=reposdir=" + build.FINAL_IMAGE_EMPTY_REPOS,
                    "remove", "--no-autoremove", "--", *inherited,
                ]
                self.assertEqual(
                    calls, [list(build.FINAL_IMAGE_RPM_QUERY),
                            *semantic_commands, expected_remove,
                            list(build.FINAL_IMAGE_RPM_QUERY),
                            *semantic_commands])
                self.assertEqual(result["removed_nevras"], inherited)
                self.assertTrue(result["package_equation_verified"])
                self.assertTrue(result["offline_transaction"])
                self.assertTrue(result["required_runtime_preserved"])
                self.assertTrue(
                    result["required_runtime_semantics_preserved"])
                self.assertRegex(
                    result["required_runtime_semantics_sha256"],
                    r"^[a-f0-9]{64}$")
                self.assertEqual(
                    set(result["required_runtime_sha256"]),
                    set(runtime_paths))
                self.assertTrue(all(
                    re.fullmatch(r"[a-f0-9]{64}", value)
                    for value in result["required_runtime_sha256"].values()))
                self.assertRegex(
                    result["before_inventory_sha256"], r"^[a-f0-9]{64}$")
                self.assertRegex(
                    result["after_inventory_sha256"], r"^[a-f0-9]{64}$")

                query_count[0] = 0
                calls.clear()
                after.pop()
                with self.assertRaisesRegex(
                        ValueError, "before/after equation"):
                    build.remove_final_image_build_inputs(
                        mounted, runner=runner,
                        path_exists=lambda _path: False)

    def test_final_image_runtime_mutation_and_probe_drift_are_rejected(self):
        requirements = json.loads(
            (self.repository /
             package_inputs.REQUIREMENTS_PATH).read_text())
        inherited = requirements["inherited_removal_nevras"]
        before = [
            *({"name": nevra.rsplit("-", 2)[0], "nevra": nevra}
              for nevra in inherited),
            {"name": "bash", "nevra": "bash-5.3.0-2.fc45.x86_64"},
            {"name": "gcc-libs",
             "nevra": "gcc-libs-16.2.1-3.fc45.x86_64"},
        ]
        after = before[-2:]

        def encoded(rows):
            return ("".join(
                row["name"] + "\t" + row["nevra"] + "\n" for row in rows)
                    .encode("ascii"))

        for mutation in (
                "replace", "truncate", "probe", "owner-drift",
                "uninstalled-owner"):
            with self.subTest(mutation=mutation), \
                    tempfile.TemporaryDirectory() as directory:
                runtime_paths = runtime_fixture(Path(directory) / "runtime")
                remove_tool, rpm_tool, runtime_probes = runtime_contract(
                    runtime_paths)
                target = Path(runtime_paths[0])
                queries = [0]
                removed = [False]
                remove_calls = [0]
                pre_probes = [0]
                pre_owners = [0]
                expected_remove = [
                    remove_tool, "--assumeyes", "--cacheonly",
                    "--disable-plugin=*",
                    "--setopt=reposdir=" + build.FINAL_IMAGE_EMPTY_REPOS,
                    "remove", "--no-autoremove", "--", *inherited,
                ]
                semantic_commands = runtime_semantic_commands(
                    runtime_paths, rpm_tool, runtime_probes)
                owner_count = len(semantic_commands) - len(runtime_probes)

                def runner(command, **kwargs):
                    if tuple(command) == build.FINAL_IMAGE_RPM_QUERY:
                        rows = before if queries[0] == 0 else after
                        queries[0] += 1
                        return subprocess.CompletedProcess(
                            command, 0, stdout=encoded(rows), stderr=b"")
                    if tuple(command) in runtime_probes:
                        if not removed[0]:
                            pre_probes[0] += 1
                        changed = (mutation == "probe" and removed[0]
                                   and tuple(command) == runtime_probes[0])
                        output = b"changed probe\n" if changed else (
                            "probe " + command[0] + "\n").encode("ascii")
                        return subprocess.CompletedProcess(
                            command, 0, stdout=output, stderr=b"")
                    if command[:4] == [rpm_tool, "-qf", "--qf",
                                       "%{NEVRA}\\n"]:
                        if not removed[0]:
                            pre_owners[0] += 1
                        owner = b"bash-5.3.0-2.fc45.x86_64\n"
                        if removed[0] and pre_owners[0] == owner_count:
                            if mutation == "owner-drift":
                                owner = b"gcc-libs-16.2.1-3.fc45.x86_64\n"
                            elif mutation == "uninstalled-owner":
                                owner = b"absent-1.0-1.fc45.x86_64\n"
                        return subprocess.CompletedProcess(
                            command, 0, stdout=owner, stderr=b"")
                    self.assertEqual(list(command), expected_remove)
                    self.assertFalse(removed[0])
                    self.assertEqual(pre_probes[0], len(runtime_probes))
                    self.assertEqual(pre_owners[0], owner_count)
                    removed[0] = True
                    remove_calls[0] += 1
                    if mutation == "replace":
                        replacement = target.with_name(target.name + ".new")
                        replacement.write_bytes(b"replacement runtime\n")
                        replacement.chmod(0o755)
                        os.replace(replacement, target)
                    elif mutation == "truncate":
                        target.write_bytes(b"")
                    return subprocess.CompletedProcess(
                        command, 0, stdout=b"", stderr=b"")

                with (mock.patch.object(
                        build, "FINAL_IMAGE_REQUIRED_EXECUTABLES",
                        runtime_paths),
                      mock.patch.object(
                        build, "FINAL_IMAGE_REMOVE_TOOL", remove_tool),
                      mock.patch.object(
                        build, "FINAL_IMAGE_RPM_TOOL", rpm_tool),
                      mock.patch.object(
                        build, "FINAL_IMAGE_RUNTIME_PROBES", runtime_probes),
                      self.assertRaisesRegex(
                          ValueError,
                          ("runtime semantic"
                           if mutation in ("probe", "owner-drift")
                           else "runtime RPM owner"
                           if mutation == "uninstalled-owner"
                           else "runtime executable"))):
                    build.remove_final_image_build_inputs(
                        self.repository, runner=runner,
                        path_exists=lambda _path: False)
                self.assertTrue(removed[0])
                self.assertEqual(remove_calls[0], 1)
                self.assertEqual(queries[0], 2)

    def test_final_image_commands_use_live_output_bounds(self):
        command = ["/usr/bin/example", "--version"]
        completed = subprocess.CompletedProcess(
            command, 0, stdout=b"example 1\n", stderr=b"")
        with mock.patch.object(
                build, "_subprocess_bounded",
                return_value=completed) as bounded:
            result = build._final_image_command_result(
                command, timeout=15, maximum=1024)
        self.assertEqual(result, {"stdout": b"example 1\n", "stderr": b""})
        bounded.assert_called_once_with(
            command, cwd="/",
            environment={
                "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8",
                "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
            }, timeout=15, maximum=1024)

    def test_host_command_failure_record_redacts_every_transient_input(self):
        command_secret = "argv-secret-0f755"
        cwd_secret = "/host/cwd-secret-833e1"
        environment_secret = "environment-secret-e18b7"
        stdin_secret = b"stdin-secret-f9d65"
        stdout_secret = b"stdout-secret-a2b42"
        stderr_secret = b"stderr-secret-2f291"
        command = ["/usr/bin/fixture", "--token=" + command_secret]

        def runner(observed, **kwargs):
            self.assertEqual(observed, command)
            self.assertEqual(kwargs["cwd"], cwd_secret)
            self.assertEqual(kwargs["environment"]["TOKEN"],
                             environment_secret)
            self.assertEqual(kwargs["stdin_bytes"], stdin_secret)
            return subprocess.CompletedProcess(
                observed, 17, stdout_secret, stderr_secret)

        with self.assertRaises(build.HostCommandFailure) as caught:
            build._host_run(
                runner, command, stage="builder-build", cwd=cwd_secret,
                environment={"TOKEN": environment_secret},
                deadline=time.monotonic() + 30, ceiling=10,
                stdin_bytes=stdin_secret)
        record = caught.exception.record
        self.assertEqual(record, {
            "schema": 2, "stage": "builder-build",
            "builder_substage": "unclassified",
            "failure_code": "nonzero-exit", "exit_code": 17,
            "command_sha256": sha(artifact.canonical_bytes(command)),
            "stdin": {"bytes": len(stdin_secret),
                      "sha256": sha(stdin_secret)},
            "stdout": {"bytes": len(stdout_secret),
                       "sha256": sha(stdout_secret)},
            "stderr": {"bytes": len(stderr_secret),
                       "sha256": sha(stderr_secret)},
        })
        serialized = json.dumps(record, sort_keys=True)
        for secret in (command_secret, cwd_secret, environment_secret,
                       stdin_secret.decode(), stdout_secret.decode(),
                       stderr_secret.decode()):
            self.assertNotIn(secret, serialized)
        self.assertEqual(str(caught.exception), "offline host command failed")
        self.assertEqual(set(caught.exception.__dict__), {"record"})

    def test_host_command_failure_validator_is_exact_and_closed(self):
        self.assertEqual(build.HOST_COMMAND_FAILURE_CODES, {
            "nonzero-exit", "timeout", "stdout-limit", "stderr-limit",
            "process-group-survived",
        })
        self.assertEqual(build.HOST_COMMAND_FAILURE_STAGES, {
            "engine-identity", "image-inventory", "base-inspect",
            "builder-exists", "builder-build", "builder-inspect",
            "pass-create", "pass-inspect", "pass-start", "pass-remove",
            "restore-container", "restore-image",
        })
        self.assertEqual(build.HOST_BUILDER_FAILURE_SUBSTAGES, {
            "engine", "copy", "rpm-signature", "rpm-install",
            "finalize", "unclassified",
        })
        command = ["/usr/bin/fixture", "build"]
        result = subprocess.CompletedProcess(
            command, 17, stdout=b"out", stderr=b"err")
        valid = build._host_command_failure(
            "builder-build", command, b"input", result, "nonzero-exit")
        self.assertEqual(build.validate_host_command_failure(valid), valid)
        mutations = []
        for name in valid:
            mutations.append({key: value for key, value in valid.items()
                              if key != name})
        mutations.extend([
            {**valid, "extra": False},
            {**valid, "schema": True},
            {**valid, "schema": 1},
            {**valid, "stage": "caller-controlled-stage"},
            {**valid, "builder_substage": None},
            {**valid, "builder_substage": "package-path"},
            {**valid, "stage": "builder-inspect",
             "builder_substage": "rpm-install"},
            {**valid, "failure_code": "exception-text"},
            {**valid, "exit_code": True},
            {**valid, "exit_code": 0},
            {**valid, "command_sha256": "0" * 63},
            {**valid, "stdin": {"bytes": 0, "sha256": sha(b"")}},
            {**valid, "stdin": {"bytes": 1, "sha256": sha(b"x"),
                                 "path": "/secret"}},
            {**valid, "stdout": {"bytes": -1, "sha256": sha(b"")}},
            {**valid, "stderr": {"bytes": 3, "sha256": "G" * 64}},
            {**valid, "failure_code": "stdout-limit"},
            {**valid, "failure_code": "stderr-limit"},
        ])
        for index, changed in enumerate(mutations):
            with self.subTest(index=index), self.assertRaises(ValueError):
                build.validate_host_command_failure(changed)

    def test_builder_nonzero_failure_exposes_only_closed_substage(self):
        containerfile = build.builder_containerfile(self.selection, self.lock)
        instructions = containerfile.rstrip(b"\n").splitlines()
        total = len(instructions)
        stages = {
            "engine": 2,
            "copy": 3,
            "rpm-signature": 4,
            "rpm-install": 5,
            "finalize": 6,
        }
        command = ["/usr/bin/podman", "build"]
        for expected, last_step in stages.items():
            progress = b"\n".join(
                ("STEP %d/%d: " % (number, total)).encode()
                + instructions[number - 1]
                for number in range(1, last_step + 1))
            stdout = progress + b"\ntransient-package-output-secret-177b\n"
            result = subprocess.CompletedProcess(
                command, 17, stdout=stdout,
                stderr=b"transient-engine-error-secret-8d49")
            with self.subTest(expected=expected):
                record = build._host_command_failure(
                    "builder-build", command, containerfile, result,
                    "nonzero-exit")
                self.assertEqual(record["builder_substage"], expected)
                serialized = json.dumps(record, sort_keys=True)
                self.assertNotIn("transient-package-output-secret-177b",
                                 serialized)
                self.assertNotIn("transient-engine-error-secret-8d49",
                                 serialized)
                self.assertNotIn("headless-selinux-rpms", serialized)

        def prefix(start, stop):
            return b"\n".join(
                ("STEP %d/%d: " % (number, total)).encode()
                + instructions[number - 1]
                for number in range(start, stop + 1))

        stderr_only = subprocess.CompletedProcess(
            command, 17, stdout=b"ordinary engine output\n",
            stderr=prefix(1, 5) + b"\n")
        record = build._host_command_failure(
            "builder-build", command, containerfile, stderr_only,
            "nonzero-exit")
        self.assertEqual(record["builder_substage"], "rpm-install")

        ambiguous = {
            "out-of-order": (prefix(1, 1) + b"\n" + prefix(4, 4), b""),
            "duplicate": (prefix(1, 2) + b"\n" + prefix(2, 2), b""),
            "unknown": (prefix(1, 2) + b"\nSTEP 3/999: COPY fixture\n",
                        b""),
            "dual-stream": (prefix(1, 2), prefix(1, 2)),
            "split-stream": (prefix(1, 2), prefix(3, 4)),
        }
        for name, (stdout, stderr) in ambiguous.items():
            result = subprocess.CompletedProcess(
                command, 17, stdout=stdout, stderr=stderr)
            with self.subTest(ambiguous=name):
                record = build._host_command_failure(
                    "builder-build", command, containerfile, result,
                    "nonzero-exit")
                self.assertEqual(record["builder_substage"], "unclassified")

        invalid_shape = subprocess.CompletedProcess(
            command, 17, stdout=b"", stderr=b"")
        changed_later = b"\n".join([
            *instructions[:-1], b"LABEL org.symbi-os.disposable=false",
        ]) + b"\n"
        invalid_containerfiles = {
            "truncated": b"FROM fixture\n",
            "appended": containerfile + b"RUN /usr/bin/true\n",
            "changed-later": changed_later,
        }
        for name, invalid_containerfile in invalid_containerfiles.items():
            with self.subTest(invalid_shape=name):
                record = build._host_command_failure(
                    "builder-build", command, invalid_containerfile,
                    invalid_shape, "nonzero-exit")
                self.assertEqual(record["builder_substage"], "unclassified")

    def test_every_host_command_call_uses_a_literal_closed_stage(self):
        source = (ROOT / "image/headless/selinux_artifact_build.py").read_text()
        tree = ast.parse(source)
        stages = []
        for node in ast.walk(tree):
            if (not isinstance(node, ast.Call)
                    or not isinstance(node.func, ast.Name)
                    or node.func.id != "_host_run"):
                continue
            values = [keyword.value for keyword in node.keywords
                      if keyword.arg == "stage"]
            self.assertEqual(len(values), 1, msg="line " + str(node.lineno))
            self.assertIsInstance(values[0], ast.Constant)
            self.assertIs(type(values[0].value), str)
            self.assertIn(values[0].value, build.HOST_COMMAND_FAILURE_STAGES)
            stages.append(values[0].value)
        self.assertEqual(sorted(stages), sorted([
            "engine-identity", "engine-identity",
            "image-inventory", "image-inventory",
            "restore-container", "restore-image", "base-inspect",
            "builder-exists", "builder-build", "builder-inspect",
            "pass-create", "pass-inspect", "pass-start", "pass-inspect",
            "pass-remove",
        ]))

    def test_host_command_timeout_and_stream_limits_kill_the_process_group(self):
        with tempfile.TemporaryDirectory() as directory:
            child_pid = Path(directory) / "child.pid"
            timeout_command = [
                sys.executable, "-c",
                ("import pathlib,subprocess,sys,time; "
                 "p=subprocess.Popen(['/usr/bin/sleep','60']); "
                 "pathlib.Path(sys.argv[1]).write_text(str(p.pid)); "
                 "time.sleep(60)"),
                str(child_pid),
            ]
            with self.assertRaises(build.HostCommandFailure) as caught:
                build._host_run(
                    None, timeout_command, stage="builder-build", cwd=directory,
                    environment={"PATH": "/usr/bin:/bin"},
                    deadline=time.monotonic() + 5, ceiling=0.2)
            self.assertEqual(caught.exception.record["failure_code"], "timeout")
            self.assertTrue(child_pid.is_file())
            pid = int(child_pid.read_text())
            deadline = time.monotonic() + 2
            while time.monotonic() < deadline:
                status = Path("/proc") / str(pid) / "stat"
                if not status.exists() or status.read_text().split()[2] in {
                        "Z", "X"}:
                    break
                time.sleep(0.02)
            else:
                self.fail("bounded host command left a live child")

        cases = (
            ("stdout-limit", "import os; os.write(1, b'x' * 128)"),
            ("stderr-limit", "import os; os.write(2, b'y' * 128)"),
        )
        with mock.patch.object(build, "MAX_HOST_OUTPUT_BYTES", 32):
            for expected, program in cases:
                with self.subTest(expected=expected), \
                        self.assertRaises(build.HostCommandFailure) as caught:
                    build._host_run(
                        None, [sys.executable, "-c", program],
                        stage="builder-build", cwd="/",
                        environment={"PATH": "/usr/bin:/bin"},
                        deadline=time.monotonic() + 5, ceiling=2)
                record = caught.exception.record
                self.assertEqual(record["failure_code"], expected)
                self.assertEqual(record[expected.split("-", 1)[0]]["bytes"],
                                 32)

    def test_successful_host_command_receipt_schema_is_unchanged(self):
        command = ["/usr/bin/fixture", "--version"]
        result, record = build._host_run(
            lambda observed, **_kwargs: subprocess.CompletedProcess(
                observed, 0, stdout=b"fixture\n", stderr=b""),
            command, stage="engine-identity", cwd="/",
            environment={}, deadline=time.monotonic() + 30, ceiling=10)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(set(record), {
            "command", "exit_code", "stdout_bytes", "stderr_bytes",
            "stdout_sha256", "stderr_sha256",
        })
        self.assertEqual(record["command"], command)
        self.assertEqual(record["exit_code"], 0)

    def test_host_controller_proves_fresh_passes_and_restores_private_store(self):
        with tempfile.TemporaryDirectory() as directory:
            temporary = Path(directory)
            intake = temporary / "intake"
            storage = temporary / "store"
            workspace = storage / "workspace"
            intake.mkdir()
            storage.mkdir(mode=0o700)
            for name in ("root", "run", "tmp"):
                (storage / name).mkdir()
            workspace.mkdir(mode=0o700)
            base_id = "sha256:" + "2" * 64
            builder_id = "sha256:" + "1" * 64
            images = [base_id]
            containers = {}
            container_serial = [10]
            calls = []

            def completed(command, code=0, stdout=b"", stderr=b""):
                return subprocess.CompletedProcess(
                    command, code, stdout=stdout, stderr=stderr)

            def inspect_container(row):
                return (json.dumps([row], sort_keys=True) + "\n").encode()

            def fake_runner(command, **kwargs):
                calls.append((copy.deepcopy(command), copy.deepcopy(kwargs)))
                paths = build._private_engine_paths(storage)
                if "info" in command:
                    self.assertEqual(
                        kwargs["environment"], build._host_environment(storage))
                    self.assertIn("--hooks-dir", command)
                    self.assertIn("--default-mounts-file", command)
                    info = {
                        "host": {
                            "eventLogger": "none", "serviceIsRemote": False,
                            "ociRuntime": {
                                "name": "runc", "path": "/usr/bin/runc",
                                "version": "fixture"},
                        },
                        "store": {
                            "graphDriverName": "overlay",
                            "transientStore": False,
                            "graphRoot": str(paths["graph_root"]),
                            "runRoot": str(paths["run_root"]),
                            "imageCopyTmpDir": str(paths["image_copy_tmp"]),
                            "volumePath": str(paths["volume_path"]),
                            "configFile": str(paths["storage_config"]),
                            "containerStore": {"number": 0},
                            "imageStore": {"number": 1},
                        },
                    }
                    return completed(
                        command, stdout=(json.dumps(info) + "\n").encode())
                if command == ["/usr/bin/runc", "--version"]:
                    return completed(command, stdout=b"runc fixture\n")
                if "ps" in command:
                    return completed(
                        command, stdout=("\n".join(sorted(containers))
                                         + ("\n" if containers else "")).encode())
                if "image" in command and "ls" in command:
                    return completed(
                        command, stdout=("\n".join(sorted(images))
                                         + ("\n" if images else "")).encode())
                if "image" in command and "exists" in command:
                    return completed(
                        command, code=(0 if builder_id in images else 1))
                if "image" in command and "inspect" in command:
                    reference = command[-1]
                    if reference == self.selection["base"]["child"]:
                        row = {"Id": base_id, "Digest": reference.split("@", 1)[1],
                               "RepoDigests": [reference]}
                    else:
                        self.assertEqual(
                            reference, build.builder_reference(self.selection))
                        row = {
                            "Id": builder_id, "Parent": base_id,
                            "RepoTags": [reference],
                            "Healthcheck": {"Test": ["NONE"]},
                            "Config": {
                                "User": "10001:10001",
                                "Labels": {
                                    "org.symbi-os.profile":
                                        "headless-selinux-build-only",
                                    "org.symbi-os.disposable": "true",
                                },
                            },
                        }
                    return completed(command, stdout=inspect_container(row))
                if "build" in command:
                    self.assertEqual(
                        kwargs["stdin_bytes"],
                        build.builder_containerfile(self.selection, self.lock))
                    self.assertIn("--pull=never", command)
                    self.assertIn("--network=none", command)
                    self.assertIn("--format=docker", command)
                    images.append(builder_id)
                    images.sort()
                    return completed(command)
                if "create" in command:
                    name = next(value.split("=", 1)[1] for value in command
                                if value.startswith("--name="))
                    pass_name = command[-1]
                    identifier = format(container_serial[0], "064x")
                    container_serial[0] += 1
                    mounts = []
                    for value in command:
                        if value.startswith("--volume="):
                            source, destination, access = value.split("=", 1)[1].rsplit(":", 2)
                            mounts.append({
                                "Type": "bind",
                                "Source": source, "Destination": destination,
                                "RW": access == "rw",
                            })
                    environment = [
                        value.split("=", 1)[1] for value in command
                        if value.startswith("--env=")]
                    containers[identifier] = {
                        "Id": identifier, "Name": name, "Image": builder_id,
                        "Path": "/usr/bin/python3",
                        "Args": command[-4:],
                        "EffectiveCaps": None, "BoundingCaps": None,
                        "Config": {
                            "User": "10001:10001",
                            "WorkingDir": "/work/" + pass_name,
                            "Env": environment,
                            "Entrypoint": ["/usr/bin/python3"],
                            "Cmd": command[-4:],
                            "Healthcheck": {"Test": ["NONE"]},
                        },
                        "HostConfig": {
                            "NetworkMode": "none", "ReadonlyRootfs": True,
                            "PidMode": "private", "IpcMode": "private",
                            "UTSMode": "private", "Privileged": False,
                            "CapDrop": ["ALL"], "CapAdd": [],
                            "SecurityOpt": [
                                "no-new-privileges", "label=disable"],
                            "LogConfig": {
                                "Type": "none", "Config": None,
                                "Path": "", "Tag": "", "Size": "0B"},
                            "Tmpfs": {
                                "/tmp": "rw,nosuid,nodev,noexec,size=16777216,mode=1777,rprivate,tmpcopyup"},
                            "Memory": 1073741824,
                            "MemorySwap": 1073741824, "PidsLimit": 64,
                            "NanoCpus": 1000000000,
                        },
                        "Mounts": mounts,
                        "State": {
                            "Status": "created", "OOMKilled": False},
                    }
                    return completed(command, stdout=(identifier + "\n").encode())
                if "container" in command and "inspect" in command:
                    return completed(
                        command, stdout=inspect_container(containers[command[-1]]))
                if "start" in command:
                    row = containers[command[-1]]
                    pass_name = row["Config"]["WorkingDir"].rsplit("/", 1)[1]
                    output = Path(next(
                        value["Source"] for value in row["Mounts"]
                        if value["Destination"] == "/work/" + pass_name))
                    execution_id = next(
                        value.split("=", 1)[1] for value in row["Config"]["Env"]
                        if value.startswith("SYMBI_BUILD_EXECUTION_ID="))
                    self.populate_pass(
                        output, pass_name, execution_id,
                        builder_image_id=builder_id)
                    row["State"] = {
                        "Status": "exited", "ExitCode": 0,
                        "OOMKilled": False,
                    }
                    return completed(command)
                if "rm" in command:
                    for value in command:
                        if re.fullmatch(r"[a-f0-9]{64}", value):
                            containers.pop(value, None)
                    return completed(command)
                if "rmi" in command:
                    for value in command:
                        if value.startswith("sha256:") and value in images:
                            images.remove(value)
                    return completed(command)
                self.fail("unexpected fake engine command: " + repr(command))

            intake_record = {
                "selection_lock_sha256": package_inputs.REVIEWED_LOCK_SHA256,
                "run": copy.deepcopy(self.lock["run"]),
                "artifact": copy.deepcopy(
                    self.lock["artifacts"]["candidate"]),
                "producer_result_sha256":
                    self.lock["bindings"]["rpm_manifest_sha256"],
                "package_count": self.lock["package_count"],
                "package_bytes": self.lock["package_bytes"],
            }

            def fake_snapshot(_root, _intake, destination):
                Path(destination).mkdir()
                return {}

            def fake_snapshot_remove(path, _lock):
                shutil.rmtree(path)

            def observe(path):
                return storage_observation(path)

            with mock.patch.object(
                    build, "validate_selected_intake", return_value={}), \
                    mock.patch.object(
                        build, "snapshot_selected_intake",
                        side_effect=fake_snapshot), \
                    mock.patch.object(
                        build, "_remove_intake_snapshot",
                        side_effect=fake_snapshot_remove):
                manifest = build._run_two_pass_build(
                    self.repository, intake, workspace, storage, intake_record,
                    runner=fake_runner, storage_observer=observe,
                    repository_device_observer=lambda _path:
                    storage.stat().st_dev + 1)
            self.assertTrue(manifest["host_execution"]["verified"])
            self.assertEqual(
                manifest["host_execution"]["timing"][
                    "cleanup_reserve_seconds"], build.HOST_CLEANUP_RESERVE)
            self.assertTrue(
                manifest["host_execution"]["timing"][
                    "completed_before_deadline"])
            self.assertTrue(
                manifest["byte_comparison"]["independent_builds_verified"])
            receipts = manifest["host_execution"]["passes"]
            self.assertNotEqual(
                receipts[0]["execution_id"], receipts[1]["execution_id"])
            self.assertNotEqual(
                receipts[0]["container_id"], receipts[1]["container_id"])
            self.assertEqual(images, [base_id])
            self.assertFalse(containers)
            self.assertEqual(
                sorted(path.name for path in workspace.iterdir()),
                ["pass-a", "pass-b"])
            self.assertEqual(stat.S_IMODE(workspace.stat().st_mode), 0o700)
            for name in build.PASS_NAMES:
                self.assertEqual(
                    stat.S_IMODE((workspace / name).stat().st_mode), 0o700)
                self.assertEqual(
                    stat.S_IMODE((workspace / name / "payload").stat().st_mode),
                    0o555)
            self.assertTrue(any(
                kwargs["stdin_bytes"] is not None for _command, kwargs in calls))
            podman_calls = [
                command for command, _kwargs in calls
                if command[0] == "/usr/bin/podman"]
            self.assertTrue(podman_calls)
            for command in podman_calls:
                self.assertIn("--hooks-dir", command)
                self.assertIn("--default-mounts-file", command)
                self.assertIn("--volumepath", command)
                if "info" in command:
                    self.assertNotIn("--runtime=/usr/bin/runc", command)
                else:
                    self.assertIn("--runtime=/usr/bin/runc", command)
            inventory_commands = [
                command for command in podman_calls
                if "image" in command and "ls" in command]
            self.assertTrue(inventory_commands)
            self.assertTrue(all("--all" in command
                                for command in inventory_commands))
            create_commands = [
                command for command in podman_calls if "create" in command]
            self.assertEqual(len(create_commands), 2)
            self.assertTrue(all(
                "--entrypoint=/usr/bin/python3" in command
                and "--no-healthcheck" in command
                for command in create_commands))

    def test_container_inspect_rejects_extra_or_weakened_controls(self):
        container_id = "a" * 64
        builder_id = "sha256:" + "1" * 64
        execution_id = "b" * 64
        root = Path("/repository-source")
        intake = Path("/private-store/workspace/selected-intake")
        output = Path("/private-store/workspace/pass-a")
        row = {
            "Id": container_id,
            "Name": "symbi-selinux-pass-a-" + "c" * 16,
            "Image": builder_id,
            "Path": "/usr/bin/python3",
            "Args": [
                "-m", "image.headless.selinux_artifact_build",
                "--execute-pass", "pass-a"],
            "EffectiveCaps": None, "BoundingCaps": None,
            "Config": {
                "User": "10001:10001", "WorkingDir": "/work/pass-a",
                "Entrypoint": ["/usr/bin/python3"],
                "Healthcheck": {"Test": ["NONE"]},
                "Env": [
                    "PYTHONPATH=/repository",
                    "SYMBI_BUILDER_IMAGE_ID=" + builder_id,
                    "SYMBI_BUILD_EXECUTION_ID=" + execution_id,
                ],
                "Cmd": [
                    "-m", "image.headless.selinux_artifact_build",
                    "--execute-pass", "pass-a"],
            },
            "HostConfig": {
                "NetworkMode": "none", "PidMode": "private",
                "IpcMode": "private", "UTSMode": "private",
                "Privileged": False, "ReadonlyRootfs": True,
                "CapDrop": ["ALL"], "CapAdd": [],
                "SecurityOpt": ["no-new-privileges", "label=disable"],
                "LogConfig": {
                    "Type": "none", "Config": None,
                    "Path": "", "Tag": "", "Size": "0B"},
                "Tmpfs": {
                    "/tmp": "rw,nosuid,nodev,noexec,size=16777216,mode=1777,rprivate,tmpcopyup"},
                "Memory": 1073741824, "MemorySwap": 1073741824,
                "PidsLimit": 64, "NanoCpus": 1000000000,
            },
            "Mounts": [
                {"Type": "bind", "Source": str(root),
                 "Destination": "/repository", "RW": False},
                {"Type": "bind", "Source": str(intake),
                 "Destination": "/inputs/packages", "RW": False},
                {"Type": "bind",
                 "Source": str(root / "image/atomic/selinux"),
                 "Destination": "/inputs/selinux", "RW": False},
                {"Type": "bind", "Source": str(output),
                 "Destination": "/work/pass-a", "RW": True},
            ],
            "State": {
                "Status": "created", "OOMKilled": False},
        }
        arguments = {
            "container_id": container_id,
            "container_name": row["Name"], "pass_name": "pass-a",
            "builder_image_id": builder_id, "execution_id": execution_id,
            "root": root, "intake": intake, "output": output,
            "finished": False,
        }
        observed = build._container_observation(row, **arguments)
        self.assertTrue(observed["no_new_privileges"])
        self.assertEqual(observed["selinux_labeling"], "disabled")
        mutations = []
        privileged = copy.deepcopy(row)
        privileged["HostConfig"]["Privileged"] = True
        mutations.append(privileged)
        extra_security = copy.deepcopy(row)
        extra_security["HostConfig"]["SecurityOpt"].append("seccomp=unconfined")
        mutations.append(extra_security)
        effective_caps = copy.deepcopy(row)
        effective_caps["EffectiveCaps"] = ["CAP_CHOWN"]
        mutations.append(effective_caps)
        bounding_caps = copy.deepcopy(row)
        bounding_caps["BoundingCaps"] = ["CAP_CHOWN"]
        mutations.append(bounding_caps)
        missing_cap_field = copy.deepcopy(row)
        del missing_cap_field["EffectiveCaps"]
        mutations.append(missing_cap_field)
        persistent_log = copy.deepcopy(row)
        persistent_log["HostConfig"]["LogConfig"]["Type"] = "journald"
        mutations.append(persistent_log)
        changed_tmpfs = copy.deepcopy(row)
        changed_tmpfs["HostConfig"]["Tmpfs"]["/tmp"] = "rw,size=33554432"
        mutations.append(changed_tmpfs)
        changed_command = copy.deepcopy(row)
        changed_command["Config"]["Cmd"][-1] = "pass-b"
        mutations.append(changed_command)
        inherited_entrypoint = copy.deepcopy(row)
        inherited_entrypoint["Config"]["Entrypoint"] = "/bin/sh"
        mutations.append(inherited_entrypoint)
        changed_path = copy.deepcopy(row)
        changed_path["Path"] = "/bin/sh"
        mutations.append(changed_path)
        changed_args = copy.deepcopy(row)
        changed_args["Args"] = ["-m", *changed_args["Args"][2:]]
        mutations.append(changed_args)
        inherited_healthcheck = copy.deepcopy(row)
        inherited_healthcheck["Config"]["Healthcheck"] = {
            "Test": ["CMD-SHELL", "/usr/bin/true"]}
        mutations.append(inherited_healthcheck)
        active_healthcheck = copy.deepcopy(row)
        active_healthcheck["State"]["Health"] = {
            "Status": "starting", "FailingStreak": 0, "Log": None}
        mutations.append(active_healthcheck)
        extra_mount = copy.deepcopy(row)
        extra_mount["Mounts"].append({
            "Type": "bind", "Source": "/host", "Destination": "/host",
            "RW": False})
        mutations.append(extra_mount)
        for changed in mutations:
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                build._container_observation(changed, **arguments)

    def test_private_engine_setup_and_info_reject_host_escapes(self):
        with tempfile.TemporaryDirectory() as directory:
            storage = Path(directory) / "store"
            workspace = storage / "workspace"
            storage.mkdir(mode=0o700)
            for name in ("root", "run", "tmp"):
                (storage / name).mkdir()
            workspace.mkdir(mode=0o700)
            observation = storage_observation(storage)
            setup = build._prepare_private_engine(
                storage, observation, workspace)
            self.assertEqual(
                build._revalidate_private_engine(
                    setup, storage, observation, workspace), setup)
            paths = build._private_engine_paths(storage)
            for overlapping_workspace in (paths["run_root"],
                                          paths["static_dir"]):
                with self.subTest(overlap=overlapping_workspace), \
                        self.assertRaisesRegex(ValueError, "reserved"):
                    build._require_capped_storage_paths(
                        storage, overlapping_workspace, observation)
            self.assertEqual(paths["default_mounts"].read_bytes(), b"")
            self.assertEqual(list(paths["hooks"].iterdir()), [])
            environment = build._host_environment(storage)
            self.assertEqual(set(environment), {
                "HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME",
                "XDG_CACHE_HOME", "XDG_RUNTIME_DIR", "TMPDIR",
                "CONTAINERS_CONF", "CONTAINERS_STORAGE_CONF",
                "REGISTRY_AUTH_FILE", "LANG", "LC_ALL", "PATH", "TZ",
            })
            engine = build._private_engine_args(storage, ["/usr/bin/podman"])
            self.assertEqual(
                engine[engine.index("--hooks-dir") + 1], str(paths["hooks"]))
            self.assertEqual(
                engine[engine.index("--default-mounts-file") + 1],
                str(paths["default_mounts"]))
            self.assertEqual(
                engine[engine.index("--volumepath") + 1],
                str(paths["volume_path"]))
            podman_info = {
                "host": {
                    "eventLogger": "none", "serviceIsRemote": False,
                    "ociRuntime": {
                        "name": "runc", "path": "/usr/bin/runc",
                        "version": "fixture"},
                },
                "store": {
                    "graphDriverName": "overlay", "transientStore": False,
                    "graphRoot": str(paths["graph_root"]),
                    "runRoot": str(paths["run_root"]),
                    "imageCopyTmpDir": str(paths["image_copy_tmp"]),
                    "volumePath": str(paths["volume_path"]),
                    "configFile": str(paths["storage_config"]),
                    "containerStore": {"number": 0},
                    "imageStore": {"number": 1},
                },
            }
            observed = build._validate_engine_info(podman_info, storage)
            self.assertEqual(observed["event_logger"], "none")
            mutations = []
            for field in ("graphRoot", "runRoot", "imageCopyTmpDir",
                          "volumePath", "configFile"):
                changed = copy.deepcopy(podman_info)
                changed["store"][field] = str(storage.parent / "host")
                mutations.append(changed)
            changed = copy.deepcopy(podman_info)
            changed["store"]["additionalImageStores"] = ["/host/images"]
            mutations.append(changed)
            changed = copy.deepcopy(podman_info)
            changed["host"]["eventLogger"] = "journald"
            mutations.append(changed)
            changed = copy.deepcopy(podman_info)
            changed["host"]["serviceIsRemote"] = True
            mutations.append(changed)
            changed = copy.deepcopy(podman_info)
            changed["host"]["ociRuntime"]["path"] = "runc"
            mutations.append(changed)
            for changed in mutations:
                with self.subTest(changed=changed), self.assertRaises(ValueError):
                    build._validate_engine_info(changed, storage)

            original = paths["storage_config"].read_bytes()
            paths["storage_config"].write_bytes(b"[storage]\n")
            with self.assertRaisesRegex(ValueError, "configuration"):
                build._revalidate_private_engine(
                    setup, storage, observation, workspace)
            with self.assertRaisesRegex(ValueError, "configuration"):
                build._engine_context(
                    lambda *_args, **_kwargs: self.fail(
                        "Podman info must not run with changed configuration"),
                    storage, ["/usr/bin/podman"], setup, observation,
                    workspace, cwd=self.repository, environment=environment,
                    deadline=build.time.monotonic() + 600)
            paths["storage_config"].write_bytes(original)
            storage.chmod(0o750)
            with self.assertRaisesRegex(ValueError, "private storage"):
                build._revalidate_private_engine(
                    setup, storage, observation, workspace)
            with self.assertRaisesRegex(ValueError, "storage controls"):
                build._engine_context(
                    lambda *_args, **_kwargs: self.fail(
                        "Podman info must not run after storage mode changes"),
                    storage, ["/usr/bin/podman"], setup, observation,
                    workspace, cwd=self.repository, environment=environment,
                    deadline=build.time.monotonic() + 600)
            storage.chmod(0o700)
            hook = paths["hooks"] / "host.json"
            hook.write_text("{}\n")
            with self.assertRaisesRegex(ValueError, "hooks"):
                build._revalidate_private_engine(
                    setup, storage, observation, workspace)
            hook.unlink()

    def test_builder_receipt_rejects_private_engine_disagreement(self):
        mutations = []
        changed = self.builder_receipt()
        changed["engine_context"]["environment"]["CONTAINER_HOST"] = (
            "ssh://host")
        mutations.append(changed)
        changed = self.builder_receipt()
        changed["engine_context"]["engine"].remove("--hooks-dir")
        mutations.append(changed)
        changed = self.builder_receipt()
        changed["engine_context"]["podman_info"]["observation"][
            "event_logger"] = "journald"
        mutations.append(changed)
        changed = self.builder_receipt()
        changed["engine_context"]["runtime"]["path"] = "/usr/bin/false"
        mutations.append(changed)
        changed = self.builder_receipt()
        changed["engine_context"]["layout"]["files"][
            "default_mounts"]["sha256"] = "0" * 64
        mutations.append(changed)
        changed = self.builder_receipt()
        changed["storage"]["initial_observation"]["mode"] = 0o750
        mutations.append(changed)
        changed = self.builder_receipt()
        changed["storage"]["initial_observation"]["device"] = 3
        mutations.append(changed)
        changed = self.builder_receipt()
        changed["engine_context"]["layout"]["directories"]["workspace"][
            "inode"] = changed["engine_context"]["layout"]["directories"][
                "graph_root"]["inode"]
        mutations.append(changed)
        for changed in mutations:
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                build._validate_builder_receipt(
                    self.repository, changed, self.selection)

    def test_controller_rejects_workspace_outside_capped_storage(self):
        with tempfile.TemporaryDirectory() as directory:
            temporary = Path(directory)
            intake = temporary / "intake"
            storage = temporary / "storage"
            workspace = temporary / "outside-workspace"
            intake.mkdir()
            storage.mkdir(mode=0o700)
            workspace.mkdir(mode=0o700)
            for name in ("root", "run", "tmp"):
                (storage / name).mkdir()

            def observe(path):
                return storage_observation(path)

            with mock.patch.object(
                    build, "validate_selected_intake", return_value={}):
                with self.assertRaisesRegex(ValueError, "outside private storage"):
                    build._run_two_pass_build(
                        self.repository, intake, workspace, storage, {},
                        runner=lambda *_args, **_kwargs: self.fail(
                            "engine must not run for an uncapped workspace"),
                        storage_observer=observe,
                        repository_device_observer=lambda _path:
                        storage.stat().st_dev + 1, timeout=600)
                reserved_workspace = storage / "workspace"
                reserved_workspace.mkdir(mode=0o700)
                with self.assertRaisesRegex(ValueError, "aliases"):
                    build._run_two_pass_build(
                        self.repository, intake, reserved_workspace, storage,
                        {},
                        runner=lambda *_args, **_kwargs: self.fail(
                            "engine must not run on repository filesystem"),
                        storage_observer=observe,
                        repository_device_observer=lambda _path:
                        storage.stat().st_dev, timeout=600)

    def test_controller_rejects_store_nested_under_repository(self):
        with tempfile.TemporaryDirectory() as directory:
            repository = Path(directory) / "repository"
            storage = repository / "store"
            intake = Path(directory) / "intake"
            repository.mkdir()
            storage.mkdir(mode=0o700)
            intake.mkdir()
            workspace = storage / "workspace"
            workspace.mkdir(mode=0o700)
            with self.assertRaisesRegex(ValueError, "paths overlap"):
                build._run_two_pass_build(
                    repository, intake, workspace, storage, {}, timeout=600,
                    runner=lambda *_args, **_kwargs: self.fail(
                        "engine must not run for overlapping store paths"),
                    storage_observer=lambda _path: self.fail(
                        "storage must not be observed after overlap"),
                    repository_device_observer=lambda _path: self.fail(
                        "repository must not be observed after overlap"))

    def test_production_controller_rejects_injected_runner_evidence(self):
        with self.assertRaises(TypeError):
            build.run_two_pass_build(
                self.repository, Path("/intake"), Path("/store/workspace"),
                Path("/store"), {}, runner=lambda *_args, **_kwargs: None)
        with self.assertRaises(TypeError):
            build.run_two_pass_build(
                self.repository, Path("/intake"), Path("/store/workspace"),
                Path("/store"), {}, engine="/tmp/fake-podman")

    def test_failed_builder_restores_store_and_removes_intake_snapshot(self):
        with tempfile.TemporaryDirectory() as directory:
            temporary = Path(directory)
            intake = temporary / "intake"
            storage = temporary / "storage"
            workspace = storage / "workspace"
            intake.mkdir()
            storage.mkdir(mode=0o700)
            workspace.mkdir(mode=0o700)
            for name in ("root", "run", "tmp"):
                (storage / name).mkdir()
            base_id = "sha256:" + "2" * 64
            images = [base_id]
            containers = []

            def completed(command, code=0, stdout=b"", stderr=b""):
                return subprocess.CompletedProcess(
                    command, code, stdout=stdout, stderr=stderr)

            def runner(command, **_kwargs):
                paths = build._private_engine_paths(storage)
                if "info" in command:
                    info = {
                        "host": {
                            "eventLogger": "none", "serviceIsRemote": False,
                            "ociRuntime": {
                                "name": "runc", "path": "/usr/bin/runc",
                                "version": "fixture"},
                        },
                        "store": {
                            "graphDriverName": "overlay",
                            "transientStore": False,
                            "graphRoot": str(paths["graph_root"]),
                            "runRoot": str(paths["run_root"]),
                            "imageCopyTmpDir": str(paths["image_copy_tmp"]),
                            "volumePath": str(paths["volume_path"]),
                            "configFile": str(paths["storage_config"]),
                            "containerStore": {"number": 0},
                            "imageStore": {"number": 1},
                        },
                    }
                    return completed(
                        command, stdout=(json.dumps(info) + "\n").encode())
                if command == ["/usr/bin/runc", "--version"]:
                    return completed(command, stdout=b"runc fixture\n")
                if "ps" in command:
                    return completed(command, stdout=b"")
                if "image" in command and "ls" in command:
                    return completed(command, stdout=(base_id + "\n").encode())
                if "image" in command and "inspect" in command:
                    reference = command[-1]
                    row = {
                        "Id": base_id,
                        "Digest": reference.split("@", 1)[1],
                        "RepoDigests": [reference],
                    }
                    return completed(
                        command,
                        stdout=(json.dumps([row]) + "\n").encode())
                if "image" in command and "exists" in command:
                    return completed(command, code=1)
                if "build" in command:
                    return completed(
                        command, code=17,
                        stdout=b"builder stdout secret 6b781",
                        stderr=b"builder stderr secret 513a0")
                self.fail("unexpected cleanup command: " + repr(command))

            def snapshot(_root, _intake, destination):
                Path(destination).mkdir()
                return {}

            def remove_snapshot(path, _lock):
                shutil.rmtree(path)

            def observe(path):
                return storage_observation(path)

            with mock.patch.object(
                    build, "validate_selected_intake", return_value={}), \
                    mock.patch.object(
                        build, "snapshot_selected_intake", side_effect=snapshot), \
                    mock.patch.object(
                        build, "_remove_intake_snapshot",
                        side_effect=remove_snapshot):
                with self.assertRaises(build.HostCommandFailure) as caught:
                    build._run_two_pass_build(
                        self.repository, intake, workspace, storage, {},
                        runner=runner,
                        storage_observer=observe,
                        repository_device_observer=lambda _path:
                        storage.stat().st_dev + 1)
            self.assertEqual(caught.exception.record["stage"], "builder-build")
            self.assertEqual(
                caught.exception.record["failure_code"], "nonzero-exit")
            self.assertEqual(caught.exception.record["exit_code"], 17)
            serialized = json.dumps(caught.exception.record, sort_keys=True)
            self.assertNotIn("builder stdout secret 6b781", serialized)
            self.assertNotIn("builder stderr secret 513a0", serialized)
            self.assertEqual(images, [base_id])
            self.assertFalse(containers)
            self.assertFalse((workspace / "selected-intake").exists())
            self.assertGreaterEqual(build.HOST_CLEANUP_RESERVE, 300)

    def test_deadline_after_snapshot_publication_removes_snapshot(self):
        with tempfile.TemporaryDirectory() as directory:
            temporary = Path(directory)
            intake = temporary / "intake"
            storage = temporary / "storage"
            workspace = storage / "workspace"
            intake.mkdir()
            storage.mkdir(mode=0o700)
            workspace.mkdir(mode=0o700)
            for name in ("root", "run", "tmp"):
                (storage / name).mkdir()
            snapshot_path = workspace / "selected-intake"
            deadline_calls = [0]

            def observe(path):
                return storage_observation(path)

            def snapshot(_root, _intake, destination):
                Path(destination).mkdir()

            def remove_snapshot(path, _lock):
                shutil.rmtree(path)

            def deadline(_deadline, *, reserve=0):
                self.assertIn(reserve, (0, build.HOST_CLEANUP_RESERVE))
                deadline_calls[0] += 1
                if deadline_calls[0] == 3:
                    raise ValueError(
                        "offline host execution exhausted its total deadline")
                return 600

            with mock.patch.object(
                    build, "validate_selected_intake", return_value={}), \
                    mock.patch.object(
                        build, "snapshot_selected_intake", side_effect=snapshot), \
                    mock.patch.object(
                        build, "_remove_intake_snapshot",
                        side_effect=remove_snapshot), \
                    mock.patch.object(
                        build, "_require_deadline", side_effect=deadline):
                with self.assertRaisesRegex(ValueError, "total deadline"):
                    build._run_two_pass_build(
                        self.repository, intake, workspace, storage, {},
                        runner=lambda *_args, **_kwargs: self.fail(
                            "engine must not run after deadline exhaustion"),
                        storage_observer=observe,
                        repository_device_observer=lambda _path:
                        storage.stat().st_dev + 1, timeout=600)
            self.assertEqual(deadline_calls[0], 3)
            self.assertFalse(snapshot_path.exists())

    def test_cleanup_refuses_changed_private_storage_root(self):
        with tempfile.TemporaryDirectory() as directory:
            temporary = Path(directory)
            intake = temporary / "intake"
            storage = temporary / "storage"
            workspace = storage / "workspace"
            intake.mkdir()
            storage.mkdir(mode=0o700)
            workspace.mkdir(mode=0o700)
            for name in ("root", "run", "tmp"):
                (storage / name).mkdir()
            base_id = "sha256:" + "2" * 64
            calls = []

            def completed(command, code=0, stdout=b""):
                return subprocess.CompletedProcess(
                    command, code, stdout=stdout, stderr=b"")

            def runner(command, **_kwargs):
                calls.append(copy.deepcopy(command))
                paths = build._private_engine_paths(storage)
                if "info" in command:
                    info = {
                        "host": {
                            "eventLogger": "none", "serviceIsRemote": False,
                            "ociRuntime": {
                                "name": "runc", "path": "/usr/bin/runc",
                                "version": "fixture"},
                        },
                        "store": {
                            "graphDriverName": "overlay",
                            "transientStore": False,
                            "graphRoot": str(paths["graph_root"]),
                            "runRoot": str(paths["run_root"]),
                            "imageCopyTmpDir": str(paths["image_copy_tmp"]),
                            "volumePath": str(paths["volume_path"]),
                            "configFile": str(paths["storage_config"]),
                            "containerStore": {"number": 0},
                            "imageStore": {"number": 1},
                        },
                    }
                    return completed(
                        command, stdout=(json.dumps(info) + "\n").encode())
                if command == ["/usr/bin/runc", "--version"]:
                    return completed(command, stdout=b"runc fixture\n")
                if "ps" in command:
                    return completed(command)
                if "image" in command and "ls" in command:
                    return completed(command, stdout=(base_id + "\n").encode())
                if "image" in command and "inspect" in command:
                    reference = command[-1]
                    row = {
                        "Id": base_id,
                        "Digest": reference.split("@", 1)[1],
                        "RepoDigests": [reference],
                    }
                    return completed(
                        command,
                        stdout=(json.dumps([row]) + "\n").encode())
                if "image" in command and "exists" in command:
                    return completed(command, code=1)
                if "build" in command:
                    storage.chmod(0o750)
                    return completed(command, code=17)
                self.fail(
                    "cleanup invoked Podman after engine context changed: "
                    + repr(command))

            def snapshot(_root, _intake, destination):
                Path(destination).mkdir()
                return {}

            def remove_snapshot(path, _lock):
                shutil.rmtree(path)

            def observe(path):
                return storage_observation(path)

            with mock.patch.object(
                    build, "validate_selected_intake", return_value={}), \
                    mock.patch.object(
                        build, "snapshot_selected_intake",
                        side_effect=snapshot), \
                    mock.patch.object(
                        build, "_remove_intake_snapshot",
                        side_effect=remove_snapshot):
                with self.assertRaisesRegex(ValueError, "private storage"):
                    build._run_two_pass_build(
                        self.repository, intake, workspace, storage, {},
                        runner=runner,
                        storage_observer=observe,
                        repository_device_observer=lambda _path:
                        storage.stat().st_dev + 1)
            self.assertIn("build", calls[-1])
            self.assertFalse((workspace / "selected-intake").exists())

    def test_final_image_absence_gate_rejects_every_build_input(self):
        requirements = json.loads(
            (self.repository /
             package_inputs.REQUIREMENTS_PATH).read_text())
        build.validate_final_image_absence([], [], self.lock, requirements)
        for nevra in [self.lock["packages"][0]["nevra"],
                      requirements["inherited_removal_nevras"][0]]:
            name = next(
                (row["name"] for row in self.lock["packages"]
                 if row["nevra"] == nevra), nevra.rsplit("-", 2)[0])
            with self.subTest(nevra=nevra), self.assertRaises(ValueError):
                build.validate_final_image_absence(
                    [{"name": name, "nevra": nevra}], [], self.lock,
                    requirements)
        with self.assertRaises(ValueError):
            build.validate_final_image_absence(
                [{"name": self.lock["packages"][0]["name"],
                  "nevra": self.lock["packages"][0]["name"]
                  + "-999-1.x86_64"}],
                [], self.lock, requirements)
        build.validate_final_image_absence(
            [{"name": "gcc-libs",
              "nevra": "gcc-libs-16.2.1-3.fc45.x86_64"}],
            [], self.lock, requirements)
        for path in requirements["primary_forbidden_paths"]:
            with self.subTest(path=path), self.assertRaises(ValueError):
                build.validate_final_image_absence([], [path], self.lock,
                                                  requirements)


if __name__ == "__main__":
    unittest.main()
