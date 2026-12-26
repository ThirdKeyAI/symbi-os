"""Offline tests for the bounded native fixture OCI producer."""
import ast
import copy
import errno
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import shlex
import stat
import subprocess
import sys
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

from image.atomic.contract import unpack_oci
from image.container import native_fixture_build as build
from image.container import native_fixture_inputs as inputs
from image.container.hosted import check as hosted


from image.tests.retained_image_fixture import retained_runtime_fixture_root


SOURCE_ROOT = Path(__file__).resolve().parents[2]
ROOT = retained_runtime_fixture_root(SOURCE_ROOT)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


class NativeFixtureBuild(unittest.TestCase):
    def setUp(self):
        self.environment = {
            "GITHUB_ACTIONS": "true",
            "RUNNER_ENVIRONMENT": "github-hosted",
            "GITHUB_EVENT_NAME": "workflow_dispatch",
            "GITHUB_REPOSITORY": "ThirdKeyAI/symbi-os",
            "GITHUB_SHA": "4" * 40,
            "GITHUB_RUN_ID": "812",
            "GITHUB_RUN_ATTEMPT": "2",
            "GITHUB_REF_NAME": "card/P0-05-fixture-producer",
        }
        self.metadata = {
            "id": 812,
            "run_attempt": 2,
            "event": "workflow_dispatch",
            "path": inputs.PRODUCER_WORKFLOW,
            "workflow_id": 77,
            "head_sha": "4" * 40,
            "head_branch": "card/P0-05-fixture-producer",
            "status": "in_progress",
            "conclusion": None,
            "repository": inputs.REPOSITORY,
            "head_repository": inputs.REPOSITORY,
        }

    @staticmethod
    def _row(output, name, raw, kind=tarfile.REGTYPE):
        row = tarfile.TarInfo(name)
        row.size = len(raw)
        row.mode = 0o600
        row.mtime = 0
        row.type = kind
        output.addfile(row, io.BytesIO(raw))

    def docker_archive(self, path, *, inspect_target=None, diff_id=None,
                       duplicate=False, unsafe=False, repeat_layer=False,
                       compressed=False, extra_blob=False,
                       layer_size_delta=0, layer_media_type=None):
        layer_uncompressed = b"bounded fixture image layer"
        layer_raw = (gzip.compress(layer_uncompressed, mtime=0)
                     if compressed else layer_uncompressed)
        layer_digest = "sha256:" + digest(layer_raw)
        layer_diff_id = "sha256:" + digest(layer_uncompressed)
        layer_descriptors = [{
            "mediaType": (
                layer_media_type
                if layer_media_type is not None else
                ("application/vnd.oci.image.layer.v1.tar+gzip"
                 if compressed else "application/vnd.oci.image.layer.v1.tar")),
            "digest": layer_digest,
            "size": len(layer_raw) + layer_size_delta,
            "annotations": {"org.symbi-os.test.layer": "preserved"},
        } for _ in range(2 if repeat_layer else 1)]
        diff_ids = [(layer_diff_id if diff_id is None else diff_id)
                    for _ in layer_descriptors]
        config_raw = build.canonical({
            "architecture": "amd64",
            "os": "linux",
            "rootfs": {
                "type": "layers",
                "diff_ids": diff_ids,
            },
        })
        config_digest = "sha256:" + digest(config_raw)
        config_descriptor = {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": config_digest,
            "size": len(config_raw),
            "annotations": {"org.symbi-os.test.config": "preserved"},
        }
        manifest_raw = build.canonical({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": config_descriptor,
            "layers": layer_descriptors,
            "annotations": {"org.symbi-os.test.manifest": "preserved"},
        })
        initial_target_digest = "sha256:" + digest(manifest_raw)
        inspected_target = (initial_target_digest
                            if inspect_target is None else inspect_target)
        index_raw = build.canonical({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "manifests": [{
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": initial_target_digest,
                "size": len(manifest_raw),
                "annotations": {
                    "org.opencontainers.image.ref.name": "qualification",
                },
                "platform": {"architecture": "amd64", "os": "linux"},
            }],
        })
        with tarfile.open(path, "w") as output:
            for name in ("blobs/", "blobs/sha256/"):
                self._row(output, name, b"", tarfile.DIRTYPE)
            self._row(output, "oci-layout", b'{"imageLayoutVersion":"1.0.0"}')
            self._row(output, "index.json", index_raw)
            self._row(output, "manifest.json", b"[]")
            self._row(output, "repositories", b"{}")
            self._row(
                output, build._blob_name(initial_target_digest), manifest_raw)
            self._row(output, build._blob_name(config_digest), config_raw)
            self._row(output, build._blob_name(layer_digest), layer_raw)
            if extra_blob:
                self._row(output, "blobs/sha256/" + "f" * 64, b"extra")
            if duplicate:
                self._row(output, "index.json", index_raw)
            if unsafe:
                self._row(output, "unsafe", b"", tarfile.SYMTYPE)
        inspection = {
            "Id": inspected_target,
            "Descriptor": {
                "digest": inspected_target,
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "size": len(manifest_raw),
            },
            "Architecture": "amd64",
            "Os": "linux",
            "RepoDigests": [],
            "RootFS": {"Type": "layers", "Layers": diff_ids},
        }
        path.with_name("fixture-image-inspect.json").write_text(
            json.dumps([inspection]) + "\n")
        return inspected_target

    def root(self, directory):
        root = Path(directory)
        (root / "image/container").mkdir(parents=True)
        (root / "upstream").mkdir()
        shutil.copyfile(
            ROOT / "image/container/native-fixture.lock.json",
            root / "image/container/native-fixture.lock.json")
        shutil.copyfile(
            ROOT / "image/container/native-fixture-build.lock.json",
            root / "image/container/native-fixture-build.lock.json")
        shutil.copyfile(
            ROOT / "image/container/ubuntu-fixture-packages.lock.json",
            root / "image/container/ubuntu-fixture-packages.lock.json")
        shutil.copyfile(
            ROOT / "upstream/symbiont.toml",
            root / "upstream/symbiont.toml")
        work = root / ".cache/container-fixture-work"
        work.mkdir(parents=True)
        (root / ".cache/container-fixture-producer-run.json").write_text(
            json.dumps(self.metadata) + "\n")
        archive = work / build.DOCKER_ARCHIVE_NAME
        image_id = self.docker_archive(archive)
        return root, archive, image_id

    @staticmethod
    def enable_artifact_ready(root):
        prerequisite_path = (
            root / "image/container/native-fixture-build.lock.json")
        prerequisite = json.loads(prerequisite_path.read_text())
        prerequisite.update(
            state="artifact-ready",
            scope=build.READY_PREREQUISITE_SCOPE,
        )
        prerequisite["evidence_review"] = json.loads(json.dumps(
            build.REVIEWED_EVIDENCE))
        prerequisite["artifact_upload"] = dict(
            build.READY_ARTIFACT_UPLOAD_POLICY)
        prerequisite_path.write_text(
            json.dumps(prerequisite, indent=2) + "\n")

    def producer_receipt(self, root, initial_target_digest, exported):
        image = exported["image"]
        cold = {
            "Id": image["generated_target_digest"],
            "Descriptor": {
                "digest": image["generated_target_digest"],
                "mediaType": image["generated_target_media_type"],
            },
            "RepoDigests": [image["repo_digest"]],
        }
        cold_absence = {
            "tested_target_digest": initial_target_digest,
            "tested_target_removed": True,
            "tested_target_absent": True,
        }
        return build.record_producer_receipt(
            root, root / "producer-authority", initial_target_digest,
            exported, cold_absence, cold, self.environment)

    @staticmethod
    def publication_root(root):
        publication = root / "run"
        publication.mkdir(mode=0o755)
        return publication

    def test_external_attempt_work_keeps_authority_and_output_separate(self):
        with tempfile.TemporaryDirectory() as directory:
            root, _, _ = self.root(directory)
            work, work_identity = hosted.create_fixture_work(self.environment)
            try:
                initial_target_digest = self.docker_archive(
                    work / build.DOCKER_ARCHIVE_NAME)
                metadata_path = (
                    root / ".cache/container-fixture-producer-run.json")
                with mock.patch.object(
                        build, "load_producer_metadata",
                        wraps=build.load_producer_metadata) as load_metadata:
                    record = build._export_fixture_output(
                        root, initial_target_digest, self.environment,
                        available_bytes=build.MIN_FREE_AFTER_SAVE,
                        source_work=work,
                        source_work_identity=work_identity)
                load_metadata.assert_called_once_with(metadata_path)
                self.assertTrue(record["built"])
                self.assertEqual(
                    {path.name for path in
                     (root / ".cache/container-native-fixture-output").iterdir()},
                    {"manifest.json", inputs.ARCHIVE_NAME})
                self.assertFalse(
                    (work / "container-native-fixture-output").exists())
                self.assertFalse(
                    (work / ".cache/container-fixture-producer-run.json").exists())
            finally:
                hosted.remove_fixture_work(
                    work, work_identity, self.environment)

    def test_external_source_work_rejects_unsafe_location_and_mode(self):
        with tempfile.TemporaryDirectory() as directory:
            root, archive, initial_target_digest = self.root(directory)
            internal_work = archive.parent
            internal_identity = (
                internal_work.stat().st_dev, internal_work.stat().st_ino)
            with self.assertRaisesRegex(ValueError, "identity is invalid"):
                build._export_fixture_output(
                    root, initial_target_digest, self.environment,
                    available_bytes=build.MIN_FREE_AFTER_SAVE,
                    source_work=internal_work,
                    source_work_identity=internal_identity)

            work, work_identity = hosted.create_fixture_work(self.environment)
            try:
                initial_target_digest = self.docker_archive(
                    work / build.DOCKER_ARCHIVE_NAME)
                work.chmod(0o700)
                with self.assertRaisesRegex(ValueError, "changed or is unsafe"):
                    build._export_fixture_output(
                        root, initial_target_digest, self.environment,
                        available_bytes=build.MIN_FREE_AFTER_SAVE,
                        source_work=work,
                        source_work_identity=work_identity)
                self.assertFalse(
                    (root / ".cache/container-native-fixture-output").exists())
            finally:
                work.chmod(0o711)
                hosted.remove_fixture_work(
                    work, work_identity, self.environment)

    def test_external_source_work_rejects_replaced_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            root, _, _ = self.root(directory)
            work, work_identity = hosted.create_fixture_work(self.environment)
            original = work.with_name(work.name + "-original")
            try:
                work.rename(original)
                work.mkdir(mode=0o711)
                initial_target_digest = self.docker_archive(
                    work / build.DOCKER_ARCHIVE_NAME)
                with self.assertRaisesRegex(ValueError, "changed or is unsafe"):
                    build._export_fixture_output(
                        root, initial_target_digest, self.environment,
                        available_bytes=build.MIN_FREE_AFTER_SAVE,
                        source_work=work,
                        source_work_identity=work_identity)
                self.assertFalse(
                    (root / ".cache/container-native-fixture-output").exists())
            finally:
                if work.exists():
                    shutil.rmtree(work)
                original.rename(work)
                hosted.remove_fixture_work(
                    work, work_identity, self.environment)

    def test_external_source_work_rechecks_identity_after_source_read(self):
        with tempfile.TemporaryDirectory() as directory:
            root, _, _ = self.root(directory)
            work, work_identity = hosted.create_fixture_work(self.environment)
            original = work.with_name(work.name + "-original")
            initial_target_digest = self.docker_archive(
                work / build.DOCKER_ARCHIVE_NAME)
            load_image_inspect = build.load_image_inspect

            def replace_after_read(path):
                value = load_image_inspect(path)
                work.rename(original)
                work.mkdir(mode=0o711)
                return value

            try:
                with mock.patch.object(
                        build, "load_image_inspect",
                        side_effect=replace_after_read):
                    with self.assertRaisesRegex(
                            ValueError, "changed or is unsafe"):
                        build._export_fixture_output(
                            root, initial_target_digest, self.environment,
                            available_bytes=build.MIN_FREE_AFTER_SAVE,
                            source_work=work,
                            source_work_identity=work_identity)
                self.assertFalse(
                    (root / ".cache/container-native-fixture-output").exists())
            finally:
                if work.exists():
                    shutil.rmtree(work)
                original.rename(work)
                hosted.remove_fixture_work(
                    work, work_identity, self.environment)

    def test_builds_exact_two_file_false_claim_oci_from_current_run(self):
        with tempfile.TemporaryDirectory() as directory:
            root, _, initial_target_digest = self.root(directory)
            record = build._export_fixture_output(
                root, initial_target_digest, self.environment,
                available_bytes=build.MIN_FREE_AFTER_SAVE)
            output = root / ".cache/container-native-fixture-output"
            self.assertEqual(
                {path.name for path in output.iterdir()},
                {"manifest.json", inputs.ARCHIVE_NAME})
            manifest_raw = (output / "manifest.json").read_bytes()
            manifest = json.loads(manifest_raw)
            self.assertTrue(record["built"])
            for claim in (
                    "qualified", "container_qualified", "os_qualified",
                    "release_qualified", "signature_qualified"):
                self.assertFalse(record[claim])
                self.assertFalse(manifest[claim])
            self.assertEqual(manifest["source_commit"],
                             self.environment["GITHUB_SHA"])
            self.assertEqual(manifest["producer"], {
                "run_id": 812, "run_attempt": 2, "workflow_id": 77,
            })
            self.assertEqual(
                manifest["fixture_source"], inputs.load_fixture_pin(ROOT))
            self.assertEqual(manifest["archive"]["name"], inputs.ARCHIVE_NAME)
            self.assertEqual(
                manifest["archive"]["sha256"],
                inputs.sha256(output / inputs.ARCHIVE_NAME))
            self.assertEqual(
                manifest["image"]["repo_digest"],
                inputs.IMAGE_REPOSITORY + "@"
                + manifest["image"]["generated_target_digest"])
            self.assertEqual(
                manifest["tested_image"]["initial_target_digest"],
                initial_target_digest)
            self.assertEqual(len({
                manifest["tested_image"]["initial_target_digest"],
                manifest["tested_image"]["config_digest"],
                manifest["image"]["generated_target_digest"],
            }), 3)
            self.assertEqual(
                manifest["tested_image"]["initial_target_media_type"],
                build.OCI_MANIFEST_MEDIA_TYPE)
            self.assertEqual(
                manifest["tested_image"]["config_media_type"],
                build.OCI_CONFIG_MEDIA_TYPE)
            self.assertEqual(
                manifest["image"]["generated_target_media_type"],
                build.OCI_MANIFEST_MEDIA_TYPE)
            with tarfile.open(output / inputs.ARCHIVE_NAME, "r:gz") as generated:
                target = generated.extractfile(build._blob_name(
                    manifest["image"]["generated_target_digest"])).read()
            generated_manifest = json.loads(target)
            self.assertEqual(
                generated_manifest["annotations"][
                    build.SOURCE_TARGET_ANNOTATION], initial_target_digest)
            self.assertEqual(
                generated_manifest["annotations"]["org.symbi-os.test.manifest"],
                "preserved")
            self.assertEqual(
                generated_manifest["config"]["annotations"],
                {"org.symbi-os.test.config": "preserved"})
            self.assertEqual(
                generated_manifest["layers"][0]["annotations"],
                {"org.symbi-os.test.layer": "preserved"})
            verify = root / ".cache/verify-produced-oci"
            observed = unpack_oci(
                output / inputs.ARCHIVE_NAME, verify,
                manifest["image"]["generated_target_digest"],
                manifest["tested_image"]["config_digest"],
                max_bytes=build.MAX_PRODUCED_OCI_BYTES)
            self.assertEqual(
                observed["config_digest"],
                manifest["tested_image"]["config_digest"])
            self.assertFalse(observed["root_filesystem_extracted"])

    def test_rejects_wrong_run_repository_event_attempt_branch_or_status(self):
        mutations = (
            ("id", 813),
            ("run_attempt", 1),
            ("event", "pull_request"),
            ("head_sha", "5" * 40),
            ("head_branch", "other"),
            ("status", "completed"),
            ("conclusion", "success"),
            ("repository", {"id": 1, "full_name": "ThirdKeyAI/symbi-os"}),
            ("head_repository", {"id": 1, "full_name": "ThirdKeyAI/symbi-os"}),
        )
        for field, value in mutations:
            with self.subTest(field=field), tempfile.TemporaryDirectory() as directory:
                root, _, image_id = self.root(directory)
                changed = copy.deepcopy(self.metadata)
                changed[field] = value
                (root / ".cache/container-fixture-producer-run.json").write_text(
                    json.dumps(changed) + "\n")
                with self.assertRaises(ValueError):
                    build._export_fixture_output(
                        root, image_id, self.environment,
                        available_bytes=build.MIN_FREE_AFTER_SAVE)
                self.assertFalse(
                    (root / ".cache/container-native-fixture-output").exists())

    def test_rejects_inspect_descriptor_or_layer_diff_id_and_cleans_output(self):
        with tempfile.TemporaryDirectory() as directory:
            root, archive, initial_target_digest = self.root(directory)
            inspection = json.loads(
                archive.with_name("fixture-image-inspect.json").read_text())
            inspection[0]["Id"] = "sha256:" + "9" * 64
            archive.with_name("fixture-image-inspect.json").write_text(
                json.dumps(inspection) + "\n")
            with self.assertRaises(ValueError):
                build._export_fixture_output(
                    root, initial_target_digest, self.environment,
                    available_bytes=build.MIN_FREE_AFTER_SAVE)
            self.assertFalse(
                (root / ".cache/container-native-fixture-output").exists())
        with tempfile.TemporaryDirectory() as directory:
            root, archive, initial_target_digest = self.root(directory)
            inspection = json.loads(
                archive.with_name("fixture-image-inspect.json").read_text())
            inspection[0]["Descriptor"]["digest"] = "sha256:" + "7" * 64
            archive.with_name("fixture-image-inspect.json").write_text(
                json.dumps(inspection) + "\n")
            with self.assertRaises(ValueError):
                build._export_fixture_output(
                    root, initial_target_digest, self.environment,
                    available_bytes=build.MIN_FREE_AFTER_SAVE)
            self.assertFalse(
                (root / ".cache/container-native-fixture-output").exists())
        with tempfile.TemporaryDirectory() as directory:
            root, archive, _ = self.root(directory)
            initial_target_digest = self.docker_archive(
                archive, inspect_target="sha256:" + "6" * 64)
            with self.assertRaisesRegex(ValueError, "index target"):
                build._export_fixture_output(
                    root, initial_target_digest, self.environment,
                    available_bytes=build.MIN_FREE_AFTER_SAVE)
            self.assertFalse(
                (root / ".cache/container-native-fixture-output").exists())
        with tempfile.TemporaryDirectory() as directory:
            root, archive, _ = self.root(directory)
            initial_target_digest = self.docker_archive(
                archive, diff_id="sha256:" + "8" * 64)
            with self.assertRaises(ValueError):
                build._export_fixture_output(
                    root, initial_target_digest, self.environment,
                    available_bytes=build.MIN_FREE_AFTER_SAVE)
            self.assertFalse(
                (root / ".cache/container-native-fixture-output").exists())

    def test_rejects_duplicate_or_special_docker_archive_member(self):
        for option in ("duplicate", "unsafe"):
            with self.subTest(option=option), tempfile.TemporaryDirectory() as directory:
                root, archive, _ = self.root(directory)
                image_id = self.docker_archive(
                    archive, **{option: True})
                with self.assertRaises(ValueError):
                    build._export_fixture_output(
                        root, image_id, self.environment,
                        available_bytes=build.MIN_FREE_AFTER_SAVE)
                self.assertFalse(
                    (root / ".cache/container-native-fixture-output").exists())

    def test_disk_gate_precedes_archive_inspection_and_output(self):
        with tempfile.TemporaryDirectory() as directory:
            root, archive, image_id = self.root(directory)
            archive.write_bytes(b"not a tar")
            with self.assertRaisesRegex(ValueError, "space"):
                build._export_fixture_output(
                    root, image_id, self.environment,
                    available_bytes=build.MIN_FREE_AFTER_SAVE - 1)
            self.assertFalse(
                (root / ".cache/container-native-fixture-output").exists())

    def test_repeated_layer_blob_is_emitted_once_but_described_twice(self):
        with tempfile.TemporaryDirectory() as directory:
            root, archive, _ = self.root(directory)
            tested_descriptor = self.docker_archive(
                archive, repeat_layer=True)
            record = build._export_fixture_output(
                root, tested_descriptor, self.environment,
                available_bytes=build.MIN_FREE_AFTER_SAVE)
            output = root / ".cache/container-native-fixture-output"
            verify = root / ".cache/verify-repeated-layer"
            observed = unpack_oci(
                output / inputs.ARCHIVE_NAME, verify,
                record["image"]["generated_target_digest"],
                record["tested_image"]["config_digest"],
                max_bytes=build.MAX_PRODUCED_OCI_BYTES)
            self.assertEqual(observed["layers"], 2)
            self.assertEqual(observed["blobs"], 3)

    def test_gzip_layer_is_bounded_by_uncompressed_diff_id_and_preserved(self):
        with tempfile.TemporaryDirectory() as directory:
            root, archive, _ = self.root(directory)
            initial_target_digest = self.docker_archive(
                archive, compressed=True)
            inspected = build.inspect_docker_archive(
                archive, initial_target_digest,
                build.load_image_inspect(
                    archive.with_name("fixture-image-inspect.json")))
            self.assertEqual(
                inspected["layers"][0]["descriptor"]["mediaType"],
                "application/vnd.oci.image.layer.v1.tar+gzip")
            record = build._export_fixture_output(
                root, initial_target_digest, self.environment,
                available_bytes=build.MIN_FREE_AFTER_SAVE)
            output = root / ".cache/container-native-fixture-output"
            with tarfile.open(output / inputs.ARCHIVE_NAME, "r:gz") as generated:
                raw = generated.extractfile(build._blob_name(
                    record["image"]["generated_target_digest"])).read()
            generated_manifest = json.loads(raw)
            self.assertEqual(
                generated_manifest["layers"],
                [inspected["layers"][0]["descriptor"]])

    def test_docker_schema2_gzip_layer_in_oci_manifest_is_verified(self):
        with tempfile.TemporaryDirectory() as directory:
            root, archive, _ = self.root(directory)
            initial_target_digest = self.docker_archive(
                archive, compressed=True,
                layer_media_type=build.DOCKER_SCHEMA2_GZIP_LAYER_MEDIA_TYPE)
            inspected = build.inspect_docker_archive(
                archive, initial_target_digest,
                build.load_image_inspect(
                    archive.with_name("fixture-image-inspect.json")))
            descriptor = inspected["layers"][0]["descriptor"]
            self.assertEqual(
                descriptor["mediaType"],
                build.DOCKER_SCHEMA2_GZIP_LAYER_MEDIA_TYPE)
            record = build._export_fixture_output(
                root, initial_target_digest, self.environment,
                available_bytes=build.MIN_FREE_AFTER_SAVE)
            output = root / ".cache/container-native-fixture-output"
            with tarfile.open(output / inputs.ARCHIVE_NAME, "r:gz") as generated:
                raw = generated.extractfile(build._blob_name(
                    record["image"]["generated_target_digest"])).read()
            generated_manifest = json.loads(raw)
            self.assertEqual(generated_manifest["layers"], [descriptor])

    def test_rejects_similar_unrecognized_docker_layer_media_type(self):
        with tempfile.TemporaryDirectory() as directory:
            root, archive, _ = self.root(directory)
            initial_target_digest = self.docker_archive(
                archive, compressed=True,
                layer_media_type=(
                    "application/vnd.docker.image.rootfs.diff.tar"))
            with self.assertRaisesRegex(
                    ValueError, "layer descriptor is malformed or unsupported"):
                build._export_fixture_output(
                    root, initial_target_digest, self.environment,
                    available_bytes=build.MIN_FREE_AFTER_SAVE)
            self.assertFalse(
                (root / ".cache/container-native-fixture-output").exists())

    def test_rejects_unreferenced_blob_and_wrong_descriptor_size(self):
        for options in ({"extra_blob": True}, {"layer_size_delta": 1}):
            with self.subTest(options=options), \
                    tempfile.TemporaryDirectory() as directory:
                root, archive, _ = self.root(directory)
                initial_target_digest = self.docker_archive(archive, **options)
                with self.assertRaises(ValueError):
                    build._export_fixture_output(
                        root, initial_target_digest, self.environment,
                        available_bytes=build.MIN_FREE_AFTER_SAVE)
                self.assertFalse(
                    (root / ".cache/container-native-fixture-output").exists())

    def test_compressed_writer_and_aggregate_bounds_stop_before_overflow(self):
        output = io.BytesIO()
        bounded = build._BoundedWriter(output, 3)
        self.assertEqual(bounded.write(b"abc"), 3)
        with self.assertRaisesRegex(ValueError, "compressed bound"):
            bounded.write(b"d")
        with tempfile.TemporaryDirectory() as directory:
            root, archive, initial_target_digest = self.root(directory)
            inspected = build.inspect_docker_archive(
                archive, initial_target_digest,
                build.load_image_inspect(
                    archive.with_name("fixture-image-inspect.json")))
            inspected["layers"][0]["descriptor"]["size"] = (
                build.MAX_PRODUCED_OCI_BYTES)
            target = root / ".cache/oversized.oci.tar.gz"
            with self.assertRaisesRegex(ValueError, "expanded"):
                build.write_oci_archive(archive, target, inspected)
            self.assertFalse(target.exists())

    def test_committed_artifact_ready_preflight_binds_reviewed_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            root, _, _ = self.root(directory)
            result = build.preflight_fixture_output(root)
            self.assertEqual(result, {
                "ready": True,
                "execution": {
                    "authorized": True,
                    "network": "none",
                    "offline_install": True,
                    "fixture_profiles": 6,
                    "deterministic_export": True,
                    "remove_before_cold_load": True,
                },
                "cold_load": {
                    "required": True,
                    "timing": "same-run",
                    "network": "none",
                    "reference": "manifest-digest",
                    "repository": inputs.IMAGE_REPOSITORY,
                },
                "evidence_review": {
                    "state": "reviewed",
                    "workflow": {
                        "id": 430851146,
                        "path": inputs.PRODUCER_WORKFLOW,
                    },
                    "producer": {
                        "run_id": 46329760399,
                        "run_attempt": 1,
                        "event": "workflow_dispatch",
                        "head_sha": (
                            "5b054aaa5eccc81705c34b8980ee08c6753ead8b"),
                        "head_branch": (
                            "card/P0-05-native-fixture-artifact"),
                        "status": "completed",
                        "conclusion": "success",
                    },
                    "artifact": {
                        "id": 15337068738,
                        "name": "container-fixture-evidence",
                        "bytes": 4400813,
                        "sha256": (
                            "57f8f41d830dbb4434de494126c65d9a58b887cda6ea6fbe"
                            "7360a43631191569"),
                    },
                    "result_sha256": (
                        "140d333bcddf1faae00b042e769bf23dc85ea86aa8a49dc82"
                        "d18642bcdc14dc9"),
                },
                "artifact_upload": {
                    "enabled": True,
                    "approval": "reviewed-hosted-success",
                    "name": inputs.ARTIFACT_NAME,
                },
            })

    def test_artifact_ready_preflight_requires_the_exact_selected_package_lock(self):
        with tempfile.TemporaryDirectory() as directory:
            root, _, _ = self.root(directory)
            package_lock = (
                root / "image/container/ubuntu-fixture-packages.lock.json")
            package_lock.write_bytes(package_lock.read_bytes() + b"\n")
            with self.assertRaisesRegex(
                    ValueError, "selected package lock differs"):
                build.preflight_fixture_output(root)

            package_lock.write_bytes(
                (ROOT / "image/container/ubuntu-fixture-packages.lock.json")
                .read_bytes())
            record = json.loads(package_lock.read_text())
            record["selected"] = False
            package_lock.write_text(json.dumps(record, indent=2) + "\n")
            with self.assertRaisesRegex(
                    ValueError, "offline-ubuntu-package-selection"):
                build.preflight_fixture_output(root)

    def test_artifact_ready_prerequisite_rejects_claims_or_changed_review(self):
        mutations = (
            (("selected",), True),
            (("built",), True),
            (("qualified",), True),
            (("container_qualified",), True),
            (("signature_qualified",), True),
            (("os_qualified",), True),
            (("release_qualified",), True),
            (("artifact_upload", "enabled"), False),
            (("artifact_upload", "enabled"), 0),
            (("artifact_upload", "approval"), "approved"),
            (("evidence_review", "state"), "pending"),
            (("evidence_review", "producer", "run_id"), 46329760400),
            (("evidence_review", "artifact", "sha256"), "0" * 64),
            (("evidence_review", "result_sha256"), "0" * 64),
            (("cold_load", "required"), 1),
            (("cold_load", "timing"), "pre-existing"),
            (("execution", "authorized"), 1),
            (("execution", "fixture_profiles"), 6.0),
            (("execution", "network"), "default"),
            (("limits", "producer_cpu"), True),
        )
        for path, value in mutations:
            with self.subTest(path=path), tempfile.TemporaryDirectory() as directory:
                root, _, _ = self.root(directory)
                prerequisite = (
                    root / "image/container/native-fixture-build.lock.json")
                record = json.loads(prerequisite.read_text())
                target = record
                for name in path[:-1]:
                    target = target[name]
                target[path[-1]] = value
                prerequisite.write_text(json.dumps(record, indent=2) + "\n")
                with self.assertRaisesRegex(
                        ValueError,
                        "prerequisite.*changed|made a claim|"
                        "reviewed native fixture evidence or upload authorization "
                        "changed"):
                    build.preflight_fixture_output(root)

    def test_artifact_ready_requires_exact_review_and_validates_generated_output(self):
        with tempfile.TemporaryDirectory() as directory:
            root, _, initial_target_digest = self.root(directory)
            self.enable_artifact_ready(root)
            record = build._export_fixture_output(
                root, initial_target_digest, self.environment,
                available_bytes=build.MIN_FREE_AFTER_SAVE)
            self.assertTrue(record["built"])
            receipt = self.producer_receipt(
                root, initial_target_digest, record)
            publication_root = self.publication_root(root)
            state = build.artifact_upload_state(
                root, self.environment, receipt["path"], publication_root)
            self.assertTrue(state["ready"])
            self.assertIsNone(state["blocker"])
            self.assertEqual(state["archive_sha256"], record["archive"]["sha256"])
            self.assertEqual(state["archive_bytes"], record["archive"]["bytes"])
            output = root / ".cache/container-native-fixture-output"
            self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o755)
            self.assertEqual(
                Path(state["path"]).parent, publication_root)
            self.assertEqual(
                state["publication"]["members"][inputs.ARCHIVE_NAME]
                ["ctime_ns"],
                Path(state["path"], inputs.ARCHIVE_NAME).stat().st_ctime_ns)

            (output / "manifest.json").write_bytes(b"{}\n")
            with self.assertRaises(ValueError):
                build.artifact_upload_state(
                    root, self.environment, receipt["path"], publication_root)

    def test_artifact_ready_rejects_self_consistent_non_oci_archive(self):
        with tempfile.TemporaryDirectory() as directory:
            root, _, initial_target_digest = self.root(directory)
            self.enable_artifact_ready(root)
            record = build._export_fixture_output(
                root, initial_target_digest, self.environment,
                available_bytes=build.MIN_FREE_AFTER_SAVE)
            receipt = self.producer_receipt(
                root, initial_target_digest, record)
            output = root / ".cache/container-native-fixture-output"
            archive_path = output / inputs.ARCHIVE_NAME
            invalid = b"not an OCI archive"
            archive_path.write_bytes(invalid)
            archive_path.chmod(0o644)
            manifest_path = output / "manifest.json"
            manifest = json.loads(manifest_path.read_text())
            manifest["archive"].update(
                bytes=len(invalid), sha256=digest(invalid))
            manifest_path.write_text(json.dumps(manifest, indent=2) + "\n")

            with self.assertRaisesRegex(
                    ValueError, "archive differs from producer receipt"):
                build.artifact_upload_state(
                    root, self.environment, receipt["path"],
                    self.publication_root(root))

    def test_artifact_ready_rejects_same_size_private_copy_replacement(self):
        with tempfile.TemporaryDirectory() as directory:
            root, _, initial_target_digest = self.root(directory)
            self.enable_artifact_ready(root)
            record = build._export_fixture_output(
                root, initial_target_digest, self.environment,
                available_bytes=build.MIN_FREE_AFTER_SAVE)
            receipt = self.producer_receipt(
                root, initial_target_digest, record)
            real_unpack = build.unpack_oci

            def replace_private_copy_then_unpack(archive, *args, **kwargs):
                private_path = Path(os.readlink(
                    f"/proc/self/fd/{archive.fileno()}"))
                replacement = private_path.with_name("replacement.oci.tar.gz")
                replacement.write_bytes(b"x" * os.fstat(archive.fileno()).st_size)
                replacement.chmod(0o400)
                replacement.replace(private_path)
                return real_unpack(archive, *args, **kwargs)

            with mock.patch.object(
                    build, "unpack_oci",
                    side_effect=replace_private_copy_then_unpack):
                with self.assertRaisesRegex(
                        ValueError, "bound native fixture archive changed"):
                    build.artifact_upload_state(
                        root, self.environment, receipt["path"],
                        self.publication_root(root))

    def test_artifact_ready_rejects_coherent_alternate_oci_and_manifest(self):
        with tempfile.TemporaryDirectory() as directory:
            root, _, initial_target_digest = self.root(directory)
            self.enable_artifact_ready(root)
            original = build._export_fixture_output(
                root, initial_target_digest, self.environment,
                available_bytes=build.MIN_FREE_AFTER_SAVE)
            receipt = self.producer_receipt(
                root, initial_target_digest, original)

            alternate_root, alternate_archive, _ = self.root(
                root / "alternate")
            alternate_target = self.docker_archive(
                alternate_archive, compressed=True)
            alternate = build._export_fixture_output(
                alternate_root, alternate_target, self.environment,
                available_bytes=build.MIN_FREE_AFTER_SAVE)
            self.assertNotEqual(
                alternate["image"]["generated_target_digest"],
                original["image"]["generated_target_digest"])
            output = root / ".cache/container-native-fixture-output"
            alternate_output = (
                alternate_root / ".cache/container-native-fixture-output")
            for name in ("manifest.json", inputs.ARCHIVE_NAME):
                shutil.copyfile(alternate_output / name, output / name)

            with self.assertRaisesRegex(
                    ValueError, "selected producer output|producer receipt"):
                build.artifact_upload_state(
                    root, self.environment, receipt["path"],
                    self.publication_root(root))

    def test_artifact_ready_rejects_in_place_source_change_with_restored_mtime(self):
        with tempfile.TemporaryDirectory() as directory:
            root, _, initial_target_digest = self.root(directory)
            self.enable_artifact_ready(root)
            record = build._export_fixture_output(
                root, initial_target_digest, self.environment,
                available_bytes=build.MIN_FREE_AFTER_SAVE)
            receipt = self.producer_receipt(
                root, initial_target_digest, record)
            output_archive = (
                root / ".cache/container-native-fixture-output"
                / inputs.ARCHIVE_NAME)
            original = output_archive.stat()
            real_unpack = build.unpack_oci

            def mutate_source_then_unpack(archive, *args, **kwargs):
                with output_archive.open("r+b", buffering=0) as stream:
                    first = stream.read(1)
                    stream.seek(0)
                    stream.write(bytes([first[0] ^ 1]))
                    os.fsync(stream.fileno())
                os.utime(
                    output_archive,
                    ns=(original.st_atime_ns, original.st_mtime_ns))
                self.assertEqual(
                    output_archive.stat().st_mtime_ns,
                    original.st_mtime_ns)
                self.assertEqual(output_archive.stat().st_size, original.st_size)
                return real_unpack(archive, *args, **kwargs)

            publication_root = self.publication_root(root)
            with mock.patch.object(
                    build, "unpack_oci", side_effect=mutate_source_then_unpack):
                with self.assertRaisesRegex(
                        ValueError, "bound native fixture archive changed"):
                    build.artifact_upload_state(
                        root, self.environment, receipt["path"],
                        publication_root)
            self.assertEqual(list(publication_root.iterdir()), [])

    def test_artifact_ready_returns_stable_publication_after_output_mutation(self):
        with tempfile.TemporaryDirectory() as directory:
            root, _, initial_target_digest = self.root(directory)
            self.enable_artifact_ready(root)
            record = build._export_fixture_output(
                root, initial_target_digest, self.environment,
                available_bytes=build.MIN_FREE_AFTER_SAVE)
            receipt = self.producer_receipt(
                root, initial_target_digest, record)
            state = build.artifact_upload_state(
                root, self.environment, receipt["path"],
                self.publication_root(root))
            published = Path(state["path"])
            published_archive = published / inputs.ARCHIVE_NAME
            before = published_archive.stat()

            output = root / ".cache/container-native-fixture-output"
            (output / "manifest.json").write_text("{}\n")
            (output / inputs.ARCHIVE_NAME).write_bytes(
                b"x" * record["archive"]["bytes"])

            self.assertNotEqual(published, output)
            with published_archive.open("rb") as stream:
                self.assertEqual(
                    hashlib.file_digest(stream, "sha256").hexdigest(),
                    state["archive_sha256"])
            self.assertEqual(build._file_identity(published_archive.stat()),
                             build._file_identity(before))

    def test_current_review_requires_current_receipt_before_upload(self):
        with tempfile.TemporaryDirectory() as directory:
            root, _, _ = self.root(directory)
            preflight = build.preflight_fixture_output(root)
            self.assertEqual(
                preflight["artifact_upload"],
                build.READY_ARTIFACT_UPLOAD_POLICY)
            with self.assertRaisesRegex(
                    ValueError, "requires the current producer receipt"):
                build.artifact_upload_state(root, self.environment)

            result = root / "result.json"
            result.write_text(json.dumps({
                "native_fixture": {
                    "artifact_upload": {
                        "ready": False,
                        "blocker": "pending-evidence-review",
                    },
                },
            }) + "\n")
            self.assertIsNone(build.publication_handoff_path(
                root, result, self.environment))

    def test_hosted_producer_wires_reviewed_conditional_upload_after_evidence(self):
        check = (ROOT / "image/container/hosted/check.py").read_text()
        wrapper = (ROOT / "scripts/check-container-fixtures.sh").read_text()
        workflow = (ROOT / ".github/workflows/container-fixtures.yml").read_text()
        self.assertIn("native_fixture_build.build_fixture_output", check)
        self.assertIn(
            "source_work=work, source_work_identity=work_identity", check)
        self.assertIn("cold-load-fixture-image", check)
        self.assertIn("cold-prove-fixture-image-absent", check)
        self.assertIn("native_fixture_build.record_producer_receipt", check)
        self.assertIn("native_fixture_build.artifact_upload_state", check)
        self.assertLess(
            check.index("cold-prove-fixture-image-absent"),
            check.index("cold-load-fixture-image"),
        )
        self.assertNotIn("PRODUCE_NATIVE_FIXTURE=", wrapper)
        self.assertIn("native_fixture_build --root . preflight", workflow)
        upload_action = (
            "actions/upload-artifact@"
            "ea165f8d65b6e75b540449e92b4886f43607fa02")
        native_upload = """\
      - name: Retain exact reviewed native fixture OCI
        if: ${{ steps.fixture_run.outputs.native_fixture_upload_ready == 'true' }}
        uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02 # v4.6.2
        with:
          name: container-native-fixture-image
          path: ${{ steps.fixture_run.outputs.native_fixture_upload_path }}
          retention-days: 14
          if-no-files-found: error
          compression-level: 0
"""
        self.assertEqual(workflow.count(upload_action), 2)
        self.assertEqual(workflow.count(native_upload), 1)
        self.assertEqual(workflow.count(inputs.ARTIFACT_NAME), 1)
        self.assertEqual(
            workflow.count(
                "steps.fixture_run.outputs.native_fixture_upload_ready == "
                "'true'"),
            1)
        self.assertEqual(
            workflow.count(
                "steps.fixture_run.outputs.native_fixture_upload_path"),
            1)
        self.assertLess(
            workflow.index("id: fixture_run"),
            workflow.index("Retain only public qualification evidence"))
        self.assertLess(
            workflow.index("Retain only public qualification evidence"),
            workflow.index("Retain exact reviewed native fixture OCI"))
        self.assertIn("publication-handoff", wrapper)
        self.assertIn("native_fixture_upload_path", wrapper)
        self.assertNotIn("upload-artifact", wrapper)
        self.assertIn("for backend in ('runc', 'runsc'):", check)
        ordered_gates = (
            "exported = native_fixture_build.build_fixture_output(",
            "run('cold-remove-fixture-image'",
            "'cold-prove-fixture-image-absent'",
            "cold_absence = require_cold_image_absent(",
            "run('cold-load-fixture-image'",
            "'cold-inspect-fixture-image'",
            "producer_receipt = native_fixture_build.record_producer_receipt(",
            "artifact_upload = native_fixture_build.artifact_upload_state(",
            "record['passed'] = True",
        )
        positions = [check.index(gate) for gate in ordered_gates]
        self.assertEqual(positions, sorted(positions))

    def test_hosted_security_gates_survive_optimized_python(self):
        for relative in (
                "image/container/hosted/check.py",
                "image/container/hosted/run_fixtures.py",
                "image/container/upstream/check_workspace.py"):
            with self.subTest(path=relative):
                tree = ast.parse((ROOT / relative).read_text(), filename=relative)
                self.assertFalse(any(
                    isinstance(node, ast.Assert) for node in ast.walk(tree)))

    def test_cold_absence_requires_exact_digest_bound_docker_response(self):
        expected_digest = 'sha256:' + '1' * 64
        command = ['docker', 'image', 'inspect', expected_digest]
        stderr = (
            'Error response from daemon: No such image: '
            + expected_digest + '\n')
        valid = subprocess.CompletedProcess(
            command, 1, '[]\n', stderr)
        self.assertEqual(
            hosted.require_cold_image_absent(valid, expected_digest), {
                "tested_target_digest": expected_digest,
                "tested_target_removed": True,
                "tested_target_absent": True,
            })

        wrong_digest = 'sha256:' + '2' * 64
        cases = {
            'daemon unavailable': subprocess.CompletedProcess(
                command, 1, '[]\n',
                'Cannot connect to the Docker daemon at unix:///docker.sock\n'),
            'wrong stderr digest': subprocess.CompletedProcess(
                command, 1, '[]\n', stderr.replace(
                    expected_digest, wrong_digest)),
            'exit 125': subprocess.CompletedProcess(command, 125, '[]\n', stderr),
            'signal exit': subprocess.CompletedProcess(command, -9, '[]\n', stderr),
            'empty stdout': subprocess.CompletedProcess(command, 1, '', stderr),
            'whitespace stdout': subprocess.CompletedProcess(
                command, 1, ' \n', stderr),
            'malformed stdout': subprocess.CompletedProcess(command, 1, '[', stderr),
            'nonempty stdout': subprocess.CompletedProcess(
                command, 1, '[{"Id":"' + wrong_digest + '"}]\n', stderr),
            'appended stdout': subprocess.CompletedProcess(
                command, 1, '[]\n{}\n', stderr),
            'bytes stdout': subprocess.CompletedProcess(command, 1, b'[]\n', stderr),
            'bytes stderr': subprocess.CompletedProcess(
                command, 1, '[]\n', stderr.encode()),
            'missing stderr': subprocess.CompletedProcess(command, 1, '[]\n', ''),
            'extra stderr': subprocess.CompletedProcess(
                command, 1, '[]\n', stderr + 'extra\n'),
            'missing stderr newline': subprocess.CompletedProcess(
                command, 1, '[]\n', stderr.rstrip('\n')),
            'wrong arguments': subprocess.CompletedProcess(
                ['docker', 'image', 'inspect', wrong_digest], 1, '[]\n', stderr),
            'extra argument': subprocess.CompletedProcess(
                command + ['--format=json'], 1, '[]\n', stderr),
        }
        for name, result in cases.items():
            with self.subTest(name=name), self.assertRaises(ValueError):
                hosted.require_cold_image_absent(result, expected_digest)

        for digest_value in (
                wrong_digest.upper(), 'sha256:' + '1' * 63,
                'sha512:' + '1' * 64, None):
            with self.subTest(digest=digest_value), self.assertRaises(ValueError):
                hosted.require_cold_image_absent(valid, digest_value)

    def test_hosted_daemon_uses_attempt_namespaces_and_containerd_store(self):
        environment = {
            "GITHUB_RUN_ID": "812",
            "GITHUB_RUN_ATTEMPT": "2",
        }
        namespaces = hosted.docker_namespaces(environment)
        self.assertEqual(namespaces, (
            "symbi-fixtures-run-812-attempt-2",
            "plugins.symbi-fixtures-run-812-attempt-2",
        ))
        configuration = hosted.docker_daemon_configuration(
            Path("/bounded/work"), Path("/bounded/runsc"),
            Path("/sys/fs/cgroup/symbi-container-fixtures-812.service"),
            environment)
        self.assertEqual(
            configuration["features"], {"containerd-snapshotter": True})
        self.assertEqual(configuration["containerd-namespace"], namespaces[0])
        self.assertEqual(configuration["runtimes"], {
            "runsc": {
                "path": "/bounded/runsc",
                "runtimeArgs": ["--gofer-network-namespace=new"],
            },
        })
        self.assertNotIn("containerd-plugins-namespace", configuration)
        self.assertNotIn("containerd-plugin-namespace", configuration)
        self.assertNotEqual(namespaces[0], namespaces[1])
        self.assertNotIn("moby", namespaces)
        config_path = Path("/bounded/daemon.json")
        self.assertEqual(hosted.docker_daemon_argv(
            config_path, namespaces[1], validate=True), [
                "dockerd", "--validate", "--config-file",
                str(config_path), "--containerd-plugins-namespace",
                namespaces[1],
            ])
        self.assertEqual(hosted.docker_daemon_argv(
            config_path, namespaces[1]), [
                "dockerd", "--config-file", str(config_path),
                "--containerd-plugins-namespace", namespaces[1],
            ])
        for field, value in (
                ("GITHUB_RUN_ID", "0"),
                ("GITHUB_RUN_ID", "0812"),
                ("GITHUB_RUN_ATTEMPT", "2.0"),
                ("GITHUB_RUN_ATTEMPT", 2)):
            changed = dict(environment)
            changed[field] = value
            with self.subTest(field=field, value=value), self.assertRaises(
                    ValueError):
                hosted.docker_namespaces(changed)

    def test_hosted_daemon_requires_exact_snapshotter_driver_row(self):
        namespaces = (
            "symbi-fixtures-run-812-attempt-2",
            "plugins.symbi-fixtures-run-812-attempt-2",
        )
        valid = {
            "Driver": "overlayfs",
            "DriverStatus": [
                ["driver-type", hosted.CONTAINERD_SNAPSHOTTER_DRIVER],
                ["Backing Filesystem", "extfs"],
            ],
            "Containerd": {"Namespaces": {
                "Containers": namespaces[0],
                "Plugins": namespaces[1],
            }},
        }
        self.assertEqual(
            hosted.require_containerd_snapshotter(
                json.dumps(valid), namespaces), valid)
        failures = (
            ({}, namespaces),
            ({**valid, "DriverStatus": []}, namespaces),
            ({**valid, "DriverStatus": [
                ["driver-type", "io.containerd.snapshotter.v2"],
            ]}, namespaces),
            ({**valid, "DriverStatus": [
                ["driver-type", hosted.CONTAINERD_SNAPSHOTTER_DRIVER],
                ["driver-type", hosted.CONTAINERD_SNAPSHOTTER_DRIVER],
            ]}, namespaces),
            ({**valid, "DriverStatus": [["driver-type"]]}, namespaces),
            ({key: value for key, value in valid.items()
              if key != "Containerd"}, namespaces),
            ({**valid, "Containerd": {"Namespaces": {
                "Containers": "moby", "Plugins": "plugins.moby",
            }}}, namespaces),
            ({**valid, "Containerd": {"Namespaces": {
                "Containers": namespaces[0], "Plugins": "plugins.moby",
            }}}, namespaces),
            ({**valid, "Containerd": {"Namespaces": []}}, namespaces),
            (valid, (namespaces[0], namespaces[0])),
        )
        for info, expected in failures:
            with self.subTest(info=info, expected=expected), self.assertRaises(
                    ValueError):
                hosted.require_containerd_snapshotter(
                    json.dumps(info), expected)

    def test_hosted_save_space_gate_precedes_and_blocks_docker_save(self):
        calls = []

        def fake_run(*args, **kwargs):
            calls.append((args, kwargs))

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            work = root / ".cache/container-fixture-work"
            work.mkdir(parents=True)
            target = "sha256:" + "1" * 64
            environment = {"DOCKER_HOST": "unix:///var/run/docker.sock"}
            with self.assertRaisesRegex(ValueError, "pre-save working space"):
                hosted.save_native_fixture_image(
                    fake_run, root, work, target, environment,
                    available_bytes=build.MIN_FREE_BEFORE_SAVE - 1)
            self.assertEqual(calls, [])
            archive = hosted.save_native_fixture_image(
                fake_run, root, work, target, environment,
                available_bytes=build.MIN_FREE_BEFORE_SAVE)
            self.assertEqual(
                archive, work / build.DOCKER_ARCHIVE_NAME)
            self.assertEqual(calls, [(('fixture-image-save', [
                'docker', 'image', 'save', '--output', str(archive), target,
            ], 900), {'env': environment})])

    def test_clean_wrapper_forwards_exact_exporter_identity_and_rejects_omissions(self):
        wrapper = (ROOT / "scripts/check-container-fixtures.sh").read_text()
        start = wrapper.index("/usr/bin/env -i")
        end = wrapper.index("PYTHONDONTWRITEBYTECODE=1", start)
        tokens = shlex.split(wrapper[start:end].replace("\\\n", " "))
        self.assertEqual(tokens[:2], ["/usr/bin/env", "-i"])
        pairs = [token.split("=", 1) for token in tokens[2:]]
        assignments = dict(pairs)
        self.assertEqual(len(assignments), len(pairs))
        forwarded = {
            key: value for key, value in assignments.items()
            if key.startswith("GITHUB_") or key == "RUNNER_ENVIRONMENT"
        }
        expected = {
            "GITHUB_ACTIONS": "true",
            "RUNNER_ENVIRONMENT": "github-hosted",
            "GITHUB_EVENT_NAME": "$GITHUB_EVENT_NAME",
            "GITHUB_REPOSITORY": "$GITHUB_REPOSITORY",
            "GITHUB_SHA": "$GITHUB_SHA",
            "GITHUB_RUN_ID": "$GITHUB_RUN_ID",
            "GITHUB_RUN_ATTEMPT": "$GITHUB_RUN_ATTEMPT",
            "GITHUB_REF_NAME": "$GITHUB_REF_NAME",
        }
        self.assertEqual(forwarded, expected)
        clean_environment = {
            key: (self.environment[value[1:]] if value.startswith("$") else value)
            for key, value in forwarded.items()
        }
        self.assertEqual(
            build.validate_producer_identity(clean_environment, self.metadata),
            {
                "source_commit": self.environment["GITHUB_SHA"],
                "run_id": 812, "run_attempt": 2, "workflow_id": 77,
            })
        for field in sorted(expected):
            missing = dict(clean_environment)
            missing.pop(field)
            with self.subTest(field=field), self.assertRaisesRegex(
                    ValueError, "exact manual hosted identity"):
                build.validate_producer_identity(missing, self.metadata)

        alias_environment = dict(clean_environment)
        alias_environment["GITHUB_RUN_ATTEMPT"] = "1"
        alias_metadata = copy.deepcopy(self.metadata)
        alias_metadata["run_attempt"] = True
        with self.assertRaisesRegex(ValueError, "producer metadata changed"):
            build.validate_producer_identity(
                alias_environment, alias_metadata)

    def test_fixture_account_creation_cleans_post_useradd_validation_failure(self):
        calls = []

        def run(command, **arguments):
            calls.append((command, arguments))
            return SimpleNamespace(returncode=0)

        with mock.patch.object(
                hosted.pwd, "getpwnam",
                side_effect=[KeyError(), SimpleNamespace(pw_uid=0)]), \
                mock.patch.object(hosted.subprocess, "run", side_effect=run):
            with self.assertRaisesRegex(ValueError, "not non-root"):
                hosted.create_fixture_account(self.environment)
        self.assertEqual(calls[0][0][0], "/usr/sbin/useradd")
        self.assertEqual(calls[1][0][0], "/usr/sbin/userdel")
        self.assertEqual(calls[1][0][-1], calls[0][0][-1])
        self.assertEqual(calls[1][1], {"check": False, "timeout": 30})

    def test_clean_fixture_account_gets_bounded_exit_grace_without_kill(self):
        account = SimpleNamespace(pw_uid=1234)
        live = SimpleNamespace(returncode=0, stdout="321\n", stderr="")
        absent = SimpleNamespace(returncode=1, stdout="", stderr="")
        with mock.patch.object(
                hosted.subprocess, "run", side_effect=[live, absent]) as run, \
                mock.patch.object(hosted.time, "sleep") as sleep:
            hosted.quiesce_fixture_account(account, require_clean=True)
        self.assertEqual([call.args[0][0] for call in run.call_args_list], [
            "/usr/bin/pgrep", "/usr/bin/pgrep",
        ])
        sleep.assert_called_once_with(hosted.FIXTURE_ACCOUNT_POLL_SECONDS)

    def test_persistent_fixture_account_process_is_killed_and_rejected(self):
        account = SimpleNamespace(pw_uid=1234)
        live = SimpleNamespace(returncode=0, stdout="321\n", stderr="")
        killed = SimpleNamespace(returncode=0, stdout=None, stderr=None)
        absent = SimpleNamespace(returncode=1, stdout="", stderr="")
        with mock.patch.object(
                hosted.subprocess, "run",
                side_effect=[live, live, killed, absent]) as run, \
                mock.patch.object(
                    hosted.time, "monotonic",
                    side_effect=[10.0, 10.5, 11.0, 12.0]), \
                mock.patch.object(hosted.time, "sleep"):
            with self.assertRaisesRegex(
                    ValueError, "left a background process"):
                with mock.patch.object(
                        hosted, "FIXTURE_ACCOUNT_EXIT_GRACE_SECONDS", 1):
                    hosted.quiesce_fixture_account(account, require_clean=True)
        self.assertEqual([call.args[0][0] for call in run.call_args_list], [
            "/usr/bin/pgrep", "/usr/bin/pgrep", "/usr/bin/pkill",
            "/usr/bin/pgrep",
        ])

    def test_fixture_account_kill_polls_through_transient_process_visibility(self):
        account = SimpleNamespace(pw_uid=1234)
        killed = SimpleNamespace(returncode=0, stdout=None, stderr=None)
        live = SimpleNamespace(returncode=0, stdout="321\n", stderr="")
        absent = SimpleNamespace(returncode=1, stdout="", stderr="")
        with mock.patch.object(
                hosted.subprocess, "run",
                side_effect=[killed, live, absent]) as run, \
                mock.patch.object(
                    hosted.time, "monotonic", side_effect=[10.0, 10.5]), \
                mock.patch.object(hosted.time, "sleep") as sleep:
            hosted.quiesce_fixture_account(account)
        self.assertEqual([call.args[0][0] for call in run.call_args_list], [
            "/usr/bin/pkill", "/usr/bin/pgrep", "/usr/bin/pgrep",
        ])
        sleep.assert_called_once_with(hosted.FIXTURE_ACCOUNT_POLL_SECONDS)

    def test_fixture_account_kill_fails_closed_when_process_never_disappears(self):
        account = SimpleNamespace(pw_uid=1234)
        killed = SimpleNamespace(returncode=0, stdout=None, stderr=None)
        live = SimpleNamespace(returncode=0, stdout="321\n", stderr="")
        with mock.patch.object(
                hosted.subprocess, "run",
                side_effect=[killed, live, live]), \
                mock.patch.object(
                    hosted.time, "monotonic",
                    side_effect=[10.0, 10.5, 11.0]), \
                mock.patch.object(hosted.time, "sleep"):
            with self.assertRaisesRegex(ValueError, "still has live processes"):
                with mock.patch.object(
                        hosted, "FIXTURE_ACCOUNT_KILL_GRACE_SECONDS", 1):
                    hosted.quiesce_fixture_account(account)

    def test_daemon_shutdown_survives_fixture_account_quiesce_failure(self):
        account = SimpleNamespace(pw_uid=1234)
        daemon = mock.Mock()
        daemon.poll.return_value = None
        with mock.patch.object(
                hosted, "quiesce_fixture_account",
                side_effect=ValueError("account did not quiesce")):
            with self.assertRaisesRegex(ValueError, "account did not quiesce"):
                hosted.quiesce_fixture_runtime(account, daemon)
        daemon.terminate.assert_called_once_with()
        daemon.wait.assert_called_once_with(timeout=30)
        daemon.kill.assert_not_called()

    def test_fixture_runner_is_exact_read_only_and_removed(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            configuration = root / "configuration"
            configuration.mkdir()
            payloads = {
                "inputs.py": b"def digest(path): return path\n",
                "run_fixtures.py": b"from inputs import digest\n",
            }
            for name, payload in payloads.items():
                (configuration / name).write_bytes(payload)
            account = SimpleNamespace(pw_uid=1234, pw_gid=os.getegid())
            staging, bindings = hosted.stage_fixture_runner(
                configuration, account, self.environment)
            try:
                self.assertEqual(staging.parent, Path("/tmp"))
                self.assertFalse(staging.is_relative_to(root))
                self.assertEqual(staging.stat().st_mode & 0o777, 0o550)
                self.assertEqual(staging.stat().st_uid, os.geteuid())
                self.assertEqual(staging.stat().st_gid, account.pw_gid)
                self.assertEqual(
                    set(bindings), set(hosted.FIXTURE_RUNNER_FILES))
                self.assertEqual(
                    {path.name for path in staging.iterdir()}, set(payloads))
                for name, payload in payloads.items():
                    target = staging / name
                    self.assertEqual(target.read_bytes(), payload)
                    self.assertEqual(target.stat().st_mode & 0o777, 0o440)
                    self.assertEqual(target.stat().st_uid, os.geteuid())
                    self.assertEqual(target.stat().st_gid, account.pw_gid)
                    self.assertEqual(bindings[name], {
                        "bytes": len(payload),
                        "sha256": hashlib.sha256(payload).hexdigest(),
                    })
            finally:
                hosted.remove_fixture_runner(staging, bindings, account)
            self.assertFalse(staging.exists())

    def test_fixture_runner_rejects_indirect_or_changed_cleanup_input(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            configuration = root / "configuration"
            configuration.mkdir()
            direct = configuration / "direct.py"
            direct.write_text("fixture\n")
            (configuration / "inputs.py").symlink_to(direct)
            (configuration / "run_fixtures.py").write_text("fixture\n")
            account = SimpleNamespace(pw_uid=1234, pw_gid=os.getegid())
            prefix = (
                ".symbi-fixture-runner-"
                + self.environment["GITHUB_RUN_ID"] + "-"
                + self.environment["GITHUB_RUN_ATTEMPT"] + "-")
            before = {
                path for path in Path("/tmp").iterdir()
                if path.name.startswith(prefix)
            }
            with self.assertRaisesRegex(ValueError, "bounded direct file"):
                hosted.stage_fixture_runner(
                    configuration, account, self.environment)
            self.assertEqual({
                path for path in Path("/tmp").iterdir()
                if path.name.startswith(prefix)
            }, before)
            (configuration / "inputs.py").unlink()
            (configuration / "inputs.py").write_text("fixture\n")
            staging, bindings = hosted.stage_fixture_runner(
                configuration, account, self.environment)
            (staging / "run_fixtures.py").chmod(0o640)
            with self.assertRaisesRegex(ValueError, "changed before cleanup"):
                hosted.remove_fixture_runner(staging, bindings, account)
            self.assertEqual(
                {path.name for path in staging.iterdir()},
                set(hosted.FIXTURE_RUNNER_FILES))
            (staging / "run_fixtures.py").chmod(0o440)
            hosted.remove_fixture_runner(staging, bindings, account)

    def test_fixture_runner_has_no_checkout_import_dependency(self):
        account = SimpleNamespace(pw_uid=1234, pw_gid=os.getegid())
        configuration = ROOT / "image/container/hosted"
        staging, bindings = hosted.stage_fixture_runner(
            configuration, account, self.environment)
        try:
            completed = subprocess.run(
                [sys.executable, str(staging / "run_fixtures.py"), "--help"],
                env={
                    "PATH": "/usr/bin:/bin",
                    "PYTHONDONTWRITEBYTECODE": "1",
                },
                capture_output=True, text=True, timeout=10)
            self.assertEqual(completed.returncode, 0, completed.stderr)
            self.assertNotIn("ModuleNotFoundError", completed.stderr)
            self.assertEqual(
                {path.name for path in staging.iterdir()},
                set(hosted.FIXTURE_RUNNER_FILES))
        finally:
            hosted.remove_fixture_runner(staging, bindings, account)

    def test_fixture_work_is_attempt_bound_outside_checkout_and_removed(self):
        work, identity = hosted.create_fixture_work(self.environment)
        try:
            self.assertEqual(work.parent, Path('/tmp'))
            self.assertFalse(work.is_relative_to(ROOT))
            self.assertTrue(work.name.startswith(
                hosted.FIXTURE_WORK_PREFIX
                + self.environment['GITHUB_RUN_ID'] + '-'
                + self.environment['GITHUB_RUN_ATTEMPT'] + '-'))
            metadata = work.lstat()
            self.assertEqual(identity, (metadata.st_dev, metadata.st_ino))
            self.assertEqual(stat.S_IMODE(metadata.st_mode), 0o711)
            self.assertEqual(metadata.st_uid, os.geteuid())
            (work / 'root-owned-input').write_text('fixture\n')
            (work / 'root-owned-input').chmod(0o644)
            self.assertEqual(
                (work / 'root-owned-input').stat().st_mode & 0o777, 0o644)
        finally:
            hosted.remove_fixture_work(
                work, identity, self.environment)
        self.assertFalse(work.exists())

    def test_fixture_work_cleanup_rejects_changed_authority(self):
        work, identity = hosted.create_fixture_work(self.environment)
        work.chmod(0o700)
        with self.assertRaisesRegex(
                ValueError, 'fixture work cleanup authority changed'):
            hosted.remove_fixture_work(work, identity, self.environment)
        work.chmod(0o711)
        hosted.remove_fixture_work(work, identity, self.environment)

    def test_fixture_work_cleanup_retries_only_transient_busy_namespace(self):
        work, identity = hosted.create_fixture_work(self.environment)
        real_rmtree = shutil.rmtree
        calls = []

        def transient(path):
            calls.append(path)
            if len(calls) == 1:
                raise OSError(errno.EBUSY, "namespace still mounted", path)
            real_rmtree(path)

        with mock.patch.object(hosted.shutil, "rmtree", side_effect=transient), \
                mock.patch.object(hosted.time, "sleep") as sleep:
            hosted.remove_fixture_work(work, identity, self.environment)
        self.assertEqual(calls, [work, work])
        sleep.assert_called_once_with(hosted.FIXTURE_WORK_CLEANUP_POLL_SECONDS)
        self.assertFalse(work.exists())

    def test_fixture_work_cleanup_retries_after_partial_busy_removal(self):
        work, identity = hosted.create_fixture_work(self.environment)
        removed = work / "removed-before-busy"
        retained = work / "retained-before-busy"
        removed.write_text("removed\n")
        retained.write_text("retained\n")
        real_rmtree = shutil.rmtree
        calls = []

        def partial(path):
            calls.append(path)
            if len(calls) == 1:
                removed.unlink()
                raise OSError(errno.EBUSY, "nested namespace still mounted", path)
            self.assertFalse(removed.exists())
            self.assertTrue(retained.exists())
            real_rmtree(path)

        with mock.patch.object(hosted.shutil, "rmtree", side_effect=partial), \
                mock.patch.object(hosted.time, "sleep") as sleep:
            hosted.remove_fixture_work(work, identity, self.environment)
        self.assertEqual(calls, [work, work])
        sleep.assert_called_once_with(hosted.FIXTURE_WORK_CLEANUP_POLL_SECONDS)
        self.assertFalse(work.exists())

    def test_fixture_work_cleanup_keeps_persistent_busy_fail_closed(self):
        work, identity = hosted.create_fixture_work(self.environment)
        try:
            busy = OSError(errno.EBUSY, "namespace still mounted", work)
            with mock.patch.object(hosted.shutil, "rmtree", side_effect=busy), \
                    mock.patch.object(
                        hosted.time, "monotonic", side_effect=[10.0, 11.0]), \
                    mock.patch.object(hosted.time, "sleep"):
                with self.assertRaises(OSError) as caught:
                    with mock.patch.object(
                            hosted, "FIXTURE_WORK_CLEANUP_RETRY_SECONDS", 1):
                        hosted.remove_fixture_work(
                            work, identity, self.environment)
            self.assertEqual(caught.exception.errno, errno.EBUSY)
            self.assertTrue(work.is_dir())
        finally:
            work.chmod(0o711)
            hosted.remove_fixture_work(work, identity, self.environment)

    def test_fixture_work_cleanup_revalidates_authority_before_retry(self):
        work, identity = hosted.create_fixture_work(self.environment)
        try:
            def changed(path):
                path.chmod(0o711)
                raise OSError(errno.EBUSY, "namespace still mounted", path)

            with mock.patch.object(hosted.shutil, "rmtree", side_effect=changed), \
                    mock.patch.object(hosted.time, "sleep") as sleep:
                with self.assertRaisesRegex(
                        ValueError, "cleanup authority changed"):
                    hosted.remove_fixture_work(
                        work, identity, self.environment)
            sleep.assert_called_once_with(
                hosted.FIXTURE_WORK_CLEANUP_POLL_SECONDS)
        finally:
            work.chmod(0o711)
            hosted.remove_fixture_work(work, identity, self.environment)

    def test_fixture_work_cleanup_rejects_replacement_during_retry_sleep(self):
        work, identity = hosted.create_fixture_work(self.environment)
        original = work.with_name(work.name + "-original")
        real_rmtree = shutil.rmtree
        busy = OSError(errno.EBUSY, "namespace still mounted", work)

        def replace_during_sleep(_):
            work.rename(original)
            work.mkdir(mode=0o700)

        try:
            with mock.patch.object(
                    hosted.shutil, "rmtree", side_effect=busy) as rmtree, \
                    mock.patch.object(
                        hosted.time, "sleep", side_effect=replace_during_sleep):
                with self.assertRaisesRegex(
                        ValueError, "cleanup authority changed"):
                    hosted.remove_fixture_work(
                        work, identity, self.environment)
            rmtree.assert_called_once_with(work)
            self.assertTrue(work.is_dir())
            self.assertTrue(original.is_dir())
        finally:
            if work.exists():
                real_rmtree(work)
            if original.exists():
                original.rename(work)
                work.chmod(0o711)
                hosted.remove_fixture_work(work, identity, self.environment)

    def test_fixture_work_cleanup_does_not_retry_other_errors(self):
        work, identity = hosted.create_fixture_work(self.environment)
        try:
            denied = PermissionError(errno.EACCES, "denied", work)
            with mock.patch.object(hosted.shutil, "rmtree", side_effect=denied), \
                    mock.patch.object(hosted.time, "sleep") as sleep:
                with self.assertRaises(PermissionError):
                    hosted.remove_fixture_work(work, identity, self.environment)
            sleep.assert_not_called()
        finally:
            work.chmod(0o711)
            hosted.remove_fixture_work(work, identity, self.environment)


if __name__ == "__main__":
    unittest.main()
