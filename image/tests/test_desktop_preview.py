"""Acceptance tests for the deliberately narrow desktop-preview path."""
from email.message import Message
import hashlib
import io
import json
import os
from pathlib import Path
import socket
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
from urllib.error import HTTPError


ROOT = Path(__file__).resolve().parents[2]


def qmp_event(name, data=None):
    value = {
        "event": name,
        "timestamp": {"seconds": 1, "microseconds": 2},
    }
    if data is not None:
        value["data"] = data
    return value


class Response(io.BytesIO):
    status = 200

    def __init__(self, payload, url, *, length=None):
        super().__init__(payload)
        self.url = url
        self.headers = {
            "Content-Length": str(len(payload) if length is None else length),
        }

    def geturl(self):
        return self.url


class Opener:
    def __init__(self, response):
        self.response = response
        self.requests = []

    def open(self, request, timeout):
        self.requests.append((request, timeout))
        return self.response


class DesktopPreviewContractTests(unittest.TestCase):
    def source(self):
        return {
            "repository": "ThirdKeyAI/symbi-os",
            "source_commit": "a" * 40,
            "source_tree": "b" * 40,
            "image_source_commit": "c" * 40,
            "image_run_id": 41,
            "image_artifact_id": 42,
            "image_artifact_bytes": 1000,
            "image_artifact_sha256": "d" * 64,
            "image_manifest_sha256": "e" * 64,
            "oci_archive_name": "symbiont-os-generic.oci.tar.gz",
            "oci_archive_bytes": 900,
            "oci_archive_sha256": "f" * 64,
            "oci_image_id": "sha256:" + "1" * 64,
        }

    def test_source_binding_is_exact_and_rejects_extra_fields(self):
        from image.preview.contract import validate_source_binding
        source = self.source()
        self.assertEqual(validate_source_binding(source), source)
        for mutation in ({**source, "extra": True}, {**source, "image_artifact_bytes": True}):
            with self.assertRaises(ValueError):
                validate_source_binding(mutation)

    def test_every_qualification_flag_is_false(self):
        from image.preview.contract import QUALIFICATION_FLAGS, qualification_claims
        claims = qualification_claims()
        self.assertEqual(set(claims), set(QUALIFICATION_FLAGS))
        self.assertTrue(claims)
        self.assertTrue(all(value is False for value in claims.values()))

    def test_qemu_is_offline_and_has_bounded_boot_deadline(self):
        from image.preview.contract import (GUEST_BOOT_TIMEOUT_SECONDS,
                                            HOST_BOOT_BUDGET_SECONDS,
                                            qemu_arguments)
        command = qemu_arguments()
        self.assertEqual(GUEST_BOOT_TIMEOUT_SECONDS, 8 * 60)
        self.assertEqual(HOST_BOOT_BUDGET_SECONDS, 10 * 60)
        self.assertIn("-net", command)
        self.assertEqual(command[command.index("-net") + 1], "none")
        self.assertNotIn("user", command)
        self.assertIn("-S", command)
        self.assertEqual(
            command[command.index("-qmp") + 1],
            "unix:/output/private/qmp.sock,server=on,wait=off",
        )

    def test_success_receipt_stays_preview_only(self):
        from image.preview.contract import (ARTIFACT_NAME, build_success_receipt,
                                            validate_receipt)
        artifact = {
            "name": ARTIFACT_NAME, "bytes": 123, "sha256": "2" * 64,
            "format": "qcow2", "virtual_bytes": 24 * 1024**3,
        }
        receipt = build_success_receipt(
            self.source(), artifact, "3" * 64, "sha256:" + "4" * 64,
            "5" * 64,
            {"event": "SHUTDOWN", "guest": True, "reason": "guest-shutdown"},
            run_id=7, run_attempt=2,
        )
        self.assertEqual(validate_receipt(receipt), receipt)
        self.assertTrue(receipt["preview_passed"])
        self.assertTrue(receipt["sddm_active"])
        self.assertTrue(receipt["hyprland_uid_1000"])
        self.assertEqual(receipt["shutdown"], {
            "event": "SHUTDOWN", "guest": True, "reason": "guest-shutdown",
        })
        self.assertTrue(all(value is False for value in receipt["qualification"].values()))

    def test_intended_guest_report_shape_matches_validator_contract(self):
        from image.preview import verify
        from image.preview.contract import unique_json, validate_guest_report

        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            expected_path = root / "expected.json"
            probe_path = root / "verify.py"
            expected = {"nonce": "0" * 32, "source_binding": self.source()}
            expected_path.write_text(json.dumps(expected, sort_keys=True) + "\n")
            probe_path.write_bytes(b"preview verifier bytes\n")
            probe_sha256 = hashlib.sha256(probe_path.read_bytes()).hexdigest()
            expected_sha256 = hashlib.sha256(expected_path.read_bytes()).hexdigest()
            report = {
                "schema": 1, "nonce": expected["nonce"],
                "source_binding": expected["source_binding"],
                "probe_sha256": probe_sha256,
                "expected_sha256": expected_sha256,
                "preview_passed": True, "guest_booted": True,
                "sddm_active": True, "hyprland_uid_1000": True,
                "network_interfaces": ["lo"],
                "fixture_user": {
                    "name": verify.USERNAME, "uid": 1000,
                    "password_locked": True, "non_admin": True,
                    "authorized_keys_absent": True,
                },
                "hyprland_pids": [1000],
                "qualification": verify.QUALIFICATION,
                "scope": verify.SCOPE,
            }
            encoded = (json.dumps(report, sort_keys=True) + "\n").encode()
            self.assertEqual(
                validate_guest_report(
                    unique_json(encoded), expected, probe_sha256, expected_sha256,
                ),
                report,
            )

    def test_qmp_accepts_only_one_guest_poweroff(self):
        from image.preview.producer import terminal_shutdown_evidence
        poweroff = qmp_event(
            "SHUTDOWN", {"guest": True, "reason": "guest-shutdown"})
        self.assertEqual(terminal_shutdown_evidence([qmp_event("RESUME"), poweroff]), {
            "event": "SHUTDOWN", "guest": True, "reason": "guest-shutdown",
        })
        rejected = {
            "exit-without-event": [],
            "reset": [qmp_event("RESET")],
            "guest-reset": [qmp_event(
                "SHUTDOWN", {"guest": True, "reason": "guest-reset"})],
            "panic": [qmp_event("GUEST_PANICKED", {})],
            "watchdog": [qmp_event("WATCHDOG", {})],
            "stop": [qmp_event("STOP")],
            "second-shutdown": [poweroff, poweroff],
        }
        for name, events in rejected.items():
            with self.subTest(name=name), self.assertRaises(ValueError):
                terminal_shutdown_evidence(events)

    def test_qmp_rejects_shutdown_during_handshake(self):
        from image.preview.producer import _send_qmp

        class Channel:
            def sendall(self, raw):
                self.raw = raw

        class Reader:
            def read(self, _deadline):
                return qmp_event(
                    "SHUTDOWN", {"guest": True, "reason": "guest-shutdown"})

        class Child:
            def poll(self):
                return None

        with self.assertRaisesRegex(ValueError, "before guest start"):
            _send_qmp(
                Channel(), Reader(), Child(), "cont", "symbi-preview-cont", [],
                10**20,
            )

    def test_qmp_socket_replacement_is_not_unlinked(self):
        from image.preview.producer import path_identity, unlink_exact_qmp
        with tempfile.TemporaryDirectory() as raw:
            directory = Path(raw)
            directory.chmod(0o700)
            identity = path_identity(directory.lstat())
            path = directory / "qmp.sock"
            first = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            first.bind(str(path))
            path.chmod(0o700)
            captured = path_identity(path.lstat())
            first.close()
            path.unlink()
            self.assertFalse(unlink_exact_qmp(
                path, identity, os.geteuid(), os.getegid(), captured))
            replacement = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                replacement.bind(str(path))
                path.chmod(0o700)
                with self.assertRaises(ValueError):
                    unlink_exact_qmp(
                        path, identity, os.geteuid(), os.getegid(), captured)
                self.assertTrue(path.exists())
            finally:
                replacement.close()

    def test_failure_receipt_has_only_fixed_diagnostics(self):
        from image.preview.contract import build_failure_receipt, validate_receipt
        receipt = build_failure_receipt(
            self.source(), "guest-boot", "TimeoutExpired", run_id=7, run_attempt=2,
        )
        self.assertEqual(validate_receipt(receipt), receipt)
        self.assertEqual(receipt["failure"], {
            "stage": "guest-boot", "error_class": "TimeoutExpired",
        })
        encoded = json.dumps(receipt)
        self.assertNotIn("command", encoded)
        self.assertNotIn("traceback", encoded.lower())


class DesktopPreviewCommandLogTests(unittest.TestCase):
    def test_silent_success_retains_an_empty_command_log_only(self):
        from image.preview import producer

        with tempfile.TemporaryDirectory() as raw:
            log = Path(raw) / "command.log"
            producer.run([sys.executable, "-c", "pass"], log, 5)
            self.assertEqual(log.read_bytes(), b"")
            info = log.stat()
            self.assertTrue(stat.S_ISREG(info.st_mode))
            self.assertEqual(stat.S_IMODE(info.st_mode), 0o600)
            self.assertEqual((info.st_uid, info.st_gid, info.st_nlink),
                             (os.geteuid(), os.getegid(), 1))
            with self.assertRaises(ValueError):
                producer.bounded_regular(log, producer.MAX_COMMAND_LOG_BYTES)

    def test_silent_nonzero_and_timeout_exceptions_propagate(self):
        from image.preview import producer

        cases = (
            (
                [sys.executable, "-c", "import sys; sys.exit(7)"], 5,
                subprocess.CalledProcessError,
            ),
            (
                [sys.executable, "-c", "import time; time.sleep(30)"], 0.05,
                subprocess.TimeoutExpired,
            ),
        )
        for index, (command, timeout, exception) in enumerate(cases):
            with (self.subTest(exception=exception.__name__),
                  tempfile.TemporaryDirectory() as raw):
                log = Path(raw) / f"command-{index}.log"
                with self.assertRaises(exception) as raised:
                    producer.run(command, log, timeout)
                if exception is subprocess.CalledProcessError:
                    self.assertEqual(raised.exception.returncode, 7)
                self.assertEqual(log.read_bytes(), b"")

    def test_command_log_accepts_its_ceiling_and_rejects_oversize(self):
        from image.preview import producer

        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            exact = root / "exact.log"
            producer.run([
                sys.executable, "-c",
                f"import os; os.ftruncate(1, {producer.MAX_COMMAND_LOG_BYTES})",
            ], exact, 5)
            self.assertEqual(exact.stat().st_size, producer.MAX_COMMAND_LOG_BYTES)

            oversized = root / "oversized.log"
            with self.assertRaisesRegex(ValueError, "command log changed"):
                producer.run([
                    sys.executable, "-c",
                    f"import os; os.ftruncate(1, {producer.MAX_COMMAND_LOG_BYTES + 1})",
                ], oversized, 5)
            self.assertEqual(
                oversized.stat().st_size, producer.MAX_COMMAND_LOG_BYTES + 1)

    def test_command_log_path_replacement_is_rejected_and_preserved(self):
        from image.preview import producer

        with tempfile.TemporaryDirectory() as raw:
            log = Path(raw) / "command.log"
            script = (
                "from pathlib import Path; import sys; "
                "path = Path(sys.argv[1]); path.unlink(); "
                "path.write_bytes(b'foreign replacement')"
            )
            with self.assertRaisesRegex(ValueError, "command log changed"):
                producer.run([sys.executable, "-c", script, str(log)], log, 5)
            self.assertEqual(log.read_bytes(), b"foreign replacement")

    def test_command_log_metadata_mutation_is_rejected(self):
        from image.preview import producer

        with tempfile.TemporaryDirectory() as raw:
            log = Path(raw) / "command.log"
            script = (
                "from pathlib import Path; import sys; "
                "Path(sys.argv[1]).chmod(0o640)"
            )
            with self.assertRaisesRegex(ValueError, "command log changed"):
                producer.run([sys.executable, "-c", script, str(log)], log, 5)
            self.assertEqual(stat.S_IMODE(log.stat().st_mode), 0o640)

    def test_log_tamper_supersedes_the_child_exit_exception(self):
        from image.preview import producer

        with tempfile.TemporaryDirectory() as raw:
            log = Path(raw) / "command.log"
            script = (
                "from pathlib import Path; import sys; "
                "path = Path(sys.argv[1]); path.unlink(); "
                "path.write_bytes(b'foreign after failure'); sys.exit(7)"
            )
            with self.assertRaisesRegex(ValueError, "command log changed"):
                producer.run([sys.executable, "-c", script, str(log)], log, 5)
            self.assertEqual(log.read_bytes(), b"foreign after failure")

    def test_command_log_parent_replacement_is_rejected_and_preserved(self):
        from image.preview import producer

        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            parent = root / "logs"
            parent.mkdir()
            moved = root / "original-logs"
            log = parent / "command.log"
            script = (
                "from pathlib import Path; import sys; "
                "parent, moved = map(Path, sys.argv[1:]); "
                "parent.rename(moved); parent.mkdir(); "
                "(parent / 'command.log').write_bytes(b'foreign parent')"
            )
            with self.assertRaisesRegex(ValueError, "command log parent changed"):
                producer.run([
                    sys.executable, "-c", script, str(parent), str(moved),
                ], log, 5)
            self.assertEqual(log.read_bytes(), b"foreign parent")
            self.assertEqual((moved / "command.log").read_bytes(), b"")

    def test_preexisting_command_log_is_never_replaced(self):
        from image.preview import producer

        with tempfile.TemporaryDirectory() as raw:
            log = Path(raw) / "command.log"
            log.write_bytes(b"foreign")
            with self.assertRaises(FileExistsError):
                producer.run([sys.executable, "-c", "pass"], log, 5)
            self.assertEqual(log.read_bytes(), b"foreign")


class DesktopPreviewStaticAcceptanceTests(unittest.TestCase):
    def test_workflow_is_separate_and_has_no_preflight_selector(self):
        workflow = (ROOT / ".github/workflows/desktop-preview.yml").read_text()
        self.assertIn("HIGHLY EXPERIMENTAL desktop preview", workflow)
        self.assertIn("scripts/check-atomic-image.sh prepare", workflow)
        self.assertIn("scripts/check-desktop-preview.sh", workflow)
        self.assertIn("Ensure one compact source-bound receipt exists", workflow)
        self.assertIn("image.preview.hosted --finalize", workflow)
        self.assertIn("image.preview.hosted --validate", workflow)
        self.assertIn("python3 -m image.preview.download", workflow)
        self.assertNotIn("gh api", workflow)
        self.assertNotIn("preflight.lock", workflow)
        self.assertNotIn("image.appliance.prerequisite", workflow)
        self.assertNotIn("interactive-appliance", workflow)

    def test_preview_does_not_claim_broader_checks(self):
        sources = "\n".join(
            path.read_text()
            for path in (ROOT / "image/preview").glob("*.py")
        ).lower()
        for forbidden in (
            "walker", "portal", "update_qualified = true",
            "rollback_qualified = true", "landlock_qualified = true",
            "container_qualified = true",
        ):
            self.assertNotIn(forbidden, sources)

    def test_guest_checks_exact_uid_and_hyprland_executable(self):
        verifier = (ROOT / "image/preview/verify.py").read_text()
        self.assertIn('EXPECTED_HYPRLAND = "/usr/lib/symbi/hyprland/bin/Hyprland"', verifier)
        self.assertIn("uids == (1000, 1000, 1000, 1000)", verifier)
        self.assertIn("os.seteuid(1000)", verifier)
        self.assertIn("os.seteuid(0)", verifier)
        self.assertIn('["/usr/bin/systemctl", "is-active", "sddm.service"]', verifier)
        service = (ROOT / "image/preview/v.service").read_text()
        self.assertIn("CapabilityBoundingSet=CAP_DAC_READ_SEARCH CAP_SETUID", service)

    def test_provision_and_host_contract_bind_the_same_sddm_configuration(self):
        from image.preview.contract import SDDM_CONFIGURATION as host_configuration
        from image.preview.provision import SDDM_CONFIGURATION as guest_configuration
        self.assertEqual(guest_configuration, host_configuration)

    def test_provision_uses_exact_offline_systemctl_commands(self):
        from image.preview import provision

        self.assertEqual(provision.SYSTEMCTL_OFFLINE, (
            "/usr/bin/systemctl", "--root=/", "--no-reload", "--quiet",
        ))
        self.assertEqual(provision.SELECT_GRAPHICAL_TARGET_COMMAND, (
            *provision.SYSTEMCTL_OFFLINE, "set-default", "graphical.target",
        ))
        self.assertEqual(provision.ENABLE_DISPLAY_MANAGER_COMMAND, (
            *provision.SYSTEMCTL_OFFLINE, "enable", "--force", "sddm.service",
        ))
        source = Path(provision.__file__).read_text()
        self.assertIn("run(SELECT_GRAPHICAL_TARGET_COMMAND)", source)
        self.assertIn("run(ENABLE_DISPLAY_MANAGER_COMMAND)", source)
        self.assertNotIn(
            'run(["/usr/bin/systemctl", "set-default", "graphical.target"])',
            source,
        )
        self.assertNotIn(
            'run(["/usr/bin/systemctl", "enable", "sddm.service"])', source,
        )

    def test_only_successful_verification_powers_off_the_guest(self):
        provisioner = [
            line.strip()
            for line in (ROOT / "image/preview/p.service").read_text().splitlines()
        ]
        verifier = [
            line.strip()
            for line in (ROOT / "image/preview/v.service").read_text().splitlines()
        ]
        self.assertIn("OnFailure=poweroff.target", provisioner)
        self.assertIn("SuccessAction=poweroff", verifier)
        self.assertFalse(any(line.startswith("OnFailure=") for line in verifier))

    def test_fixture_account_is_locked_and_non_admin(self):
        provision = (ROOT / "image/preview/provision.py").read_text()
        self.assertIn('"--uid", "1000"', provision)
        self.assertIn('["/usr/sbin/usermod", "--lock", USERNAME]', provision)
        self.assertNotIn("wheel", provision)
        self.assertNotIn("authorized_keys", provision)

    def test_wrapper_caps_cpu_memory_and_swap(self):
        wrapper = (ROOT / "scripts/check-desktop-preview.sh").read_text()
        self.assertIn("MemoryMax=5G", wrapper)
        self.assertIn("MemorySwapMax=0", wrapper)
        self.assertIn("CPUQuota=200%", wrapper)
        self.assertIn("TasksMax=256", wrapper)

    def test_existing_qualification_workflow_is_untouched_by_preview(self):
        appliance = (ROOT / ".github/workflows/interactive-appliance.yml").read_text()
        self.assertNotIn("desktop-preview", appliance)
        self.assertIn("image.appliance.prerequisite", appliance)


class DesktopPreviewDownloadTests(unittest.TestCase):
    URL = "https://results.blob.core.windows.net/actions-results/image.zip?sig=x"

    def test_stream_accepts_exact_limit_without_forwarding_token(self):
        from image.preview import download
        payload = b"exact artifact bytes"
        with tempfile.TemporaryDirectory() as raw:
            destination = Path(raw) / "artifact.zip"
            opener = Opener(Response(payload, self.URL))
            download._stream_zip(
                self.URL, destination, len(payload), hashlib.sha256(payload).hexdigest(),
                opener=opener,
            )
            self.assertEqual(destination.read_bytes(), payload)
            self.assertFalse((destination.parent / ".artifact.zip.partial").exists())
            request, timeout = opener.requests[0]
            self.assertIsNone(request.get_header("Authorization"))
            self.assertEqual(timeout, 30)

    def test_stream_rejects_limit_plus_one_and_removes_partial_output(self):
        from image.preview import download
        selected = b"12345678"
        payload = selected + b"x"
        with tempfile.TemporaryDirectory() as raw:
            destination = Path(raw) / "artifact.zip"
            opener = Opener(Response(payload, self.URL, length=len(selected)))
            with self.assertRaisesRegex(ValueError, "byte ceiling"):
                download._stream_zip(
                    self.URL, destination, len(selected),
                    hashlib.sha256(selected).hexdigest(), opener=opener,
                )
            self.assertFalse(destination.exists())
            self.assertFalse((destination.parent / ".artifact.zip.partial").exists())

    def test_publish_race_never_deletes_a_foreign_destination(self):
        from image.preview import download
        payload = b"selected artifact"
        with tempfile.TemporaryDirectory() as raw:
            destination = Path(raw) / "artifact.zip"
            opener = Opener(Response(payload, self.URL))

            def race(_source, target, **_kwargs):
                Path(target).write_bytes(b"concurrent creator")
                raise FileExistsError("destination won the race")

            with mock.patch.object(download.os, "link", side_effect=race), \
                    self.assertRaises(FileExistsError):
                download._stream_zip(
                    self.URL, destination, len(payload),
                    hashlib.sha256(payload).hexdigest(), opener=opener,
                )
            self.assertEqual(destination.read_bytes(), b"concurrent creator")
            self.assertFalse((destination.parent / ".artifact.zip.partial").exists())

    def test_blob_side_redirect_is_rejected_without_forwarding_token(self):
        from image.preview import download
        payload = b"selected artifact"

        class BlobRedirect:
            def open(self, request, timeout):
                self.request = request
                self.timeout = timeout
                headers = Message()
                headers["Location"] = DesktopPreviewDownloadTests.URL + "2"
                raise HTTPError(
                    DesktopPreviewDownloadTests.URL, 302, "Found", headers,
                    io.BytesIO(),
                )

        with tempfile.TemporaryDirectory() as raw:
            destination = Path(raw) / "artifact.zip"
            opener = BlobRedirect()
            with self.assertRaisesRegex(ValueError, "storage redirected"):
                download._stream_zip(
                    self.URL, destination, len(payload),
                    hashlib.sha256(payload).hexdigest(), opener=opener,
                )
            self.assertIsNone(opener.request.get_header("Authorization"))
            self.assertFalse(destination.exists())
            self.assertFalse((destination.parent / ".artifact.zip.partial").exists())

    def test_preexisting_partial_is_never_removed(self):
        from image.preview import download
        payload = b"selected artifact"
        with tempfile.TemporaryDirectory() as raw:
            destination = Path(raw) / "artifact.zip"
            partial = destination.parent / ".artifact.zip.partial"
            partial.write_bytes(b"foreign partial")
            with self.assertRaises(FileExistsError):
                download._stream_zip(
                    self.URL, destination, len(payload),
                    hashlib.sha256(payload).hexdigest(),
                    opener=Opener(Response(payload, self.URL)),
                )
            self.assertEqual(partial.read_bytes(), b"foreign partial")
            self.assertFalse(destination.exists())

    def test_metadata_json_has_a_fixed_one_megabyte_ceiling(self):
        from image.preview import download
        url = download.API_ROOT + "1"
        opener = Opener(Response(b"{}", url, length=download.MAX_API_BYTES + 1))
        with self.assertRaisesRegex(ValueError, "identity changed"):
            download._api_json(url, "secret", opener)
        request, timeout = opener.requests[0]
        self.assertEqual(request.get_header("Authorization"), "Bearer secret")
        self.assertEqual(timeout, 30)

    def test_metadata_must_match_lock_run_source_size_digest_and_repository(self):
        from image.preview import download
        selected = {
            "run_id": 11, "tested_commit": "a" * 40,
            "artifact": {
                "id": 12, "name": "desktop-development-image-generic",
                "bytes": 13, "sha256": "b" * 64,
            },
        }
        value = {
            "id": 12, "name": "desktop-development-image-generic",
            "size_in_bytes": 13, "digest": "sha256:" + "b" * 64,
            "expired": False,
            "workflow_run": {
                "id": 11, "head_sha": "a" * 40,
                "repository_id": download.REPOSITORY_ID,
                "head_repository_id": download.REPOSITORY_ID,
            },
        }
        self.assertIs(download._validate_metadata(value, selected), value)
        for path, changed in (
                (("size_in_bytes",), 14),
                (("digest",), "sha256:" + "c" * 64),
                (("workflow_run", "id"), 99),
                (("workflow_run", "head_sha"), "d" * 40),
                (("workflow_run", "repository_id"), 99)):
            mutated = json.loads(json.dumps(value))
            target = mutated
            for key in path[:-1]:
                target = target[key]
            target[path[-1]] = changed
            with self.subTest(path=path), self.assertRaises(ValueError):
                download._validate_metadata(mutated, selected)

    def test_signed_redirect_is_allowlisted_and_uses_authenticated_api_only(self):
        from image.preview import download
        url = download.API_ROOT + "1/zip"

        class RedirectOpener:
            def open(self, request, timeout):
                self.request = request
                self.timeout = timeout
                headers = Message()
                headers["Location"] = DesktopPreviewDownloadTests.URL
                raise HTTPError(url, 302, "Found", headers, io.BytesIO())

        opener = RedirectOpener()
        self.assertEqual(
            download._download_redirect(url, "secret", opener), self.URL)
        self.assertEqual(opener.request.get_header("Authorization"), "Bearer secret")
        self.assertEqual(opener.timeout, 30)


if __name__ == "__main__":
    unittest.main()
