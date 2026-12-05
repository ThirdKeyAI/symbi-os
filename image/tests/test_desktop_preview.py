"""Acceptance tests for the deliberately narrow desktop-preview path."""
from email.message import Message
import hashlib
import io
import json
import os
from pathlib import Path
import select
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
        self.assertEqual(GUEST_BOOT_TIMEOUT_SECONDS, 12 * 60)
        self.assertEqual(HOST_BOOT_BUDGET_SECONDS, 14 * 60)
        self.assertIn("-net", command)
        self.assertEqual(command[command.index("-net") + 1], "none")
        self.assertNotIn("user", command)
        self.assertIn("-S", command)
        self.assertEqual(
            command[command.index("-qmp") + 1],
            "unix:/output/private/qmp.sock,server=on,wait=off",
        )
        self.assertIn("virtio-vga-gl,id=symbi-display", command)
        self.assertIn("qemu-xhci,id=symbi-xhci", command)
        self.assertIn("usb-kbd,bus=symbi-xhci.0,id=symbi-keyboard", command)
        self.assertIn("usb-tablet,bus=symbi-xhci.0,id=symbi-pointer", command)
        self.assertFalse(any("virtio-keyboard" in item or "virtio-tablet" in item
                             for item in command))
        self.assertEqual(command[command.index("-display") + 1], "sdl,gl=on")
        self.assertNotIn("-spice", command)
        self.assertFalse(any("org.qemu.guest_agent.0" in item
                             for item in command))
        self.assertFalse(any("com.redhat.spice.0" in item
                             for item in command))

    def test_qemu_uses_only_the_fixed_software_gl_environment(self):
        from image.preview.producer import qemu_environment

        self.assertEqual(qemu_environment(":17"), {
            "PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8",
            "HOME": "/output", "XDG_RUNTIME_DIR": "/output/private/runtime",
            "DISPLAY": ":17", "XAUTHORITY": "/inputs/xauthority",
            "SDL_VIDEODRIVER": "x11", "LIBGL_ALWAYS_SOFTWARE": "1",
            "GALLIUM_DRIVER": "llvmpipe", "LP_NUM_THREADS": "1",
            "OMP_NUM_THREADS": "1",
        })
        for value in (None, "localhost:17", ":", ":100000", 17):
            with self.subTest(value=value), self.assertRaises(ValueError):
                qemu_environment(value)

    def test_hosted_display_accepts_only_the_bound_xvfb_socket_and_cookie(self):
        from image.preview.hosted import _hosted_display

        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            socket_root = root / ".X11-unix"
            socket_root.mkdir()
            authority = root / "authority"
            authority.write_bytes(b"private-cookie")
            authority.chmod(0o600)
            endpoint = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                endpoint.bind(os.fspath(socket_root / "X17"))
                self.assertEqual(
                    _hosted_display(
                        {"DISPLAY": ":17", "XAUTHORITY": os.fspath(authority)},
                        socket_root,
                    ),
                    (":17", socket_root / "X17", authority),
                )
            finally:
                endpoint.close()
            authority.chmod(0o644)
            with self.assertRaises(ValueError):
                _hosted_display(
                    {"DISPLAY": ":17", "XAUTHORITY": os.fspath(authority)},
                    socket_root,
                )

    def test_display_runtime_must_be_absent_before_success_finalization(self):
        from image.preview.hosted import _display_runtime_absent

        with tempfile.TemporaryDirectory() as raw:
            runtime_root = Path(raw)
            runtime = runtime_root / "symbi-preview-7-2-display"
            self.assertTrue(_display_runtime_absent(7, 2, runtime_root))
            runtime.mkdir()
            self.assertFalse(_display_runtime_absent(7, 2, runtime_root))
            runtime.rmdir()
            runtime.symlink_to(runtime_root / "missing")
            self.assertFalse(_display_runtime_absent(7, 2, runtime_root))
        for run_id, run_attempt in ((0, 1), (1, 0), (True, 1), (1, False)):
            with self.subTest(run_id=run_id, run_attempt=run_attempt):
                with self.assertRaises(ValueError):
                    _display_runtime_absent(run_id, run_attempt, Path("/run"))

    def test_readiness_failures_distinguish_each_missing_component(self):
        from image.preview.verify import readiness_failure_code

        self.assertEqual(readiness_failure_code(False, []), "desktop-not-observed")
        self.assertEqual(readiness_failure_code(False, [7]), "sddm-not-active")
        self.assertEqual(readiness_failure_code(True, []), "hyprland-not-observed")
        self.assertIsNone(readiness_failure_code(True, [7]))

    def test_hyprland_process_observation_uses_bounded_comm_only_when_exe_is_hidden(self):
        from image.preview import verify

        with tempfile.TemporaryDirectory() as raw:
            process = Path(raw) / "41"
            process.mkdir()
            (process / "status").write_text("Name:\tHyprland\nUid:\t1000\t1000\t1000\t1000\n")
            (process / "comm").write_bytes(b"Hyprland\n")
            with mock.patch.object(
                    verify.os, "readlink", return_value=verify.EXPECTED_HYPRLAND):
                self.assertTrue(verify.process_is_hyprland(process))
            with mock.patch.object(verify.os, "readlink", side_effect=PermissionError):
                self.assertTrue(verify.process_is_hyprland(process))
                (process / "comm").write_bytes(b"not-hyprland\n")
                self.assertFalse(verify.process_is_hyprland(process))
            with mock.patch.object(verify.os, "readlink", return_value="/usr/bin/false"):
                (process / "comm").write_bytes(b"Hyprland\n")
                self.assertFalse(verify.process_is_hyprland(process))
            (process / "status").write_text("Uid:\t0\t0\t0\t0\n")
            with mock.patch.object(verify.os, "readlink", side_effect=PermissionError):
                self.assertFalse(verify.process_is_hyprland(process))

    def test_installer_uses_an_installed_verifier_boot_want(self):
        from image.preview.contract import installer_arguments, qemu_arguments
        command = installer_arguments("sha256:" + "a" * 64)
        self.assertEqual(command.count("--karg=systemd.wants=v.service"), 1)
        self.assertNotIn("--karg=systemd.wants=p.service", command)
        for argument in (
            "--karg=rhgb", "--karg=quiet",
            "--karg=plymouth.ignore-serial-consoles",
            "--karg=rd.driver.pre=virtio_gpu",
        ):
            self.assertEqual(command.count(argument), 1)
        self.assertTrue(any(
            value.startswith(
                "type=11,value=io.systemd.credential.binary:"
                "systemd.unit-dropin.graphical.target~symbi-preview="
            )
            for value in qemu_arguments()
        ))

    def test_preview_update_command_is_exact_and_explains_handoff(self):
        from image.preview import provision, verify

        self.assertEqual(provision.PREVIEW_UJUST, verify.PREVIEW_UJUST)
        with tempfile.TemporaryDirectory() as raw:
            target = provision.install_preview_ujust(Path(raw))
            self.assertTrue(verify.preview_ujust_is_exact(
                target, expected_uid=os.getuid(), expected_gid=os.getgid(),
            ))
            result = subprocess.run(
                [target, "update-system"], stdin=subprocess.DEVNULL,
                capture_output=True, text=True, timeout=5, check=False,
            )
            self.assertEqual(result.returncode, 0)
            self.assertEqual(result.stderr, "")
            self.assertEqual(result.stdout, (
                "Symbi OS HIGHLY EXPERIMENTAL desktop preview updates are unavailable.\n"
                "Download a newer preview image to update.\n"
            ))
            target.chmod(0o775)
            self.assertFalse(verify.preview_ujust_is_exact(
                target, expected_uid=os.getuid(), expected_gid=os.getgid(),
            ))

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
            diagnostic={
                "state": "validated-success", "reporter": None, "code": None,
            },
        )
        self.assertEqual(validate_receipt(receipt), receipt)
        self.assertTrue(receipt["preview_passed"])
        self.assertTrue(receipt["sddm_active"])
        self.assertTrue(receipt["hyprland_uid_1000"])
        self.assertEqual(receipt["guest_diagnostic"], {
            "state": "validated-success", "reporter": None, "code": None,
        })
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
            writer_path = root / "guest_report.py"
            expected = {"nonce": "0" * 32, "source_binding": self.source()}
            expected_path.write_text(json.dumps(expected, sort_keys=True) + "\n")
            probe_path.write_bytes(b"preview verifier bytes\n")
            writer_path.write_bytes(b"preview report writer bytes\n")
            probe_sha256 = hashlib.sha256(probe_path.read_bytes()).hexdigest()
            writer_sha256 = hashlib.sha256(writer_path.read_bytes()).hexdigest()
            expected_sha256 = hashlib.sha256(expected_path.read_bytes()).hexdigest()
            report = {
                "schema": 1, "kind": "success", "nonce": expected["nonce"],
                "source_binding": expected["source_binding"],
                "reporter": "verifier", "reporter_sha256": probe_sha256,
                "writer_sha256": writer_sha256,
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
                    writer_sha256,
                ),
                report,
            )

    def test_guest_failure_frames_are_closed_bound_and_normalized(self):
        from image.preview.contract import (GUEST_FAILURE_CODES,
                                            classify_guest_report)
        expected = {"nonce": "0" * 32, "source_binding": self.source()}
        reporters = {"provisioner": "1" * 64, "verifier": "2" * 64}
        expected_sha256 = "3" * 64
        writer_sha256 = "4" * 64

        def classify(value):
            raw = (json.dumps(value, sort_keys=True, separators=(",", ":"))
                   + "\n").encode()
            return classify_guest_report(
                raw, expected, reporters, expected_sha256, writer_sha256)

        for reporter, codes in GUEST_FAILURE_CODES.items():
            for code in codes:
                with self.subTest(reporter=reporter, code=code):
                    frame = {
                        "schema": 1, "kind": "failure",
                        "nonce": expected["nonce"],
                        "source_binding": expected["source_binding"],
                        "expected_sha256": expected_sha256,
                        "reporter": reporter,
                        "reporter_sha256": reporters[reporter],
                        "writer_sha256": writer_sha256, "code": code,
                    }
                    self.assertEqual(classify(frame), {
                        "state": "validated-failure", "reporter": reporter,
                        "code": code,
                    })

        cross_reporter = {
            "schema": 1, "kind": "failure", "nonce": expected["nonce"],
            "source_binding": expected["source_binding"],
            "expected_sha256": expected_sha256, "reporter": "provisioner",
            "reporter_sha256": reporters["provisioner"],
            "writer_sha256": writer_sha256, "code": "desktop-not-ready",
        }
        self.assertEqual(classify(cross_reporter)["state"], "malformed")
        self.assertEqual(classify({**cross_reporter, "extra": True})["state"],
                         "malformed")

        bound = {**cross_reporter, "code": "provision-input"}
        for field, value in (
            ("nonce", "f" * 32), ("source_binding", self.source() | {"source_commit": "f" * 40}),
            ("expected_sha256", "f" * 64), ("reporter_sha256", "f" * 64),
            ("writer_sha256", "f" * 64),
        ):
            with self.subTest(field=field):
                self.assertEqual(classify({**bound, field: value})["state"], "unbound")

        self.assertEqual(classify_guest_report(
            None, expected, reporters, expected_sha256, writer_sha256), {
                "state": "absent", "reporter": None, "code": None,
            })
        self.assertEqual(classify_guest_report(
            b"", expected, reporters, expected_sha256, writer_sha256)["state"],
            "empty")
        self.assertEqual(classify_guest_report(
            b'{"schema":1,"schema":1}\n', expected, reporters,
            expected_sha256, writer_sha256)["state"], "malformed")

    def test_malformed_success_frames_never_escape_normalization(self):
        from image.preview.contract import (SCOPE, classify_guest_report,
                                            qualification_claims)
        expected = {"nonce": "0" * 32, "source_binding": self.source()}
        reporters = {"provisioner": "1" * 64, "verifier": "2" * 64}
        expected_sha256 = "3" * 64
        writer_sha256 = "4" * 64
        success = {
            "schema": 1, "kind": "success", "nonce": expected["nonce"],
            "source_binding": expected["source_binding"],
            "expected_sha256": expected_sha256, "reporter": "verifier",
            "reporter_sha256": reporters["verifier"],
            "writer_sha256": writer_sha256,
            "preview_passed": True, "guest_booted": True,
            "sddm_active": True, "hyprland_uid_1000": True,
            "network_interfaces": ["lo"],
            "fixture_user": {
                "name": "symbi-preview", "uid": 1000,
                "password_locked": True, "non_admin": True,
                "authorized_keys_absent": True,
            },
            "hyprland_pids": [1000],
            "qualification": qualification_claims(), "scope": SCOPE,
        }

        def classify(value):
            raw = (json.dumps(value, sort_keys=True, separators=(",", ":"))
                   + "\n").encode()
            return classify_guest_report(
                raw, expected, reporters, expected_sha256, writer_sha256)

        self.assertEqual(classify(success)["state"], "validated-success")
        mutations = (
            {"hyprland_pids": [[]]},
            {"hyprland_pids": [2, "3"]},
            {"hyprland_pids": [2, {}]},
            {"hyprland_pids": [True]},
            {"hyprland_pids": [2, 2]},
            {"fixture_user": {**success["fixture_user"], "uid": 1000.0}},
            {"fixture_user": {
                **success["fixture_user"], "password_locked": 1,
            }},
            {"qualification": {
                **success["qualification"], "os_qualified": 0,
            }},
            {"qualification": {"os_qualified": []}},
            {"network_interfaces": [["lo"]]},
            {"reporter": ["verifier"]},
            {"kind": {"success": True}},
        )
        for mutation in mutations:
            with self.subTest(mutation=mutation):
                self.assertEqual(
                    classify({**success, **mutation}),
                    {"state": "malformed", "reporter": None, "code": None},
                )

    def test_guest_writer_attempts_one_bounded_write(self):
        from image.preview import guest_report
        binding = {
            "nonce": "0" * 32, "source_binding": self.source(),
            "expected_sha256": "1" * 64, "reporter": "verifier",
            "reporter_sha256": "2" * 64, "writer_sha256": "3" * 64,
        }
        value = guest_report.frame(
            binding, "failure", {"code": "desktop-not-ready"})
        raw = guest_report.canonical(value)
        self.assertLessEqual(len(raw), guest_report.MAX_FRAME_BYTES)
        character = os.stat_result((stat.S_IFCHR | 0o600,) + (0,) * 9)
        poller = mock.Mock()
        poller.poll.return_value = [(7, select.POLLOUT)]
        with mock.patch.object(guest_report.os, "lstat", return_value=character), \
                mock.patch.object(guest_report.os, "open", return_value=7), \
                mock.patch.object(guest_report.os, "fstat", return_value=character), \
                mock.patch.object(guest_report.os, "write", return_value=len(raw)) as write, \
                mock.patch.object(guest_report.os, "close"), \
                mock.patch.object(guest_report.select, "poll", return_value=poller):
            guest_report.write_frame(value, 10**20)
        write.assert_called_once_with(7, raw)

    def test_guest_report_file_read_is_capped_and_race_bound(self):
        from image.preview import producer
        expected = {"nonce": "0" * 32, "source_binding": self.source()}
        reporters = {"provisioner": "1" * 64, "verifier": "2" * 64}
        with tempfile.TemporaryDirectory() as raw:
            path = Path(raw) / "guest-report.json"
            path.write_bytes(b"x")
            path.chmod(0o600)
            with mock.patch.object(
                    producer.os, "read",
                    return_value=b"x" * (producer.GUEST_REPORT_MAX_BYTES + 1),
            ) as read:
                diagnostic = producer.classify_guest_report_path(
                    path, expected, reporters, "3" * 64, "4" * 64)
            self.assertEqual(diagnostic["state"], "malformed")
            read.assert_called_once_with(
                mock.ANY, producer.GUEST_REPORT_MAX_BYTES + 1)

            identity = producer.report_file_identity(path.stat())
            changed = (*identity[:-3], identity[-3] + 1, *identity[-2:])
            with mock.patch.object(
                    producer, "report_file_identity",
                    side_effect=(identity, identity, changed, identity),
            ):
                diagnostic = producer.classify_guest_report_path(
                    path, expected, reporters, "3" * 64, "4" * 64)
            self.assertEqual(diagnostic["state"], "malformed")

            path.write_bytes(b"x" * (producer.GUEST_REPORT_MAX_BYTES + 1))
            path.chmod(0o600)
            with mock.patch.object(producer.os, "open") as opened:
                diagnostic = producer.classify_guest_report_path(
                    path, expected, reporters, "3" * 64, "4" * 64)
            self.assertEqual(diagnostic["state"], "malformed")
            opened.assert_not_called()

            path.unlink()
            self.assertEqual(producer.classify_guest_report_path(
                path, expected, reporters, "3" * 64, "4" * 64)["state"],
                "absent")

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
        from image.preview.producer import (_QmpSocketPin, path_identity,
                                            unlink_exact_qmp)
        with tempfile.TemporaryDirectory() as raw:
            directory = Path(raw)
            directory.chmod(0o700)
            identity = path_identity(directory.lstat())
            path = directory / "qmp.sock"
            first = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            first.bind(str(path))
            path.chmod(0o700)
            pin = _QmpSocketPin()
            pin.capture(path, identity, os.geteuid(), os.getegid())
            first.close()
            path.unlink()
            self.assertFalse(unlink_exact_qmp(
                path, identity, os.geteuid(), os.getegid(), pin))
            replacement = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                replacement.bind(str(path))
                path.chmod(0o700)
                with self.assertRaises(ValueError):
                    unlink_exact_qmp(
                        path, identity, os.geteuid(), os.getegid(), pin)
                self.assertTrue(path.exists())
            finally:
                replacement.close()
                pin.close()

    def test_qmp_socket_pin_cleans_exact_socket_and_closes(self):
        from image.preview.producer import (_QmpSocketPin, path_identity,
                                            unlink_exact_qmp)
        with tempfile.TemporaryDirectory() as raw:
            directory = Path(raw)
            directory.chmod(0o700)
            identity = path_identity(directory.lstat())
            path = directory / "qmp.sock"
            server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            server.bind(str(path))
            path.chmod(0o700)
            pin = _QmpSocketPin()
            pin.capture(path, identity, os.geteuid(), os.getegid())
            descriptor = pin.fileno()
            self.assertTrue(unlink_exact_qmp(
                path, identity, os.geteuid(), os.getegid(), pin))
            self.assertFalse(path.exists())
            self.assertFalse(unlink_exact_qmp(
                path, identity, os.geteuid(), os.getegid(), pin))
            self.assertTrue(pin.close())
            with self.assertRaises(OSError):
                os.fstat(descriptor)
            with self.assertRaises(ValueError):
                unlink_exact_qmp(
                    path, identity, os.geteuid(), os.getegid(), pin)
            server.close()

    def test_qmp_socket_rename_is_not_treated_as_absent_cleanup(self):
        from image.preview.producer import (_QmpSocketPin, path_identity,
                                            unlink_exact_qmp)
        with tempfile.TemporaryDirectory() as raw:
            directory = Path(raw)
            directory.chmod(0o700)
            identity = path_identity(directory.lstat())
            path = directory / "qmp.sock"
            renamed = directory / "renamed.sock"
            server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            server.bind(str(path))
            path.chmod(0o700)
            pin = _QmpSocketPin()
            pin.capture(path, identity, os.geteuid(), os.getegid())
            path.rename(renamed)
            with self.assertRaisesRegex(ValueError, "link state"):
                unlink_exact_qmp(
                    path, identity, os.geteuid(), os.getegid(), pin)
            self.assertTrue(renamed.exists())
            renamed.unlink()
            pin.close()
            server.close()

    def test_qmp_socket_cleanup_rechecks_absent_path_after_unlink(self):
        from image.preview import producer
        with tempfile.TemporaryDirectory() as raw:
            directory = Path(raw)
            directory.chmod(0o700)
            identity = producer.path_identity(directory.lstat())
            path = directory / "qmp.sock"
            server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            server.bind(str(path))
            path.chmod(0o700)
            pin = producer._QmpSocketPin()
            pin.capture(path, identity, os.geteuid(), os.getegid())
            replacement = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            path_type = type(path)
            real_unlink = path_type.unlink

            def replace_after_unlink(target, *args, **kwargs):
                result = real_unlink(target, *args, **kwargs)
                replacement.bind(str(target))
                target.chmod(0o700)
                return result

            try:
                with mock.patch.object(
                        path_type, "unlink", autospec=True,
                        side_effect=replace_after_unlink):
                    with self.assertRaisesRegex(ValueError, "reappeared"):
                        producer.unlink_exact_qmp(
                            path, identity, os.geteuid(), os.getegid(), pin)
                self.assertTrue(path.exists())
            finally:
                replacement.close()
                pin.close()
                server.close()

    def test_qmp_socket_pin_fails_closed_and_capture_error_closes_fd(self):
        from image.preview import producer
        with tempfile.TemporaryDirectory() as raw:
            directory = Path(raw)
            directory.chmod(0o700)
            identity = producer.path_identity(directory.lstat())
            path = directory / "qmp.sock"
            server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            server.bind(str(path))
            path.chmod(0o700)
            unopened = producer._QmpSocketPin()
            with self.assertRaises(ValueError):
                producer.unlink_exact_qmp(
                    path, identity, os.geteuid(), os.getegid(), unopened)

            captured = producer.path_identity(path.lstat())
            opened = []
            real_open = os.open

            def capture_open(*args, **kwargs):
                descriptor = real_open(*args, **kwargs)
                opened.append(descriptor)
                return descriptor

            with (mock.patch.object(producer.os, "open", side_effect=capture_open),
                  mock.patch.object(
                      producer, "_socket_identity",
                      side_effect=[captured, ValueError("changed")])):
                with self.assertRaisesRegex(ValueError, "changed"):
                    producer._QmpSocketPin().capture(
                        path, identity, os.geteuid(), os.getegid())
            self.assertEqual(len(opened), 1)
            with self.assertRaises(OSError):
                os.fstat(opened[0])

            pin = producer._QmpSocketPin()
            pin.capture(path, identity, os.geteuid(), os.getegid())
            os.close(pin.fileno())
            with self.assertRaises(ValueError):
                producer.unlink_exact_qmp(
                    path, identity, os.geteuid(), os.getegid(), pin)
            with self.assertRaises(ValueError):
                pin.close()
            server.close()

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

    def test_producer_failure_classes_are_canonical(self):
        from image.preview.producer import (GuestReportedFailure,
                                            canonical_failure_class)

        cases = (
            (EOFError("QMP closed"), "RuntimeError"),
            (BrokenPipeError("QMP write closed"), "OSError"),
            (subprocess.TimeoutExpired(["fixed"], 1), "TimeoutExpired"),
            (GuestReportedFailure("closed diagnostic"), "RuntimeError"),
            (TypeError("private detail"), "UnknownFailure"),
        )
        for error, expected in cases:
            with self.subTest(error=type(error).__name__):
                self.assertEqual(canonical_failure_class(error), expected)

    def test_bound_failure_checkpoint_is_durably_retained(self):
        from image.preview import hosted, producer
        from image.preview.contract import (
            build_failure_checkpoint, build_failure_receipt,
        )

        nonce = "2" * 32
        expected_sha256 = "3" * 64
        diagnostic = {
            "state": "validated-failure", "reporter": "verifier",
            "code": "desktop-not-ready",
        }
        checkpoint = build_failure_checkpoint(
            self.source(), nonce, expected_sha256, "guest-boot", "RuntimeError",
            diagnostic,
        )
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            (root / ".cache").mkdir()
            output = root / "output"
            output.mkdir(mode=0o700)
            producer.write_failure_checkpoint(output, checkpoint)
            path = output / "failure.json"
            self.assertEqual(json.loads(path.read_text()), checkpoint)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            with mock.patch.object(
                    hosted, "_read_direct_regular", return_value=path.read_bytes()):
                self.assertTrue(hosted._retain_safe_failure(
                    root, output, self.source(), nonce, expected_sha256, 7, 2,
                ))
            retained = json.loads((root / hosted.SAFE_FAILURE).read_text())
            self.assertEqual(retained, build_failure_receipt(
                self.source(), "guest-boot", "RuntimeError",
                run_id=7, run_attempt=2, diagnostic=diagnostic,
            ))
            info = (root / hosted.SAFE_FAILURE).stat()
            self.assertEqual(stat.S_IMODE(info.st_mode), 0o600)
            self.assertEqual((info.st_uid, info.st_gid, info.st_nlink),
                             (os.geteuid(), os.getegid(), 1))

    def test_malformed_or_unbound_failure_checkpoint_is_not_retained(self):
        from image.preview import hosted
        from image.preview.contract import build_failure_checkpoint

        nonce = "2" * 32
        expected_sha256 = "3" * 64
        valid = build_failure_checkpoint(
            self.source(), nonce, expected_sha256, "guest-boot", "RuntimeError",
        )
        mutations = (
            {**valid, "extra": True},
            {**valid, "schema": True},
            {**valid, "nonce": "4" * 32},
            {**valid, "expected_sha256": "5" * 64},
            {**valid, "source_binding": {
                **valid["source_binding"], "source_commit": "6" * 40,
            }},
            {**valid, "guest_diagnostic": {
                "state": "validated-failure", "reporter": "provisioner",
                "code": "desktop-not-ready",
            }},
        )
        for index, checkpoint in enumerate(mutations):
            with self.subTest(index=index), tempfile.TemporaryDirectory() as raw:
                root = Path(raw)
                (root / ".cache").mkdir()
                output = root / "output"
                output.mkdir(mode=0o700)
                path = output / "failure.json"
                path.write_text(json.dumps(checkpoint) + "\n")
                with mock.patch.object(
                        hosted, "_read_direct_regular", return_value=path.read_bytes()):
                    self.assertFalse(hosted._retain_safe_failure(
                        root, output, self.source(), nonce, expected_sha256, 7, 2,
                    ))
                self.assertFalse((root / hosted.SAFE_FAILURE).exists())

    def test_failure_checkpoint_wrong_mode_or_owner_is_not_retained(self):
        from image.preview import hosted

        cases = (
            (0o640, os.geteuid(), os.getegid()),
            (0o600, os.geteuid() + 1, os.getegid()),
            (0o600, os.geteuid(), os.getegid() + 1),
        )
        for index, (mode, uid, gid) in enumerate(cases):
            with self.subTest(index=index), tempfile.TemporaryDirectory() as raw:
                path = Path(raw) / "failure.json"
                path.write_bytes(b"{}\n")
                path.chmod(mode)
                with self.assertRaises(ValueError):
                    hosted._read_direct_regular(
                        path, 64 * 1024, uid=uid, gid=gid, mode=0o600,
                    )

    def test_absent_checkpoint_preserves_outer_command_failure(self):
        from image.preview import hosted

        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            (root / ".cache").mkdir()
            output = root / "output"
            output.mkdir(mode=0o700)
            self.assertFalse(hosted._retain_safe_failure(
                root, output, self.source(), "2" * 32, "3" * 64, 7, 2,
            ))
            self.assertFalse((root / hosted.SAFE_FAILURE).exists())
            self.assertEqual(hosted._failure_from_atomic(root, {
                "active_command": {
                    "name": "desktop-preview-producer", "command": ["private"],
                },
                "failure": "TimeoutExpired: private detail",
            }, self.source(), 7, 2), {
                "stage": "guest-boot", "error_class": "TimeoutExpired",
                "guest_diagnostic": {
                    "state": "not-applicable", "reporter": None, "code": None,
                },
            })
            self.assertEqual(hosted._failure_from_atomic(root, {
                "commands": [{
                    "name": "desktop-preview-producer", "exit_code": 125,
                }],
                "failure": "CalledProcessError: private detail",
            }, self.source(), 7, 2), {
                "stage": "guest-boot", "error_class": "CalledProcessError",
                "guest_diagnostic": {
                    "state": "not-applicable", "reporter": None, "code": None,
                },
            })

    def test_atomic_command_failures_map_to_closed_preview_stages(self):
        from image.preview import hosted

        cases = (
            ("load-image", 125, "image-load"),
            ("inspect-image", 125, "image-load"),
            ("sign-source", 125, "source-authentication"),
            ("install", 125, "installation"),
            ("disk-loops-after-install", 1, "installation"),
            ("desktop-preview-producer", 125, "guest-boot"),
            ("cleanup-symbi-atomic-signer", 1, "cleanup"),
            ("absent-symbi-atomic-signer", 0, "cleanup"),
            ("remove-image", 1, "cleanup"),
            ("image-absent", 0, "cleanup"),
        )
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            (root / ".cache").mkdir()
            for name, exit_code, stage in cases:
                with self.subTest(name=name):
                    result = hosted._failure_from_atomic(root, {
                        "commands": [{"name": name, "exit_code": exit_code}],
                        "failure": "CalledProcessError: private detail",
                    }, self.source(), 7, 2)
                    self.assertEqual(result["stage"], stage)
                    self.assertEqual(result["error_class"], "CalledProcessError")

    def test_expected_absence_status_and_unknown_commands_are_not_published(self):
        from image.preview import hosted

        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            (root / ".cache").mkdir()
            result = hosted._failure_from_atomic(root, {
                "commands": [
                    {"name": "absent-symbi-atomic-signer", "exit_code": 1},
                    {"name": "private-command", "exit_code": 42},
                    {"name": "install", "exit_code": 125},
                ],
                "failure": "CalledProcessError: private detail",
            }, self.source(), 7, 2)
            self.assertEqual(result["stage"], "installation")
            self.assertNotIn("private-command", json.dumps(result))

    def test_allowlisted_active_command_maps_without_copying_argv(self):
        from image.preview import hosted

        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            (root / ".cache").mkdir()
            result = hosted._failure_from_atomic(root, {
                "active_command": {
                    "name": "sign-source", "command": ["private", "argv"],
                },
                "failure": "OSError: private detail",
            }, self.source(), 7, 2)
            self.assertEqual(result["stage"], "source-authentication")
            encoded = json.dumps(result)
            self.assertNotIn("argv", encoded)
            self.assertNotIn("private detail", encoded)

    def test_safe_failure_rejects_symlink_without_changing_target(self):
        from image.preview import hosted
        from image.preview.contract import build_failure_receipt

        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            (root / ".cache").mkdir()
            victim = root / "victim"
            victim.write_text("unchanged\n")
            victim.chmod(0o644)
            (root / hosted.SAFE_FAILURE).symlink_to(victim)
            with self.assertRaises(FileExistsError):
                hosted._write_safe_failure_receipt(root, build_failure_receipt(
                    self.source(), "guest-boot", "RuntimeError",
                    run_id=7, run_attempt=2,
                ))
            self.assertEqual(victim.read_text(), "unchanged\n")
            self.assertEqual(stat.S_IMODE(victim.stat().st_mode), 0o644)

    def test_safe_failure_requires_exact_source_workflow_and_owner(self):
        from image.preview import hosted
        from image.preview.contract import build_failure_receipt

        cases = (
            (self.source(), 8, 2, os.geteuid(), os.getegid()),
            ({**self.source(), "source_commit": "6" * 40}, 7, 2,
             os.geteuid(), os.getegid()),
            (self.source(), 7, 2, os.geteuid() + 1, os.getegid()),
            (self.source(), 7, 2, os.geteuid(), os.getegid() + 1),
        )
        for index, (source, run_id, run_attempt, expected_uid, expected_gid) in enumerate(cases):
            with self.subTest(index=index), tempfile.TemporaryDirectory() as raw:
                root = Path(raw)
                (root / ".cache").mkdir()
                hosted._write_safe_failure_receipt(root, build_failure_receipt(
                    source, "guest-report", "ValueError",
                    run_id=run_id, run_attempt=run_attempt,
                ))
                with (mock.patch.object(hosted.os, "geteuid", return_value=expected_uid),
                      mock.patch.object(hosted.os, "getegid", return_value=expected_gid)):
                    self.assertEqual(hosted._failure_from_atomic(
                        root, {"failure": "TimeoutExpired: private"},
                        self.source(), 7, 2,
                    ), {
                        "stage": "initialization", "error_class": "TimeoutExpired",
                        "guest_diagnostic": {
                            "state": "not-applicable", "reporter": None, "code": None,
                        },
                    })

    def test_safe_failure_accepts_only_the_bound_root_authored_receipt(self):
        from image.preview import hosted
        from image.preview.contract import build_failure_receipt

        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            (root / ".cache").mkdir()
            diagnostic = {
                "state": "validated-failure", "reporter": "verifier",
                "code": "desktop-not-ready",
            }
            hosted._write_safe_failure_receipt(root, build_failure_receipt(
                self.source(), "guest-report", "ValueError",
                run_id=7, run_attempt=2, diagnostic=diagnostic,
            ))
            self.assertEqual(hosted._failure_from_atomic(
                root, {}, self.source(), 7, 2,
            ), {
                "stage": "guest-report", "error_class": "ValueError",
                "guest_diagnostic": diagnostic,
            })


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
        self.assertIn("uids != (1000, 1000, 1000, 1000)", verifier)
        self.assertIn("os.seteuid(1000)", verifier)
        self.assertIn("os.seteuid(0)", verifier)
        self.assertIn('["/usr/bin/systemctl", "is-active", "sddm.service"]', verifier)
        service = (ROOT / "image/preview/v.service").read_text()
        self.assertIn("CapabilityBoundingSet=CAP_DAC_READ_SEARCH CAP_SETUID", service)

    def test_provision_and_host_contract_bind_the_same_sddm_configuration(self):
        from image.preview.contract import SDDM_CONFIGURATION as host_configuration
        from image.preview.provision import SDDM_CONFIGURATION as guest_configuration
        self.assertEqual(guest_configuration, host_configuration)

    def test_provision_validates_the_reviewed_hyprland_launcher(self):
        from image.preview.provision import validate_hyprland_launcher

        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            launcher = root / "usr/bin/Hyprland"
            target = root / "usr/lib/symbi/hyprland/bin/Hyprland"
            launcher.parent.mkdir(parents=True)
            target.parent.mkdir(parents=True)
            target.write_bytes(b"executable")
            target.chmod(0o755)
            launcher.symlink_to("../lib/symbi/hyprland/bin/Hyprland")
            owner = {"expected_uid": os.geteuid(), "expected_gid": os.getegid()}
            self.assertTrue(validate_hyprland_launcher(root, **owner))
            target.chmod(0o775)
            with self.assertRaises(ValueError):
                validate_hyprland_launcher(root, **owner)
            target.chmod(0o755)
            launcher.unlink()
            launcher.symlink_to("/bin/true")
            with self.assertRaises(ValueError):
                validate_hyprland_launcher(root, **owner)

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

    def test_guest_powers_off_after_success_or_service_failure(self):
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
        self.assertIn("OnFailure=poweroff.target", verifier)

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
        self.assertIn("--property=UMask=0077", wrapper)
        self.assertIn('--property="RuntimeDirectory=$display_runtime"', wrapper)
        self.assertIn("--property=RuntimeDirectoryMode=0700", wrapper)
        self.assertIn("/usr/bin/xvfb-run --auto-servernum", wrapper)
        self.assertIn('--error-file="$display_error"', wrapper)
        self.assertNotIn("--error-file=/dev/stderr", wrapper)
        self.assertIn("Desktop-preview display runtime was not removed.", wrapper)
        self.assertIn("-screen 0 640x480x24 -nolisten tcp", wrapper)
        self.assertNotIn("apt-get", wrapper)

    def test_hosted_gl_route_keeps_the_producer_offline(self):
        hosted = (ROOT / "image/preview/hosted.py").read_text()
        self.assertIn('"run", "--rm", "--name=" + container, "--pull=never", "--network=none"', hosted)
        self.assertIn('"--hostname=" + socket.gethostname()', hosted)
        self.assertIn('"--mount", f"type=bind,src={x_socket},dst={x_socket}"', hosted)
        self.assertIn('"--env=XAUTHORITY=/inputs/xauthority"', hosted)
        self.assertIn('(inputs / "xauthority").unlink(missing_ok=True)', hosted)
        wrapper = (ROOT / "scripts/check-desktop-preview.sh").read_text()
        for tool in ("/usr/bin/Xvfb", "/usr/bin/xvfb-run", "/usr/bin/xauth"):
            self.assertIn(tool, wrapper)

    def test_documented_local_launch_keeps_the_required_gl_device(self):
        procedure = (ROOT / "image/preview/README.md").read_text()
        self.assertIn("-device virtio-vga-gl -display sdl,gl=on", procedure)
        self.assertNotIn("-device virtio-vga -device", procedure)
        self.assertIn("`CTRL + ALT + G`", procedure)
        self.assertIn("host-hyprland-vm-passthrough.conf", procedure)
        self.assertIn("the OS\ndoes not install or activate it", procedure)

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
