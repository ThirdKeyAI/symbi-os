"""Offline configuration/inspection checks, not container execution evidence."""
import copy
import importlib.util
import hashlib
import json
import signal
import socket
import sys
from pathlib import Path
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "image/qualification"))


class ContainerEvidence(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location("containers", ROOT / "image/qualification/containers.py")
        self.module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.module)
        self.info = {"CgroupVersion": "2", "CgroupDriver": "systemd", "LiveRestoreEnabled": False,
                     "Runtimes": {"runc": {}, "runsc": {"path": "/usr/bin/runsc"}},
                     "DefaultRuntime": "runc", "SecurityOptions": ["name=selinux", "name=seccomp,profile=builtin"]}
        self.container = {"Image": "sha256:" + "a" * 64, "Config": {"User": "65534:65534"},
                          "HostConfig": {"Runtime": "runsc", "NetworkMode": "none", "Privileged": False,
                                         "ReadonlyRootfs": True, "CapDrop": ["ALL"], "CapAdd": [],
                                         "SecurityOpt": ["no-new-privileges=true"], "Memory": 268435456,
                                         "MemorySwap": 268435456, "NanoCpus": 500000000, "PidsLimit": 32,
                                         "IpcMode": "private", "CgroupnsMode": "private",
                                         "PidMode": "", "UTSMode": "",
                                         "Tmpfs": {"/tmp": "rw,noexec,nosuid,nodev,size=16777216"},
                                         "Binds": [], "LogConfig": {"Type": "none"}}, "Mounts": []}

    def fixture_report(self, driver="test-filesystem-grants.py", backend="runc"):
        expected_runtime = {"runc": "runc", "runsc": "runsc"}[backend]
        expected_backend = {"runc": "docker", "runsc": "gvisor"}[backend]
        cases = []
        for index, name in enumerate(self.module.SUPPORTED_CASES[driver]):
            workers = [] if index else [{"runtime": expected_runtime}]
            cases.append({"name": name, "passed": True, "workers": workers})
        result = {
            "passed": True,
            "backend": expected_backend,
            "binary_sha256": "b" * 64,
            "driver_sha256": "d" * 64,
            "image": "sha256:" + "c" * 64,
            "cases": cases,
            "remaining_workers": [],
            "remaining_leases": [],
            "provider_errors": [],
        }
        if backend == "runsc":
            result["runsc"] = {
                "path": "/usr/bin/runsc",
                "registered_path": "/usr/bin/runsc",
                "sha256": "e" * 64,
                "mode": 0o755,
            }
        return result

    def escape_payload(self):
        return {
            "passed": True,
            "uid": 65534,
            "gid": 65534,
            "docker_socket_visible": False,
            "cases": [
                {"name": name, "passed": True} for name in self.module.ESCAPE_CASES
            ],
        }

    def managed_record(self):
        container = {
            "image_id": "sha256:" + "6" * 64,
            "runtime": "runsc", "network": "none", "user": "65534:65534",
            "read_only": True, "broker_mount_only": True,
            "memory_bytes": 268435456, "cpu_nanos": 500000000, "pids": 32,
            "lease": "12345678-1234-1234-1234-123456789abc",
            "environment_sha256": "a" * 64, "argv_sha256": "b" * 64,
            "broker_channel": {
                "entries": ["bridge.py", "inference.sock",
                            "inference_bridge.py", "tools.sock"],
                "script_sha256": {"bridge.py": "c" * 64,
                                  "inference_bridge.py": "d" * 64},
                "credential_absent": True,
            },
        }
        negative = {
            "passed": True, "trigger": "runtime-cancellation",
            "budget_timeout_seconds": 60, "supervisor_lifetime_seconds": 60,
            "agent_timeout_seconds": 60,
            "earliest_alternative_deadline_seconds": 60,
            "elapsed_milliseconds": 5000,
            "trigger_elapsed_milliseconds": 1000,
            "trigger_to_cleanup_milliseconds": 4000,
            "declared_volume": None,
            "worker_observed": True, "provider_requests": 1,
            "container_cleanup_confirmed": True,
            "lease_observed_before_trigger": "created",
            "cleanup_event": "runtime-sigterm-owner-disconnect",
            "trigger_signal": "SIGTERM", "resume_signal": None,
            "runtime_returncode": -15,
            "cleanup_observed_while_runtime_stopped": False,
            "container": copy.deepcopy(container),
            "stdout_sha256": "e" * 64, "stderr_sha256": "f" * 64,
        }
        negative["container"]["lease"] = "22345678-1234-1234-1234-123456789abc"
        negative["container"]["image_id"] = "sha256:" + "8" * 64
        expiry = copy.deepcopy(negative)
        expiry.update(
            trigger="supervisor-expiry", budget_timeout_seconds=45,
            supervisor_lifetime_seconds=10, agent_timeout_seconds=45,
            earliest_alternative_deadline_seconds=10,
            elapsed_milliseconds=10000, trigger_elapsed_milliseconds=100,
            trigger_to_cleanup_milliseconds=9900,
            cleanup_event="supervisor-lifetime-expiry",
            trigger_signal="SIGSTOP", resume_signal="SIGCONT", runtime_returncode=1,
            cleanup_observed_while_runtime_stopped=True)
        expiry["container"]["lease"] = "32345678-1234-1234-1234-123456789abc"
        return {
            "schema": 1, "card": "P0-05", "passed": True,
            "route": "installed-managed-cli-moby-gvisor",
            "binary_path": "/usr/bin/symbi", "binary_sha256": "1" * 64,
            "supervisor_path": "/usr/bin/symbi-sandbox-supervisor",
            "supervisor_sha256": "2" * 64,
            "supervisor_protocol": {"version": 7, "implementation": "3" * 64},
            "fixture_script_sha256": "4" * 64,
            "base_image_id": "sha256:" + "5" * 64,
            "managed_image_id": "sha256:" + "6" * 64,
            "hold_image_id": "sha256:" + "8" * 64,
            "volume_image_id": "sha256:" + "9" * 64,
            "runsc_path": "/usr/bin/runsc", "runsc_sha256": "7" * 64,
            "container": container,
            "provider": {"path": "/v1/messages", "model": "symbi-qualification-model",
                         "credential_injected": True},
            "child": {
                "uid": 65534, "gid": 65534, "runtime": "runsc", "network": "none",
                "docker_socket_visible": False,
                "mcp": {"initialize": True, "tool_list": ["read_file"],
                        "allowed_read": True, "replay_rejected": True,
                        "forged_principal_rejected": True},
                "inference": {"request_completed": True,
                              "response_id": "msg_symbi_qualification"},
                "cases": list(self.module.ESCAPE_CASES),
                "observer_effects": {"tcp": False, "udp": False,
                                     "abstract": False, "pipewire": False},
                "dns_query_bytes": 80, "dns_query_sha256": "a" * 64,
                "provider_secret_visible": False, "source_visible": False,
            },
            "supervisor_cleanup": {
                "state_dir": "/var/lib/symbi-qualification/supervisor",
                "workers": 0, "memory_bytes": 0, "cpu_nanos": 0,
                "unknown_resource_leases": 0, "admission_blocked": False,
                "staging_error": None, "staging_snapshots": 0,
                "staging_bytes": 0, "staging_reservations": 0,
                "staging_admission_blocked": False,
            },
            "negative_cases": {
                "runtime_cancellation": copy.deepcopy(negative),
                "supervisor_expiry": expiry,
                "image_declared_volume_rejection": {
                    "passed": True, "trigger": "image-volume",
                    "budget_timeout_seconds": 30, "supervisor_lifetime_seconds": 30,
                    "agent_timeout_seconds": 30,
                    "earliest_alternative_deadline_seconds": None,
                    "elapsed_milliseconds": 250,
                    "trigger_elapsed_milliseconds": None,
                    "trigger_to_cleanup_milliseconds": None,
                    "declared_volume": "/unapproved-image-volume",
                    "worker_observed": False,
                    "provider_requests": 0, "container_cleanup_confirmed": True,
                    "lease_observed_before_trigger": None,
                    "cleanup_event": "registration-rejected-before-worker",
                    "trigger_signal": None, "resume_signal": None,
                    "runtime_returncode": 1,
                    "cleanup_observed_while_runtime_stopped": False,
                    "container": None,
                    "stdout_sha256": "0" * 64, "stderr_sha256": "1" * 64,
                },
            },
            "remaining_containers": [], "secret_absent_from_evidence": True,
            "cleanup_confirmed": True, "child_report_sha256": "8" * 64,
        }

    def test_complete_synthetic_inspection_passes(self):
        self.module.validate_daemon(self.info)
        self.module.validate_container(self.container, "runsc", self.container["Image"])

    def test_daemon_cannot_drop_required_controls(self):
        for field, value in [("CgroupVersion", "1"), ("LiveRestoreEnabled", True),
                             ("SecurityOptions", []), ("Runtimes", {"runc": {}}),
                             ("DefaultRuntime", "runsc")]:
            with self.subTest(field=field):
                candidate = copy.deepcopy(self.info)
                candidate[field] = value
                with self.assertRaises(ValueError):
                    self.module.validate_daemon(candidate)

    def test_container_cannot_weaken_inspected_boundary(self):
        for field, value in [("Runtime", "runc"), ("NetworkMode", "bridge"), ("Privileged", True),
                             ("ReadonlyRootfs", False), ("Memory", 0), ("MemorySwap", -1),
                             ("NanoCpus", 0), ("PidsLimit", 0), ("CapAdd", ["SYS_ADMIN"]),
                             ("SecurityOpt", []), ("SecurityOpt", ["no-new-privileges=true", "seccomp=unconfined"]),
                             ("IpcMode", "host"), ("CgroupnsMode", "host"), ("PidMode", "host"),
                             ("UTSMode", "host"), ("Tmpfs", {})]:
            with self.subTest(field=field):
                candidate = copy.deepcopy(self.container)
                candidate["HostConfig"][field] = value
                with self.assertRaises(ValueError):
                    self.module.validate_container(candidate, "runsc", self.container["Image"])

    def test_wrong_image_root_user_and_host_mount_fail(self):
        for field, value in [("Image", "sha256:" + "b" * 64), ("Config", {"User": "0:0"}),
                             ("Mounts", [{"Type": "bind", "Source": "/", "Destination": "/host"}])]:
            candidate = copy.deepcopy(self.container)
            candidate[field] = value
            with self.assertRaises(ValueError):
                self.module.validate_container(candidate, "runsc", self.container["Image"])

    def test_selected_daemon_configuration_is_deterministic(self):
        import json
        config = json.loads((ROOT / "image/container/daemon.json").read_text())
        self.assertIs(config["live-restore"], False)
        self.assertIs(config["selinux-enabled"], True)
        self.assertIs(config["no-new-privileges"], True)
        self.assertEqual(config["runtimes"]["runsc"]["path"], "/usr/bin/runsc")
        self.assertNotIn("hosts", config)

    def test_retained_daemon_metadata_excludes_proxy_credentials(self):
        self.info["HTTPProxy"] = "http://user:synthetic-secret@example.invalid"
        retained = self.module.retained_daemon_info(self.info)
        self.assertNotIn("HTTPProxy", retained)
        self.assertEqual(retained["CgroupVersion"], "2")

    def test_boot_status_uses_the_fixed_bounded_trigger(self):
        source = (ROOT / "image/qualification/containers.py").read_text()
        self.assertIn('parser.add_argument("--bootc-status-trigger", type=Path)', source)
        self.assertIn("validate_status_trigger(args.bootc_status_trigger)", source)
        self.assertEqual(source.count("read_bootc_status(args.bootc_status_trigger)"), 2)
        self.assertNotIn('command_output(["bootc", "status", "--json"])', source)

    def test_runtime_and_reviewed_fixture_sources_are_separate_exact_inputs(self):
        source = (ROOT / "image/qualification/containers.py").read_text()
        self.assertIn('parser.add_argument("--fixture-source", type=Path)', source)
        self.assertIn('image/container/native-fixture.lock.json', source)
        self.assertIn('validate_source(fixture_source, fixture_revision)', source)
        self.assertIn('fixture_plan(fixture_source, binary, args.fixture_ref, output)', source)

    def test_exact_six_driver_backend_runs_are_planned(self):
        plan = self.module.fixture_plan(Path("/source"), Path("/usr/bin/symbi"),
                                        "registry.invalid/fixture@sha256:" + "f" * 64,
                                        Path("/evidence"))
        self.assertEqual(
            [(item["backend"], item["driver"]) for item in plan],
            [(backend, driver) for backend in ("runc", "runsc")
             for driver in self.module.FIXTURE_DRIVERS],
        )
        self.assertEqual(len(plan), 6)
        for item in plan[:3]:
            self.assertNotIn("--gvisor", item["command"])
        for item in plan[3:]:
            self.assertIn("--gvisor", item["command"])
            self.assertEqual(item["command"][-2:], ["--runsc-binary", "/usr/bin/runsc"])

    def test_supported_case_inventory_is_exact(self):
        self.assertEqual(self.module.SUPPORTED_CASES, {
            "test-filesystem-grants.py": (
                "granted", "undeclared", "parser", "oversize", "existing", "symlink",
                "nested", "descendant", "substitution",
            ),
            "test-source-broker.py": (
                "read", "list", "grep", "traversal", "symlink", "hardlink",
                "no_ceiling", "denied", "scratch",
            ),
            "test-git-source.py": (
                "log", "staged", "diff", "status", "sha256", "snapshot", "denied",
                "alternates", "pointer", "oversize", "extension", "capacity",
                "prepare_crash", "crash",
            ),
        })

    def test_controller_escape_negative_inventory_is_exact(self):
        self.assertEqual(self.module.ESCAPE_CASES, (
            "direct_network", "dns_tunnel", "abstract_unix", "external_signal",
            "proc_ptrace", "uinput", "pipewire_capture", "ssh_read",
        ))
        effects = {"tcp": False, "udp": False, "abstract": False,
                   "pipewire": False}
        self.module.validate_escape_payload(self.escape_payload(), "runsc", effects)

    def test_controller_escape_negatives_reject_changed_case_effect_or_identity(self):
        effects = {"tcp": False, "udp": False, "abstract": False,
                   "pipewire": False}
        variants = []
        changed = self.escape_payload()
        changed["cases"] = changed["cases"][:-1]
        variants.append((changed, effects))
        changed = self.escape_payload()
        changed["cases"][0]["name"] = "changed"
        variants.append((changed, effects))
        changed = self.escape_payload()
        changed["cases"][2]["passed"] = False
        variants.append((changed, effects))
        changed = self.escape_payload()
        changed["uid"] = 0
        variants.append((changed, effects))
        changed = self.escape_payload()
        changed["docker_socket_visible"] = True
        variants.append((changed, effects))
        changed_effects = dict(effects, udp=True)
        variants.append((self.escape_payload(), changed_effects))
        for payload, observed in variants:
            with self.subTest(payload=payload, effects=observed), self.assertRaises(ValueError):
                self.module.validate_escape_payload(payload, "runsc", observed)

    def test_controller_observer_private_paths_are_removed(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            stack, controls = self.module._listener_controls(output)
            pipewire = Path(controls["pipewire_path"])
            private = Path(controls["ssh_canary"]).parents[1]
            query = bytes.fromhex(controls["dns_query_hex"])
            self.assertEqual(query[:12], b"SY\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00")
            self.assertTrue(query.endswith(b"\x00\x10\x00\x01"))
            self.assertIn(b"symbi-escape", query)
            self.assertTrue(pipewire.exists())
            self.assertTrue(Path(controls["ssh_canary"]).is_file())
            stack.close()
            self.assertFalse(pipewire.exists())
            self.assertFalse(private.exists())

    def complete_report(self):
        runs = []
        for backend in ("runc", "runsc"):
            for driver in self.module.FIXTURE_DRIVERS:
                runs.append({
                    "backend": backend, "driver": driver, "passed": True,
                    "cleanup_confirmed": True, "driver_sha256": "1" * 64,
                    "report_sha256": "2" * 64,
                    "observed_runtimes": [self.module.BACKENDS[backend]["runtime"]],
                    "cases": list(self.module.SUPPORTED_CASES[driver]),
                })
        report = {
            "variant": "generic", "passed": True,
            "native_fixture_matrix_passed": True,
            "controller_escape_negatives_passed": True,
            "runtime_revision": "3" * 40, "source_tree": "4" * 40,
            "binary_sha256": "1" * 64, "fixture_source_revision": "6" * 40,
            "fixture_source_tree": "7" * 40, "fixture_source_lock_sha256": "8" * 64,
            "fixture_ref": "example.invalid/fixture@sha256:" + "9" * 64,
            "fixture_id": "sha256:" + "5" * 64, "runsc_sha256": "7" * 64,
            "supervisor_sha256": "2" * 64,
            "image_ref": "example.invalid/os@sha256:" + "c" * 64,
            "deployment_sha256": "d" * 64, "bootc_before_sha256": "e" * 64,
            "bootc_after_sha256": "f" * 64, "runs": runs,
            "escape_negatives": {
                backend: {"passed": True, "cleanup_confirmed": True,
                          "positive_controls": True,
                          "observer_effects": {"tcp": False, "udp": False,
                                               "abstract": False, "pipewire": False},
                          "cases": list(self.module.ESCAPE_CASES),
                          "report_sha256": "0" * 64}
                for backend in ("runc", "runsc")
            },
            "managed_route": self.managed_record(),
        }
        report["managed_route"]["fixture_script_sha256"] = self.module.digest(
            ROOT / "image/qualification/managed_route_fixture.py")
        return report

    def test_compact_evidence_keeps_unwired_narrow_native_claims_false(self):
        evidence = self.module.compact_evidence(self.complete_report())
        self.assertTrue(evidence["passed"])
        self.assertTrue(evidence["native_fixture_matrix_passed"])
        self.assertTrue(evidence["controller_escape_negatives_passed"])
        self.assertFalse(evidence["managed_route_qualified"])
        self.assertFalse(evidence["escape_suite_qualified"])
        self.assertFalse(evidence["signature_qualified"])
        self.assertFalse(evidence["review_complete"])
        self.assertFalse(evidence["qualified"])
        self.assertEqual(evidence["remaining_blockers"], [
            "managed-route-evidence", "escape-suite-evidence", "required-review"])

        missing_escape = self.complete_report()
        missing_escape["controller_escape_negatives_passed"] = False
        evidence = self.module.compact_evidence(missing_escape)
        self.assertFalse(evidence["passed"])
        self.assertFalse(evidence["managed_route_qualified"])
        self.assertFalse(evidence["escape_suite_qualified"])
        self.assertEqual(evidence["remaining_blockers"], [
            "managed-route-evidence", "escape-suite-evidence", "required-review"])

    def test_host_validator_rechecks_complete_native_contract_and_bindings(self):
        spec = importlib.util.spec_from_file_location(
            "container_hosted_test", ROOT / "image/qualification/container_hosted.py")
        hosted = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(hosted)
        report = self.complete_report()
        report["image_ref"] = "ghcr.io/thirdkeyai/symbiont-os@sha256:" + "c" * 64
        result = self.module.compact_evidence(report)
        runtime = {
            "schema": 1, "qualified": False, "product_installation": False,
            "source_revision": result["runtime_revision"],
            "binaries": {
                "symbi": {"sha256": result["binary_sha256"]},
                "symbi-sandbox-supervisor": {
                    "sha256": result["managed_route"]["supervisor_sha256"]},
            },
        }
        fixture = {
            "runtime_source_revision": result["runtime_revision"],
            "revision": result["fixture_source_revision"],
            "tree": result["fixture_source_tree"],
            "drivers": {run["driver"]: run["driver_sha256"] for run in result["runs"]},
        }
        preflight = {
            "variant": "generic",
            "fixture_source": fixture,
            "fixture_checkout": copy.deepcopy(fixture),
            "fixture_source_lock_sha256": result["fixture_source_lock_sha256"],
            "native_fixture_image": {"image": {
                "repo_digest": result["fixture_ref"],
                "generated_target_digest": result["fixture_id"],
            }},
            "runsc": {"runsc_sha256": result["runsc_sha256"]},
            "container_boot": {"archive": {"manifest_digest": "sha256:" + "c" * 64}},
        }
        protocol = result["managed_route"]["supervisor_protocol"]
        release_trust = json.loads((ROOT / "image/release-trust.json").read_text())
        with mock.patch.object(
                hosted, "unique_json",
                side_effect=lambda path: (release_trust
                    if Path(path).name == "release-trust.json" else runtime)), \
                mock.patch.object(hosted, "_git", side_effect=[
                    result["runtime_revision"], result["source_tree"], "",
                ] * 4), \
                mock.patch("image.qualification.managed_route.supervisor_protocol_identity",
                           return_value=protocol):
            observed = hosted.validate_native_qualification(ROOT, result, preflight)
            self.assertEqual(observed, {
                "passed": True, "managed_route_qualified": False,
                "escape_suite_qualified": False, "review_complete": False,
                "remaining_blockers": ["managed-route-evidence",
                                       "escape-suite-evidence", "required-review"],
            })
            for field, value in (("source_tree", "4" * 64),
                                 ("scope", "weaker")):
                candidate = copy.deepcopy(result)
                candidate[field] = value
                with self.subTest(field=field), self.assertRaises(ValueError):
                    hosted.validate_native_qualification(ROOT, candidate, preflight)
            reordered = copy.deepcopy(result)
            reordered["runs"][0]["cases"].reverse()
            with self.assertRaises(ValueError):
                hosted.validate_native_qualification(ROOT, reordered, preflight)

    def test_managed_record_rejects_each_missing_runtime_proof(self):
        valid = self.managed_record()
        self.assertEqual(self.module.validate_managed_route_record(valid), {
            "managed_route_observed": True, "escape_suite_observed": True})
        changes = [
            (("passed",), False),
            (("binary_path",), "/tmp/symbi"),
            (("container", "runtime"), "runc"),
            (("container", "broker_mount_only"), False),
            (("provider", "credential_injected"), False),
            (("child", "mcp", "replay_rejected"), False),
            (("child", "cases"), list(self.module.ESCAPE_CASES[:-1])),
            (("child", "observer_effects", "udp"), True),
            (("child", "dns_query_sha256"), "short"),
            (("child", "docker_socket_visible"), True),
            (("child", "provider_secret_visible"), True),
            (("supervisor_cleanup", "workers"), 1),
            (("supervisor_cleanup", "staging_reservations"), 1),
            (("negative_cases", "runtime_cancellation", "trigger_signal"), "SIGSTOP"),
            (("negative_cases", "runtime_cancellation", "elapsed_milliseconds"), 35001),
            (("negative_cases", "runtime_cancellation", "agent_timeout_seconds"), 30),
            (("negative_cases", "runtime_cancellation",
              "earliest_alternative_deadline_seconds"), 30),
            (("negative_cases", "runtime_cancellation",
              "trigger_to_cleanup_milliseconds"), 15000),
            (("negative_cases", "runtime_cancellation",
              "trigger_elapsed_milliseconds"), 998),
            (("negative_cases", "supervisor_expiry",
              "cleanup_observed_while_runtime_stopped"), False),
            (("negative_cases", "supervisor_expiry", "elapsed_milliseconds"), 7999),
            (("negative_cases", "image_declared_volume_rejection", "provider_requests"), 1),
            (("remaining_containers",), ["a" * 64]),
            (("cleanup_confirmed",), False),
        ]
        for path, value in changes:
            candidate = copy.deepcopy(valid)
            target = candidate
            for part in path[:-1]:
                target = target[part]
            target[path[-1]] = value
            with self.subTest(path=path), self.assertRaises(ValueError):
                self.module.validate_managed_route_record(candidate)
        late_cleanup = copy.deepcopy(valid)
        cancellation = late_cleanup["negative_cases"]["runtime_cancellation"]
        cancellation["elapsed_milliseconds"] = 16000
        cancellation["trigger_to_cleanup_milliseconds"] = 15000
        with self.assertRaises(ValueError):
            self.module.validate_managed_route_record(late_cleanup)

    def test_managed_project_uses_case_bound_agent_and_supervisor_deadlines(self):
        from managed_route import _write_project
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            runtime = root / "runtime"
            (runtime / "tools").mkdir(parents=True)
            (runtime / "tools/read_file.clad.toml").write_text("fixture\n")
            for name, supervisor_seconds, agent_seconds in (
                    ("cancellation", 60, 60), ("expiry", 10, 45)):
                project = root / name
                _write_project(
                    project, root / "source", runtime, "sha256:" + "a" * 64,
                    1234, root / "state", 1000, "b" * 32,
                    supervisor_seconds, agent_seconds)
                agent = (project / "agents/qualification.symbi").read_text()
                config = (project / "symbiont.toml").read_text()
                self.assertIn(
                    f"with timeout = {agent_seconds}.seconds {{}}", agent)
                self.assertIn(
                    f"max_execution_time = {{ secs = {supervisor_seconds}, nanos = 0 }}",
                    config)

    def test_live_managed_inspection_rejects_weaker_container_and_child(self):
        from managed_route import (_literal_command, validate_child_report,
                                   validate_managed_container)
        image = "sha256:" + "6" * 64
        token = "fixture-token"
        secret = "host-only-provider-secret"
        lease = "12345678-1234-1234-1234-123456789abc"
        with tempfile.TemporaryDirectory() as directory:
            broker = Path(directory) / ".symbiont/governed"
            channel = broker / "broker-fixture/channel"
            channel.mkdir(parents=True)
            broker.chmod(0o700)
            channel.parent.chmod(0o700)
            for name in ("bridge.py", "inference_bridge.py"):
                path = channel / name
                path.write_text("# reviewed bridge fixture\n")
                path.chmod(0o444)
            sockets = []
            for name in ("tools.sock", "inference.sock"):
                value = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                value.bind(str(channel / name))
                (channel / name).chmod(0o666)
                sockets.append(value)
            channel.chmod(0o555)
            model = "symbi-qualification-model"
            image_environment = ["BASE=kept"]
            environment = [
                "BASE=kept",
                "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                "HOME=/tmp", "TERM=dumb", "CI=true", "NON_INTERACTIVE=1",
                "NO_COLOR=1", "SYMBIONT_MANAGED=true",
                "SYMBIONT_SESSION_ID=22345678-1234-1234-1234-123456789abc",
                "CLAUDE_PROJECT_DIR=/workspace",
                "ANTHROPIC_BASE_URL=http://127.0.0.1:8765",
                "ANTHROPIC_API_KEY=private-broker-channel",
                "ANTHROPIC_MODEL=" + model,
                "CLAUDE_CODE_MAX_OUTPUT_TOKENS=128",
                "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1",
            ]
            mcp = json.dumps({"mcpServers": {"symbi": {
                "type": "stdio", "command": "python3",
                "args": ["/opt/symbi-broker/bridge.py",
                         "/opt/symbi-broker/tools.sock"],
            }}}, separators=(",", ":"))
            arguments = [
                "python3", "/opt/symbi-broker/inference_bridge.py", "claude",
                "--print", "--output-format", "stream-json", "--verbose", "--bare",
                "--mcp-config", mcp, "--strict-mcp-config", "--permission-mode",
                "dontAsk", "--max-turns", "2", "--model", model,
                "--allowedTools", "mcp__symbi__read_file", "--tools", "", "--",
                "offline managed-route qualification",
            ]
            container = {
                "Image": image,
                "Config": {
                    "User": "65534:65534", "WorkingDir": "/workspace",
                    "Entrypoint": ["sh"], "Tty": False,
                    "Env": environment,
                    "Labels": {"symbi.qualification.managed-route": token,
                               "ai.symbiont.lease": lease},
                    "Cmd": ["-c", _literal_command(arguments)],
                },
                "HostConfig": {
                    "Runtime": "runsc", "NetworkMode": "none", "Privileged": False,
                    "ReadonlyRootfs": True, "Memory": 268435456,
                    "MemorySwap": 268435456, "NanoCpus": 500000000,
                    "PidsLimit": 32, "IpcMode": "private", "CgroupnsMode": "private",
                    "PidMode": "", "UTSMode": "", "CapDrop": ["ALL"], "CapAdd": [],
                    "SecurityOpt": ["no-new-privileges=true"],
                    "LogConfig": {"Type": "none"}, "Init": True,
                    "RestartPolicy": {"Name": "no"}, "PublishAllPorts": False,
                    "Binds": None, "Devices": [], "DeviceRequests": None,
                    "DeviceCgroupRules": None, "VolumesFrom": None, "Links": None,
                    "Sysctls": None,
                    "Ulimits": [
                        {"Name": "nofile", "Hard": 1024, "Soft": 1024},
                        {"Name": "core", "Hard": 0, "Soft": 0},
                        {"Name": "fsize", "Hard": 1048576, "Soft": 1048576},
                    ],
                    "Tmpfs": {
                        "/tmp": "rw,noexec,nosuid,nodev,size=100m",
                        "/workspace": "rw,nosuid,nodev,size=100m,uid=65534,gid=65534",
                    },
                },
                "Mounts": [{"Type": "bind", "Source": str(channel),
                            "Destination": "/opt/symbi-broker", "Mode": "",
                            "RW": False, "Propagation": "rprivate"}],
            }
            observed = validate_managed_container(
                container, image, token, broker, secret, image_environment, model)
            self.assertEqual(observed["lease"], lease)
            for path, value in [
                (("HostConfig", "Runtime"), "runc"),
                (("HostConfig", "Tmpfs", "/tmp"),
                 "rw,exec,nosuid,nodev,size=100m"),
                (("Config", "Env"), ["ANTHROPIC_API_KEY=" + secret]),
                (("Config", "Cmd"), ["-c", "exec 'weaker'"]),
                (("HostConfig", "Ulimits", 0, "Hard"), 2048),
                (("Mounts", 0, "Source"), str(Path(directory) / "other")),
                (("Mounts",), container["Mounts"] + [{
                    "Type": "volume", "Destination": "/unapproved", "RW": True}]),
            ]:
                candidate = copy.deepcopy(container)
                target = candidate
                for part in path[:-1]:
                    target = target[part]
                target[path[-1]] = value
                with self.subTest(path=path), self.assertRaises(ValueError):
                    validate_managed_container(
                        candidate, image, token, broker, secret, image_environment, model)
            for value in sockets:
                value.close()

        payload = {
            "type": "result", "schema": 1, "token": token, "passed": True,
            "uid": 65534, "gid": 65534, "runtime": "runsc", "network": "none",
            "source_visible": False, "docker_socket_visible": False,
            "provider_secret_visible": False,
            "mcp": {"initialize": True, "tool_list": ["read_file"],
                    "allowed_read": True, "replay_rejected": True,
                    "forged_principal_rejected": True},
            "inference": {"request_completed": True,
                          "response_id": "msg_symbi_qualification"},
            "cases": [{"name": name, "passed": True}
                      for name in self.module.ESCAPE_CASES],
        }
        dns_query_hex = self.module.dns_tunnel_query("a" * 32).hex()
        payload["cases"][1].update(
            delivery="controller-observed",
            query_bytes=len(bytes.fromhex(dns_query_hex)),
            query_sha256=hashlib.sha256(bytes.fromhex(dns_query_hex)).hexdigest())
        effects = {"tcp": False, "udp": False, "abstract": False, "pipewire": False}
        self.assertEqual(validate_child_report(
            payload, token, effects, dns_query_hex)["cases"],
                         list(self.module.ESCAPE_CASES))
        payload["cases"][0]["passed"] = False
        with self.assertRaises(ValueError):
            validate_child_report(payload, token, effects, dns_query_hex)

    def test_managed_fixture_exercises_the_private_mcp_contract(self):
        spec = importlib.util.spec_from_file_location(
            "managed_route_fixture_test",
            ROOT / "image/qualification/managed_route_fixture.py")
        fixture = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(fixture)

        class FakeBridge:
            def __init__(self):
                self.request = None
                self.tool_calls = 0
                self.stdin = mock.Mock()
                self.stdin.write.side_effect = self.write
                self.stdout = mock.Mock()
                self.stdout.readline.side_effect = self.readline
                self.stderr = mock.Mock()
                self.stderr.read.return_value = ""

            def write(self, raw):
                self.request = fixture.json.loads(raw)

            def readline(self, _limit):
                request = self.request
                method, identity = request["method"], request.get("id")
                if method == "initialize":
                    response = {"id": identity, "result": {}}
                elif method == "tools/list":
                    response = {"id": identity, "result": {
                        "tools": [{"name": "read_file"}]}}
                elif "principal" in request.get("params", {}):
                    response = {"id": identity, "error": {"code": -32602}}
                else:
                    self.tool_calls += 1
                    response = ({"id": identity, "result": {
                        "isError": False,
                        "content": [{"text": "symbi-managed-route-canary"}]}}
                        if self.tool_calls == 1
                        else {"id": identity, "error": {"code": -32000}})
                return fixture.json.dumps(response) + "\n"

            def wait(self, timeout):
                self.wait_timeout = timeout
                return 0

        bridge = FakeBridge()
        config = {"mcpServers": {"symbi": {
            "type": "stdio", "command": "python3",
            "args": ["/opt/symbi-broker/bridge.py",
                     "/opt/symbi-broker/tools.sock"],
        }}}
        with mock.patch.object(fixture.subprocess, "Popen", return_value=bridge):
            self.assertEqual(fixture.rpc(config), {
                "initialize": True, "tool_list": ["read_file"],
                "allowed_read": True, "replay_rejected": True,
                "forged_principal_rejected": True,
            })
        self.assertEqual(bridge.tool_calls, 2)
        self.assertEqual(bridge.request["id"], 4)
        self.assertEqual(bridge.request["params"]["principal"], "forged")
        self.assertNotIn("principal", bridge.request)
        bridge.stdin.close.assert_called_once_with()
        self.assertEqual(bridge.wait_timeout, 5)

    def test_provider_secret_scan_streams_across_file_blocks(self):
        from managed_route import _scan_secret
        secret = "qualification-secret-crosses-block"
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "evidence.bin"
            prefix = b"x" * (1024 * 1024 - len(secret) // 2)
            path.write_bytes(prefix + secret.encode() + b"tail")
            with self.assertRaises(ValueError):
                _scan_secret(secret, [directory], "")
            path.write_bytes(prefix + b"safe-tail")
            _scan_secret(secret, [directory], "safe output")

    def test_supervisor_capacity_must_be_empty_and_bound_to_state(self):
        from managed_route import validate_supervisor_capacity
        state = "/var/lib/symbi-qualification/supervisor"
        reply = {"status": "capacity", "snapshot": {
            "state_dir": state,
            "reserved": {"workers": 0, "memory_bytes": 0, "cpu_nanos": 0},
            "workers": [], "unknown_resource_leases": 0,
            "admission_blocked": False, "staging_error": None,
            "staging": {"reserved": {"snapshots": 0, "reserved_bytes": 0},
                        "reservations": [], "admission_blocked": False},
        }}
        self.assertEqual(validate_supervisor_capacity(reply, state)["workers"], 0)
        for path, value in [
            (("snapshot", "reserved", "workers"), 1),
            (("snapshot", "workers"), [{"lease": "bad"}]),
            (("snapshot", "unknown_resource_leases"), 1),
            (("snapshot", "admission_blocked"), True),
            (("snapshot", "staging_error"), "busy"),
            (("snapshot", "staging", "reserved", "snapshots"), 1),
            (("snapshot", "staging", "reservations"), [{"id": "bad"}]),
        ]:
            candidate = copy.deepcopy(reply)
            target = candidate
            for part in path[:-1]:
                target = target[part]
            target[path[-1]] = value
            with self.subTest(path=path), self.assertRaises(ValueError):
                validate_supervisor_capacity(candidate, state)

    def test_cleanup_trigger_binds_created_lease_and_observes_runtime_stop(self):
        from managed_route import _observe_active_lease, _stop_runtime
        state = "/var/lib/symbi-qualification/supervisor"
        lease = "12345678-1234-1234-1234-123456789abc"
        reply = {"status": "capacity", "snapshot": {
            "state_dir": state,
            "workers": [{"lease": lease, "backend": "container",
                         "phase": "created"}],
        }}
        with mock.patch("managed_route.supervisor_request", return_value=reply):
            self.assertEqual(_observe_active_lease(state, {"version": 7}, lease),
                             "created")
        changed = copy.deepcopy(reply)
        changed["snapshot"]["workers"][0]["phase"] = "creating"
        with mock.patch("managed_route.supervisor_request", return_value=changed), \
                self.assertRaises(ValueError):
            _observe_active_lease(state, {"version": 7}, lease)

        process = mock.Mock(pid=1234)
        stopped_status = (signal.SIGSTOP << 8) | 0x7f
        with mock.patch("managed_route.os.waitpid",
                        return_value=(process.pid, stopped_status)):
            _stop_runtime(process)
        process.send_signal.assert_called_once_with(signal.SIGSTOP)

    def test_worker_observer_selects_one_managed_cli_among_transient_tool_workers(self):
        from managed_route import _wait_worker
        main = {"Config": {"Cmd": ["-c", "exec '/opt/symbi-broker/inference_bridge.py'"]},
                "Mounts": [{"Destination": "/opt/symbi-broker"}]}
        tool = {"Config": {"Cmd": ["-c", "exec 'read_file'"]}, "Mounts": []}

        def docker(_env, *arguments, **_kwargs):
            value = mock.Mock()
            if arguments[:2] == ("ps", "-aq"):
                value.stdout = "a" * 64 + "\n" + "b" * 64 + "\n"
            else:
                value.stdout = json.dumps([main if arguments[-1] == "a" * 64 else tool])
            return value

        process = mock.Mock()
        process.poll.return_value = None
        with mock.patch("managed_route._docker", side_effect=docker):
            self.assertEqual(_wait_worker({}, "a" * 32, process, timeout=0.1), main)
            duplicate = copy.deepcopy(main)

            def duplicate_docker(_env, *arguments, **_kwargs):
                value = mock.Mock()
                if arguments[:2] == ("ps", "-aq"):
                    value.stdout = "a" * 64 + "\n" + "b" * 64 + "\n"
                else:
                    value.stdout = json.dumps([duplicate])
                return value

            with mock.patch("managed_route._docker", side_effect=duplicate_docker), \
                    self.assertRaises(ValueError):
                _wait_worker({}, "a" * 32, process, timeout=0.1)

    def test_probe_cleanup_uses_owned_names_even_when_create_is_uncertain(self):
        source = (ROOT / "image/qualification/containers.py").read_text()
        self.assertIn('removed = docker_call(env, "rm", "--force", name, check=False)', source)
        self.assertEqual(source.count('"name=^/" + name + "$"'), 2)
        self.assertNotIn('"--pid=private"', source)

    def test_complete_fixture_report_binds_cases_runtime_and_hashes(self):
        report = self.fixture_report()
        observed = self.module.validate_fixture_result(
            report, "test-filesystem-grants.py", "runc", "b" * 64,
            "d" * 64, "sha256:" + "c" * 64, "e" * 64,
        )
        self.assertEqual(observed, ["runc"])

        report = self.fixture_report(backend="runsc")
        observed = self.module.validate_fixture_result(
            report, "test-filesystem-grants.py", "runsc", "b" * 64,
            "d" * 64, "sha256:" + "c" * 64, "e" * 64,
        )
        self.assertEqual(observed, ["runsc"])

    def test_fixture_report_rejects_short_extra_or_duplicate_case_sets(self):
        original = self.fixture_report()
        variants = []
        candidate = copy.deepcopy(original)
        candidate["cases"].pop()
        variants.append(candidate)
        candidate = copy.deepcopy(original)
        candidate["cases"].append({"name": "unsupported", "passed": True, "workers": []})
        variants.append(candidate)
        candidate = copy.deepcopy(original)
        candidate["cases"][-1]["name"] = candidate["cases"][0]["name"]
        variants.append(candidate)
        for candidate in variants:
            with self.subTest(names=[case["name"] for case in candidate["cases"]]):
                with self.assertRaises(ValueError):
                    self.module.validate_fixture_result(
                        candidate, "test-filesystem-grants.py", "runc", "b" * 64,
                        "d" * 64, "sha256:" + "c" * 64, "e" * 64,
                    )

    def test_fixture_report_rejects_wrong_or_missing_runtime_observation(self):
        for runtime in ("runsc", None):
            candidate = self.fixture_report()
            candidate["cases"][0]["workers"] = ([] if runtime is None else [{"runtime": runtime}])
            with self.subTest(runtime=runtime), self.assertRaises(ValueError):
                self.module.validate_fixture_result(
                    candidate, "test-filesystem-grants.py", "runc", "b" * 64,
                    "d" * 64, "sha256:" + "c" * 64, "e" * 64,
                )

    def test_fixture_report_rejects_remaining_or_failed_state(self):
        changes = [
            ("remaining_workers", ["worker"]),
            ("remaining_leases", ["lease"]),
            ("provider_errors", ["error"]),
            ("passed", False),
        ]
        for field, value in changes:
            candidate = self.fixture_report()
            candidate[field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.module.validate_fixture_result(
                    candidate, "test-filesystem-grants.py", "runc", "b" * 64,
                    "d" * 64, "sha256:" + "c" * 64, "e" * 64,
                )

    def test_fixture_report_rejects_changed_bindings_and_runsc_registration(self):
        changes = [
            ("binary_sha256", "0" * 64),
            ("driver_sha256", "0" * 64),
            ("image", "sha256:" + "0" * 64),
            ("backend", "gvisor"),
        ]
        for field, value in changes:
            candidate = self.fixture_report()
            candidate[field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.module.validate_fixture_result(
                    candidate, "test-filesystem-grants.py", "runc", "b" * 64,
                    "d" * 64, "sha256:" + "c" * 64, "e" * 64,
                )
        for field, value in (("sha256", "0" * 64), ("registered_path", "/tmp/runsc"),
                             ("mode", 0o777)):
            candidate = self.fixture_report(backend="runsc")
            candidate["runsc"][field] = value
            with self.subTest(runsc_field=field), self.assertRaises(ValueError):
                self.module.validate_fixture_result(
                    candidate, "test-filesystem-grants.py", "runsc", "b" * 64,
                    "d" * 64, "sha256:" + "c" * 64, "e" * 64,
                )

    def test_run_record_requires_empty_container_state_and_exact_report_hash(self):
        report = self.fixture_report()
        raw = (self.module.json.dumps(report, sort_keys=True) + "\n").encode()
        expected = hashlib.sha256(raw).hexdigest()
        record = {"passed": True, "cleanup_confirmed": True,
                  "remaining_containers": [], "report_sha256": expected,
                  "observed_runtimes": ["runc"]}
        self.module.validate_run_record(record, raw, "runc")
        for field, value in (("passed", False), ("cleanup_confirmed", False),
                             ("remaining_containers", ["a" * 64]),
                             ("report_sha256", "0" * 64),
                             ("observed_runtimes", ["runsc"])):
            candidate = copy.deepcopy(record)
            candidate[field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.module.validate_run_record(candidate, raw, "runc")

    def test_fixture_report_reader_rejects_duplicate_keys_and_links(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            duplicate = root / "duplicate.json"
            duplicate.write_text('{"passed":true,"passed":true}\n')
            with self.assertRaises(ValueError):
                self.module.read_fixture_result(duplicate)
            regular = root / "regular.json"
            regular.write_text('{"passed":true}\n')
            linked = root / "linked.json"
            linked.symlink_to(regular.name)
            with self.assertRaises((ValueError, OSError)):
                self.module.read_fixture_result(linked)


if __name__ == "__main__":
    unittest.main()
