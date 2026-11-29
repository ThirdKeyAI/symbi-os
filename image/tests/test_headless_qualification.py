"""Offline P0-07 provisioning contracts; no image or VM is qualified here."""

import base64
import copy
import hashlib
import importlib.machinery
import importlib.util
import json
from pathlib import Path
import struct
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[2]
HEADLESS = ROOT / "image/headless"


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def field(value):
    return struct.pack(">I", len(value)) + value


def fixture_key(seed=1):
    key = bytes(((seed + offset) % 255) + 1 for offset in range(32))
    blob = field(b"ssh-ed25519") + field(key)
    return "ssh-ed25519 " + base64.b64encode(blob).decode("ascii")


def host_fixture_key(algorithm):
    kind = {
        "ecdsa": b"ecdsa-sha2-nistp256",
        "ed25519": b"ssh-ed25519",
        "rsa": b"ssh-rsa",
    }[algorithm]
    if algorithm == "ed25519":
        blob = field(kind) + field(bytes(range(1, 33)))
    else:
        blob = field(kind) + field(b"fixture-host-key-material")
    return kind.decode("ascii") + " " + base64.b64encode(blob).decode("ascii")


def data_url(value):
    return "data:;base64," + base64.b64encode(value.encode("utf-8")).decode("ascii")


class HeadlessQualificationProvisioning(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.provision = load("headless_provision", HEADLESS / "provision.py")
        activation_path = (HEADLESS /
            "overlay/usr/libexec/symbi-headless-activate")
        loader = importlib.machinery.SourceFileLoader(
            "headless_activation", str(activation_path))
        spec = importlib.util.spec_from_loader(loader.name, loader)
        cls.activation = importlib.util.module_from_spec(spec)
        loader.exec_module(cls.activation)

    def setUp(self):
        self.key = fixture_key()
        self.template = self.provision.load_template()

    def ignition(self, key=None):
        key = key or self.key
        return {
            "ignition": {"version": "3.5.0"},
            "passwd": {"users": [{
                "groups": ["wheel"],
                "name": "symbi-admin",
                "sshAuthorizedKeys": [key],
            }]},
            "storage": {"files": [{
                "path": path,
                "overwrite": True,
                "mode": value["mode"],
                "contents": {"source": data_url(value["inline"])},
            } for path, value in self.provision.FILE_CONTENTS.items()]},
            "systemd": {"units": [
                {"enabled": True, "name": "symbi-headless-provision.service"},
                {"enabled": True, "name": "sshd.service"},
                {"enabled": False, "mask": True, "name": "sshd.socket"},
            ]},
        }

    def test_committed_json_is_a_closed_butane_fixture_template(self):
        self.assertEqual(self.template["variant"], "fcos")
        self.assertEqual(self.template["version"], "1.6.0")
        self.assertEqual(self.template["passwd"]["users"], [{
            "name": "symbi-admin", "groups": ["wheel"],
            "ssh_authorized_keys": [self.provision.PLACEHOLDER],
        }])
        self.assertEqual(
            {row["path"] for row in self.template["storage"]["files"]},
            set(self.provision.FILE_CONTENTS))
        self.assertEqual(self.template["systemd"]["units"], [
            {"name": "symbi-headless-provision.service", "enabled": True},
            {"name": "sshd.service", "enabled": True},
            {"name": "sshd.socket", "enabled": False, "mask": True},
        ])

    def test_materialization_injects_only_one_ephemeral_public_key(self):
        value, raw, fingerprint = self.provision.materialize_template(
            self.template, self.key)
        self.assertEqual(value["passwd"]["users"][0]["ssh_authorized_keys"],
                         [self.key])
        self.assertNotIn(self.provision.PLACEHOLDER.encode("ascii"), raw)
        self.assertIn(self.key.encode("ascii"), raw)
        self.assertRegex(fingerprint, r"^SHA256:[A-Za-z0-9+/]+$")
        self.assertEqual(raw, self.provision.canonical_bytes(json.loads(raw)))

    def test_public_key_is_single_ed25519_wire_value_without_options_or_comment(self):
        key, fingerprint = self.provision.validate_public_key(
            (self.key + "\n").encode("ascii"))
        self.assertEqual(key, self.key)
        self.assertTrue(fingerprint.startswith("SHA256:"))
        invalid = [
            self.key + " fixture-comment\n",
            "command=echo " + self.key + "\n",
            "ssh-rsa " + self.key.split()[1] + "\n",
            "ssh-ed25519 " + base64.b64encode(
                field(b"ssh-ed25519") + field(b"\0" * 32)).decode() + "\n",
            self.key + "\n" + fixture_key(2) + "\n",
        ]
        for raw in invalid:
            with self.subTest(raw=raw[:24]), self.assertRaises(ValueError):
                self.provision.validate_public_key(raw.encode("ascii"))

    def test_template_rejects_authority_or_payload_expansion(self):
        mutations = []
        changed = copy.deepcopy(self.template)
        changed["passwd"]["users"].append({"name": "root"})
        mutations.append(changed)
        changed = copy.deepcopy(self.template)
        changed["passwd"]["users"][0]["password_hash"] = "$6$fixture"
        mutations.append(changed)
        changed = copy.deepcopy(self.template)
        changed["storage"]["files"].append({
            "path": "/etc/symbi/grant.json", "overwrite": True, "mode": 384,
            "contents": {"inline": "grant"}})
        mutations.append(changed)
        changed = copy.deepcopy(self.template)
        changed["systemd"]["units"][0]["enabled"] = False
        mutations.append(changed)
        changed = copy.deepcopy(self.template)
        changed["systemd"]["units"].append({"name": "symbi-agent.service",
                                              "enabled": True})
        mutations.append(changed)
        changed = copy.deepcopy(self.template)
        changed["storage"]["files"][0]["contents"]["inline"] = (
            "ListenAddress 0.0.0.0\n")
        mutations.append(changed)
        changed = copy.deepcopy(self.template)
        changed["systemd"]["units"][2]["mask"] = False
        mutations.append(changed)
        for mutation in mutations:
            with self.subTest(keys=sorted(mutation)), self.assertRaises(ValueError):
                self.provision.validate_template(mutation)

    def test_rendered_ignition_is_exact_and_reports_only_key_fingerprint(self):
        result = self.provision.verify_ignition(self.ignition(), self.key)
        self.assertEqual(result["administrator"], "symbi-admin")
        self.assertEqual(result["management_listen_address"], "10.0.2.15")
        self.assertTrue(result["sshd_socket_masked"])
        self.assertNotIn(self.key, json.dumps(result))

    def test_rendered_ignition_rejects_remote_content_and_boundary_expansion(self):
        mutations = []
        changed = self.ignition()
        changed["storage"]["files"][0]["contents"]["source"] = "https://example.invalid/config"
        mutations.append(changed)
        changed = self.ignition()
        changed["passwd"]["users"].append({"name": "root"})
        mutations.append(changed)
        changed = self.ignition()
        changed["systemd"]["units"].append({"enabled": True,
                                                "name": "symbi-agent.service"})
        mutations.append(changed)
        changed = self.ignition()
        changed["storage"]["files"][1]["path"] = "/etc/symbi/grant.json"
        mutations.append(changed)
        changed = self.ignition()
        changed["passwd"]["users"][0]["sshAuthorizedKeys"] = [fixture_key(2)]
        mutations.append(changed)
        changed = self.ignition()
        changed["ignition"]["config"] = {"merge": [{"source": "https://example.invalid"}]}
        mutations.append(changed)
        for mutation in mutations:
            with self.subTest(keys=sorted(mutation)), self.assertRaises(ValueError):
                self.provision.verify_ignition(mutation, self.key)

    def test_prepare_and_verify_use_new_files_and_retained_evidence_has_no_key(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            key_path = root / "fixture.pub"
            key_path.write_text(self.key + "\n")
            source = root / "qualification.bu"
            prepared = self.provision.prepare(key_path, source)
            self.assertEqual(source.stat().st_mode & 0o777, 0o600)
            self.assertEqual(prepared["butane_sha256"],
                             hashlib.sha256(source.read_bytes()).hexdigest())
            with self.assertRaises(FileExistsError):
                self.provision.prepare(key_path, source)

            ignition = root / "qualification.ign"
            ignition.write_bytes(self.provision.canonical_bytes(self.ignition()))
            evidence = root / "result.json"
            result = self.provision.verify(ignition, key_path, evidence)
            self.assertEqual(evidence.stat().st_mode & 0o777, 0o644)
            retained = evidence.read_text()
            self.assertNotIn(self.key, retained)
            self.assertFalse(result["image_built"])
            self.assertFalse(result["vm_booted"])
            self.assertFalse(result["os_qualified"])
            self.assertFalse(result["release_qualified"])
            self.assertTrue(result["rendered_ignition_structure_verified"])
            self.assertFalse(result["butane_strict_conversion_observed"])
            self.assertIn("no image, boot, SSH, OS, or release qualification",
                          result["scope"])

    def test_output_refuses_a_linked_parent(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            real = root / "real"
            real.mkdir()
            linked = root / "linked"
            linked.symlink_to(real, target_is_directory=True)
            with self.assertRaises(ValueError):
                self.provision._write_new(linked / "result.json", b"{}\n", 0o600)

    def activation_root(self, root):
        for relative in ("etc/ssh/sshd_config.d", "etc/symbi", "etc",
                         "etc/systemd/system-generators",
                         "var/home/symbi-admin/.ssh/authorized_keys.d"):
            (root / relative).mkdir(parents=True, exist_ok=True)
        (root / "home").symlink_to("var/home", target_is_directory=True)
        (root / "etc/systemd/system-generators/systemd-ssh-generator").symlink_to(
            "/dev/null")
        uid, gid = 1001, 1001
        (root / "etc/passwd").write_text(
            f"root:x:0:0:root:/root:/bin/bash\n"
            f"symbi-admin:x:{uid}:{gid}:Admin:/home/symbi-admin:/bin/bash\n")
        (root / "etc/group").write_text(
            f"root:x:0:\nwheel:x:10:symbi-admin\n")
        (root / "etc/shadow").write_text(
            "root:!:1:0:99999:7:::\n"
            "symbi-admin:!:1:0:99999:7:::\n")
        for absolute, raw in self.activation.EXPECTED.items():
            target = root / absolute.removeprefix("/")
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(raw)
            target.chmod(0o644 if absolute == self.activation.LISTENER else 0o600)
        ssh_directory = root / "var/home/symbi-admin/.ssh"
        key_directory = ssh_directory / "authorized_keys.d"
        ssh_directory.chmod(0o700)
        key_directory.chmod(0o700)
        authorized = key_directory / "ignition"
        authorized.write_text(self.key + "\n")
        authorized.chmod(0o600)
        self.write_host_keys(root)

    def write_host_keys(self, root):
        for algorithm in sorted(self.activation.EXPECTED_HOST_KEYS):
            key = root / f"etc/ssh/ssh_host_{algorithm}_key"
            key.write_bytes(b"fixture-private-host-key" * 2)
            key.chmod(0o600)
            public = root / f"etc/ssh/ssh_host_{algorithm}_key.pub"
            public.write_text(
                host_fixture_key(algorithm) + " qualification-host\n")
            public.chmod(0o644)

    def unit_properties(self, unit):
        values = {name: "" for name in self.activation.SYSTEMD_PROPERTIES}
        values.update({"Id": unit, "LoadState": "loaded"})
        if unit == "sshd-keygen.target":
            values["FragmentPath"] = "/usr/lib/systemd/system/sshd-keygen.target"
            values["Wants"] = " ".join(sorted(self.activation.KEYGEN_SERVICES))
        elif unit == "symbi-headless-provision.service":
            values.update({
                           "FragmentPath": ("/usr/lib/systemd/system/"
                                            "symbi-headless-provision.service"),
                           "Wants": "sshd-keygen.target",
                           "After": "local-fs.target sshd-keygen.target",
                           "Before": "sshd.service"})
        elif unit in ("sshd.service", "sshd@.service"):
            values.update({
                "FragmentPath": f"/usr/lib/systemd/system/{unit}",
                "DropInPaths": (f"/usr/lib/systemd/system/{unit}.d/"
                                "40-symbi-provisioning.conf"),
                "Requires": "symbi-headless-provision.service",
                "Wants": "sshd-keygen.target",
                "After": "sshd-keygen.target symbi-headless-provision.service",
            })
        elif unit == "sshd.socket":
            values["LoadState"] = "masked"
        elif unit in self.activation.GENERATED_SSH_UNITS:
            values["LoadState"] = "not-found"
        else:
            raise AssertionError(f"unexpected systemd unit query: {unit}")
        return values

    def activation_runner(self, root, overrides=None, unit_overrides=None,
                          commands=None):
        values = dict(self.activation.SSHD_VALUES)
        values.update(overrides or {})
        unit_overrides = unit_overrides or {}

        def runner(command, **_kwargs):
            if commands is not None:
                commands.append(command)
            if command[:2] == ["/usr/bin/systemctl", "show"]:
                unit = command[-1]
                properties = self.unit_properties(unit)
                properties.update(unit_overrides.get(unit, {}))
                stdout = "".join(
                    f"{name}={properties[name]}\n"
                    for name in self.activation.SYSTEMD_PROPERTIES).encode()
                return SimpleNamespace(returncode=0, stdout=stdout, stderr=b"")
            if "-T" in command:
                lines = [f"{name} {value}" for name, value in values.items()]
                lines.extend(f"hostkey {path}" for path in sorted(
                    self.activation.EXPECTED_HOST_KEY_PATHS))
                lines.append("listenaddress 10.0.2.15:22")
                return SimpleNamespace(returncode=0,
                                       stdout=("\n".join(lines) + "\n").encode(),
                                       stderr=b"")
            return SimpleNamespace(returncode=0, stdout=b"", stderr=b"")
        return runner

    def test_activation_writes_final_marker_only_after_all_checks(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.activation_root(root)

            marker = root / self.activation.MARKER.removeprefix("/")
            commands = []
            self.assertFalse(marker.exists())
            self.activation.activate(
                root, runner=self.activation_runner(root, commands=commands))
            self.assertEqual(marker.read_text(), "validated-qualification-only\n")
            self.assertEqual(marker.stat().st_mode & 0o777, 0o600)
            self.assertFalse((root / "etc/symbi/.headless-provisioned.candidate").exists())
            contexts = [command[-1].split(",")[0].removeprefix("user=")
                        for command in commands if "-T" in command]
            self.assertEqual(contexts, list(self.activation.SSHD_CONTEXTS))
            self.assertFalse(any("ssh-keygen" in part
                                 for command in commands for part in command))
            test_index = next(index for index, command in enumerate(commands)
                              if command[:2] == ["/usr/sbin/sshd", "-t"])
            effective_index = next(index for index, command in enumerate(commands)
                                   if command[:2] == ["/usr/sbin/sshd", "-T"])
            self.assertLess(test_index, effective_index)

    def test_activation_failure_leaves_final_marker_absent(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.activation_root(root)

            def runner(command, **_kwargs):
                return SimpleNamespace(returncode=1, stdout=b"", stderr=b"failure")

            with self.assertRaises(ValueError):
                self.activation.activate(root, runner=runner)
            self.assertFalse((root / self.activation.MARKER.removeprefix("/")).exists())

    def test_activation_rejects_unlocked_password_or_authorized_key_options(self):
        for mutation in ("password", "key-options"):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                self.activation_root(root)
                if mutation == "password":
                    shadow = root / "etc/shadow"
                    shadow.write_text(shadow.read_text().replace(
                        "symbi-admin:!:", "symbi-admin:$6$usable:"))
                else:
                    key = root / "var/home/symbi-admin/.ssh/authorized_keys.d/ignition"
                    key.write_text("no-port-forwarding " + self.key + "\n")
                with self.assertRaises(ValueError):
                    self.activation.activate(root, runner=self.activation_runner(root))
                self.assertFalse(
                    (root / self.activation.MARKER.removeprefix("/")).exists())

    def test_activation_rejects_a_linked_authorized_key_parent(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.activation_root(root)
            key_parent = root / "var/home/symbi-admin/.ssh/authorized_keys.d"
            key_parent.joinpath("ignition").unlink()
            key_parent.rmdir()
            outside = root / "outside-keys"
            outside.mkdir()
            outside.joinpath("ignition").write_text(self.key + "\n")
            key_parent.symlink_to(outside, target_is_directory=True)
            with self.assertRaises(OSError):
                self.activation.activate(root, runner=self.activation_runner(root))
            self.assertFalse((root / self.activation.MARKER.removeprefix("/")).exists())

    def test_activation_rejects_effective_sshd_policy_drift(self):
        mutations = {
            "extra-key-source": {
                "authorizedkeysfile":
                    ".ssh/authorized_keys.d/ignition .ssh/authorized_keys"},
            "key-command": {"authorizedkeyscommand": "/usr/libexec/ssh-key-dir"},
            "command-user": {"authorizedkeyscommanduser": "root"},
            "extra-account": {"allowusers": "symbi-admin core"},
            "tcp-forwarding": {"allowtcpforwarding": "yes"},
            "stream-forwarding": {"allowstreamlocalforwarding": "yes"},
        }
        for name, changed in mutations.items():
            with self.subTest(name=name), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                self.activation_root(root)
                with self.assertRaises(ValueError):
                    self.activation.activate(
                        root, runner=self.activation_runner(root, changed))
                self.assertFalse(
                    (root / self.activation.MARKER.removeprefix("/")).exists())

    def test_activation_requires_distro_generated_host_keys_before_sshd_test(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.activation_root(root)
            private = root / "etc/ssh/ssh_host_rsa_key"
            public = root / "etc/ssh/ssh_host_rsa_key.pub"
            private.unlink()
            public.unlink()
            commands = []
            with self.assertRaisesRegex(ValueError, "pair set changed"):
                self.activation.activate(
                    root, runner=self.activation_runner(root, commands=commands))
            self.assertFalse(any(command[:2] == ["/usr/sbin/sshd", "-t"]
                                 for command in commands))
            self.assertFalse(any("ssh-keygen" in part
                                 for command in commands for part in command))
            self.assertFalse((root / self.activation.MARKER.removeprefix("/")).exists())

    def test_activation_rejects_noncanonical_home_links_and_extra_key_sources(self):
        for target in ("/var/home", "../var/home", "var/other"):
            with self.subTest(target=target), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                self.activation_root(root)
                (root / "home").unlink()
                (root / "home").symlink_to(target, target_is_directory=True)
                with self.assertRaises(ValueError):
                    self.activation.activate(root, runner=self.activation_runner(root))
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.activation_root(root)
            (root / "home").unlink()
            (root / "home").mkdir()
            with self.assertRaises(ValueError):
                self.activation.activate(root, runner=self.activation_runner(root))
        for relative in ("var/home/symbi-admin/.ssh/authorized_keys",
                         "var/home/symbi-admin/.ssh/authorized_keys.d/afterburn"):
            with self.subTest(relative=relative), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                self.activation_root(root)
                extra = root / relative
                extra.write_text(fixture_key(2) + "\n")
                extra.chmod(0o600)
                with self.assertRaisesRegex(ValueError, "source set changed"):
                    self.activation.activate(root, runner=self.activation_runner(root))
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.activation_root(root)
            extra = root / "etc/ssh/ssh_host_ed25519_key.backup"
            extra.write_bytes(b"old-host-key")
            with self.assertRaisesRegex(ValueError, "filename"):
                self.activation.activate(root, runner=self.activation_runner(root))

    def test_activation_rejects_merged_unit_graph_or_generated_socket_drift(self):
        mutations = [
            {"symbi-headless-provision.service": {"After": "local-fs.target"}},
            {"sshd-keygen.target": {"Wants": "sshd-keygen@ed25519.service"}},
            {"sshd@.service": {"Requires": ""}},
            {"sshd.service": {
                "DropInPaths": "/etc/systemd/system/sshd.service.d/99-local.conf"}},
            {"sshd.socket": {"LoadState": "loaded"}},
            {"sshd-vsock.socket": {"LoadState": "generated"}},
        ]
        for mutation in mutations:
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                self.activation_root(root)
                with self.assertRaises(ValueError):
                    self.activation.activate(
                        root, runner=self.activation_runner(
                            root, unit_overrides=mutation))

    def test_activation_rejects_missing_systemd_ssh_generator_override(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.activation_root(root)
            (root / "etc/systemd/system-generators/systemd-ssh-generator").unlink()
            with self.assertRaises(OSError):
                self.activation.activate(root, runner=self.activation_runner(root))

    def test_partial_marker_write_leaves_no_final_or_candidate(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.activation_root(root)
            real_write = self.activation.os.write
            calls = 0

            def partial(descriptor, value):
                nonlocal calls
                calls += 1
                if calls == 1:
                    return real_write(descriptor, value[:5])
                raise OSError("fixture write failure")

            with mock.patch.object(self.activation.os, "write", side_effect=partial):
                with self.assertRaises(OSError):
                    self.activation.activate(root, runner=self.activation_runner(root))
            self.assertFalse((root / self.activation.MARKER.removeprefix("/")).exists())
            self.assertFalse((root / "etc/symbi/.headless-provisioned.candidate").exists())

    def test_fixture_never_enters_the_immutable_image_overlay(self):
        overlay = HEADLESS / "overlay"
        self.assertFalse((overlay / "etc/symbi/headless-provisioned").exists())
        self.assertFalse((overlay / "etc/symbi/headless-provision-request").exists())
        self.assertFalse((overlay / "etc/symbi/qualification-fixture").exists())
        for path in overlay.rglob("*"):
            if path.is_file():
                self.assertNotIn(self.provision.PLACEHOLDER, path.read_text())


if __name__ == "__main__":
    unittest.main()
