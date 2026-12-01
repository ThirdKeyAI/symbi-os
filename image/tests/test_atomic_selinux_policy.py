"""Static and adversarial contracts for the dedicated Atomic update domain."""
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from image.desktop import verify as desktop_verify
from image.atomic.selinux import install as selinux_install
from image.atomic.selinux.policy import (
    BRIDGE_CONTEXT,
    CONTROLLER_CONTEXT,
    CONTROLLER_PATH,
    ENTRYPOINT_CONTEXT,
    ENTRYPOINT_PATH,
    INTERPRETER_CONTEXT,
    INTERPRETER_PATH,
    INSTALL_TRANSITION_INVENTORY,
    INSTALL_CONTEXT,
    MANIFEST_PATH,
    POLICY_NAME,
    validate_policy_sources,
    validate_sesearch_evidence,
)
from image.atomic.update_boot import firmware_arguments
from image.atomic.update_guest import controller_observation
from image.recipe import render


ROOT = Path(__file__).resolve().parents[2]


class AtomicSelinuxPolicyTests(unittest.TestCase):
    def test_policy_source_is_minimal_and_has_no_generic_transition(self):
        te = (ROOT / "image/atomic/selinux/symbi_atomic_update.te").read_bytes()
        fc = (ROOT / "image/atomic/selinux/symbi_atomic_update.fc").read_bytes()
        validate_policy_sources(te, fc)
        text = te.decode("ascii")
        self.assertIn("init_daemon_domain(symbi_atomic_update_t, symbi_atomic_update_exec_t)", text)
        self.assertIn("type symbi_bootc_transition_exec_t;", text)
        self.assertIn("type symbi_atomic_python_exec_t;", text)
        self.assertIn(
            "corecmd_executable_file(symbi_atomic_python_exec_t)", text)
        self.assertIn(
            "can_exec(symbi_atomic_update_t, symbi_atomic_python_exec_t)",
            text)
        self.assertIn(
            "domain_entry_file(install_t, symbi_bootc_transition_exec_t)", text)
        self.assertIn("gen_require(`\n    type install_t;\n')", text)
        self.assertIn(
            "domtrans_pattern(symbi_atomic_update_t, "
            "symbi_bootc_transition_exec_t, install_t)", text)
        self.assertNotIn("install_domtrans(symbi_atomic_update_t)", text)
        self.assertNotIn("unconfined_domain", text)
        self.assertNotIn("corecmd_exec_bin", text)
        self.assertNotIn("can_exec(symbi_atomic_update_t, bin_t)", text)
        self.assertNotIn("allow unconfined_service_t install_t:process transition", text)
        fc_text = fc.decode("ascii")
        self.assertIn(
            "/usr/libexec/symbi-atomic-python3 -- "
            "gen_context(system_u:object_r:symbi_atomic_python_exec_t,s0)",
            fc_text)
        self.assertIn(
            "/usr/libexec/symbi-bootc-transition -- "
            "gen_context(system_u:object_r:symbi_bootc_transition_exec_t,s0)",
            fc_text)
        self.assertNotIn("/usr/bin/bootc", fc_text)
        self.assertNotIn("/usr/bin/ostree", fc_text)
        for forbidden in (
            "noatsecure", "setexec", "setcurrent", "dyntransition",
            "siginh", "rlimitinh", "load_policy", "setenforce",
        ):
            self.assertNotIn(forbidden, text)
        for mutation in (
            te.replace(b"symbi_bootc_transition_exec_t, install_t)",
                       b"install_exec_t, install_t)"),
            te + b"allow unconfined_service_t install_t:process transition;\n",
            te + b"unconfined_domain(symbi_atomic_update_t)\n",
        ):
            with self.subTest(mutation=hashlib.sha256(mutation).hexdigest()), \
                    self.assertRaises(ValueError):
                validate_policy_sources(mutation, fc)
        with self.assertRaises(ValueError):
            validate_policy_sources(te, fc.replace(
                b"/usr/libexec/symbi-atomic-update", b"/usr/libexec/copied-update"))

    def test_default_file_context_query_requires_exact_untranslated_mapping(self):
        with patch.object(
                selinux_install, "run",
                return_value=ENTRYPOINT_CONTEXT + "\n") as runner:
            self.assertIsNone(selinux_install.require_default_file_context(
                ENTRYPOINT_PATH, ENTRYPOINT_CONTEXT))
        runner.assert_called_once_with([
            "/usr/bin/matchpathcon", "-N", "-n", "-m", "file",
            str(ENTRYPOINT_PATH),
        ], require_empty_stderr=True)

        for value in (
                "",
                ENTRYPOINT_CONTEXT,
                ENTRYPOINT_CONTEXT + "\n\n",
                f"{ENTRYPOINT_PATH} {ENTRYPOINT_CONTEXT}\n",
                BRIDGE_CONTEXT + "\n",
                ENTRYPOINT_CONTEXT + " \n",
                ENTRYPOINT_CONTEXT + "\0\n",
        ):
            with self.subTest(value=repr(value)), \
                    patch.object(selinux_install, "run", return_value=value), \
                    self.assertRaisesRegex(
                        ValueError, "default file context differs"):
                selinux_install.require_default_file_context(
                    ENTRYPOINT_PATH, ENTRYPOINT_CONTEXT)

        completed = subprocess.CompletedProcess(
            [], 0, (ENTRYPOINT_CONTEXT + "\n").encode(), b"warning")
        with patch.object(
                selinux_install.subprocess, "run", return_value=completed), \
                self.assertRaisesRegex(
                    ValueError, "policy build/query command failed"):
            selinux_install.require_default_file_context(
                ENTRYPOINT_PATH, ENTRYPOINT_CONTEXT)

    def test_image_build_checks_mapping_instead_of_layer_xattrs(self):
        installer = (
            ROOT / "image/atomic/selinux/install.py").read_text()
        hardener = (ROOT / "image/harden-image.sh").read_text()
        self.assertNotIn("os.getxattr(", installer)
        self.assertNotIn("/usr/sbin/restorecon", installer)
        self.assertIn(
            "require_default_file_context(ENTRYPOINT_PATH, ENTRYPOINT_CONTEXT)",
            installer)
        self.assertIn(
            "require_default_file_context(BRIDGE_PATH, BRIDGE_CONTEXT)",
            installer)
        self.assertIn("gcc make semodule sesearch python3", hardener)
        self.assertIn("test -x /usr/bin/matchpathcon", hardener)
        self.assertNotIn(
            "gcc make matchpathcon semodule sesearch python3", hardener)
        self.assertNotIn("gcc make semodule restorecon", hardener)

    def test_private_interpreter_copy_is_exclusive_and_byte_bound(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            parent = root / "libexec"
            parent.mkdir(mode=0o755)
            source_target = root / "python3.14"
            source_target.write_bytes(b"\x7fELF private interpreter fixture\n")
            source_target.chmod(0o755)
            source = root / "python3"
            source.symlink_to(source_target.name)
            destination = parent / "symbi-atomic-python3"
            expected = hashlib.sha256(source_target.read_bytes()).hexdigest()
            self.assertEqual(selinux_install.install_private_interpreter(
                source, destination, expected_uid=os.getuid(),
                expected_gid=os.getgid()), expected)
            observed = destination.stat()
            self.assertEqual(destination.read_bytes(), source_target.read_bytes())
            self.assertEqual(stat.S_IMODE(observed.st_mode), 0o755)
            self.assertEqual(observed.st_nlink, 1)
            with self.assertRaises(FileExistsError):
                selinux_install.install_private_interpreter(
                    source, destination, expected_uid=os.getuid(),
                    expected_gid=os.getgid())
            self.assertEqual(destination.read_bytes(), source_target.read_bytes())

    def test_private_interpreter_copy_rejects_unsafe_inputs(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            parent = root / "libexec"
            parent.mkdir(mode=0o755)
            source = root / "python3"
            source.write_bytes(b"\x7fELF fixture\n")
            source.chmod(0o755)
            destination = parent / "symbi-atomic-python3"
            for name, mutate, error in (
                    ("writable-source", lambda: source.chmod(0o775), ValueError),
                    ("writable-parent", lambda: parent.chmod(0o775), ValueError),
                    ("existing-link", lambda: destination.symlink_to(source),
                     FileExistsError)):
                source.chmod(0o755)
                parent.chmod(0o755)
                destination.unlink(missing_ok=True)
                mutate()
                with self.subTest(name=name), self.assertRaises(error):
                    selinux_install.install_private_interpreter(
                        source, destination, expected_uid=os.getuid(),
                        expected_gid=os.getgid())
                if destination.is_symlink():
                    self.assertEqual(os.readlink(destination), str(source))

    def test_installed_image_default_context_query_is_bounded_and_exact(self):
        expected = (ENTRYPOINT_CONTEXT + "\n").encode("ascii")
        calls = []

        def passing_runner(command, **kwargs):
            calls.append((command, kwargs))
            return subprocess.CompletedProcess(command, 0, expected, b"")

        self.assertIsNone(desktop_verify.require_default_file_context(
            desktop_verify.CONTROLLER_ENTRYPOINT,
            desktop_verify.CONTROLLER_ENTRYPOINT_CONTEXT,
            runner=passing_runner))
        self.assertEqual(calls[0][0], [
            "/usr/bin/matchpathcon", "-N", "-n", "-m", "file",
            str(desktop_verify.CONTROLLER_ENTRYPOINT),
        ])
        self.assertEqual(calls[0][1], {
            "stdin": subprocess.DEVNULL,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            "timeout": 15,
            "check": False,
            "env": {
                "LANG": "C.UTF-8",
                "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
            },
        })

        adversaries = {
            "absent": subprocess.CompletedProcess([], 0, b"", b""),
            "wrong": subprocess.CompletedProcess(
                [], 0, (BRIDGE_CONTEXT + "\n").encode(), b""),
            "extra-line": subprocess.CompletedProcess(
                [], 0, expected + b"\n", b""),
            "nul": subprocess.CompletedProcess(
                [], 0, expected[:-1] + b"\0\n", b""),
            "stderr": subprocess.CompletedProcess([], 0, expected, b"warning"),
            "failed": subprocess.CompletedProcess([], 1, expected, b""),
            "boolean-status": subprocess.CompletedProcess([], True, expected, b""),
            "text-output": subprocess.CompletedProcess(
                [], 0, expected.decode(), ""),
            "stdout-over-limit": subprocess.CompletedProcess(
                [], 0, b"x" * (desktop_verify.DEFAULT_CONTEXT_MAX_BYTES + 1),
                b""),
            "stderr-over-limit": subprocess.CompletedProcess(
                [], 0, expected,
                b"x" * (desktop_verify.DEFAULT_CONTEXT_MAX_BYTES + 1)),
            "malformed-result": object(),
        }
        for name, result in adversaries.items():
            with self.subTest(name=name), self.assertRaisesRegex(
                    ValueError, "default file context differs"):
                desktop_verify.require_default_file_context(
                    desktop_verify.CONTROLLER_ENTRYPOINT,
                    desktop_verify.CONTROLLER_ENTRYPOINT_CONTEXT,
                    runner=lambda *_args, result=result, **_kwargs: result)

    def test_expanded_policy_evidence_rejects_broad_or_forbidden_authority(self):
        evidence = {
            "schema": 2,
            "policy": POLICY_NAME,
            "install_transition_inventory": copy.deepcopy(
                INSTALL_TRANSITION_INVENTORY),
            "required": {
                "controller_interpreter_execute": True,
                "controller_interpreter_execute_no_trans": True,
                "init_entrypoint": True,
                "init_transition": True,
                "bridge_entrypoint": True,
                "bridge_transition": True,
                "bridge_type_transition": True,
                "install_sigchld": True,
            },
            "forbidden": {
                "controller_generic_bin_execute": False,
                "shared_install_type_transition": False,
                "generic_install_transition": False,
                "controller_forbidden_process_permissions": False,
                "controller_policy_load": False,
                "controller_enforcing_change": False,
            },
        }
        self.assertEqual(validate_sesearch_evidence(evidence), evidence)
        for section, field in (
            ("required", "bridge_type_transition"),
            ("required", "controller_interpreter_execute"),
            ("required", "controller_interpreter_execute_no_trans"),
            ("forbidden", "controller_generic_bin_execute"),
            ("forbidden", "shared_install_type_transition"),
            ("forbidden", "generic_install_transition"),
            ("forbidden", "controller_forbidden_process_permissions"),
            ("forbidden", "controller_policy_load"),
            ("forbidden", "controller_enforcing_change"),
        ):
            changed = copy.deepcopy(evidence)
            changed[section][field] = not changed[section][field]
            with self.subTest(section=section, field=field), self.assertRaises(ValueError):
                validate_sesearch_evidence(changed)
        changed = copy.deepcopy(evidence)
        changed["required"]["extra"] = True
        with self.assertRaises(ValueError):
            validate_sesearch_evidence(changed)
        for mutation in (
                None,
                [],
                {**INSTALL_TRANSITION_INVENTORY, "extra": False},
                {**INSTALL_TRANSITION_INVENTORY, "schema": True},
                {**INSTALL_TRANSITION_INVENTORY, "rules": []},
                {**INSTALL_TRANSITION_INVENTORY, "rules": [
                    *INSTALL_TRANSITION_INVENTORY["rules"],
                    "type_transition symbi_atomic_update_t "
                    "other_exec_t:process install_t;",
                ]},
        ):
            changed = copy.deepcopy(evidence)
            if mutation is None:
                del changed["install_transition_inventory"]
            else:
                changed["install_transition_inventory"] = mutation
            with self.subTest(inventory=mutation), self.assertRaises(ValueError):
                validate_sesearch_evidence(changed)

    def test_compiled_rule_parser_allows_only_same_domain_sigkill(self):
        same_domain_rule = (
            "allow symbi_atomic_update_t symbi_atomic_update_t:process "
            "{ fork getcap getsched sigchld sigkill signal signull sigstop };")
        self.assertEqual(
            selinux_install.queried_permission_target(
                same_domain_rule, "process", "sigkill"),
            "symbi_atomic_update_t")
        self.assertFalse(
            selinux_install.controller_has_forbidden_process_permission(
                [same_domain_rule], "sigkill"))
        for target in ("self", "domain", "other_t"):
            with self.subTest(target=target):
                self.assertTrue(
                    selinux_install.controller_has_forbidden_process_permission(
                        [f"allow symbi_atomic_update_t {target}:process "
                         "sigkill;"], "sigkill"))
        self.assertTrue(
            selinux_install.controller_has_forbidden_process_permission(
                ["allow domain self:process setexec;"], "setexec"))
        for malformed in (
                "allow domain self:process ~{ sigkill };",
                "allow { domain } self:process sigkill;",
                "allow domain self:process { sigkill invalid! };",
                "allow domain self:process { sigkill sigkill };",
                "allow domain self:process sigkill [ conditional ]:True;"):
            with self.subTest(rule=malformed):
                self.assertTrue(
                    selinux_install.controller_has_forbidden_process_permission(
                        [malformed], "sigkill"))

    def test_expanded_policy_queries_only_the_unique_bridge_transition(self):
        calls = []

        def evidence_query(_policy, mode, source, target, klass,
                           permission=None):
            calls.append((mode, source, target, klass, permission))
            if (mode == "-A" and source is None
                    and target == "symbi_atomic_update_t"
                    and klass == "process"
                    and permission in {"noatsecure", "rlimitinh", "sigkill"}):
                return [
                    f"allow init_t symbi_atomic_update_t:process {permission};"]
            rules = {
                ("-A", "symbi_atomic_update_t",
                 "symbi_atomic_update_exec_t", "file", "entrypoint"): [
                    "allow symbi_atomic_update_t "
                    "symbi_atomic_update_exec_t:file entrypoint;"],
                ("-A", "symbi_atomic_update_t",
                 "symbi_atomic_python_exec_t", "file",
                 "execute"): [
                    "allow symbi_atomic_update_t "
                    "symbi_atomic_python_exec_t:file "
                    "{ execute execute_no_trans getattr ioctl lock map open read };"],
                ("-A", "symbi_atomic_update_t",
                 "symbi_atomic_python_exec_t", "file",
                 "execute_no_trans"): [
                    "allow symbi_atomic_update_t "
                    "symbi_atomic_python_exec_t:file "
                    "{ execute execute_no_trans getattr ioctl lock map open read };"],
                ("-A", "init_t", "symbi_atomic_update_t", "process",
                 "transition"): [
                    "allow initrc_domain daemon:process transition;"],
                ("-A", "install_t", "symbi_bootc_transition_exec_t",
                 "file", "entrypoint"): [
                    "allow install_t symbi_bootc_transition_exec_t:file "
                    "{ entrypoint execute getattr map open read };"],
                ("-A", "symbi_atomic_update_t", "install_t", "process",
                 "transition"): [
                    "allow symbi_atomic_update_t install_t:process transition;"],
                ("-T", "symbi_atomic_update_t", None, "process", None): [
                    "type_transition symbi_atomic_update_t "
                    "symbi_bootc_transition_exec_t:process install_t;"],
                ("-A", "install_t", "symbi_atomic_update_t", "process",
                 "sigchld"): [
                    "allow daemon initrc_domain:process sigchld;"],
                ("-A", "symbi_atomic_update_t", None, "process",
                 "sigkill"): [
                    "allow symbi_atomic_update_t "
                    "symbi_atomic_update_t:process { fork getcap getsched "
                    "sigchld sigkill signal signull sigstop };"],
            }
            return rules.get(calls[-1], [])

        with patch.object(selinux_install, "query", side_effect=evidence_query):
            evidence = selinux_install.expanded_evidence(Path("/fixed/policy"))
        self.assertTrue(all(evidence["required"].values()))
        self.assertFalse(any(evidence["forbidden"].values()))
        self.assertEqual(evidence["install_transition_inventory"],
                         INSTALL_TRANSITION_INVENTORY)
        self.assertIn(
            ("-T", "symbi_atomic_update_t", None, "process", None), calls)
        self.assertEqual(
            [call for call in calls if call[0] == "-T"],
            [("-T", "symbi_atomic_update_t", None, "process", None)],
        )
        self.assertNotIn(
            ("-T", "symbi_atomic_update_t",
             "symbi_bootc_transition_exec_t", "process", None), calls)
        self.assertNotIn(
            ("-T", "symbi_atomic_update_t", "install_exec_t", "process", None),
            calls)
        for permission in (
                "noatsecure", "setexec", "setcurrent", "dyntransition",
                "siginh", "rlimitinh", "sigkill"):
            self.assertNotIn(
                ("-A", None, "symbi_atomic_update_t", "process", permission),
                calls)

        def outgoing_controller_permission(_policy, mode, source, target,
                                           klass, permission=None):
            if (mode, source, target, klass, permission) == (
                    "-A", "symbi_atomic_update_t", None, "process", "sigkill"):
                return [
                    *evidence_query(_policy, mode, source, target, klass,
                                    permission),
                    "allow symbi_atomic_update_t other_t:process sigkill;",
                ]
            return evidence_query(_policy, mode, source, target, klass,
                                  permission)

        with patch.object(
                selinux_install, "query",
                side_effect=outgoing_controller_permission):
            candidate = selinux_install.collect_expanded_evidence(
                Path("/fixed/policy"))
        self.assertTrue(candidate["forbidden"][
            "controller_forbidden_process_permissions"])
        with patch.object(
                selinux_install, "query",
                side_effect=outgoing_controller_permission), \
                self.assertRaisesRegex(
                    ValueError,
                    "expanded Atomic update policy evidence differs"):
            selinux_install.expanded_evidence(Path("/fixed/policy"))

        for missing_permission in ("execute", "execute_no_trans"):
            def missing_interpreter_permission(
                    _policy, mode, source, target, klass, permission=None,
                    *, missing_permission=missing_permission):
                if (mode, source, target, klass, permission) == (
                        "-A", "symbi_atomic_update_t",
                        "symbi_atomic_python_exec_t", "file",
                        missing_permission):
                    return []
                return evidence_query(_policy, mode, source, target, klass,
                                      permission)

            with self.subTest(missing=missing_permission), patch.object(
                    selinux_install, "query",
                    side_effect=missing_interpreter_permission), \
                    self.assertRaisesRegex(
                        ValueError,
                        "expanded Atomic update policy evidence differs"):
                selinux_install.expanded_evidence(Path("/fixed/policy"))

        def broad_bin_execution(_policy, mode, source, target, klass,
                                permission=None):
            if (mode, source, target, klass, permission) == (
                    "-A", "symbi_atomic_update_t", "bin_t", "file",
                    "execute"):
                return [
                    "allow symbi_atomic_update_t bin_t:file "
                    "{ execute execute_no_trans getattr map open read };"]
            return evidence_query(_policy, mode, source, target, klass,
                                  permission)

        with patch.object(selinux_install, "query",
                          side_effect=broad_bin_execution), \
                self.assertRaisesRegex(
                    ValueError, "expanded Atomic update policy evidence differs"):
            selinux_install.expanded_evidence(Path("/fixed/policy"))

        def extra_transition(executable):
            def query_with_extra(_policy, mode, source, target, klass,
                                 permission=None):
                if (mode, source, target, klass, permission) == (
                        "-T", "symbi_atomic_update_t", None, "process", None):
                    return [
                        "type_transition symbi_atomic_update_t "
                        "symbi_bootc_transition_exec_t:process install_t;",
                        "type_transition symbi_atomic_update_t "
                        f"{executable}:process install_t;",
                    ]
                return evidence_query(_policy, mode, source, target, klass,
                                      permission)
            return query_with_extra

        for executable in ("install_exec_t", "other_exec_t"):
            with self.subTest(executable=executable), \
                    patch.object(selinux_install, "query",
                                 side_effect=extra_transition(executable)), \
                    self.assertRaises(ValueError):
                selinux_install.expanded_evidence(Path("/fixed/policy"))

        def malformed_transition(_policy, mode, source, target, klass,
                                 permission=None):
            if (mode, source, target, klass, permission) == (
                    "-T", "symbi_atomic_update_t", None, "process", None):
                return ["type_transition symbi_atomic_update_t "
                        "other_exec_t:process install_t [unexpected];"]
            return evidence_query(_policy, mode, source, target, klass,
                                  permission)

        with patch.object(selinux_install, "query", side_effect=malformed_transition), \
                self.assertRaises(ValueError):
            selinux_install.expanded_evidence(Path("/fixed/policy"))

    def test_native_policy_mismatch_retains_bounded_candidate(self):
        candidate = {
            "schema": 2,
            "policy": POLICY_NAME,
            "install_transition_inventory": copy.deepcopy(
                INSTALL_TRANSITION_INVENTORY),
            "required": {
                "controller_interpreter_execute": True,
                "controller_interpreter_execute_no_trans": True,
                "init_entrypoint": False,
                "init_transition": True,
                "bridge_entrypoint": True,
                "bridge_transition": True,
                "bridge_type_transition": True,
                "install_sigchld": True,
            },
            "forbidden": {
                "controller_generic_bin_execute": False,
                "shared_install_type_transition": False,
                "generic_install_transition": False,
                "controller_forbidden_process_permissions": False,
                "controller_policy_load": False,
                "controller_enforcing_change": False,
            },
        }
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary)
            with self.assertRaisesRegex(
                    ValueError, "expanded Atomic update policy evidence differs"):
                selinux_install.validate_and_retain_expanded_evidence(
                    candidate, output)
            retained = json.loads(
                (output / "atomic-update-policy.json").read_text())
            self.assertEqual(retained, {
                "schema": 1,
                "passed": False,
                "failure": "expanded-policy-mismatch",
                "candidate": candidate,
            })
            self.assertEqual(
                (output / "atomic-update-policy.json").stat().st_mode & 0o777,
                0o600)
            with self.assertRaises(FileExistsError):
                selinux_install.validate_and_retain_expanded_evidence(
                    candidate, output)
        oversized = copy.deepcopy(candidate)
        oversized["install_transition_inventory"]["rules"] = [
            "x" * selinux_install.POLICY_MAX_BYTES]
        with tempfile.TemporaryDirectory() as temporary, self.assertRaisesRegex(
                ValueError, "result exceeds its evidence bound"):
            selinux_install.validate_and_retain_expanded_evidence(
                oversized, Path(temporary))

    def test_native_policy_success_retains_validated_candidate(self):
        candidate = {
            "schema": 2,
            "policy": POLICY_NAME,
            "install_transition_inventory": copy.deepcopy(
                INSTALL_TRANSITION_INVENTORY),
            "required": {
                "controller_interpreter_execute": True,
                "controller_interpreter_execute_no_trans": True,
                "init_entrypoint": True,
                "init_transition": True,
                "bridge_entrypoint": True,
                "bridge_transition": True,
                "bridge_type_transition": True,
                "install_sigchld": True,
            },
            "forbidden": {
                "controller_generic_bin_execute": False,
                "shared_install_type_transition": False,
                "generic_install_transition": False,
                "controller_forbidden_process_permissions": False,
                "controller_policy_load": False,
                "controller_enforcing_change": False,
            },
        }
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary)
            self.assertEqual(
                selinux_install.validate_and_retain_expanded_evidence(
                    candidate, output), candidate)
            retained = json.loads(
                (output / "atomic-update-policy.json").read_text())
            self.assertEqual(retained, {
                "schema": 1,
                "passed": True,
                "failure": None,
                "candidate": candidate,
            })

    def test_compiled_launcher_has_only_fixed_paths_and_arguments(self):
        source_path = ROOT / "image/atomic/selinux/symbi-atomic-update.c"
        source = source_path.read_text()
        for value in (str(ENTRYPOINT_PATH), str(INTERPRETER_PATH),
                      str(CONTROLLER_PATH),
                      "--probe", "--advance",
                      "/run/credentials/o.service/symbi-update-expected.json",
                      "/run/credentials/o.service/symbi-update-policy.json"):
            self.assertIn(value, source)
        for forbidden in ("system(", "popen(", "execvp(", "execlp(", "/bin/sh", "PATH"):
            self.assertNotIn(forbidden, source)
        self.assertNotIn("/usr/bin/python3", source)
        self.assertIn(
            'argc == 4 && strcmp(argv[1], "--advance") == 0', source)
        self.assertIn(
            'strcmp(argv[2], expected) == 0 && strcmp(argv[3], policy) == 0',
            source)
        self.assertIn(
            '(char *)controller, "--advance",\n        (char *)expected, '
            '(char *)policy, NULL', source)
        self.assertIn("execution_error = errno;", source)
        self.assertEqual(source.count("execution_error = errno;"), 2)
        for message in (
                "Atomic update controller execution denied",
                "Atomic update controller executable missing",
                "Atomic update controller execution failed"):
            self.assertIn(message, source)
        self.assertIn("error == EACCES || error == EPERM", source)
        self.assertIn("error == ENOENT", source)
        self.assertIn(
            'execve(interpreter, probe_argv, environment);\n'
            '        execution_error = errno;', source)
        self.assertIn(
            'execve(interpreter, update_argv, environment);\n'
            '        execution_error = errno;', source)

        harness = f'''\
#define main symbi_atomic_update_launcher_main
#include "{source_path.as_posix()}"
#undef main

int main(void) {{
    if (strcmp(execution_failure(EACCES),
               "Atomic update controller execution denied\\n") != 0)
        return 10;
    if (strcmp(execution_failure(EPERM),
               "Atomic update controller execution denied\\n") != 0)
        return 11;
    if (strcmp(execution_failure(ENOENT),
               "Atomic update controller executable missing\\n") != 0)
        return 12;
    if (strcmp(execution_failure(EIO),
               "Atomic update controller execution failed\\n") != 0)
        return 13;
    return 0;
}}
'''
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            harness_path = root / "launcher_errno_harness.c"
            binary_path = root / "launcher_errno_harness"
            harness_path.write_text(harness)
            compiled = subprocess.run(
                ["/usr/bin/gcc", "-std=c17", "-Wall", "-Wextra", "-Werror",
                 "-o", str(binary_path), str(harness_path)],
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, timeout=10, check=False)
            self.assertEqual(
                compiled.returncode, 0,
                compiled.stderr.decode("utf-8", errors="replace"))
            executed = subprocess.run(
                [str(binary_path)], stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                timeout=5, check=False)
            self.assertEqual(
                executed.returncode, 0,
                executed.stderr.decode("utf-8", errors="replace"))

    def test_compiled_bridge_dispatches_only_fixed_operations_and_closes_receipt(self):
        source = (ROOT / "image/atomic/selinux/symbi-bootc-transition.c").read_text()
        for value in (str(INSTALL_CONTEXT), "/usr/bin/bootc", "--receipt-fd",
                      'strcmp(operation, "probe")',
                      'strcmp(operation, "negative")',
                      'strcmp(operation, "positive")',
                      'strcmp(operation, "rollback")',
                      "F_SETFD, FD_CLOEXEC"):
            self.assertIn(value, source)
        self.assertLess(source.index("write_all(receipt_fd"),
                        source.index("F_SETFD, FD_CLOEXEC"))
        self.assertLess(source.index("F_SETFD, FD_CLOEXEC"),
                        source.index("execve(bootc"))
        for forbidden in ("system(", "popen(", "execvp(", "execlp(", "/bin/sh"):
            self.assertNotIn(forbidden, source)

    def test_controller_observation_binds_private_interpreter_and_context(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            entrypoint = root / "symbi-atomic-update"
            interpreter = root / "symbi-atomic-python3"
            bridge = root / "symbi-bootc-transition"
            controller = root / "controller.py"
            entrypoint.write_bytes(b"ELF fixture")
            interpreter.write_bytes(b"interpreter ELF fixture")
            bridge.write_bytes(b"bridge ELF fixture")
            controller.write_bytes(b"print('fixture')\n")
            entrypoint.chmod(0o755)
            interpreter.chmod(0o755)
            bridge.chmod(0o755)
            controller.chmod(0o444)
            manifest_path = root / "manifest.json"
            manifest = {
                "schema": 2,
                "policy": POLICY_NAME,
                "entrypoint": {
                    "path": str(entrypoint),
                    "sha256": hashlib.sha256(entrypoint.read_bytes()).hexdigest(),
                    "uid": os.getuid(), "gid": os.getgid(), "mode": "0755",
                    "selinux_label": ENTRYPOINT_CONTEXT,
                },
                "bridge": {
                    "path": str(bridge),
                    "sha256": hashlib.sha256(bridge.read_bytes()).hexdigest(),
                    "uid": os.getuid(), "gid": os.getgid(), "mode": "0755",
                    "selinux_label": BRIDGE_CONTEXT,
                },
                "interpreter": {
                    "path": str(interpreter),
                    "sha256": hashlib.sha256(
                        interpreter.read_bytes()).hexdigest(),
                    "uid": os.getuid(), "gid": os.getgid(), "mode": "0755",
                    "selinux_label": INTERPRETER_CONTEXT,
                },
                "controller": {
                    "path": str(controller),
                    "sha256": hashlib.sha256(controller.read_bytes()).hexdigest(),
                    "uid": os.getuid(), "gid": os.getgid(), "mode": "0444",
                },
                "controller_context": CONTROLLER_CONTEXT,
                "install_context": INSTALL_CONTEXT,
                "policy_sources": {
                    "te_sha256": "1" * 64,
                    "fc_sha256": "2" * 64,
                    "launcher_sha256": "3" * 64,
                    "bridge_sha256": "4" * 64,
                },
                "expanded_policy": {
                    "schema": 2, "policy": POLICY_NAME,
                    "install_transition_inventory": copy.deepcopy(
                        INSTALL_TRANSITION_INVENTORY),
                    "required": {
                        "controller_interpreter_execute": True,
                        "controller_interpreter_execute_no_trans": True,
                        "init_entrypoint": True,
                        "init_transition": True,
                        "bridge_entrypoint": True,
                        "bridge_transition": True,
                        "bridge_type_transition": True,
                        "install_sigchld": True,
                    },
                    "forbidden": {
                        "controller_generic_bin_execute": False,
                        "shared_install_type_transition": False,
                        "generic_install_transition": False,
                        "controller_forbidden_process_permissions": False,
                        "controller_policy_load": False,
                        "controller_enforcing_change": False,
                    },
                },
            }
            manifest_path.write_text(json.dumps(manifest, sort_keys=True) + "\n")
            manifest_path.chmod(0o444)
            label = (ENTRYPOINT_CONTEXT + "\0").encode()
            bridge_label = (BRIDGE_CONTEXT + "\0").encode()
            interpreter_label = (INTERPRETER_CONTEXT + "\0").encode()
            current = (CONTROLLER_CONTEXT + "\n").encode()
            def labels(descriptor, _name):
                path = Path(os.readlink(f"/proc/self/fd/{descriptor}"))
                if path == bridge:
                    return bridge_label
                if path == interpreter:
                    return interpreter_label
                return label
            observed = controller_observation(
                entrypoint_path=entrypoint, interpreter_path=interpreter,
                bridge_path=bridge,
                controller_path=controller,
                manifest_path=manifest_path, argv0=str(controller),
                expected_uid=os.getuid(), expected_gid=os.getgid(),
                label_reader=labels,
                context_reader=lambda: current,
            )
            self.assertEqual(observed["entrypoint_sha256"],
                             manifest["entrypoint"]["sha256"])
            self.assertEqual(observed["controller_sha256"],
                             manifest["controller"]["sha256"])
            self.assertEqual(observed["interpreter_sha256"],
                             manifest["interpreter"]["sha256"])
            self.assertEqual(observed["bridge_sha256"],
                             manifest["bridge"]["sha256"])
            self.assertEqual(observed["controller_context"], CONTROLLER_CONTEXT)
            manifest_mutations = (
                ("missing-inventory", lambda item: item["expanded_policy"].pop(
                    "install_transition_inventory")),
                ("boolean-schema", lambda item: item["expanded_policy"]
                    ["install_transition_inventory"].__setitem__("schema", True)),
                ("extra-inventory-field", lambda item: item["expanded_policy"]
                    ["install_transition_inventory"].__setitem__("extra", False)),
                ("other-executable", lambda item: item["expanded_policy"]
                    ["install_transition_inventory"]["rules"].append(
                        "type_transition symbi_atomic_update_t "
                        "other_exec_t:process install_t;")),
                ("shared-executable", lambda item: item["expanded_policy"]
                    ["install_transition_inventory"]["rules"].append(
                        "type_transition symbi_atomic_update_t "
                        "install_exec_t:process install_t;")),
            )
            for name, mutate in manifest_mutations:
                changed = copy.deepcopy(manifest)
                mutate(changed)
                manifest_path.chmod(0o644)
                manifest_path.write_text(json.dumps(changed, sort_keys=True) + "\n")
                manifest_path.chmod(0o444)
                with self.subTest(manifest=name), self.assertRaises(ValueError):
                    controller_observation(
                        entrypoint_path=entrypoint,
                        interpreter_path=interpreter, bridge_path=bridge,
                        controller_path=controller,
                        manifest_path=manifest_path, argv0=str(controller),
                        expected_uid=os.getuid(), expected_gid=os.getgid(),
                        label_reader=labels,
                        context_reader=lambda: current,
                    )
            manifest_path.chmod(0o644)
            manifest_path.write_text(json.dumps(manifest, sort_keys=True) + "\n")
            manifest_path.chmod(0o444)
            for name, kwargs in (
                ("argv", {"argv0": str(root / "copy.py")}),
                ("wrong-context", {"context_reader": lambda: b"system_u:system_r:unconfined_service_t:s0\n"}),
                ("wrong-label", {"label_reader": lambda _fd, _name: b"system_u:object_r:bin_t:s0\0"}),
            ):
                arguments = {
                    "entrypoint_path": entrypoint,
                    "interpreter_path": interpreter, "bridge_path": bridge,
                    "controller_path": controller,
                    "manifest_path": manifest_path, "argv0": str(controller),
                    "expected_uid": os.getuid(), "expected_gid": os.getgid(),
                    "label_reader": labels,
                    "context_reader": lambda: current,
                }
                arguments.update(kwargs)
                with self.subTest(name=name), self.assertRaises((OSError, ValueError)):
                    controller_observation(**arguments)
            copied = root / "copied-controller.py"
            copied.write_bytes(controller.read_bytes())
            copied.chmod(0o444)
            with self.assertRaises((OSError, ValueError)):
                controller_observation(
                    entrypoint_path=entrypoint,
                    interpreter_path=interpreter, bridge_path=bridge,
                    controller_path=copied,
                    manifest_path=manifest_path, argv0=str(copied),
                    expected_uid=os.getuid(), expected_gid=os.getgid(),
                    label_reader=labels,
                    context_reader=lambda: current)
            linked = root / "linked-entrypoint"
            linked.symlink_to(entrypoint)
            with self.assertRaises((OSError, ValueError)):
                controller_observation(
                    entrypoint_path=linked,
                    interpreter_path=interpreter, bridge_path=bridge,
                    controller_path=controller,
                    manifest_path=manifest_path, argv0=str(controller),
                    expected_uid=os.getuid(), expected_gid=os.getgid(),
                    label_reader=labels,
                    context_reader=lambda: current)

    def test_installed_image_validator_binds_exact_transition_inventory(self):
        digests = {
            "entrypoint": "a" * 64,
            "interpreter": "7" * 64,
            "bridge": "b" * 64,
            "controller": "c" * 64,
            "te_sha256": "d" * 64,
            "fc_sha256": "e" * 64,
            "launcher_sha256": "f" * 64,
            "bridge_sha256": "9" * 64,
        }
        source_paths = {
            "image/atomic/update_guest.py": digests["controller"],
            "image/atomic/selinux/symbi_atomic_update.te": digests["te_sha256"],
            "image/atomic/selinux/symbi_atomic_update.fc": digests["fc_sha256"],
            "image/atomic/selinux/symbi-atomic-update.c": digests["launcher_sha256"],
            "image/atomic/selinux/symbi-bootc-transition.c": digests["bridge_sha256"],
        }
        expansion = {
            "schema": 2, "policy": POLICY_NAME,
            "install_transition_inventory": copy.deepcopy(
                INSTALL_TRANSITION_INVENTORY),
            "required": {
                "controller_interpreter_execute": True,
                "controller_interpreter_execute_no_trans": True,
                "init_entrypoint": True, "init_transition": True,
                "bridge_entrypoint": True, "bridge_transition": True,
                "bridge_type_transition": True, "install_sigchld": True,
            },
            "forbidden": {
                "controller_generic_bin_execute": False,
                "shared_install_type_transition": False,
                "generic_install_transition": False,
                "controller_forbidden_process_permissions": False,
                "controller_policy_load": False,
                "controller_enforcing_change": False,
            },
        }
        manifest = {
            "schema": 2, "policy": POLICY_NAME,
            "entrypoint": {
                "path": str(desktop_verify.CONTROLLER_ENTRYPOINT),
                "sha256": digests["entrypoint"], "uid": 0, "gid": 0,
                "mode": "0755", "selinux_label": ENTRYPOINT_CONTEXT,
            },
            "bridge": {
                "path": str(desktop_verify.CONTROLLER_BRIDGE),
                "sha256": digests["bridge"], "uid": 0, "gid": 0,
                "mode": "0755", "selinux_label": BRIDGE_CONTEXT,
            },
            "interpreter": {
                "path": str(desktop_verify.CONTROLLER_INTERPRETER),
                "sha256": digests["interpreter"], "uid": 0, "gid": 0,
                "mode": "0755", "selinux_label": INTERPRETER_CONTEXT,
            },
            "controller": {
                "path": str(desktop_verify.CONTROLLER),
                "sha256": digests["controller"], "uid": 0, "gid": 0,
                "mode": "0444",
            },
            "controller_context": CONTROLLER_CONTEXT,
            "install_context": INSTALL_CONTEXT,
            "policy_sources": {
                key: digests[key] for key in (
                    "te_sha256", "fc_sha256", "launcher_sha256",
                    "bridge_sha256")
            },
            "expanded_policy": expansion,
        }
        source = {"context": {
            path: {"sha256": value} for path, value in source_paths.items()
        }}

        def validate(candidate):
            values = {
                desktop_verify.CONTROLLER_ENTRYPOINT: {
                    "sha256": digests["entrypoint"]},
                desktop_verify.CONTROLLER_INTERPRETER: {
                    "sha256": digests["interpreter"]},
                desktop_verify.CONTROLLER_BRIDGE: {"sha256": digests["bridge"]},
                desktop_verify.CONTROLLER: {"sha256": digests["controller"]},
                desktop_verify.CONTROLLER_MANIFEST: {
                    "sha256": "8" * 64,
                    "raw": (json.dumps(candidate) + "\n").encode(),
                },
            }
            expected_contexts = {
                str(desktop_verify.CONTROLLER_ENTRYPOINT): ENTRYPOINT_CONTEXT,
                str(desktop_verify.CONTROLLER_INTERPRETER): INTERPRETER_CONTEXT,
                str(desktop_verify.CONTROLLER_BRIDGE): BRIDGE_CONTEXT,
            }
            mapping_calls = []

            def context_runner(command, **_kwargs):
                mapping_calls.append(command)
                context = expected_contexts[command[-1]]
                return subprocess.CompletedProcess(
                    command, 0, (context + "\n").encode("ascii"), b"")

            with patch.object(
                    desktop_verify, "fixed_file",
                    side_effect=lambda path, _mode, _maximum: values[path]), \
                    patch.object(
                        desktop_verify.subprocess, "run",
                        side_effect=context_runner):
                result = desktop_verify.verify_atomic_update_controller(source)
            self.assertEqual(mapping_calls, [
                ["/usr/bin/matchpathcon", "-N", "-n", "-m", "file",
                 str(desktop_verify.CONTROLLER_ENTRYPOINT)],
                ["/usr/bin/matchpathcon", "-N", "-n", "-m", "file",
                 str(desktop_verify.CONTROLLER_INTERPRETER)],
                ["/usr/bin/matchpathcon", "-N", "-n", "-m", "file",
                 str(desktop_verify.CONTROLLER_BRIDGE)],
            ])
            return result

        self.assertEqual(validate(manifest)["expanded_policy"], expansion)
        for name, mutate in (
                ("boolean-schema", lambda item: item["expanded_policy"]
                    ["install_transition_inventory"].__setitem__("schema", True)),
                ("extra-field", lambda item: item["expanded_policy"]
                    ["install_transition_inventory"].__setitem__("extra", False)),
                ("other-executable", lambda item: item["expanded_policy"]
                    ["install_transition_inventory"]["rules"].append(
                        "type_transition symbi_atomic_update_t "
                        "other_exec_t:process install_t;")),
                ("shared-executable", lambda item: item["expanded_policy"]
                    ["install_transition_inventory"]["rules"].append(
                        "type_transition symbi_atomic_update_t "
                        "install_exec_t:process install_t;"))):
            changed = copy.deepcopy(manifest)
            mutate(changed)
            with self.subTest(name=name), self.assertRaises(ValueError):
                validate(changed)

    def test_units_execute_only_the_immutable_launcher(self):
        probe = (ROOT / "image/atomic/update-b.service").read_text()
        update = (ROOT / "image/atomic/update-o.service").read_text()
        self.assertIn("ExecStart=/usr/libexec/symbi-atomic-update --probe", probe)
        self.assertIn("ExecStart=/usr/libexec/symbi-atomic-update --advance %d/symbi-update-expected.json %d/symbi-update-policy.json", update)
        combined = probe + update
        self.assertNotIn("runcon", combined)
        self.assertNotIn("SELinuxContext=", combined)
        self.assertNotIn("symbi-update.py", combined)
        arguments = firmware_arguments()
        self.assertNotIn("opt/io.systemd.credentials/symbi-update.py", arguments)

    def test_recipe_builds_launcher_and_installs_policy_before_hardening(self):
        pins = json.loads((ROOT / "image/base-images.json").read_text())
        recipe = render(pins, "generic", ROOT)
        snippets = recipe["modules"][0]["snippets"]
        self.assertIn(
            "COPY image/atomic/update_guest.py /usr/libexec/symbi-atomic-update-controller.py",
            snippets)
        self.assertIn(
            "COPY image/atomic/selinux/ /tmp/symbi-atomic-update-policy/",
            snippets)
        self.assertLess(
            snippets.index("COPY image/atomic/selinux/ /tmp/symbi-atomic-update-policy/"),
            snippets.index("RUN bash /tmp/symbi-harden-image.sh && rm /tmp/symbi-harden-image.sh"))

    def test_desktop_workflow_watches_atomic_controller_and_policy_on_both_events(self):
        workflow = (ROOT / ".github/workflows/desktop-image.yml").read_text()
        for event in ("push", "pull_request"):
            match = re.search(
                rf"(?ms)^  {event}:\n(?P<body>.*?)(?=^  [a-z_]+:)", workflow)
            self.assertIsNotNone(match, event)
            paths = re.search(
                r"(?ms)^    paths:\n(?P<items>(?:^      - .*\n)+)",
                match.group("body"))
            self.assertIsNotNone(paths, event)
            watched = {
                line.strip()[2:].strip().strip('"')
                for line in paths.group("items").splitlines()
            }
            self.assertIn("image/atomic/update_guest.py", watched, event)
            self.assertIn("image/atomic/selinux/**", watched, event)


if __name__ == "__main__":
    unittest.main()
