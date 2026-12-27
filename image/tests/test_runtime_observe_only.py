"""The observe-only runtime probe may record a loader failure and nothing else."""
import ast
from pathlib import Path
import unittest

import yaml

from image.assembly import runtime_compatibility as compatibility

ROOT = Path(__file__).resolve().parents[2]
FAILING = [{'name': 'ldd-symbi', 'exit_code': 0, 'passed': False}, {'name': 'version', 'exit_code': 127, 'passed': False}]
PASSING = [{'name': 'ldd-symbi', 'exit_code': 0, 'passed': True}, {'name': 'version', 'exit_code': 0, 'passed': True}]


class RuntimeObserveOnly(unittest.TestCase):
    def test_mode_is_explicit_and_exact(self):
        self.assertEqual(compatibility.select_mode([]), 'checked')
        self.assertEqual(compatibility.select_mode(['observe-only']), 'observe-only')
        for arguments in (['observe'], ['--observe-only'], ['observe-only', 'observe-only'], [''], ['checked'],
                          ['Observe-Only'], ['observe-only ']):
            with self.subTest(arguments=arguments), self.assertRaises(SystemExit):
                compatibility.select_mode(arguments)

    def test_observe_only_never_passes_whatever_the_probes_report(self):
        for checks, error in ((FAILING, ValueError), (PASSING, RuntimeError), ([], RuntimeError)):
            with self.subTest(checks=checks):
                record = {'passed': False, 'os_qualified': False, 'checks': list(checks)}
                with self.assertRaises(error):
                    compatibility.conclude(record, 'observe-only')
                self.assertIs(record['passed'], False)
                self.assertIs(record['os_qualified'], False)
                self.assertIs(record['loader_or_cli_failure_observed'], checks is FAILING)

    def test_checked_mode_still_requires_every_probe(self):
        record = {'passed': False, 'os_qualified': False, 'checks': list(FAILING)}
        with self.assertRaises(ValueError):
            compatibility.conclude(record, 'checked')
        self.assertIs(record['passed'], False)
        record = {'passed': False, 'os_qualified': False, 'checks': PASSING+FAILING[:1]}
        with self.assertRaises(ValueError):
            compatibility.conclude(record, 'checked')
        record = {'passed': False, 'os_qualified': False, 'checks': list(PASSING)}
        compatibility.conclude(record, 'checked')
        self.assertIs(record['passed'], True)
        self.assertNotIn('loader_or_cli_failure_observed', record)
        with self.assertRaises(SystemExit):
            compatibility.conclude({'passed': False, 'checks': list(PASSING)}, 'other')

    def test_only_the_checked_conclusion_can_record_a_pass(self):
        tree = ast.parse((ROOT/'image/assembly/runtime_compatibility.py').read_text())
        passes = []
        for function in [node for node in ast.walk(tree) if isinstance(node, ast.FunctionDef)]:
            for node in ast.walk(function):
                if (isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant) and node.value.value is True
                        and any(isinstance(target, ast.Subscript) and isinstance(target.slice, ast.Constant)
                                and target.slice.value == 'passed' for target in node.targets)):
                    passes.append(function.name)
        self.assertEqual(passes, ['conclude'])
        source = (ROOT/'image/assembly/runtime_compatibility.py').read_text()
        self.assertNotIn('passed=True', source.replace(' ', ''))
        self.assertEqual(source.count("mode='observe-only'"), 1)

    def test_checked_mode_keeps_the_signed_package_installation(self):
        source = (ROOT/'image/assembly/runtime_compatibility.py').read_text()
        for required in ("require_runtime_rpms(rpm_lock, base['image'], requirements, trust)",
                         "unpack_rpms(root/'.cache/symbiont-runtime-rpms.zip', rpm_lock, install_inputs/'packages')",
                         "installed.get('all_base_packages_unchanged') is not True",
                         "['-q', 'openssl', 'openssl-libs', 'openssl3-libs']).check_returncode()"):
            self.assertIn(required, source)

    def test_hosted_route_is_an_explicit_manual_input(self):
        document = yaml.safe_load((ROOT/'.github/workflows/assembly-inputs.yml').read_text())
        self.assertEqual(document[True]['workflow_dispatch']['inputs'], {'runtime_observe_only': {
            'description': 'Record the retained runtime loader failure on the unchanged base; never passes',
            'required': True, 'default': False, 'type': 'boolean'}})
        job = document['jobs']['reuse']
        self.assertEqual(job['env'], {'SYMBI_RUNTIME_STAGE': (
            "${{ github.event_name == 'workflow_dispatch' && inputs.runtime_observe_only "
            "&& 'runtime-observe' || 'runtime' }}")})
        script = (ROOT/'scripts/check-assembly-inputs.sh').read_text()
        self.assertEqual(script.count('observe-only'), 1)
        self.assertIn('[[ "$1" == runtime-observe ]] && mode=(observe-only)', script)
        self.assertIn('python3 -m image.assembly.runtime_compatibility "${mode[@]}"', script)


if __name__ == '__main__':
    unittest.main()
