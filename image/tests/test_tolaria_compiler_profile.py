"""Compiler signalling never gains a wildcard or an outside send peer."""
from pathlib import Path
import unittest

from image.tolaria.compiler_profile import render
from image.tolaria.environment_probe import require_compiler_identity

ROOT = Path(__file__).resolve().parents[2]


class CompilerProfile(unittest.TestCase):
    def setUp(self):
        self.template = (ROOT / 'image/tolaria/compiler.apparmor').read_text()

    def test_send_peers_remain_the_exact_same_profile(self):
        name, text = render(self.template, '123', '1')
        peers = [line.split('peer=', 1)[1].removesuffix(',')
                 for line in text.splitlines() if 'signal (send' in line]
        self.assertEqual(peers, [name, name + '//&crun', 'crun//&' + name])
        self.assertNotIn('change_profile', text)
        for rule in ('deny mount,', 'deny @{PROC}/sysrq-trigger rwklx,',
                     'deny @{PROC}/kcore rwklx,', 'deny /sys/kernel/security/** rwklx,',
                     'deny /sys/firmware/** rwklx,'):
            self.assertIn(rule, text)

    def test_noncanonical_names_and_outside_send_peers_fail(self):
        for value in ('01', '0', '1,', '*', '1//&unconfined', '1\nfile,'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                render(self.template, value, '1')
        for value in ('*', 'unconfined', 'SYMBI_TOLARIA_PROFILE*'):
            bad = self.template.replace('peer=SYMBI_TOLARIA_PROFILE//&crun,', 'peer=' + value + ',')
            with self.subTest(value=value), self.assertRaises(ValueError):
                render(bad, '123', '1')

    def test_native_process_rejects_unconfined_or_changed_privileges(self):
        profile = 'symbi-tolaria-123-1'
        value = {'attr/current': profile + '//&crun (mixed)',
                 'identity': ['Uid: 10001 10001 10001 10001', 'Gid: 10001 10001 10001 10001',
                              'NoNewPrivs: 1', 'Seccomp: 2']}
        require_compiler_identity(value, profile)
        require_compiler_identity({**value, 'attr/current': 'crun//&' + profile + ' (mixed)'}, profile)
        for label in ('unconfined', profile + ' (complain)', profile + '* (enforce)',
                      profile + '//&unconfined (mixed)', 'other (enforce)'):
            with self.subTest(label=label), self.assertRaises(ValueError):
                require_compiler_identity({**value, 'attr/current': label}, profile)
        for field in ('Uid: 0 0 0 0', 'Gid: 0 0 0 0', 'NoNewPrivs: 0', 'Seccomp: 0'):
            identity = [line for line in value['identity'] if not line.startswith(field.split(':')[0] + ':')]
            with self.subTest(field=field), self.assertRaises(ValueError):
                require_compiler_identity({**value, 'identity': identity + [field]}, profile)
