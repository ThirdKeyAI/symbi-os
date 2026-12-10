"""Reject source drift, alternative registries and replacement base packages."""
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

SPEC = importlib.util.spec_from_file_location('walker_inputs', Path(__file__).parents[1]/'walker/inputs.py')
inputs = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(inputs)


class WalkerInputs(unittest.TestCase):
    def fixture(self, source, registry='registry+https://github.com/rust-lang/crates.io-index', checksum='a'*64):
        files = {
            'Cargo.toml': '[package]\nname="walker"\nversion="2.17.2"\n',
            'Cargo.lock': ('version=4\n[[package]]\nname="walker"\nversion="2.17.2"\n'
                           '[[package]]\nname="example"\nversion="1.0.0"\n'
                           f'source="{registry}"\nchecksum="{checksum}"\n'),
            'build.rs': 'fn main() {}\n',
        }
        pins = {'version': '2.17.2'}
        for name, content in files.items():
            (source/name).write_text(content)
            pins[name.lower().replace('.', '_')+'_sha256'] = hashlib.sha256(content.encode()).hexdigest()
        return pins

    def test_exact_source_and_checksummed_registry_graph_are_accepted(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory)
            pins = self.fixture(source)
            self.assertEqual(inputs.require_source(source, pins), {'packages': 2, 'registry_dependencies': 1})

    def test_manifest_lock_build_script_and_source_config_drift_are_refused(self):
        for name in ('Cargo.toml', 'Cargo.lock', 'build.rs', '.cargo/config.toml'):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as directory:
                source = Path(directory)
                pins = self.fixture(source)
                path = source/name
                path.parent.mkdir(exist_ok=True)
                path.write_text(path.read_text()+'\n#changed\n' if path.exists() else '[net]\noffline=false\n')
                with self.assertRaises(ValueError):inputs.require_source(source, pins)

    def test_git_alternative_registry_and_missing_checksum_are_refused(self):
        for registry, checksum in (('git+https://example.test/repository', 'a'*64),
                                   ('registry+https://example.test/index', 'a'*64),
                                   ('registry+https://github.com/rust-lang/crates.io-index', '')):
            with self.subTest(registry=registry, checksum=checksum), tempfile.TemporaryDirectory() as directory:
                source = Path(directory)
                pins = self.fixture(source, registry, checksum)
                with self.assertRaises(ValueError):inputs.require_source(source, pins)

    def test_registry_replacement_and_duplicate_package_entries_are_refused(self):
        for suffix in ('[[patch.crates-io.example]]\npath="/tmp/override"\n', ''):
            with self.subTest(suffix=suffix), tempfile.TemporaryDirectory() as directory:
                source = Path(directory)
                pins = self.fixture(source)
                if suffix:
                    path = source/'Cargo.toml'
                    path.write_text(path.read_text()+suffix)
                    pins['cargo_toml_sha256'] = inputs.digest(path)
                else:
                    path = source/'Cargo.lock'
                    path.write_text(path.read_text()+'[[package]]\nname="walker"\nversion="2.17.2"\n')
                    pins['cargo_lock_sha256'] = inputs.digest(path)
                with self.assertRaises(ValueError):inputs.require_source(source, pins)

    def test_signed_toolchain_requires_exact_stable_release_and_host(self):
        valid = 'rustc 1.100.0 (abcdef 2026-01-01)\nbinary: rustc\nrelease: 1.100.0\nhost: x86_64-unknown-linux-gnu\n'
        inputs.require_rust_identity(valid, 'rustc')
        for changed in (valid.replace('1.100.0', '1.101.0'), valid.replace('release: 1.100.0', 'release: 1.100.0-nightly'),
                        valid.replace('x86_64-unknown-linux-gnu', 'aarch64-unknown-linux-gnu'), valid+'release: 1.100.0\n'):
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                inputs.require_rust_identity(changed, 'rustc')
        cargo = 'cargo 1.100.0 (abcdef 2026-01-01)\nrelease: 1.100.0\nhost: x86_64-unknown-linux-gnu\n'
        inputs.require_rust_identity(cargo, 'cargo')

    def test_only_additions_to_the_original_base_are_accepted(self):
        before = ['base\t0\t1\t1.fc45\tx86_64']
        added = ['new\t0\t1\t1.fc45\tx86_64']
        inputs.require_additive(before, before+added, added)
        for after, expected in ((added, added), (before+added+['unexpected'], added),
                                (before+before+added, added), (before, []),
                                (before+['base\t0\t2\t1.fc45\tx86_64'], ['base\t0\t2\t1.fc45\tx86_64'])):
            with self.subTest(after=after), self.assertRaises(ValueError):inputs.require_additive(before, after, expected)


    def test_compiler_stage_upgrades_are_the_exact_reviewed_pairs(self):
        reviewed = {
            'fontconfig': ('2.18.3\t2.fc45', '2.18.4\t1.fc45'), 'gpgme': ('2.0.1\t6.fc45', '2.3.1\t1.fc45'),
            'gtk4': ('4.24.1\t1.fc45', '4.24.2\t2.fc45'), 'krb5-libs': ('1.22.2\t11.fc45', '1.22.3\t1.fc45'),
            'libcurl': ('8.21.0\t9.fc45', '8.21.0\t12.fc45'), 'libzstd': ('1.5.7\t6.fc45', '1.6.0\t1.fc45'),
            'nspr': ('4.39.0\t10.fc45', '4.41.0\t1.fc45'), 'nss': ('3.133.0\t1.fc45', '3.134.0\t1.fc45'),
            'nss-softokn': ('3.133.0\t1.fc45', '3.134.0\t1.fc45'),
            'nss-softokn-freebl': ('3.133.0\t1.fc45', '3.134.0\t1.fc45'),
            'nss-sysinit': ('3.133.0\t1.fc45', '3.134.0\t1.fc45'), 'nss-util': ('3.133.0\t1.fc45', '3.134.0\t1.fc45'),
            'vulkan-loader': ('1.4.350.0\t2.fc45', '1.4.363.0\t1.fc45')}
        self.assertEqual(inputs.REVIEWED_BUILD_UPGRADES, {
            name: tuple(f'{name}\t0\t{row}\tx86_64' for row in pair) for name, pair in reviewed.items()})
        self.assertEqual(inputs.BUILD_PACKAGE_COUNT, 104)
        lock = json.loads((Path(__file__).parents[1]/'launcher/walker-build-rpms.lock.json').read_text())
        self.assertEqual(len(lock['packages']), inputs.BUILD_PACKAGE_COUNT)
        pinned = {row['nevra'] for row in lock['packages']}
        for name, (old, new) in inputs.REVIEWED_BUILD_UPGRADES.items():
            fields = new.split('\t')
            self.assertIn(f'{fields[0]}-{fields[2]}-{fields[3]}.{fields[4]}', pinned)
            self.assertNotEqual(old, new)

    def test_only_reviewed_upgrades_may_replace_base_packages(self):
        upgrades = {'lib': ('lib\t0\t1\t1.fc45\tx86_64', 'lib\t0\t2\t1.fc45\tx86_64')}
        kept = ['base\t0\t1\t1.fc45\tx86_64', 'other\t0\t1\t1.fc45\tx86_64']
        before = kept+[upgrades['lib'][0]]
        expected = ['new\t0\t1\t1.fc45\tx86_64', upgrades['lib'][1]]
        inputs.require_reviewed_transaction(before, kept+expected, expected, upgrades)
        inputs.require_reviewed_transaction(kept, kept+expected[:1], expected[:1], {})
        other = 'other\t0\t2\t1.fc45\tx86_64'
        refused = (
            ('old package kept', before, before+expected, expected, upgrades),
            ('unreviewed upgrade', before, [kept[0], other]+expected, expected+[other], upgrades),
            ('unreviewed removal', before, kept[:1]+expected, expected, upgrades),
            ('different new version', before, kept+['new\t0\t1\t1.fc45\tx86_64', 'lib\t0\t3\t1.fc45\tx86_64'],
             ['new\t0\t1\t1.fc45\tx86_64', 'lib\t0\t3\t1.fc45\tx86_64'], upgrades),
            ('different old version', kept+['lib\t0\t0\t1.fc45\tx86_64'], kept+expected, expected, upgrades),
            ('reviewed upgrade absent', kept, kept+expected[:1], expected[:1], upgrades),
            ('reviewed package only added', kept, kept+expected, expected, upgrades),
            ('unexpected addition', before, kept+expected+['extra\t0\t1\t1.fc45\tx86_64'], expected, upgrades),
            ('no review', before, kept+expected, expected, {}),
            ('second installed version', before+['lib\t0\t0\t1.fc45\tx86_64'],
             kept+expected+['lib\t0\t0\t1.fc45\tx86_64'], expected, upgrades),
            ('duplicate', before, kept+expected+expected[:1], expected, upgrades),
            ('malformed', before, kept+expected, expected, {'lib': ('lib\t0\t1', upgrades['lib'][1])}),
            ('mislabeled', before, kept+expected, expected, {'other': upgrades['lib']}),
            ('same version', before, kept+expected, expected, {'lib': (upgrades['lib'][1], upgrades['lib'][1])}),
        )
        for case, start, after, wanted, review in refused:
            with self.subTest(case=case), self.assertRaises(ValueError):
                inputs.require_reviewed_transaction(start, after, wanted, review)

    def test_runtime_stage_has_no_upgrade_allowance(self):
        source = (Path(__file__).parents[1]/'walker/install_guest.py').read_text()
        self.assertIn("upgrades = REVIEWED_BUILD_UPGRADES if mode == 'build' else {}", source)
        self.assertIn("BUILD_PACKAGE_COUNT if mode == 'build' else 1", source)
        self.assertNotIn('91', source)

    def test_reviewed_rpm_epochs_are_part_of_exact_identity(self):
        observed = [('gpgmepp-devel\t1\t2.0.0\t2.fc45\tx86_64', 'gpgmepp-devel-1:2.0.0-2.fc45.x86_64'),
                    ('libpng-devel\t2\t1.6.59\t1.fc45\tx86_64', 'libpng-devel-2:1.6.59-1.fc45.x86_64'),
                    ('openssl-devel\t1\t4.0.3\t1.fc45\tx86_64', 'openssl-devel-1:4.0.3-1.fc45.x86_64'),
                    ('xz-devel\t1\t5.8.3\t2.fc45\tx86_64', 'xz-devel-1:5.8.3-2.fc45.x86_64'),
                    ('cargo\t0\t1.100.0\t1.fc45\tx86_64', 'cargo-1.100.0-1.fc45.x86_64')]
        for identity, pinned in observed:
            with self.subTest(identity=identity):
                inputs.require_package_identity(identity, pinned)
                fields = identity.split('\t')
                for index in range(5):
                    changed = fields.copy()
                    changed[index] = '3' if index == 1 else 'changed'
                    with self.subTest(field=index), self.assertRaises(ValueError):
                        inputs.require_package_identity('\t'.join(changed), pinned)

    def test_missing_noncanonical_or_unpinned_epoch_is_refused(self):
        pinned = 'gpgmepp-devel-1:2.0.0-2.fc45.x86_64'
        for epoch in ('', '(none)', '01', '-1', '0', '2'):
            with self.subTest(epoch=epoch), self.assertRaises(ValueError):
                inputs.require_package_identity('gpgmepp-devel\t'+epoch+'\t2.0.0\t2.fc45\tx86_64', pinned)
        with self.assertRaises(ValueError):
            inputs.require_package_identity('gpgmepp-devel\t1\t2.0.0\t2.fc45\tx86_64', pinned.replace('1:', ''))


if __name__ == '__main__':
    unittest.main()
