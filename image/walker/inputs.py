"""Validate pinned Walker sources, signed tool identities and additive installs."""
import hashlib
import re
import tomllib


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def require_source(source, pins):
    for name in ('Cargo.toml', 'Cargo.lock', 'build.rs'):
        path = source/name
        if (path.is_symlink() or not path.is_file()
                or digest(path) != pins[name.lower().replace('.', '_')+'_sha256']):
            raise ValueError('Pinned source changed: '+name)
    if (source/'.cargo').exists() or (source/'.cargo').is_symlink():
        raise ValueError('Source-supplied Cargo configuration is not permitted')
    manifest = tomllib.loads((source/'Cargo.toml').read_text())
    if (manifest['package']['name'] != 'walker' or manifest['package']['version'] != pins['version']
            or 'patch' in manifest or 'replace' in manifest):
        raise ValueError('Unexpected package identity or dependency replacement')
    lock = tomllib.loads((source/'Cargo.lock').read_text())
    rows = lock.get('package', [])
    if lock.get('version') != 4 or not rows:
        raise ValueError('Expected the reviewed v4 Cargo lock')
    seen, roots = set(), 0
    for row in rows:
        identity = (row.get('name'), row.get('version'), row.get('source'))
        if identity in seen:
            raise ValueError('Duplicate locked package identity')
        seen.add(identity)
        if 'source' not in row:
            if row.get('name') != 'walker' or row.get('version') != pins['version']:
                raise ValueError('Unexpected unchecksummed local dependency')
            roots += 1
        elif (row['source'] != 'registry+https://github.com/rust-lang/crates.io-index'
              or not re.fullmatch(r'[0-9a-f]{64}', row.get('checksum', ''))):
            raise ValueError('Only the checksummed upstream registry graph is permitted')
    if roots != 1:
        raise ValueError('Expected exactly the pinned Walker root package')
    return {'packages': len(rows), 'registry_dependencies': len(rows)-1}


def require_rust_identity(text, executable):
    if executable not in ('rustc', 'cargo') or not text.startswith(executable+' 1.100.0 '):
        raise ValueError('Unexpected signed Fedora compiler version')
    fields = {}
    for line in text.splitlines()[1:]:
        if ': ' in line:
            key, value = line.split(': ', 1)
            if key in fields:
                raise ValueError('Duplicate compiler identity field')
            fields[key] = value
    if fields.get('release') != '1.100.0' or fields.get('host') != 'x86_64-unknown-linux-gnu':
        raise ValueError('Expected stable Rust/Cargo 1.100.0 for x86_64 GNU Linux')
    return fields


# The compiler stage is disposable: it has no network, no product output mount
# and is never a product layer. Signed Fedora 45 updates in the reviewed
# 104-package closure (hosted discovery run 48624947099) replace exactly these
# thirteen packages of the selected base, whose old identities were recorded by
# hosted run 48630089309. Any other replacement, version or count is refused.
# The runtime stage keeps the purely additive rule.
BUILD_PACKAGE_COUNT = 104
REVIEWED_BUILD_UPGRADES = {
    'fontconfig': ('fontconfig\t0\t2.18.3\t2.fc45\tx86_64',
                  'fontconfig\t0\t2.18.4\t1.fc45\tx86_64'),
    'gpgme': ('gpgme\t0\t2.0.1\t6.fc45\tx86_64',
             'gpgme\t0\t2.3.1\t1.fc45\tx86_64'),
    'gtk4': ('gtk4\t0\t4.24.1\t1.fc45\tx86_64',
            'gtk4\t0\t4.24.2\t2.fc45\tx86_64'),
    'krb5-libs': ('krb5-libs\t0\t1.22.2\t11.fc45\tx86_64',
                 'krb5-libs\t0\t1.22.3\t1.fc45\tx86_64'),
    'libcurl': ('libcurl\t0\t8.21.0\t9.fc45\tx86_64',
               'libcurl\t0\t8.21.0\t12.fc45\tx86_64'),
    'libzstd': ('libzstd\t0\t1.5.7\t6.fc45\tx86_64',
               'libzstd\t0\t1.6.0\t1.fc45\tx86_64'),
    'nspr': ('nspr\t0\t4.39.0\t10.fc45\tx86_64',
            'nspr\t0\t4.41.0\t1.fc45\tx86_64'),
    'nss': ('nss\t0\t3.133.0\t1.fc45\tx86_64',
           'nss\t0\t3.134.0\t1.fc45\tx86_64'),
    'nss-softokn': ('nss-softokn\t0\t3.133.0\t1.fc45\tx86_64',
                   'nss-softokn\t0\t3.134.0\t1.fc45\tx86_64'),
    'nss-softokn-freebl': ('nss-softokn-freebl\t0\t3.133.0\t1.fc45\tx86_64',
                          'nss-softokn-freebl\t0\t3.134.0\t1.fc45\tx86_64'),
    'nss-sysinit': ('nss-sysinit\t0\t3.133.0\t1.fc45\tx86_64',
                   'nss-sysinit\t0\t3.134.0\t1.fc45\tx86_64'),
    'nss-util': ('nss-util\t0\t3.133.0\t1.fc45\tx86_64',
                'nss-util\t0\t3.134.0\t1.fc45\tx86_64'),
    'vulkan-loader': ('vulkan-loader\t0\t1.4.350.0\t2.fc45\tx86_64',
                     'vulkan-loader\t0\t1.4.363.0\t1.fc45\tx86_64'),
}


def require_additive(before, after, expected):
    if not before or not expected or any(len(rows) != len(set(rows)) for rows in (before, after, expected)):
        raise ValueError('Missing or ambiguous package transaction')
    if any(len(row.split('\t')) != 5 for row in [*before, *after, *expected]):
        raise ValueError('Malformed package identity')
    if {row.split('\t')[0] for row in before} & {row.split('\t')[0] for row in expected}:
        raise ValueError('A candidate would replace an existing base package')
    if not set(before).issubset(after) or set(after)-set(before) != set(expected):
        raise ValueError('The transaction must preserve the base and add only reviewed packages')


def require_reviewed_transaction(before, after, expected, upgrades):
    """Accept additions plus exactly the named old-to-new base replacements."""
    if not before or not expected or any(len(rows) != len(set(rows)) for rows in (before, after, expected)):
        raise ValueError('Missing or ambiguous package transaction')
    if any(len(row.split('\t')) != 5 or not all(row.split('\t')) for row in [*before, *after, *expected]):
        raise ValueError('Malformed package identity')
    retired = set()
    for name, pair in upgrades.items():
        if (len(pair) != 2 or pair[0] == pair[1]
                or any(len(row.split('\t')) != 5 or row.split('\t')[0] != name for row in pair)
                or [row for row in before if row.split('\t')[0] == name] != [pair[0]]
                or [row for row in expected if row.split('\t')[0] == name] != [pair[1]]):
            raise ValueError('A reviewed base upgrade is absent or differs from its exact old and new identity')
        retired.add(pair[0])
    if {row.split('\t')[0] for row in before} & {row.split('\t')[0] for row in expected} != set(upgrades):
        raise ValueError('A candidate would replace an unreviewed base package')
    kept = set(before)-retired
    if kept & set(expected) or set(after) != kept | set(expected):
        raise ValueError('The transaction must preserve the remaining base and add only reviewed packages')


def require_package_identity(identity, pinned):
    fields = identity.split('\t')
    if len(fields) != 5 or not all(fields):
        raise ValueError('Ambiguous RPM identity')
    name, epoch, version, release, arch = fields
    if not re.fullmatch(r'0|[1-9][0-9]*', epoch):
        raise ValueError('Noncanonical RPM epoch')
    # RPM's NEVRA includes nonzero epochs; the reviewed discovery lock already
    # records them. Never discard the epoch or require every package to use zero.
    epoch_prefix = '' if epoch == '0' else epoch+':'
    if f'{name}-{epoch_prefix}{version}-{release}.{arch}' != pinned:
        raise ValueError('RPM identity differs from the reviewed package')
