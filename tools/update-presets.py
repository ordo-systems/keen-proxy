#!/usr/bin/env python3
"""Import or verify the latest stable catalog."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile

REPO = 'ordo-systems/keenproxy-presets'
CATALOG = Path('internal/domain/catalog')
PIN = CATALOG / 'presets.version'
LICENSES = Path('LICENSES/presets')
ARCHIVE = 'keenproxy-preset-notices.tar.gz'
PAYLOAD = ('presets.json', 'PRESET_SOURCES.md', 'sources.lock.json', ARCHIVE)


def version(tag):
    match = re.fullmatch(r'v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)', tag)
    if not match:
        raise ValueError(f'not a stable catalog tag: {tag!r}')
    return tuple(map(int, match.groups()))


def latest_stable():
    pages = json.loads(subprocess.check_output([
        'gh', 'api', f'repos/{REPO}/releases?per_page=100', '--paginate', '--slurp',
    ], text=True))
    latest = None
    for page in pages:
        for release in page:
            if release['draft'] or release['prerelease']:
                continue
            try:
                candidate = version(release['tag_name'])
            except ValueError:
                continue
            if latest is None or candidate > latest[0]:
                latest = candidate, release
    if latest is None:
        raise ValueError('no stable catalog release found')
    return latest


def digest(data):
    return hashlib.sha256(data).hexdigest()


def verify_release(directory, assets):
    files = {name: (directory / name).read_bytes() for name in (*PAYLOAD, 'SHA256SUMS')}
    for name, data in files.items():
        if assets.get(name) != 'sha256:' + digest(data):
            raise ValueError(f'published digest mismatch: {name}')
    manifest = {}
    for line in files['SHA256SUMS'].decode().splitlines():
        checksum, name = line.split()
        if name in manifest:
            raise ValueError(f'duplicate SHA256SUMS entry: {name}')
        manifest[name] = checksum
    if manifest != {name: digest(files[name]) for name in PAYLOAD}:
        raise ValueError('SHA256SUMS does not match catalog release payload')
    lock = json.loads(files['sources.lock.json'])
    if lock['output_sha256'] != manifest['presets.json']:
        raise ValueError('source lock does not match catalog')

    presets = json.loads(files['presets.json'])
    ids = [preset['id'] for preset in presets]
    if not ids or any(not isinstance(id_, str) or not id_ for id_ in ids) or len(set(ids)) != len(ids):
        raise ValueError('catalog must contain presets with unique nonempty IDs')

    vendored = {CATALOG / 'presets.json': files['presets.json'],
                Path('PRESET_SOURCES.md'): files['PRESET_SOURCES.md']}
    seen = set()
    with tarfile.open(directory / ARCHIVE, 'r:gz') as archive:
        for member in archive:
            if not member.name.startswith('LICENSES/'):
                continue
            name = member.name.removeprefix('LICENSES/')
            if not member.isfile() or not re.fullmatch(r'[a-zA-Z0-9_-]+\.txt', name) or name in seen:
                raise ValueError(f'invalid license member: {member.name!r}')
            seen.add(name)
            with archive.extractfile(member) as stream:
                vendored[LICENSES / name] = stream.read()
    expected = {source['license_file'] for source in lock['sources'].values()}
    if not seen or expected != {f'LICENSES/{name}' for name in seen}:
        raise ValueError('notices archive license files do not match source lock')
    return vendored


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true', help='verify the pin without modifying the checkout')
    args = parser.parse_args()
    pinned = PIN.read_text().strip()
    current = version(pinned)
    latest, release = latest_stable()
    tag = release['tag_name']
    if args.check:
        if current < latest:
            parser.exit(1, f'Pinned preset catalog {pinned} is older than latest stable {tag}. '
                        'Import and merge the latest catalog before releasing.\n')
        if current > latest:
            parser.exit(1, f'Pinned preset catalog {pinned} is newer than latest stable {tag} '
                        'and is not a stable published release.\n')
    elif latest <= current:
        print(f'Catalog already current: {pinned} (upstream: {tag})')
        return

    assets = {asset['name']: asset.get('digest') for asset in release['assets']}
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.check_call([
            'gh', 'release', 'download', tag, '--repo', REPO, '--dir', tmp,
            *(item for name in (*PAYLOAD, 'SHA256SUMS') for item in ('--pattern', name)),
        ])
        vendored = verify_release(Path(tmp), assets)

    if args.check:
        expected = {path for path in vendored if path.parent == LICENSES}
        actual = set(LICENSES.iterdir()) if LICENSES.is_dir() and not LICENSES.is_symlink() else set()
        if actual != expected:
            paths = ', '.join(str(path) for path in sorted(actual ^ expected))
            parser.exit(1, f'Pinned license inventory does not match stable {tag}: {paths}\n')
        for path, data in vendored.items():
            if path.is_symlink() or not path.is_file() or path.read_bytes() != data:
                parser.exit(1, f'Pinned {path} bytes do not match the published {tag} release.\n')
        print(f'Pinned preset catalog matches stable {tag}')
        return

    LICENSES.mkdir(parents=True, exist_ok=True)
    for path in LICENSES.glob('*.txt'):
        if path not in vendored:
            path.unlink()
    for path, data in vendored.items():
        path.write_bytes(data)
    (CATALOG / 'presets.sha256').write_text(''.join(
        f'{digest(data)}  {path.as_posix()}\n' for path, data in sorted(vendored.items())))
    PIN.write_text(f'{tag}\n')
    if output := os.environ.get('GITHUB_OUTPUT'):
        with Path(output).open('a') as stream:
            stream.write(f'version={tag}\n')
    print(f'Imported catalog {tag}')


if __name__ == '__main__':
    main()
