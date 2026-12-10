"""Check the release directory against the public asset contract."""

import hashlib
from pathlib import Path
import subprocess
import sys

root = Path(sys.argv[1])
common = 'amd64 amd64-v2 amd64-v3 arm64'
expected = {}
for os, cpus in [('linux', common + ' armv5 armv6 armv7 riscv64'),
                 ('windows', common), ('darwin', common)]:
    for cpu in cpus.split():
        name = f'git-credential-r2ware-{os}-{cpu}' + ('.exe' if os == 'windows' else '')
        settings = {'GOOS': os, 'CGO_ENABLED': '0', '-trimpath': 'true'}
        if cpu.startswith('amd64'):
            settings.update(GOARCH='amd64', GOAMD64=cpu.partition('-')[2] or 'v1')
        elif cpu.startswith('armv'):
            settings.update(GOARCH='arm', GOARM=cpu[-1])
        elif cpu == 'arm64':
            settings.update(GOARCH=cpu, GOARM64='v8.0')
        else:
            settings.update(GOARCH=cpu, GORISCV64='rva20u64')
        expected[name] = settings

wanted = set(expected) | {'checksums.txt'}
actual = {p.name for p in root.iterdir()}
if actual != wanted:
    sys.exit(f'missing: {sorted(wanted - actual)}; unexpected: {sorted(actual - wanted)}')

manifest = []
for name, settings in expected.items():
    binary = root / name
    metadata = subprocess.check_output(['go', 'version', '-m', binary], text=True)
    fields = dict(line.removeprefix('\tbuild\t').split('=', 1) for line in metadata.splitlines()
                  if line.startswith('\tbuild\t') and '=' in line)
    for key, value in settings.items():
        if fields.get(key) != value:
            sys.exit(f'{name}: expected {key}={value}, found {fields.get(key)!r}')
    digest = hashlib.sha256()
    with binary.open('rb') as f:
        for block in iter(lambda: f.read(1024 * 1024), b''):
            digest.update(block)
    manifest.append(f'{digest.hexdigest()}  {name}')

if sorted((root / 'checksums.txt').read_text().splitlines()) != sorted(manifest):
    sys.exit('checksums.txt does not match the release binaries')
