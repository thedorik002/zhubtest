"""Compare checked-in Windows profiles to the official archive without running BAT files."""
import hashlib
import re
import sys
import zipfile
from pathlib import Path

ARCHIVE_SHA256 = '291af673bd0238506f9548e0e94ca0abf244000f4c9a06960544fb01c5f97b34'
ROOT = Path(__file__).resolve().parents[1] / 'assets' / 'flowseal-v1'


def main(archive):
    if hashlib.sha256(archive.read_bytes()).hexdigest() != ARCHIVE_SHA256:
        raise ValueError('Unexpected Flowseal archive')
    profiles = set()
    with zipfile.ZipFile(archive) as source:
        for path in source.namelist():
            filename = Path(path).name
            if not (filename.startswith('general') and filename.endswith('.bat')):
                continue
            name = filename[:-4].replace(' (', '_').replace(')', '').replace(' ', '_')
            if not name.startswith('general_ALT'):
                name = re.sub('alt([0-9])', r'alt_\1', name.lower())
            body = source.read(path).decode().split('winws.exe" ', 1)[1]
            args = [s.replace('"', '').replace('^!', '!') for s in body.split() if s != '^']
            if (ROOT / 'presets' / (name + '.args')).read_text().splitlines() != args:
                raise ValueError(f'Preset mismatch: {name}')
            profiles.add(name)
        if profiles != {p.stem for p in (ROOT / 'presets').glob('*.args')}:
            raise ValueError('Unexpected preset inventory')
        for folder in ('bin', 'lists'):
            for asset in (ROOT / folder).iterdir():
                if source.read(f'zapret-discord-youtube-1.10.4/{folder}/{asset.name}') != asset.read_bytes():
                    raise ValueError(f'Asset mismatch: {asset}')
    print(f'{len(profiles)} profiles and all bundled data match Flowseal 1.10.4')


if __name__ == '__main__':
    main(Path(sys.argv[1]))
