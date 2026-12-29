"""Build a local Q8B board diagnostic from the pinned positive Image4 control."""
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import zipfile

from apfs_probe import IMAGE4, check_board_input, stage
from ci_usb import ROOT, publish, require, sha


def assemble(candidate, dest):
    kernel = candidate/'kernel.macho'
    meta = json.loads((candidate/'build.json').read_bytes())
    disk = ROOT/'out/v09/beta5/usb/EFI/UniXNU'/IMAGE4.path
    cache = ROOT/'out/v09/beta4/ipsw/26C5035r/141-22233-021.dmg.aea.trustcache'
    check_board_input(meta, sha(kernel), sha(disk))
    meta.update(actions_run=52345175600, board_sha256=sha(ROOT/'board.toml'),
                diagnostic_only=True, expected_qemu_panic='Image4 magazine 7')
    with tempfile.TemporaryDirectory(dir=dest.parent) as tmp:
        blank = Path(tmp)/'blank'
        publish(blank, kernel, meta, md0_probe=True)
        stage(blank, dest, disk, IMAGE4, static_cache=cache)


def archive(usb, output):
    """Recheck the complete archived file set against the pre-boot manifest."""
    manifest = (usb/'SHA256SUMS').read_bytes()
    expected = {name: digest for digest, name in
                (row.split('  ', 1) for row in manifest.decode().splitlines())}
    expected['SHA256SUMS'] = hashlib.sha256(manifest).hexdigest()
    with zipfile.ZipFile(output, 'x', zipfile.ZIP_DEFLATED, compresslevel=3) as z:
        for path in sorted(usb.rglob('*')):
            if path.is_file():
                z.write(path, path.relative_to(usb).as_posix())
    with zipfile.ZipFile(output) as z:
        require(sorted(z.namelist()) == sorted(expected), 'unexpected archive contents')
        for name, digest in expected.items():
            with z.open(name) as f:
                require(hashlib.file_digest(f, 'sha256').hexdigest() == digest, 'archive mismatch '+name)
    return sha(output)


if __name__ == '__main__':
    assemble(Path(sys.argv[1]), Path(sys.argv[2]))
