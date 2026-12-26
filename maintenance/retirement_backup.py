"""Save verified rollback bytes beside an existing private CrossWire catalog."""

import hashlib
import shutil
import tempfile
import zipfile
from pathlib import Path

from mirror_registry import RegistryError


PART_SIZE = 48 * 1024 * 1024
CHUNK = 1024 * 1024
CATALOG = "backup-catalog.json"


def _archive(output, catalog_path, files):
    if not files or CATALOG in files:
        raise ValueError("expected rollback files separate from the catalog")
    with zipfile.ZipFile(output, "w", zipfile.ZIP_STORED) as archive:
        for name, path in sorted({CATALOG: catalog_path, **files}.items()):
            if (any(part in ("", ".", "..") for part in name.split("/"))
                    or any(c in name for c in ("\\", ":", "\x00"))):
                raise ValueError("unsafe rollback member name")
            # Fix the timestamp, platform and permissions independently of the runner.
            member = zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0))
            member.create_system = 3
            member.external_attr = 0o100600 << 16
            member.file_size = path.stat().st_size
            with path.open("rb") as source, archive.open(member, "w") as target:
                shutil.copyfileobj(source, target, CHUNK)


def _check(registry, location, filename, sha256, size):
    info = registry.file_info(*location, filename)
    if not info or (info["sha256"], info["size"]) != (sha256, size):
        raise RegistryError(f"missing or changed registry file {filename}")


def save_bundle(registry, anchor, catalog_path, files, directory):
    """Upload byte ranges of a reproducible ZIP. Return the verified concatenation order."""
    location = anchor["package"], anchor["registry_version"]
    if location[0] != "repository" or ".repack-" in location[1].lower():
        raise ValueError("expected an existing repository metadata version")
    baseline = anchor["filename"], anchor["sha256"], anchor["size"]
    with tempfile.TemporaryDirectory(dir=directory) as temporary:
        output = Path(temporary) / "rollback.zip"
        _archive(output, catalog_path, files)
        digest = hashlib.sha256()
        with output.open("rb") as source:
            for block in iter(lambda: source.read(CHUNK), b""):
                digest.update(block)
        sha256, size = digest.hexdigest(), output.stat().st_size
        verified = hashlib.sha256()
        names = []
        with output.open("rb") as source:
            for offset in range(0, size, PART_SIZE):
                name = f"repack-rollback-{sha256[:16]}.zip.{len(names) + 1:03d}"
                part = Path(temporary) / name
                length = min(PART_SIZE, size - offset)
                checksum = hashlib.sha256()
                with part.open("wb") as target:
                    for start in range(0, length, CHUNK):
                        block = source.read(min(CHUNK, length - start))
                        target.write(block)
                        checksum.update(block)
                expected = checksum.hexdigest(), length
                # Never create a new package or version for the rollback data.
                _check(registry, location, *baseline)
                registry.put_file(*location, name, part, *expected)
                _check(registry, location, name, *expected)
                part.unlink()
                registry.download_file(*location, name, part, *expected)
                with part.open("rb") as downloaded:
                    for block in iter(lambda: downloaded.read(CHUNK), b""):
                        verified.update(block)
                part.unlink()
                names.append(name)
        if verified.hexdigest() != sha256:
            raise RegistryError("downloaded rollback bundle failed verification")
        _check(registry, location, *baseline)
        return {"package": location[0], "registry_version": location[1],
                "files": names, "size": size, "sha256": sha256}
