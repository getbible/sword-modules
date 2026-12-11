"""Store oversized files in ordered pieces under their original package version."""

import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory


PART_SIZE = 64 * 1024 * 1024


def manifest_name(filename, sha256):
    return f"{filename}.{sha256[:16]}.parts.json"


def _pieces(filename, sha256, size):
    for index, start in enumerate(range(0, size, PART_SIZE), 1):
        yield f"{filename}.{sha256[:16]}.part{index:05d}", min(PART_SIZE, size - start)


def _manifest(filename, sha256, size, parts):
    record = {"filename": filename, "sha256": sha256, "size": size, "parts": parts}
    return (json.dumps(record, sort_keys=True, indent=2) + "\n").encode()


def parts_present(registry, package, version, filename, sha256, size):
    """Reconstruct the expected manifest using registry metadata alone."""
    saved = registry.file_info(package, version, manifest_name(filename, sha256))
    if saved is None:
        return False
    parts = []
    for name, length in _pieces(filename, sha256, size):
        info = registry.file_info(package, version, name)
        if info is None or info["size"] != length:
            return False
        parts.append({"name": name, "size": length, "sha256": info["sha256"]})
    data = _manifest(filename, sha256, size, parts)
    return saved["size"] == len(data) and saved["sha256"] == hashlib.sha256(data).hexdigest()


def put_parts(registry, package, version, filename, path, sha256, size):
    """Commit the manifest only once all parts have been stored and verified."""
    parts = []
    with TemporaryDirectory() as work, Path(path).open("rb") as source:
        piece = Path(work) / "piece"
        for name, length in _pieces(filename, sha256, size):
            data = source.read(length)
            if len(data) != length:
                raise ValueError("truncated file during multipart upload")
            digest = hashlib.sha256(data).hexdigest()
            piece.write_bytes(data)
            registry.put_file(package, version, name, piece, digest, length)
            parts.append({"name": name, "size": length, "sha256": digest})
        if source.read(1):
            raise ValueError("file grew during multipart upload")
        data = _manifest(filename, sha256, size, parts)
        piece.write_bytes(data)
        registry.put_file(package, version, manifest_name(filename, sha256), piece,
                          hashlib.sha256(data).hexdigest(), len(data))
