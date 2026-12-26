import hashlib
import io
import json
import os
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "scripts"), str(ROOT / "maintenance")]
import retirement_backup
from mirror_registry import RegistryError


def metadata(data):
    return {"sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}


class Registry:
    def __init__(self, anchor):
        self.assets = {("repository", "v1", "mods.d.tar.gz"): anchor}
        self.writes = []
        self.reads = []

    def file_info(self, *target):
        if target in self.assets:
            return metadata(self.assets[target])

    def put_file(self, package, version, filename, path, sha256, size):
        key = package, version, filename
        data = path.read_bytes()
        assert metadata(data) == {"sha256": sha256, "size": size}
        if key in self.assets:
            assert self.assets[key] == data
            return False
        self.assets[key] = data
        self.writes.append(key)
        return True

    def download_file(self, package, version, filename, path, sha256, size):
        key = package, version, filename
        self.reads.append(key)
        data = self.assets[key]
        assert metadata(data) == {"sha256": sha256, "size": size}
        path.write_bytes(data)


class RollbackBundleTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.registry = Registry(b"metadata")
        self.anchor = {"package": "repository", "registry_version": "v1",
                       "filename": "mods.d.tar.gz", **metadata(b"metadata")}
        self.catalog = self.directory / "catalog.json"
        self.catalog.write_bytes(b'{"records": {}}\n')
        self.files = {"original/nldow/1.0/NldOW.zip": self.directory / "original",
                      "legacy/nldow/1.0.repack-abc/NldOW.zip": self.directory / "legacy"}
        for name, path in self.files.items():
            path.write_bytes(name.encode())

    def save(self):
        with patch.object(retirement_backup, "PART_SIZE", 181), patch.object(retirement_backup, "CHUNK", 64):
            return retirement_backup.save_bundle(self.registry, self.anchor, self.catalog,
                                                 self.files, self.directory)

    def test_resume_reuses_parts_and_rechecks_complete_restorable_zip(self):
        with patch.object(self.registry, "download_file", side_effect=RegistryError("interrupted")):
            with self.assertRaises(RegistryError):
                self.save()
        self.assertEqual(len(self.registry.writes), 1)
        result = self.save()
        self.assertEqual(json.loads(json.dumps(result)), result)
        self.assertGreater(len(result["files"]), 1)
        keys = [(result["package"], result["registry_version"], name) for name in result["files"]]
        self.assertEqual(self.registry.writes, keys)
        self.assertEqual(self.registry.reads, keys)
        self.assertEqual({key[:2] for key in keys}, {("repository", "v1")})
        for i, key in enumerate(keys, 1):
            self.assertTrue(key[2].endswith(f".zip.{i:03d}"))
        data = b"".join(self.registry.assets[key] for key in keys)
        self.assertEqual(metadata(data), {k: result[k] for k in ("sha256", "size")})
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            self.assertEqual(archive.read("backup-catalog.json"), self.catalog.read_bytes())
            for name, path in self.files.items():
                self.assertEqual(archive.read(name), path.read_bytes())
                self.assertEqual(archive.getinfo(name).compress_type, zipfile.ZIP_STORED)
                os.utime(path, (12345, 12345))
        self.files = dict(reversed(self.files.items()))
        self.assertEqual(self.save(), result)
        self.assertEqual(self.registry.writes, keys)
        self.assertEqual(self.registry.reads, keys * 2)

    def test_changed_files_after_preview_never_reach_the_registry(self):
        receipt = retirement_backup.build_bundle(self.anchor, self.catalog, self.files, self.directory / "preview")
        self.directory.joinpath("original").write_bytes(b"changed")
        with self.assertRaisesRegex(RegistryError, "differs from the approved plan"):
            retirement_backup.save_bundle(self.registry, self.anchor, self.catalog, self.files,
                                          self.directory, expected=receipt)
        self.assertFalse(self.registry.writes)

    def test_requires_matching_existing_anchor_before_writing(self):
        for changes in ({"size": 0}, {"sha256": "e" * 64}, {"registry_version": "absent"}):
            with self.subTest(changes=changes), patch.dict(self.anchor, changes):
                with self.assertRaises(RegistryError):
                    self.save()
                self.assertFalse(self.registry.writes)

    def test_rejects_corrupt_download_and_missing_uploaded_metadata(self):
        def corrupt(package, version, filename, path, sha256, size):
            path.write_bytes(b"x" * size)

        with patch.object(self.registry, "put_file", return_value=True):
            with self.assertRaisesRegex(RegistryError, "missing or changed"):
                self.save()
        with patch.object(self.registry, "download_file", side_effect=corrupt):
            with self.assertRaisesRegex(RegistryError, "verification"):
                self.save()

    def test_malformed_member_never_reaches_registry(self):
        for name in ("backup-catalog.json", "/absolute", "legacy/../file", "legacy\\..\\file"):
            with self.subTest(name=name), patch.dict(self.files, {name: self.catalog}):
                with self.assertRaises(ValueError):
                    self.save()
                self.assertFalse(self.registry.writes)
