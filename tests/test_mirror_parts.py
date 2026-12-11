import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import mirror_parts


class PartsTests(unittest.TestCase):
    def setUp(self):
        patcher = patch.object(mirror_parts, "PART_SIZE", 4)
        patcher.start()
        self.addCleanup(patcher.stop)
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.path = Path(work.name) / "engine.iso"
        self.data = b"abcdefghij"
        self.path.write_bytes(self.data)
        self.digest = hashlib.sha256(self.data).hexdigest()
        self.manifest = mirror_parts.manifest_name(self.path.name, self.digest)
        self.files = {}
        self.uploads = []

    def file_info(self, package, version, name):
        self.assertEqual((package, version), ("sword", "1.0"))
        if name in self.files:
            data = self.files[name]
            return {"size": len(data), "sha256": hashlib.sha256(data).hexdigest()}

    def put_file(self, package, version, name, path, digest, size):
        data = path.read_bytes()
        self.assertEqual((hashlib.sha256(data).hexdigest(), len(data)), (digest, size))
        if self.file_info(package, version, name) is None:
            self.uploads.append(name)
            self.files[name] = data
        else:
            self.assertEqual(self.files[name], data)

    def publish(self):
        mirror_parts.put_parts(self, "sword", "1.0", self.path.name, self.path, self.digest, len(self.data))

    def present(self):
        return mirror_parts.parts_present(self, "sword", "1.0", self.path.name, self.digest, len(self.data))

    def test_manifest_published_last_and_parts_recover_original(self):
        self.assertFalse(self.present())
        self.publish()
        self.assertTrue(self.present())
        self.assertEqual(self.uploads[-1], self.manifest)
        record = json.loads(self.files[self.manifest])
        self.assertEqual(record["filename"], self.path.name)
        self.assertEqual(record["size"], len(self.data))
        self.assertEqual(record["sha256"], self.digest)
        self.assertEqual([p["size"] for p in record["parts"]], [4, 4, 2])
        self.assertEqual(b"".join(self.files[p["name"]] for p in record["parts"]), self.data)
        self.files[self.uploads[1]] = b"oops"
        self.assertFalse(self.present())

    def test_partial_transfer_resumes_without_duplicate_uploads(self):
        self.path.write_bytes(self.data[:6])
        with self.assertRaises(ValueError):
            self.publish()
        self.assertEqual(len(self.uploads), 1)
        self.assertNotIn(self.manifest, self.files)
        self.path.write_bytes(self.data)
        self.publish()
        self.assertEqual(len(self.uploads), 4)
        del self.files[self.uploads[0]]
        self.assertFalse(self.present())
        self.publish()
        self.assertEqual(len(self.uploads), 5)
        self.assertTrue(self.present())
