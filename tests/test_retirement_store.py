"""Exercise the maintenance-only delete path against a local registry double."""

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "maintenance"))
from retirement_store import RetirementRegistry, RegistryError


def asset(record):
    return {"name": record["filename"], "sha256": record["sha256"], "size": record["size"]}


class RetirementTests(unittest.TestCase):
    def setUp(self):
        self.clean = dict(package="test", registry_version="1.0", filename="Test+data.zip", sha256="a" * 64, size=90)
        self.legacy = dict(self.clean, registry_version="1.0.repack-" + "b" * 64, sha256="b" * 64, size=91)
        self.files = {"1.0": [asset(self.clean), dict(asset(self.clean), name="win--Test.zip")],
                      self.legacy["registry_version"]: [asset(self.legacy)]}
        self.client = RetirementRegistry("https://example.invalid", "writer", "token", "team")
        self.client._request = self.request
        self.deletes = []
        self.status = 204
        self.remove = True
        self.drift = False

    def request(self, method, route, **kwargs):
        if method == "GET":
            self.assertTrue(route.startswith("/api/v1/packages/team/generic/test/"))
            self.assertTrue(route.endswith("/files"))
            rows = self.files.get(route.split("/")[-2])
            return (200, json.dumps(rows).encode()) if rows is not None else (404, b"")
        self.assertEqual(method, "DELETE")
        version = self.legacy["registry_version"]
        self.assertEqual(route, f"/api/packages/team/generic/test/{version}/Test%2Bdata.zip")
        self.deletes.append(route)
        if self.remove:
            del self.files[version]
        if self.drift:
            self.files["1.0"][0]["size"] += 1
        return self.status, b""

    def test_read_only_verification_and_resumption(self):
        self.assertTrue(self.client.verify_pair(self.clean, self.legacy))
        del self.files[self.legacy["registry_version"]]
        self.assertFalse(self.client.verify_pair(self.clean, self.legacy, missing_ok=True))
        with self.assertRaises(RegistryError):
            self.client.retire(self.clean, self.legacy)
        del self.files["1.0"]
        with self.assertRaises(RegistryError):
            self.client.verify_pair(self.clean, self.legacy, missing_ok=True)
        self.assertFalse(self.deletes)

    def test_one_file_only_with_confirmed_or_ambiguous_response(self):
        for status in (204, 0, 404, 502):
            with self.subTest(status=status):
                self.files[self.legacy["registry_version"]] = [asset(self.legacy)]
                self.status = status
                self.deletes.clear()
                self.assertTrue(self.client.retire(self.clean, self.legacy))
                self.assertEqual(len(self.deletes), 1)
                self.assertEqual(list(self.files), ["1.0"])
                self.assertEqual(len(self.files["1.0"]), 2)

    def test_empty_version_is_not_proof_of_removal(self):
        self.files[self.legacy["registry_version"]] = []
        with self.assertRaisesRegex(RegistryError, "removal unconfirmed"):
            self.client.verify_pair(self.clean, self.legacy, missing_ok=True)
        self.assertFalse(self.deletes)

    def test_refuses_invalid_pairs_or_unexpected_metadata(self):
        for change in [dict(package="other"), dict(filename="other.zip"), dict(registry_version="2.0"),
                       dict(registry_version="1.0.repack-abc"), dict(sha256="c" * 64), dict(size=100)]:
            with self.subTest(change=change), self.assertRaises(RegistryError):
                self.client.retire(self.clean, dict(self.legacy, **change))
        for change in [dict(sha256="d" * 64), dict(size=91), dict(size=True)]:
            with self.subTest(change=change), self.assertRaises(RegistryError):
                self.client.retire(dict(self.clean, **change), self.legacy)
        self.assertFalse(self.deletes)

    def test_refuses_extra_legacy_file_or_unfinished_clean_replacement(self):
        for version, name in [(self.legacy["registry_version"], "unexpected.zip"), ("1.0", "sword-rollback-hash")]:
            self.files[version].append(dict(asset(self.clean), name=name))
            with self.subTest(name=name), self.assertRaises(RegistryError):
                self.client.retire(self.clean, self.legacy)
            self.files[version].pop()
        self.assertFalse(self.deletes)

    def test_no_blind_retry_when_legacy_still_exists(self):
        self.remove = False
        for status in (204, 404, 503, 403):
            self.status = status
            self.deletes.clear()
            with self.subTest(status=status), self.assertRaises(RegistryError):
                self.client.retire(self.clean, self.legacy)
            self.assertEqual(len(self.deletes), 1)

    def test_detects_clean_drift_after_delete(self):
        self.drift = True
        with self.assertRaisesRegex(RegistryError, "clean file"):
            self.client.retire(self.clean, self.legacy)
        self.assertEqual(len(self.deletes), 1)
