import json
import tempfile
import hashlib
import sys
import time
import unittest
from urllib.error import HTTPError
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import backup


class Store:
    def __init__(self):
        self.files = {}
        self.data = {}
        self.work = tempfile.TemporaryDirectory()
        self.path = Path(self.work.name) / "catalog.json"

    @property
    def state(self):
        return json.loads(self.path.read_text())

    def file_info(self, package, version, filename):
        return self.files.get((package, version, filename))

    def put_file(self, package, version, filename, path, digest, size):
        key = package, version, filename
        self.assert_bytes(path, digest, size)
        row = {"sha256": digest, "size": size}
        if key in self.files and self.files[key] != row:
            raise backup.RegistryConflict("collision")
        new = key not in self.files
        self.files[key] = row
        self.data[key] = path.read_bytes()
        return new

    recover_file = file_info

    def download_file(self, package, version, filename, path, sha256, size):
        path.write_bytes(self.data[package, version, filename])
        self.assert_bytes(path, sha256, size)

    def replace_file(self, package, version, filename, path, sha256, size, original, previous):
        self.assert_bytes(original, previous["sha256"], previous["size"])
        del self.files[package, version, filename]
        return self.put_file(package, version, filename, path, sha256, size)

    @staticmethod
    def assert_bytes(path, digest, size):
        body = path.read_bytes()
        assert hashlib.sha256(body).hexdigest() == digest and len(body) == size


class BackupTests(unittest.TestCase):
    def setUp(self):
        self.store = Store()
        self.addCleanup(self.store.work.cleanup)
        self.item = {"key":"main/raw/Test.zip", "package":"main-test", "version":"1.2.1",
                     "filename":"Test.zip", "url":"https://example.org/Test.zip",
                     "origin":"main", "kind":"module", "module":"Test"}
        self.body = b"original bytes"
        self.actual_module = "Test"
        self.actual_version = "1.2.1"
        self.gets = 0
        # This scheduler fixture uses raw bytes. Real ZIPs are covered by test_module_selection.
        inspect = patch("mirror_selection.inspect_archive", side_effect=lambda item, path: {
            "content_sha256": hashlib.sha256(path.read_bytes()).hexdigest()})
        inspect.start()
        self.addCleanup(inspect.stop)

    def acquire(self, item, previous, directory):
        digest = hashlib.sha256(self.body).hexdigest()
        unchanged = previous and previous["sha256"] == digest
        path = None
        if not unchanged:
            self.gets += 1
            path = directory / "file"
            path.write_bytes(self.body)
        return {"unchanged": bool(unchanged), "path":path, "sha256":digest, "size":len(self.body),
                "content_sha256":digest,
                "validators":{"last_modified":f"Fri, 11 Dec 2026 09:18:{self.gets:02} GMT"},
                "upstream_version":self.actual_version, "module_ids":[self.actual_module],
                "placeholder":None if self.body else "empty archive"}

    def sync(self, cycle, errors=(), items=None):
        selected = {self.item["key"]:self.item} if items is None else items
        return backup.run_backup(self.store, selected, list(errors), cycle, 2, time.monotonic() + 60, self.store.path)

    def test_rebuild_rollback_and_remote_loss_at_canonical_version(self):
        with patch.object(backup, "acquire", self.acquire):
            self.assertEqual(self.sync("1"), "complete")
            self.sync("2")
            self.assertEqual(self.gets, 1)
            self.body = b"upstream rebuilt"
            self.sync("3")
            version = self.store.state["records"][self.item["key"]]["registry_version"]
            self.assertEqual(version, "1.2.1")
            self.assertEqual(self.store.state["counts"], {"replaced": 1})
            self.assertEqual(self.store.data["main-test", version, "Test.zip"], self.body)
            self.body = b"original bytes"
            self.sync("4")
            self.assertEqual(len(self.store.files), 1)
            self.assertEqual(self.store.data["main-test", version, "Test.zip"], self.body)
            self.store.files.clear()
            self.sync("5")
            self.assertEqual(len(self.store.files), 1)
            self.actual_version = self.item["version"] = "2.0"
            self.body = b"release two"
            self.sync("6")
            self.assertIn(("main-test", "2.0", "Test.zip"), self.store.files)

    def test_missing_or_placeholder_preserves_recovery(self):
        with patch.object(backup, "acquire", self.acquire):
            self.sync("1")
            last_good = self.store.state["records"]
            self.assertEqual(self.sync("2", ["root unavailable"], {}), "incomplete")
            self.assertEqual(self.store.state["records"], last_good)
            self.body = b""
            self.sync("3")
            self.sync("4")
            row = self.store.state["records"][self.item["key"]]
            self.assertEqual(row["status"], "placeholder")
            self.assertEqual(row["last_archive"]["registry_version"], "1.2.1")
            self.sync("5", items={})
            self.assertEqual(self.store.state["absent_from_catalogs"], [self.item["key"]])
            self.assertEqual(len(self.store.files), 1)

    def test_same_cycle_retries_only_failed_inputs(self):
        with patch.object(backup, "acquire", side_effect=OSError("unavailable")):
            self.assertEqual(self.sync("1"), "incomplete")
        with patch.object(backup, "acquire", self.acquire):
            self.assertEqual(self.sync("1"), "complete")
            self.sync("1")
            self.assertEqual(self.gets, 1)
            self.assertEqual(self.store.state["counts"], {"archived":1})

    def test_continuation_resumes_past_verified_items(self):
        items = {k: {**self.item, "key": k, "package": k} for k in ("a", "b")}
        # A single worker takes the first item before the deadline, then stops.
        with patch.object(backup, "acquire", self.acquire), patch.object(
                backup.time, "monotonic", side_effect=[0, 2, 2]):
            status = backup.run_backup(self.store, items, [], "cycle", 1, 1, self.store.path)
        self.assertEqual(status, "in-progress")
        self.assertEqual(self.store.state["status"], "in-progress")
        self.assertEqual(set(self.store.state["records"]), {"a"})
        with patch.object(backup, "acquire", self.acquire):
            self.assertEqual(self.sync("cycle", items=items), "complete")
        self.assertEqual(self.gets, 2)
        self.assertEqual(set(self.store.state["records"]), {"a", "b"})

    def test_archive_controls_version_but_cannot_rename_package(self):
        self.actual_module = "Actual"
        self.actual_version = "1.0"
        with patch.object(backup, "acquire", self.acquire):
            self.sync("1")
            self.sync("2")
        row = self.store.state["records"][self.item["key"]]
        self.assertEqual(row["module_ids"], ["Actual"])
        self.assertEqual(row["registry_version"], "1.0")
        self.assertEqual(row["package"], "main-test")
        self.assertEqual(self.gets, 1)

    def test_checksum_conflict_keeps_last_good_snapshot(self):
        with patch.object(backup, "acquire", self.acquire):
            self.sync("1")
            last_good = self.store.state["records"]
            self.store.files["main-test", "1.2.1", "Test.zip"]["size"] = 0
            self.assertEqual(self.sync("2"), "incomplete")
            self.assertEqual(self.store.state["records"], last_good)

    def test_missing_catalog_never_duplicates_packages(self):
        with patch.object(backup, "acquire", self.acquire):
            self.sync("1")
            self.store.path.unlink()
            self.sync("2")
            self.assertEqual(self.store.state["counts"], {"unchanged": 1})
            self.assertEqual(len(self.store.files), 1)

    def test_oversized_file_recovery(self):
        with patch.object(backup, "acquire", self.acquire), patch.object(backup, "PART_SIZE", 4), \
                patch("mirror_parts.PART_SIZE", 4):
            upload = self.store.put_file

            def limited(package, version, filename, *args):
                if filename == "Test.zip":
                    raise backup.RegistryError("too large", 413)
                return upload(package, version, filename, *args)

            with patch.object(self.store, "put_file", limited):
                self.assertEqual(self.sync("1"), "complete")
                self.assertEqual(self.sync("2"), "complete")
                self.assertEqual(self.gets, 1)
                part = next(key for key in self.store.files if key[2].endswith("part00001"))
                del self.store.files[part]
                self.assertEqual(self.sync("3"), "complete")
                self.assertIn(part, self.store.files)

    def test_all_releases_and_changed_text_stay_in_one_package(self):
        from mirror_catalogs import package_name
        self.item.update(package=package_name("SloKJV"), module="SloKJV", filename="SloKJV.zip")
        with patch.object(backup, "acquire", self.acquire):
            for cycle, version, content, module in [
                ("a", "24.0", b"one", "SloKJV"), ("b", "25.0", b"two", "SloKJV"),
                ("c", "25.0", b"three", "SLOKJV"), ("d", "26.0", b"four", "New description"),
            ]:
                self.item["version"] = self.actual_version = version
                self.body, self.actual_module = content, module
                self.assertEqual(self.sync(cycle), "complete")
        self.assertEqual({key[0] for key in self.store.files}, {"slokjv"})
        self.assertEqual(len(self.store.files), 3)
        self.assertEqual(package_name("SLOKJV"), "slokjv")

    def test_unavailable_archive_uses_installation_and_retries_zip(self):
        self.item["installation"] = {"root": "https://example.org/raw/"}
        config = {**self.item, "key": "conf", "kind": "module-file", "filename": "test.conf",
                  "url": "https://example.org/raw/mods.d/test.conf", "install_path": "mods.d/test.conf"}
        data = {**config, "key": "data", "filename": "ot.bzz", "url": "https://example.org/raw/modules/ot.bzz",
                "install_path": "modules/ot.bzz"}
        missing_data = True

        def restricted(item, previous, directory):
            if item["kind"] == "module" or (missing_data and item["key"] == "data"):
                raise HTTPError(item["url"], 403, "Forbidden", {}, None)
            return self.acquire(item, previous, directory)

        with patch.object(backup, "installed_files", return_value={"conf": config, "data": data}), \
                patch.object(backup, "acquire", restricted):
            self.assertEqual(self.sync("1"), "incomplete")
            missing_data = False
            self.assertEqual(self.sync("1"), "complete")
            self.assertEqual(self.store.state["discovered"], 2)
            self.assertEqual(self.store.state["records"]["data"]["install_path"], "modules/ot.bzz")
            self.assertEqual(self.store.state["unavailable_archives"][self.item["key"]]["files"], ["conf", "data"])
        with patch.object(backup, "acquire", self.acquire):
            self.assertEqual(self.sync("2"), "complete")
            self.assertEqual(self.store.state["unavailable_archives"], {})
            self.assertIn(("main-test", "1.2.1", "Test.zip"), self.store.files)

    def test_previous_catalog_keeps_checksums_and_validators_without_history(self):
        with patch.object(backup, "acquire", self.acquire):
            self.sync("1")
            saved = self.store.state
            stamp = "2026-12-11T12:00:00+00:00"
            saved.update(last_complete=stamp, updated_at=stamp)
            row = saved["records"][self.item["key"]]
            row["validators"] = {"etag": '"abc"', "published_sha256": row["sha256"]}
            expected = row.copy()
            row.update(checked_at=stamp, backed_up_at=stamp, first_verified_at=stamp,
                       last_verified_at=stamp, previous_backups=[{"registry_version": "1.0"}])
            self.store.path.write_text(json.dumps(saved))
            loaded = backup.load_catalog(self.store.path, "2")
            self.assertEqual(loaded["records"][self.item["key"]], expected)
            self.assertNotIn("last_complete", loaded)
            self.assertNotIn("updated_at", loaded)
            with patch.object(self.store, "put_file", wraps=self.store.put_file) as upload:
                self.assertEqual(self.sync("2"), "complete")
                upload.assert_not_called()
            self.assertEqual(self.gets, 1)
            self.assertEqual(self.store.state["counts"], {"unchanged": 1})
            self.assertNotIn(stamp, self.store.path.read_text())

    def test_only_explicitly_empty_restricted_zips_are_placeholders_and_retried(self):
        key = self.item["key"]
        with patch.object(backup, "acquire", self.acquire):
            self.assertEqual(self.sync("first"), "complete")
        self.item["listed_bytes"] = 0
        with patch.object(backup, "acquire", side_effect=HTTPError(self.item["url"], 403, "Forbidden", {}, None)):
            self.assertEqual(self.sync("empty"), "complete")
            row = self.store.state["records"][key]
            self.assertEqual((row["status"], row["http_status"]), ("placeholder", 403))
            self.assertNotIn("sha256", row)
            self.assertNotIn("empty_base64", row)
            self.assertEqual(row["last_archive"]["registry_version"], "1.2.1")
            self.item["listed_bytes"] = 42
            self.assertEqual(self.sync("nonempty"), "incomplete")
            del self.item["listed_bytes"]
            self.assertEqual(self.sync("unknown"), "incomplete")
        with patch.object(backup, "acquire", side_effect=lambda item, previous, directory:
                          self.acquire(item, None, directory)):
            self.assertEqual(self.sync("restored"), "complete")
            self.assertEqual(self.store.state["records"][key]["status"], "archived")
        self.assertEqual(len(self.store.files), 1)
