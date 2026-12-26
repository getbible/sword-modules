"""Exercise module discovery records through HTTP, selection and catalog reuse."""

import hashlib
import io
import json
import sys
import tempfile
import time
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import backup
from mirror_registry import RegistryConflict


TARGET = ("nldow", "1.0", "NldOW.zip")
STABLE = "crosswire"
BETA = "crosswire-sword-betaraw"
ROOTS = {
    STABLE: "sword/packages/rawzip",
    BETA: "sword/betapackages/rawzip",
    "crosswire-bible.org-sword": "bible.org/sword/packages",
    "crosswire-modsword-raw": "modsword/rawzip",
    "crosswire-sword-atticraw": "sword/atticpackages/rawzip",
}
EARLY = "Fri, 11 Dec 2026 09:18:27 GMT"
LATE = "Sat, 12 Dec 2026 19:31:47 GMT"
LATEST = "Sat, 26 Dec 2026 10:00:00 GMT"


def module(data, version="1.0", day=11, description="OpenWoord"):
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w") as archive:
        date = (2026, 12, day, 0, 0, 0)
        archive.writestr(zipfile.ZipInfo("mods.d/nldow.conf", date),
                         f"[NldOW]\nVersion={version}\nDescription={description}\n"
                         "DataPath=./modules/texts/ztext/nldow/\n")
        archive.writestr(zipfile.ZipInfo("modules/texts/ztext/nldow/ot.bzz", date), data)
    return output.getvalue()


def metadata(data):
    return {"sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}


class Registry:
    """Hold actual bytes so the next backup can download and inspect a prior ZIP."""

    def __init__(self):
        self.files = {}
        self.writes = []

    def file_info(self, *target):
        if target in self.files:
            return {"name": target[2], **metadata(self.files[target])}

    recover_file = file_info

    def download_file(self, package, version, filename, path, sha256, size):
        data = self.files[package, version, filename]
        assert metadata(data) == {"sha256": sha256, "size": size}
        path.write_bytes(data)

    def put_file(self, package, version, filename, path, sha256, size):
        target = package, version, filename
        data = path.read_bytes()
        assert metadata(data) == {"sha256": sha256, "size": size}
        if target in self.files:
            if self.files[target] != data:
                raise RegistryConflict("immutable package file")
            return False
        self.writes.append(target)
        self.files[target] = data
        return True

    def replace_file(self, package, version, filename, path, sha256, size, original, previous):
        target = package, version, filename
        assert self.files[target] == original.read_bytes()
        assert previous["sha256"] == metadata(self.files[target])["sha256"]
        del self.files[target]
        return self.put_file(*target, path, sha256, size)


class ModuleSelectionTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.catalog = Path(temporary.name) / "backup-catalog.json"
        self.registry = Registry()
        self.items = {}
        self.responses = {}
        self.cycle = 0
        self.downloads = 0

    def source(self, origin, data, modified):
        url = f"https://crosswire.org/ftpmirror/pub/{ROOTS[origin]}/NldOW.zip"
        key = origin + "/rawzip/NldOW.zip"
        item = {"key": key, "origin": origin, "url": url, "package": "nldow",
                "module": "NldOW", "filename": "NldOW.zip", "version": "1.0",
                "kind": "module", "variant": "rawzip"}
        self.items[key] = item
        self.responses[url] = data, modified
        return item

    def respond(self, request, timeout):
        data, modified = self.responses[request.full_url]
        etag = '"' + metadata(data)["sha256"] + '"'
        if request.get_header("If-none-match") == etag:
            raise HTTPError(request.full_url, 304, "Not Modified", {"ETag": etag}, io.BytesIO())
        self.downloads += 1
        response = io.BytesIO(data)
        response.status = 200
        response.headers = {"Content-Length": str(len(data)), "ETag": etag}
        if modified:
            response.headers["Last-Modified"] = modified
        response.geturl = lambda: request.full_url
        return response

    def sync(self):
        self.cycle += 1
        with patch("mirror_transfer.urlopen", side_effect=self.respond):
            return backup.run_backup(self.registry, dict(self.items), [], str(self.cycle),
                                     3, time.monotonic() + 60, self.catalog)

    def test_prefer_stable_once_and_keep_both_sources_for_the_next_check(self):
        stable = module(b"stable")
        self.source(BETA, module(b"beta"), LATE)
        self.source(STABLE, stable, EARLY)
        self.assertEqual(self.sync(), "complete")
        self.assertEqual(self.sync(), "complete")
        self.assertEqual(self.downloads, 2)
        self.assertEqual(self.registry.files, {TARGET: stable})
        self.assertEqual(self.registry.writes, [TARGET])

    def test_release_replaces_beta_at_same_url_and_cannot_regress_to_beta(self):
        self.source(BETA, module(b"bet"), EARLY)
        self.assertEqual(self.sync(), "complete")
        stable = module(b"rel")
        item = self.source(STABLE, stable, LATE)
        self.assertEqual(self.sync(), "complete")
        self.assertEqual(self.registry.files, {TARGET: stable})
        del self.items[item["key"]]
        self.source(BETA, module(b"new beta"), LATEST)
        self.assertEqual(self.sync(), "complete")
        self.assertEqual(self.registry.files, {TARGET: stable})
        self.assertEqual(self.registry.writes, [TARGET, TARGET])

    def test_newest_valid_peer_wins_regardless_of_source_order(self):
        first, second = "crosswire-bible.org-sword", "crosswire-modsword-raw"
        self.source(first, module(b"one"), EARLY)
        self.source(second, module(b"two"), LATE)
        self.assertEqual(self.sync(), "complete")
        self.assertEqual(self.registry.files, {TARGET: module(b"two")})
        self.source(first, module(b"new"), LATEST)
        self.assertEqual(self.sync(), "complete")
        self.assertEqual(self.sync(), "complete")
        self.assertEqual(self.registry.files, {TARGET: module(b"new")})
        self.assertEqual(self.registry.writes, [TARGET, TARGET])

    def test_rebuilt_zip_skips_then_same_size_data_and_configuration_changes_replace(self):
        original = module(b"old")
        self.source(STABLE, original, EARLY)
        self.assertEqual(self.sync(), "complete")
        rebuilt = module(b"old", day=12)
        self.assertNotEqual(original, rebuilt)
        self.source(STABLE, rebuilt, LATE)
        self.assertEqual(self.sync(), "complete")
        self.assertEqual(self.sync(), "complete")
        self.assertEqual(self.downloads, 2)
        self.assertEqual(self.registry.files, {TARGET: original})
        self.assertEqual(self.registry.writes, [TARGET])
        changed = module(b"new", day=12)
        self.assertEqual(len(changed), len(original))
        self.source(STABLE, changed, "Sun, 13 Dec 2026 08:00:00 GMT")
        self.assertEqual(self.sync(), "complete")
        self.assertEqual(self.registry.files, {TARGET: changed})
        revised = module(b"new", day=12, description="Revised")
        self.source(STABLE, revised, LATEST)
        self.assertEqual(self.sync(), "complete")
        self.assertEqual(self.registry.files, {TARGET: revised})
        self.assertEqual(self.registry.writes, [TARGET] * 3)

    def test_uncertain_dates_and_older_data_cannot_displace_verified_bytes(self):
        original = module(b"verified")
        self.source(STABLE, original, LATE)
        self.assertEqual(self.sync(), "complete")
        for modified in (LATE, EARLY, None, "invalid"):
            with self.subTest(modified=modified):
                self.source(STABLE, module(str(modified).encode()), modified)
                self.assertEqual(self.sync(), "complete")
                self.assertEqual(self.registry.files, {TARGET: original})
                self.assertEqual(self.registry.writes, [TARGET])

    def test_newer_invalid_archives_cannot_destroy_good_backup(self):
        original = module(b"valid")
        self.source(STABLE, original, EARLY)
        self.assertEqual(self.sync(), "complete")
        empty = io.BytesIO()
        with zipfile.ZipFile(empty, "w") as archive:
            archive.writestr("mods.d/", b"")
            archive.writestr("modules/", b"")
        self.source("crosswire-sword-atticraw", empty.getvalue(), LATE)
        self.assertEqual(self.sync(), "complete")
        self.source(STABLE, b"broken ZIP", LATEST)
        self.assertEqual(self.sync(), "incomplete")
        self.assertEqual(self.registry.files, {TARGET: original})
        self.assertEqual(self.registry.writes, [TARGET])

    def test_different_embedded_versions_keep_both_releases_under_one_name(self):
        original, newer = module(b"one"), module(b"two", version="2.0")
        self.source(STABLE, original, EARLY)
        self.source(BETA, newer, LATE)
        self.assertEqual(self.sync(), "complete")
        self.assertEqual(self.registry.files, {TARGET: original, ("nldow", "2.0", "NldOW.zip"): newer})

    def legacy_catalog(self, item, data, version):
        row = {**item, **metadata(data), "status": "archived", "embedded_version": "1.0",
               "upstream_version": "1.0", "registry_version": version, "validators": {"last_modified": EARLY}}
        self.catalog.write_text(json.dumps({"records": {item["key"]: row}}))

    def test_catalog_without_content_hash_compares_the_stored_archive(self):
        original = module(b"unchanged")
        self.registry.files[TARGET] = original
        item = self.source(STABLE, module(b"unchanged", day=12), LATE)
        self.legacy_catalog(item, original, "1.0")
        self.assertEqual(self.sync(), "complete")
        self.assertEqual(self.registry.files, {TARGET: original})
        updated = module(b"revised")
        self.source(STABLE, updated, LATEST)
        self.assertEqual(self.sync(), "complete")
        self.assertEqual(self.registry.files, {TARGET: updated})
        self.assertEqual(self.registry.writes, [TARGET])

    def test_existing_repack_is_neither_republished_nor_promoted(self):
        current = module(b"already backed up")
        item = self.source(STABLE, current, EARLY)
        repack = "1.0.repack-" + metadata(current)["sha256"]
        self.legacy_catalog(item, current, repack)
        files = {TARGET: module(b"original"), ("nldow", repack, "NldOW.zip"): current}
        self.registry.files = files.copy()
        self.assertEqual(self.sync(), "complete")
        self.assertEqual(self.sync(), "complete")
        self.assertEqual(self.registry.files, files)
        self.assertEqual(self.registry.writes, [])

    def test_earlier_catalog_supplies_verified_original_without_promoting_repack(self):
        original, repacked = module(b"original"), module(b"repack")
        item = self.source(STABLE, repacked, LATE)
        repack = "1.0.repack-" + metadata(repacked)["sha256"]
        self.legacy_catalog(item, original, "1.0")
        earlier = self.catalog.with_name("baseline.json")
        self.catalog.rename(earlier)
        self.legacy_catalog(item, repacked, repack)
        legacy = ("nldow", repack, "NldOW.zip")
        self.registry.files = {TARGET: original, legacy: repacked}
        with patch("mirror_transfer.urlopen", side_effect=self.respond):
            status = backup.run_backup(self.registry, self.items, [], "upgrade", 2, time.monotonic() + 60,
                                       self.catalog, baseline=earlier)
        self.assertEqual(status, "complete")
        self.assertFalse(self.registry.writes)
        self.assertEqual(self.registry.files[TARGET], original)
        updated = module(b"genuine new content")
        self.source(STABLE, updated, LATEST)
        self.assertEqual(self.sync(), "complete")
        self.assertEqual(self.registry.files, {TARGET: updated, legacy: repacked})
        self.assertEqual(self.registry.writes, [TARGET])

    def test_no_catalog_cannot_authorize_an_overwrite(self):
        before = module(b"external")
        self.registry.files[TARGET] = before
        self.source(STABLE, module(b"candidate"), LATE)
        self.assertEqual(self.sync(), "incomplete")
        self.assertFalse(self.registry.writes)
        self.assertEqual(self.registry.files[TARGET], before)

    def test_check_for_interrupted_replacement_after_upstream_removes_zip(self):
        self.source(STABLE, module(b"original"), EARLY)
        self.assertEqual(self.sync(), "complete")
        self.items.clear()
        with patch.object(self.registry, "recover_file", wraps=self.registry.recover_file) as recovery:
            self.assertEqual(self.sync(), "complete")
            recovery.assert_called_once_with(*TARGET)

    def test_no_winner_for_fresh_conflicting_peers_without_dates(self):
        self.source("crosswire-bible.org-sword", module(b"one"), None)
        self.source("crosswire-modsword-raw", module(b"two"), None)
        self.assertEqual(self.sync(), "incomplete")
        self.assertFalse(self.registry.writes)
        self.assertEqual(self.registry.files, {})
