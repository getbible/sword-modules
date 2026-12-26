"""Exercise the one-time maintenance phases with local ZIPs and an in-memory registry."""

import hashlib
import io
import json
import sys
import tempfile
import unittest
from copy import deepcopy
from pathlib import Path
from urllib.parse import unquote
from zipfile import ZipFile, ZipInfo

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "maintenance"))
from retire_repacks import (RegistryError, RetirementRegistry, compare, digest, identity, location,
                            prepare, publish, read, retire, scope, target, update_catalog, verify_bundle,
                            verify_stage)


EARLY = "Fri, 11 Dec 2026 09:18:27 GMT"
LATE = "Sat, 12 Dec 2026 19:31:47 GMT"
LATEST = "Sat, 26 Dec 2026 10:00:00 GMT"
STABLE = "crosswire"
BETA = "crosswire-sword-betaraw"
ATTIC = "crosswire-sword-atticraw"


def module(name, payload, day):
    output = io.BytesIO()
    with ZipFile(output, "w") as archive:
        date = (2026, 12, day, 0, 0, 0)
        if payload is None:
            for directory in ("mods.d/", "modules/"):
                archive.writestr(ZipInfo(directory, date), b"")
        else:
            archive.writestr(ZipInfo(f"mods.d/{name}.conf", date),
                             f"[{name}]\nVersion=1.0\nDataPath=./modules/{name}/\n")
            archive.writestr(ZipInfo(f"modules/{name}/ot", date), payload)
    return output.getvalue()


def metadata(data):
    return {"sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}


class MemoryRegistry(RetirementRegistry):
    """Keep the actual verification, rollback and delete logic. Substitute only HTTP."""

    def __init__(self):
        super().__init__("https://example.invalid", "writer", "token", "team")
        self.files = {}
        self.writes = []

    def _request(self, method, route, source=None, receive=None):
        if route.startswith("/api/v1/packages/team?"):
            versions = sorted({key[:2] for key in self.files}) if "page=1&" in route else []
            return 200, json.dumps([{"name": p, "version": v} for p, v in versions]).encode()
        key = tuple(unquote(part) for part in route.split("/")[-3:])
        if route.endswith("/files"):
            rows = [{"name": k[2], **metadata(data)} for k, data in self.files.items() if k[:2] == key[:2]]
            return (200, json.dumps(rows).encode()) if rows else (404, b"")
        if method == "GET":
            receive(io.BytesIO(self.files[key]))
            return 200, b""
        self.writes.append((method, key))
        if method == "DELETE":
            del self.files[key]
            return 204, b""
        if method == "PUT" and key not in self.files:
            self.files[key] = source.read_bytes()
            return 201, b""
        raise AssertionError((method, route))


class RetirementPlanTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.work = Path(temp.name)
        self.registry = MemoryRegistry()
        self.catalog = {"status": "complete", "failures": {}, "discovery_errors": [],
                        "cycle": "current", "records": {}, "publications": {}}
        self.frozen = {"cycle": "original", "records": {}}

    def pair(self, name, payload=b"new", *, origin=STABLE, prior=STABLE, modified=EARLY):
        before, candidate = module(name, b"old", 11), module(name, payload, 12)
        filename = name + ".zip"
        old = {"package": name.lower(), "filename": filename, "registry_version": "1.0",
               "origin": prior, "key": f"{prior}/rawzip/{filename}", "last_modified": modified,
               **metadata(before)}
        legacy = {"package": name.lower(), "filename": filename, "origin": origin, "kind": "module",
                  "module": name, "key": f"{origin}/rawzip/{filename}", "status": "archived",
                  "checked_cycle": "original", "upstream_version": "1.0", "validators": {"last_modified": LATE},
                  "url": f"https://example.invalid/{origin}/{filename}", **metadata(candidate)}
        legacy["registry_version"] = "1.0.repack-" + legacy["sha256"]
        if payload is None:
            legacy["archive_note"] = "missing module data"
        self.registry.files[target(old)] = before
        self.registry.files[target(legacy)] = candidate
        self.frozen["records"][legacy["key"]] = legacy
        self.catalog["publications"][location(old)] = old
        self.catalog["records"][legacy["key"]] = {
            **legacy, "checked_cycle": "current", "validators": {"last_modified": LATE, "etag": '"current"'}}
        return old, legacy

    def plan(self):
        jobs = scope(self.catalog, self.frozen, len(self.frozen["records"]))
        changes = {name: compare(self.registry, old, legacy, self.work / old["package"])
                   for name, (old, legacy) in jobs.items()}
        previous = deepcopy(self.catalog)
        updated = update_catalog(self.catalog, changes)
        self.assertEqual(self.catalog, previous)
        self.assertNotIn(".repack-", json.dumps(updated))
        self.assertEqual(self.registry.writes, [])
        return jobs, updated

    def test_metadata_only_and_changed_payload_survive_publish_and_retire_retries(self):
        original, rebuilt = self.pair("Rebuilt", b"old")
        prior, changed = self.pair("Changed")
        jobs, result = self.plan()
        selected = result["publications"]
        same = result["records"][rebuilt["key"]]
        self.assertEqual(same["decision"], "metadata-only")
        self.assertEqual(identity(same), identity(original))
        self.assertEqual(identity(same["source"]), identity(rebuilt))
        self.assertEqual(same["checked_cycle"], "current")
        self.assertEqual(same["validators"]["etag"], '"current"')
        self.assertEqual(result["records"][changed["key"]]["decision"], "replaced")
        self.assertEqual(identity(selected[location(prior)]), identity(changed))
        expected = {target(original): self.registry.files[target(original)],
                    target(prior): self.registry.files[target(changed)]}
        publish(self.registry, jobs, selected)
        writes = self.registry.writes.copy()
        self.assertTrue(writes)
        self.assertTrue(all(key[0:2] == ("changed", "1.0") for _, key in writes))
        publish(self.registry, jobs, selected)
        self.assertEqual(self.registry.writes, writes)
        self.assertIn(target(rebuilt), self.registry.files)
        self.assertIn(target(changed), self.registry.files)
        retire(self.registry, jobs, selected)
        retire(self.registry, jobs, selected)
        self.assertEqual(self.registry.files, expected)
        self.assertCountEqual(self.registry.writes[len(writes):],
                              [("DELETE", target(rebuilt)), ("DELETE", target(changed))])

    def test_attic_directories_are_rejected_without_replacing_the_working_module(self):
        old, empty = self.pair("Didache", None, origin=ATTIC)
        jobs, result = self.plan()
        rejected = result["records"][empty["key"]]
        self.assertEqual(rejected["status"], "rejected")
        self.assertNotIn("registry_version", rejected)
        self.assertEqual(identity(result["publications"][location(old)]), identity(old))
        publish(self.registry, jobs, result["publications"])
        self.assertEqual(self.registry.writes, [])

    def test_newer_clean_source_is_never_reverted_to_frozen_bytes(self):
        old, legacy = self.pair("Updated", modified=LATEST)
        current = {**legacy, **old, "checked_cycle": "current",
                   "validators": {"last_modified": LATEST, "etag": '"newest"'}}
        self.catalog["records"][legacy["key"]] = current
        jobs, result = self.plan()
        self.assertEqual(result["records"][legacy["key"]], current)
        self.assertEqual(identity(result["publications"][location(old)]), identity(old))
        publish(self.registry, jobs, result["publications"])
        self.assertFalse(self.registry.writes)

    def test_stable_release_updates_beta_last_archive_and_active_source_pointers(self):
        old, legacy = self.pair("Promoted", prior=BETA, modified=LATEST)
        saved, other = self.pair("Withdrawn", prior=BETA)
        self.catalog["records"][old["key"]] = {
            **old, "status": "archived", "validators": {"etag": '"beta"'}}
        self.catalog["records"][saved["key"]] = {"status": "placeholder", "last_archive": saved.copy()}
        _, result = self.plan()
        active = result["records"][old["key"]]
        self.assertEqual(active["decision"], "alternate")
        self.assertEqual(active["selected_from"], legacy["key"])
        self.assertEqual(active["validators"]["etag"], '"beta"')
        self.assertEqual(identity(active["source"]), identity(old))
        self.assertEqual(identity(active), identity(legacy))
        self.assertEqual(identity(result["records"][saved["key"]]["last_archive"]), identity(other))

    def test_scope_and_active_source_drift_block_the_plan(self):
        _, legacy = self.pair("Changed")
        with self.assertRaises(RegistryError):
            scope(self.catalog, self.frozen, 2)
        self.catalog["records"][legacy["key"]]["sha256"] = "a" * 64
        with self.assertRaises(RegistryError):
            self.plan()
        legacy["registry_version"] = "1.0.repack-wrong"
        with self.assertRaises(RegistryError):
            scope(self.catalog, self.frozen, 1)
        self.assertFalse(self.registry.writes)

    def test_all_files_must_pass_preflight_before_the_first_retirement(self):
        self.pair("First", b"old")
        old, legacy = self.pair("Last", b"old")
        jobs, result = self.plan()
        for record in (old, legacy):
            with self.subTest(location=location(record)):
                key = target(record)
                original = self.registry.files[key]
                self.registry.files[key] = b"unexpected bytes"
                with self.assertRaises(RegistryError):
                    retire(self.registry, jobs, result["publications"])
                self.assertFalse(self.registry.writes)
                self.registry.files[key] = original
        self.registry.files["extra", "1.0.repack-" + "a" * 64, "Extra.zip"] = b"unreviewed"
        with self.assertRaisesRegex(RegistryError, "inventory"):
            retire(self.registry, jobs, result["publications"])
        self.assertFalse(self.registry.writes)

    def test_unknown_live_bytes_or_unreviewed_choice_block_replacement(self):
        old, _ = self.pair("Changed")
        jobs, result = self.plan()
        selected = result["publications"]
        tampered = {location(old): {**selected[location(old)], "sha256": "0" * 64}}
        with self.assertRaises(RegistryError):
            publish(self.registry, jobs, tampered)
        self.registry.files[target(old)] = b"unexpected change"
        with self.assertRaises(RegistryError):
            publish(self.registry, jobs, selected)
        self.assertFalse(self.registry.writes)

    def test_approval_binds_the_audit_and_checkpoint_before_publication(self):
        self.pair("Verified")
        anchor = {"package": "repository", "filename": "metadata--mods.d.tar.gz",
                  "registry_version": "trusted", **metadata(b"baseline"), "status": "archived"}
        self.catalog["records"]["crosswire/metadata/mods.d.tar.gz"] = anchor
        self.registry.files[target(anchor)] = b"baseline"
        source = self.work / "catalog.json"
        source.write_text(json.dumps(self.catalog))
        jobs = scope(self.catalog, self.frozen, 1)
        stage = self.work / "stage"
        prepare(self.registry, source, jobs, stage, None)
        approval = digest(stage / "plan.json")
        with self.assertRaisesRegex(RegistryError, "unapproved"):
            prepare(self.registry, source, jobs, stage, "0" * 64)
        with self.assertRaisesRegex(RegistryError, "unexpected recovery receipt"):
            prepare(self.registry, source, jobs, stage, approval, {"size": 0})
        self.assertFalse(self.registry.writes)
        receipt = read(stage / "plan.json")["recovery"]
        prepare(self.registry, source, jobs, stage, approval, receipt)
        bundle = read(stage / "recovery.json")
        self.assertEqual(self.registry.writes, [("PUT", ("repository", "trusted", bundle["files"][0]))])
        verify_stage(stage, approval, source)
        verify_bundle(self.registry, bundle)
        (stage / "backup-catalog.json").write_text("{}")
        with self.assertRaisesRegex(RegistryError, "checkpoint"):
            verify_stage(stage, approval, source)
        self.registry.files["repository", "trusted", bundle["files"][0]] = b"unknown"
        with self.assertRaisesRegex(RegistryError, "rollback data changed"):
            verify_bundle(self.registry, bundle)
