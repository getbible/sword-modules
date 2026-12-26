"""Real HTTPS exchanges against an isolated package registry fixture."""

import base64
import hashlib
import json
import ssl
import subprocess
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch
from urllib.parse import unquote, urlsplit

from scripts.mirror_registry import Registry, RegistryConflict, RegistryError


class PackageFixture(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def reply(self, status, data=b""):
        if not isinstance(data, bytes):
            data = json.dumps(data).encode()
        self.send_response(status)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        parts = [unquote(part) for part in url.path.removeprefix("/gitea/").split("/")]
        credential = self.headers.get("Authorization")
        server = self.server
        if parts[:4] == ["api", "packages", "team-a", "generic"] and len(parts) == 7:
            if credential != server.basic:
                return self.reply(401)
            key = tuple(parts[4:])
            if key not in server.files:
                return self.reply(404)
            if server.transient_get:
                server.transient_get = False
                return self.reply(503)
            return self.reply(200, server.files[key])
        if (parts[:5] != ["api", "v1", "packages", "team-a", "generic"]
                or len(parts) != 8 or parts[-1] != "files"):
            return self.reply(400)
        if credential != "token password":
            return self.reply(401)
        if server.metadata_denied:
            return self.reply(403)
        server.metadata_count += 1
        rows = [{"name": name, "sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}
                for (package, version, name), data in server.files.items()
                if [package, version] == parts[5:7]]
        return self.reply(200, rows) if rows else self.reply(404)

    def do_PUT(self):
        parts = [unquote(part) for part in self.path.removeprefix("/gitea/").split("/")]
        if parts[:4] != ["api", "packages", "team-a", "generic"] or len(parts) != 7:
            return self.reply(404)
        if self.headers.get("Authorization") != self.server.basic:
            return self.reply(401)
        if self.server.reject_large:
            return self.reply(413)
        key = tuple(parts[4:])
        data = self.rfile.read(int(self.headers["Content-Length"]))
        if data in self.server.reject_payloads:
            return self.reply(403)
        if key in self.server.files:
            return self.reply(409)
        self.server.files[key] = data
        self.server.upload_count += 1
        if self.server.ambiguous_put:
            self.server.ambiguous_put = False
            return self.reply(520)
        return self.reply(201)

    def do_DELETE(self):
        parts = [unquote(part) for part in self.path.removeprefix("/gitea/").split("/")]
        if parts[:4] != ["api", "packages", "team-a", "generic"] or len(parts) != 7:
            return self.reply(404)
        if self.headers.get("Authorization") != self.server.basic:
            return self.reply(401)
        key = tuple(parts[4:])
        if key not in self.server.files:
            return self.reply(404)
        self.server.deleted.append(key)
        del self.server.files[key]
        if self.server.ambiguous_delete:
            self.server.ambiguous_delete = False
            return self.reply(520)
        return self.reply(204)


class RegistryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.directory.cleanup)
        key = Path(cls.directory.name) / "key.pem"
        cert = Path(cls.directory.name) / "cert.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                        "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
                        "-keyout", str(key), "-out", str(cert)], check=True, capture_output=True)
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), PackageFixture)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        cls.server.socket = context.wrap_socket(cls.server.socket, server_side=True)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.addClassCleanup(cls.server.server_close)
        cls.addClassCleanup(cls.server.shutdown)
        cls.client_context = ssl.create_default_context(cafile=str(cert))

    def setUp(self):
        self.server.basic = "Basic " + base64.b64encode(b"writer:password").decode()
        self.server.files = {}
        self.server.upload_count = 0
        self.server.metadata_denied = False
        self.server.metadata_count = 0
        self.server.transient_get = False
        self.server.deleted = []
        self.server.ambiguous_delete = False
        self.server.reject_payloads = set()
        self.server.ambiguous_put = False
        self.server.reject_large = False
        self.client = Registry(f"https://localhost:{self.server.server_port}/gitea/", "writer", "password",
                               "team-a", context=self.client_context)

    def prepare_replacement(self):
        self.key = ("sample", "1.0", "Sample+Test.zip")
        self.server.files[self.key] = b"original"
        self.original = Path(self.directory.name) / "original"
        self.previous = self.client.recover_file(*self.key)
        self.client.download_file(*self.key, self.original, self.previous["sha256"], self.previous["size"])
        self.replacement = Path(self.directory.name) / "replacement"
        self.replacement.write_bytes(b"updated")
        self.digest = hashlib.sha256(b"updated").hexdigest()

    def replace(self):
        return self.client.replace_file(*self.key, self.replacement, self.digest, 7, self.original, self.previous)

    def test_download_is_atomic_and_checks_size_and_digest(self):
        key = ("module", "2.0", "Module.zip")
        path = Path(self.directory.name) / "live"
        path.write_bytes(b"before")
        data = b"abc" * 500_000
        digest = hashlib.sha256(data).hexdigest()
        with self.assertRaisesRegex(RegistryError, "HTTP 404"):
            self.client.download_file(*key, path, digest, len(data))
        self.server.files[key] = data
        for expected, size in [("0" * 64, len(data)), (digest, len(data) + 1), (digest, len(data) - 1)]:
            with self.subTest(size=size), self.assertRaises(RegistryError):
                self.client.download_file(*key, path, expected, size)
            self.assertEqual(path.read_bytes(), b"before")
        self.server.transient_get = True
        with patch("scripts.mirror_registry.time.sleep"):
            self.client.download_file(*key, path, digest, len(data))
        self.assertEqual(path.read_bytes(), data)

    def test_same_version_replacement_preserves_other_assets_and_repacks(self):
        self.prepare_replacement()
        self.assertEqual(self.server.metadata_count, 1)
        other = ("sample", "1.0", "win--Sample.zip")
        legacy = ("sample", "1.0.repack-" + "a" * 64, self.key[2])
        self.server.files.update({other: b"win", legacy: b"legacy"})
        self.assertTrue(self.replace())
        self.assertEqual(self.server.files, {self.key: b"updated", other: b"win", legacy: b"legacy"})
        self.assertEqual(self.server.deleted[0], self.key)
        self.assertTrue(self.server.deleted[1][2].startswith("sword-rollback-"))
        self.assertEqual(self.server.deleted[1][:2], self.key[:2])
        self.assertFalse(self.client.replace_file(*self.key, self.replacement, self.digest, 7,
                                                  self.replacement, self.client.file_info(*self.key)))
        self.assertEqual(len(self.server.deleted), 2)

    def test_repack_writes_are_blocked(self):
        self.prepare_replacement()
        key = ("sample", "1.0.repack-" + "a" * 64, self.key[2])
        with self.assertRaisesRegex(RegistryError, "read-only"):
            self.client.put_file(*key, self.replacement, self.digest, 7)
        self.server.files[key] = b"original"
        with self.assertRaisesRegex(RegistryError, "read-only"):
            self.client.replace_file(*key, self.replacement, self.digest, 7, self.original, self.previous)
        with self.assertRaisesRegex(RegistryError, "read-only"):
            self.client._delete_file(*key)
        self.assertEqual(self.server.deleted, [])
        self.assertEqual(self.server.upload_count, 0)

    def test_tampering_or_registry_drift_blocks_delete(self):
        self.prepare_replacement()
        for path in [self.original, self.replacement]:
            initial = path.read_bytes()
            path.write_bytes(b"x" * len(initial))
            with self.assertRaises(RegistryError):
                self.replace()
            path.write_bytes(initial)
        self.server.files[self.key] = b"external change"
        with self.assertRaises(RegistryConflict):
            self.replace()
        self.assertFalse(self.server.deleted)
        self.assertEqual(self.server.upload_count, 0)

    def test_staging_and_upload_failures_keep_or_restore_verified_original(self):
        self.prepare_replacement()
        self.server.reject_payloads.add(b"original")
        with self.assertRaises(RegistryError):
            self.replace()
        self.assertFalse(self.server.deleted)
        self.server.reject_payloads = {b"updated"}
        with self.assertRaisesRegex(RegistryError, "HTTP 403"):
            self.replace()
        self.assertEqual(self.server.files, {self.key: b"original"})
        self.assertEqual(self.server.deleted.count(self.key), 1)

    def test_ambiguous_delete_is_reconciled_without_another_delete_of_the_main_file(self):
        self.prepare_replacement()
        self.server.ambiguous_delete = True
        with self.assertRaisesRegex(RegistryError, "HTTP 520"):
            self.replace()
        self.assertEqual(self.server.files, {self.key: b"original"})
        self.assertEqual(self.server.deleted.count(self.key), 1)

    def test_concurrent_change_after_staging_is_never_overwritten(self):
        self.prepare_replacement()
        put = self.client.put_file

        def concurrent(*args):
            put(*args)
            self.server.files[self.key] = b"other writer"

        with patch.object(self.client, "put_file", concurrent), self.assertRaises(RegistryConflict):
            self.replace()
        with self.assertRaises(RegistryConflict):
            self.client.recover_file(*self.key)
        self.assertFalse(self.server.deleted)
        self.assertEqual(self.server.files[self.key], b"other writer")
        self.assertIn(b"original", self.server.files.values())

    def test_local_change_while_staging_preserves_live_original(self):
        self.prepare_replacement()
        put = self.client.put_file

        def change(*args):
            put(*args)
            self.replacement.write_bytes(b"invalid")

        with patch.object(self.client, "put_file", change), self.assertRaises(RegistryError):
            self.replace()
        self.assertNotIn(self.key, self.server.deleted)
        self.assertEqual(self.server.files, {self.key: b"original"})

    def test_foreign_write_in_delete_window_retains_both_copies(self):
        self.prepare_replacement()
        delete = self.client._delete_file

        def concurrent(*args):
            delete(*args)
            self.server.files[self.key] = b"external"

        with patch.object(self.client, "_delete_file", concurrent), self.assertRaises(RegistryConflict):
            self.replace()
        self.assertEqual(self.server.files[self.key], b"external")
        self.assertIn(b"original", self.server.files.values())
        self.assertEqual(self.server.deleted, [self.key])

    def test_damaged_rollback_asset_never_restores_unverified_bytes(self):
        self.prepare_replacement()
        with patch.object(self.client, "_delete_file", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            self.replace()
        del self.server.files[self.key]
        marker = next(iter(self.server.files))
        self.server.files[marker] = b"damaged"
        with self.assertRaisesRegex(RegistryConflict, "invalid rollback asset"):
            self.client.recover_file(*self.key)
        self.assertEqual(self.server.files, {marker: b"damaged"})

    def test_interrupted_runner_recovers_without_a_local_copy(self):
        self.prepare_replacement()
        delete = self.client._delete_file

        def crash(*args):
            delete(*args)
            raise KeyboardInterrupt

        with patch.object(self.client, "_delete_file", crash), self.assertRaises(KeyboardInterrupt):
            self.replace()
        self.original.unlink()
        self.assertNotIn(self.key, self.server.files)
        self.server.reject_payloads.add(b"original")
        with self.assertRaises(RegistryError):
            self.client.recover_file(*self.key)
        self.assertEqual(list(self.server.files.values()), [b"original"])
        self.server.reject_payloads.clear()
        self.assertEqual(self.client.recover_file(*self.key), self.previous)
        self.assertEqual(self.server.files, {self.key: b"original"})

    def test_interrupted_cleanup_keeps_committed_file(self):
        self.prepare_replacement()
        delete = self.client._delete_file

        def crash(*args):
            if args != self.key:
                raise KeyboardInterrupt
            delete(*args)

        with patch.object(self.client, "_delete_file", crash), self.assertRaises(KeyboardInterrupt):
            self.replace()
        self.assertEqual(len(self.server.files), 2)
        self.assertEqual(self.client.recover_file(*self.key)["sha256"], self.digest)
        self.assertEqual(self.server.files, {self.key: b"updated"})

    def test_interrupted_upload_recovers_and_repeats_without_overwrite(self):
        path = Path(self.directory.name) / "archive"
        data = b"module\n" * 500_000
        path.write_bytes(data)
        digest = hashlib.sha256(data).hexdigest()
        key = ("stable-sample", "2.0", "Sample.zip")
        self.assertIsNone(self.client.file_info(*key))
        self.server.ambiguous_put = True
        with patch("scripts.mirror_registry.time.sleep"):
            self.assertTrue(self.client.put_file(*key, path, digest, len(data)))
        self.assertFalse(self.client.put_file(*key, path, digest, len(data)))
        self.assertEqual(self.client.file_info(*key), {"name": key[2], "size": len(data), "sha256": digest})
        self.assertEqual(self.server.files, {key: data})
        self.assertEqual(self.server.upload_count, 1)
        path.write_bytes(data + b"!")
        with self.assertRaisesRegex(RegistryConflict, "conflicts"):
            self.client.put_file(*key, path, hashlib.sha256(path.read_bytes()).hexdigest(), len(data) + 1)

    def test_server_rejects_upload_before_reading_body(self):
        self.server.reject_large = True
        path = Path(self.directory.name) / "large"
        with path.open("wb") as data:
            data.truncate(8 * 1024 * 1024)
        with patch("scripts.mirror_registry.time.sleep"), self.assertRaises(RegistryError) as caught:
            self.client.put_file("engine", "1.0", "source.tar", path, "0" * 64, path.stat().st_size)
        self.assertEqual(caught.exception.status, 413)
        self.assertFalse(self.server.files)

    def test_stored_digest_must_match(self):
        path = Path(self.directory.name) / "archive"
        path.write_bytes(b"data")
        with self.assertRaisesRegex(RegistryError, "differs after upload") as caught:
            self.client.put_file("module", "1.0", "Module.zip", path, "0" * 64, 4)
        self.assertNotIsInstance(caught.exception, RegistryConflict)

    def test_package_owner_is_one_path_segment(self):
        for owner in ("", "..", "a/b", "foo\\bar"):
            with self.subTest(owner=owner), self.assertRaises(ValueError):
                Registry("https://localhost", "writer", "password", owner)

    def test_metadata_auth_failure_is_not_missing_and_origin_is_https(self):
        self.server.metadata_denied = True
        with self.assertRaisesRegex(RegistryError, "HTTP 403"):
            self.client.file_info("sample", "1.0", "Sample.zip")
        for base in ("http://localhost", "https://writer:password@registry.local", "https://registry.local/#key"):
            with self.assertRaises(ValueError):
                Registry(base, "writer", "password", "team-a")


if __name__ == "__main__":
    unittest.main()
