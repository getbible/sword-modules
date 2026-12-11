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
        if (parts[:5] != ["api", "v1", "packages", "team-a", "generic"]
                or len(parts) != 8 or parts[-1] != "files"):
            return self.reply(400)
        if credential != "token password":
            return self.reply(401)
        if server.metadata_denied:
            return self.reply(403)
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
        if key in self.server.files:
            return self.reply(409)
        self.server.files[key] = data
        self.server.upload_count += 1
        if self.server.ambiguous_put:
            self.server.ambiguous_put = False
            return self.reply(503)
        return self.reply(201)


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
        self.server.ambiguous_put = False
        self.server.reject_large = False
        self.client = Registry(f"https://localhost:{self.server.server_port}/gitea/", "writer", "password",
                               "team-a", context=self.client_context)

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
