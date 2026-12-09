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
from urllib.parse import parse_qs, unquote, urlsplit
from urllib.request import HTTPSHandler, build_opener

from scripts.mirror_registry import Registry, RegistryError, STATE_PACKAGE, _NoRedirect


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
        parts = [unquote(part) for part in url.path.strip("/").split("/")]
        credential = self.headers.get("Authorization")
        server = self.server
        if parts == ["api", "v1", "users", "crosswire"] and server.user_profile:
            if credential != server.basic:
                return self.reply(403)
            return self.reply(200, server.user_profile)
        if parts in (["api", "v1", "user", "orgs"], ["api", "v1", "users", "writer", "orgs"]):
            if credential != "token password" or not server.membership:
                return self.reply(403)
            page = int(parse_qs(url.query)["page"][0])
            matches = [{"name": "other", "visibility": "public"}, {"username": "crosswire", "visibility": "private"}]
            return self.reply(200, matches[page-1:page])
        if parts == ["api", "v1", "orgs", "crosswire"]:
            if credential != "token password":
                return self.reply(404)
            if server.org_scope:
                return self.reply(200, {"name": "crosswire", "visibility": server.visibility})
            return self.reply(403)
        if parts[:3] == ["api", "v1", "packages"]:
            if credential != "token password":
                return self.reply(401)
            if server.metadata_denied:
                return self.reply(403)
            if len(parts) == 4:
                params = parse_qs(url.query)
                if params["q"] != [STATE_PACKAGE] or params["type"] != ["generic"]:
                    return self.reply(400)
                page = int(params["page"][0])
                rows = [{"id": ident, "name": k[0], "version": k[1], "type": "generic"}
                        for k, ident in server.versions.items() if k[0] == STATE_PACKAGE]
                if server.list_owner:
                    for row in rows:
                        row["owner"] = server.list_owner
                return self.reply(200, rows[page-1:page])  # Intentionally clamped to one per page.
            if len(parts) == 7:
                key = tuple(parts[5:])
                if key not in server.versions:
                    return self.reply(404)
                owner = {"login": server.owner_login}
                if server.package_visibility:
                    owner["visibility"] = server.visibility
                return self.reply(200, {"name": key[0], "version": key[1], "type": "generic", "owner": owner})
            if len(parts) == 8 and parts[-1] == "files":
                key = tuple(parts[5:7])
                if key not in server.versions:
                    return self.reply(404)
                return self.reply(200, [{"name": f, "sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}
                                        for (p, v, f), data in server.files.items() if (p, v) == key])
        if parts[:4] == ["api", "packages", "crosswire", "generic"] and len(parts) == 7:
            key = tuple(parts[4:])
            if credential != server.basic:
                if server.redirect_anon:
                    self.send_response(302)
                    self.send_header("Location", "https://untrusted.invalid/file")
                    self.end_headers()
                    return
                if not server.public_files:
                    return self.reply(403)
            if key not in server.files:
                return self.reply(404)
            server.downloads.append(key)
            return self.reply(200, server.files[key])
        return self.reply(404)

    def do_PUT(self):
        parts = [unquote(part) for part in self.path.strip("/").split("/")]
        if parts[:4] != ["api", "packages", "crosswire", "generic"] or len(parts) != 7:
            return self.reply(404)
        if self.headers.get("Authorization") != self.server.basic:
            return self.reply(401)
        key = tuple(parts[4:])
        data = self.rfile.read(int(self.headers["Content-Length"]))
        if key in self.server.files:
            return self.reply(409)
        self.server.files[key] = data
        if key[:2] not in self.server.versions:
            self.server.versions[key[:2]] = len(self.server.versions) + 1
        if self.server.ambiguous_put:
            self.server.ambiguous_put = False
            return self.reply(503)
        return self.reply(201)


class PrivateRegistryTests(unittest.TestCase):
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
        self.server.versions = {}
        self.server.downloads = []
        self.server.public_files = False
        self.server.visibility = "private"
        self.server.org_scope = True
        self.server.package_visibility = True
        self.server.user_profile = self.server.list_owner = None
        self.server.membership = False
        self.server.owner_login = "crosswire"
        self.server.metadata_denied = False
        self.server.redirect_anon = False
        self.server.ambiguous_put = False
        self.client = Registry(f"https://localhost:{self.server.server_port}", "writer", "password")
        self.client._opener = build_opener(_NoRedirect(), HTTPSHandler(context=self.client_context))

    def test_real_upload_metadata_restart_and_no_archive_redownload(self):
        self.client.check_private()
        self.assertIsNone(self.client.load_latest_state())
        path = Path(self.directory.name) / "archive"
        data = b"module\n" * 500_000
        path.write_bytes(data)
        digest = hashlib.sha256(data).hexdigest()
        key = ("stable-sample", "2.0", "Sample.zip")
        self.assertIsNone(self.client.file_info(*key))
        self.server.ambiguous_put = True
        with patch("scripts.mirror_registry.time.sleep"):
            self.client.put_file(*key, path, digest, len(data))
        self.client.put_file(*key, path, digest, len(data))
        self.assertEqual(self.client.file_info(*key), {"name": key[2], "size": len(data), "sha256": digest})
        self.assertNotIn(key, self.server.downloads)
        path.write_bytes(data + b"!")
        with self.assertRaisesRegex(RegistryError, "conflicts"):
            self.client.put_file(*key, path, hashlib.sha256(path.read_bytes()).hexdigest(), len(data) + 1)

        self.client.save_state({"seen": 0}, "run-9")
        self.client.save_state({"seen": 2}, "run-10")  # Creation order, not lexical version sort.
        self.client.save_state({"seen": 2}, "run-10")
        self.assertEqual(self.client.load_latest_state(), {"seen": 2})
        with self.assertRaisesRegex(RegistryError, "conflicts"):
            self.client.save_state({"seen": 3}, "run-10")

    def test_private_preflight_handles_package_only_tokens(self):
        self.server.org_scope = False
        self.client.check_private()
        self.assertIsNone(self.client.load_latest_state())

    def test_package_only_scope_requires_exact_private_owner_visibility(self):
        self.server.org_scope = False
        for login, visibility, exposed in [
            ("otherorg", "private", True), ("crosswire", "limited", True),
            ("crosswire", "public", True), ("crosswire", "private", False),
        ]:
            with self.subTest(login=login, visibility=visibility, exposed=exposed):
                self.server.owner_login = login
                self.server.visibility = visibility
                self.server.package_visibility = exposed
                with self.assertRaisesRegex(RegistryError, "visibility"):
                    self.client.check_private()
                self.assertEqual(set(self.server.versions), {(STATE_PACKAGE, "privacy-probe")})
                with self.assertRaisesRegex(RegistryError, "access check first"):
                    self.client.save_state({}, "unverified")

    def test_fallbacks_read_authoritative_authenticated_visibility(self):
        self.server.org_scope = self.server.package_visibility = False
        self.server.user_profile = {"login": "crosswire", "type": "Organization", "visibility": "private"}
        self.client.check_private()  # Fixture requires Basic for this REST route.
        self.server.user_profile = None
        self.server.list_owner = {"login": "crosswire", "visibility": "private"}
        self.client.check_private()
        self.server.list_owner = None
        self.server.membership = True
        self.client.check_private()  # The target is on the second organization page.

    def test_report_conflicting_visibility_even_after_verified_direct_org(self):
        self.server.list_owner = {"login": "crosswire", "visibility": "limited"}
        with self.assertRaisesRegex(RegistryError, r"owner packages:owner=crosswire,visibility=limited"):
            self.client.check_private()

    def test_error_lists_safe_diagnostics(self):
        self.server.org_scope = self.server.package_visibility = False
        with self.assertRaisesRegex(RegistryError, r"orgs\(token\):HTTP 403") as error:
            self.client.check_private()
        self.assertIn("probe package:owner=crosswire,visibility=unknown", str(error.exception))
        self.assertNotIn("password", str(error.exception))

    def test_private_preflight_refuses_public_owner_before_writing(self):
        self.server.visibility = "public"
        with self.assertRaisesRegex(RegistryError, "visibility"):
            self.client.check_private()
        self.assertFalse(self.server.files)

    def test_private_preflight_rejects_anonymous_bytes_or_redirect(self):
        self.server.public_files = True
        with self.assertRaisesRegex(RegistryError, "private file read check"):
            self.client.check_private()
        self.server.public_files = False
        self.server.redirect_anon = True
        with self.assertRaisesRegex(RegistryError, "anonymous HTTP 302"):
            self.client.check_private()
        with self.assertRaisesRegex(RegistryError, "access check first"):
            self.client.save_state({}, "unverified")

    def test_metadata_auth_failure_is_not_missing_and_origin_is_https(self):
        self.client.check_private()
        self.server.metadata_denied = True
        with self.assertRaisesRegex(RegistryError, "HTTP 403"):
            self.client.file_info("sample", "1.0", "Sample.zip")
        for base in ("http://localhost", "https://writer:password@registry.local", "https://registry.local/#key"):
            with self.assertRaises(ValueError):
                Registry(base, "writer", "password")


if __name__ == "__main__":
    unittest.main()
