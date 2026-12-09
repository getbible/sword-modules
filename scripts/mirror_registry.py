"""Immutable files and restart state in the private VDM crosswire package registry."""

import base64
import gzip
import hashlib
import io
import json
import re
import time
from http.client import HTTPException
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.error import HTTPError
from urllib.parse import quote, urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener


OWNER = "crosswire"
STATE_PACKAGE = "crosswire-backup-state"
PROBE_VERSION = "privacy-probe"
PROBE_NAME = "probe.txt"
PROBE_BYTES = b"GetBible private package access check\n"
TRANSIENT = {0, 408, 425, 429, 500, 502, 503, 504}


class RegistryError(RuntimeError):
    """Registry authorization, integrity or transport failure."""


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        # Authenticated uploads and reads must stay at the configured HTTPS origin.
        return None


def segment(value):
    if not isinstance(value, str) or not value or value in {".", ".."} or re.search(r"[/\\\x00-\x1f\x7f]", value):
        raise ValueError("invalid registry URL path component")
    return quote(value, safe="")


class Registry:
    def __init__(self, base, user, token):
        origin = urlsplit(base)
        if (origin.scheme != "https" or not origin.hostname or origin.username is not None
                or origin.password is not None or origin.path not in ("", "/") or origin.query or origin.fragment):
            raise ValueError("registry URL must be an HTTPS origin")
        if not user or not token or ":" in user or re.search(r"[\r\n]", user + token):
            raise ValueError("missing or invalid registry credentials")
        self._origin = base.rstrip("/")
        self._user = user
        self._rest_auth = "token " + token
        self._file_auth = "Basic " + base64.b64encode(f"{user}:{token}".encode()).decode("ascii")
        self._opener = build_opener(_NoRedirect())
        self._private = False

    def _request(self, method, route, authenticated=True, source=None):
        headers = {"User-Agent": "GetBible-SWORD-Backup/1", "Accept-Encoding": "identity"}
        if authenticated:
            rest = route.startswith("/api/v1/") and authenticated != "basic"
            headers["Authorization"] = self._rest_auth if rest else self._file_auth
        if source is not None:
            headers["Content-Length"] = str(source.stat().st_size)
            headers["Content-Type"] = "application/octet-stream"
        stream = source.open("rb") if source is not None else None
        try:
            request = Request(self._origin + route, data=stream, method=method, headers=headers)
            with self._opener.open(request, timeout=120) as response:
                return response.status, response.read()
        except HTTPError as error:
            error.close()
            return error.code, b""
        except (OSError, HTTPException):
            # Include the method and operation in the eventual error, never credentials.
            return 0, b""
        finally:
            if stream is not None:
                stream.close()

    def _get(self, route, authenticated=True):
        for attempt in range(3):
            status, body = self._request("GET", route, authenticated)
            if status not in TRANSIENT or attempt == 2:
                return status, body
            time.sleep(2 ** attempt)

    @staticmethod
    def _payload(package, version, filename):
        return f"/api/packages/{OWNER}/generic/{segment(package)}/{segment(version)}/{segment(filename)}"

    def _file_info(self, package, version, filename):
        route = f"/api/v1/packages/{OWNER}/generic/{segment(package)}/{segment(version)}/files"
        status, body = self._get(route)
        if status == 404:
            return None
        if status != 200:
            raise RegistryError(f"file metadata lookup for {package}/{version} returned HTTP {status}")
        rows = json.loads(body)
        if not isinstance(rows, list):
            raise RegistryError("registry returned an invalid package file list")
        for row in rows:
            if row["name"] == filename:
                if not re.fullmatch(r"[a-fA-F0-9]{64}", row.get("sha256") or "") or type(row.get("size")) is not int:
                    raise RegistryError(f"missing registry SHA-256 or size for {package}/{version}/{filename}")
                return {"name": filename, "sha256": row["sha256"].lower(), "size": row["size"]}
        return None

    def _require_private(self):
        if not self._private:
            raise RegistryError("run the private registry access check first")

    def file_info(self, package, version, filename):
        """Read the store's checksum and byte count without downloading its file."""
        self._require_private()
        return self._file_info(package, version, filename)

    def _privacy_record(self, label, route, diagnostics):
        """Some VDM deployments allow a different authentication scheme per REST route."""
        for auth in (True, "basic"):
            status, body = self._get(route, authenticated=auth)
            scheme = "token" if auth is True else "basic"
            diagnostics.append(f"{label}({scheme}):HTTP {status}")
            if status == 200:
                try:
                    return json.loads(body)
                except (ValueError, UnicodeDecodeError):
                    diagnostics.append(f"{label}:invalid JSON")
            if status not in (200, 401, 403, 404):
                break
        return None

    @staticmethod
    def _owner_visibility(record, label, diagnostics):
        if not isinstance(record, dict):
            return False
        login = record.get("login") or record.get("username") or record.get("name")
        if not isinstance(login, str) or login.lower() != OWNER:
            diagnostics.append(f"{label}:owner={'other' if login else 'missing'}")
            return False
        visibility = record.get("visibility")
        value = visibility if visibility in ("public", "limited", "private") else "unknown"
        diagnostics.append(f"{label}:owner={OWNER},visibility={value}")
        if value in ("public", "limited"):
            raise RegistryError("the crosswire organization's visibility must be private; " + "; ".join(diagnostics))
        if record.get("type") and str(record["type"]).lower() != "organization":
            diagnostics.append(f"{label}:owner type differs from Organization")
            return False
        return value == "private"

    def _membership_privacy(self, route, label, diagnostics):
        page = 1
        while True:
            rows = self._privacy_record(label, f"{route}?page={page}&limit=50", diagnostics)
            if not isinstance(rows, list) or not rows:
                return False
            for row in rows:
                if isinstance(row, dict) and any(str(row.get(k, "")).lower() == OWNER for k in ("name", "username")):
                    return self._owner_visibility(row, label, diagnostics)
            page += 1

    def check_private(self):
        """Require authoritative private owner visibility and an auth-only probe download."""
        self._private = False
        diagnostics = []
        private = False
        for label in ("orgs", "users"):
            profile = self._privacy_record(label, f"/api/v1/{label}/{OWNER}", diagnostics)
            private = self._owner_visibility(profile, label, diagnostics) or private
        if not private:
            anonymous_org, _ = self._get(f"/api/v1/orgs/{OWNER}", authenticated=False)
            diagnostics.append(f"anonymous org:HTTP {anonymous_org}")
            if anonymous_org not in (401, 403, 404):
                raise RegistryError("the crosswire organization must be hidden from guests; " + "; ".join(diagnostics))

        digest = hashlib.sha256(PROBE_BYTES).hexdigest()
        with TemporaryDirectory() as temporary:
            path = Path(temporary) / PROBE_NAME
            path.write_bytes(PROBE_BYTES)
            self._put_verified(STATE_PACKAGE, PROBE_VERSION, PROBE_NAME, path, digest, len(PROBE_BYTES))

        packages = f"/api/v1/packages/{OWNER}"
        meta = self._privacy_record("probe package", f"{packages}/generic/{STATE_PACKAGE}/{PROBE_VERSION}", diagnostics)
        query = urlencode({"type": "generic", "q": STATE_PACKAGE, "page": 1, "limit": 50})
        listing = self._privacy_record("owner packages", f"{packages}?{query}", diagnostics)
        entries = [("probe package", meta)]
        if isinstance(listing, list):
            entries.extend(("owner packages", row) for row in listing)
        for label, package in entries:
            if (isinstance(package, dict) and package.get("name") == STATE_PACKAGE
                    and package.get("type") == "generic"):
                private = self._owner_visibility(package.get("owner"), label, diagnostics) or private

        if not private:
            for route, label in (("/api/v1/user/orgs", "user orgs"),
                                 (f"/api/v1/users/{segment(self._user)}/orgs", "named user orgs")):
                private = self._membership_privacy(route, label, diagnostics) or private
        if not private:
            raise RegistryError("cannot verify private crosswire owner visibility; confirm the organization is private "
                                "and grant read:organization and write:package; " + "; ".join(diagnostics))

        route = self._payload(STATE_PACKAGE, PROBE_VERSION, PROBE_NAME)
        authorized, data = self._get(route)
        anonymous, _ = self._get(route, authenticated=False)
        if authorized != 200 or data != PROBE_BYTES or anonymous not in (401, 403, 404):
            raise RegistryError(f"private file read check failed (authenticated HTTP {authorized}, anonymous HTTP {anonymous})")
        self._private = True

    def _put_verified(self, package, version, filename, path, sha256, size):
        if not re.fullmatch(r"[0-9a-f]{64}", sha256) or type(size) is not int or size < 0 or path.stat().st_size != size:
            raise ValueError("invalid upload size or SHA-256")
        route = self._payload(package, version, filename)
        target = f"{package}/{version}/{filename}"
        for attempt in range(4):
            existing = self._file_info(package, version, filename)
            if existing is not None:
                if existing["sha256"] != sha256 or existing["size"] != size:
                    raise RegistryError(f"immutable registry content conflicts with {target}")
                return
            if attempt == 3:
                break
            status, _ = self._request("PUT", route, source=path)
            if status not in TRANSIENT and status not in (200, 201, 202, 204, 409):
                raise RegistryError(f"upload of {target} returned HTTP {status}")
            if attempt or status != 201:
                time.sleep(2 ** attempt)
        raise RegistryError(f"could not verify uploaded file metadata for {target}")

    def put_file(self, package, version, filename, path, sha256, size):
        """Stream the local file and verify VDM's stored digest, including on retries."""
        self._require_private()
        self._put_verified(package, version, filename, Path(path), sha256, size)

    def load_latest_state(self):
        """Read the most recently created state from the private registry, by numeric version ID."""
        self._require_private()
        latest_id, latest_version = -1, None
        page = 1
        while True:
            query = urlencode({"type": "generic", "q": STATE_PACKAGE, "page": page, "limit": 50})
            status, data = self._get(f"/api/v1/packages/{OWNER}?{query}")
            if status != 200:
                raise RegistryError(f"backup state version lookup returned HTTP {status}")
            rows = json.loads(data)
            if not isinstance(rows, list):
                raise RegistryError("registry returned an invalid package version list")
            if not rows:
                break
            for row in rows:
                if row["name"] != STATE_PACKAGE or row["type"] != "generic" or row["version"] == PROBE_VERSION:
                    continue
                if row["id"] > latest_id:
                    latest_id, latest_version = row["id"], row["version"]
            # Gitea may clamp the requested page size; always check the following page.
            page += 1
        if latest_version is None:
            return None
        filename = "state.json.gz"
        info = self.file_info(STATE_PACKAGE, latest_version, filename)
        status, data = self._get(self._payload(STATE_PACKAGE, latest_version, filename))
        if (info is None or status != 200 or len(data) != info["size"]
                or hashlib.sha256(data).hexdigest() != info["sha256"]):
            raise RegistryError(f"could not verify backup state {latest_version}")
        state = json.loads(gzip.decompress(data))
        if not isinstance(state, dict):
            raise RegistryError("backup state must be a JSON object")
        return state

    def save_state(self, state, snapshot_id):
        self._require_private()
        if not isinstance(state, dict) or snapshot_id == PROBE_VERSION:
            raise ValueError("invalid backup state or snapshot version")
        data = (json.dumps(state, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n").encode()
        compressed = io.BytesIO()
        with gzip.GzipFile(filename="", fileobj=compressed, mode="wb", compresslevel=6, mtime=0) as stream:
            stream.write(data)
        data = compressed.getvalue()
        with TemporaryDirectory() as temporary:
            path = Path(temporary) / "state.json.gz"
            path.write_bytes(data)
            self.put_file(STATE_PACKAGE, snapshot_id, path.name, path, hashlib.sha256(data).hexdigest(), len(data))
