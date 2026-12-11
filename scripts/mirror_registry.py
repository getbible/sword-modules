"""Store immutable files in a Gitea-compatible generic package registry."""

import base64
import json
import re
import time
from http.client import HTTPException, HTTPSConnection
from pathlib import Path
from urllib.parse import quote, urlsplit


TRANSIENT = {0, 408, 425, 429, 500, 502, 503, 504, 520, 521, 522, 523, 524}


class RegistryError(RuntimeError):
    """Registry authorization, integrity or transport failure."""

    def __init__(self, message, status=None):
        super().__init__(message)
        self.status = status


class RegistryConflict(RegistryError):
    """A file already exists with different contents at this version."""


def segment(value):
    if not isinstance(value, str) or not value or value in {".", ".."} or re.search(r"[/\\\x00-\x1f\x7f]", value):
        raise ValueError("invalid registry URL path component")
    return quote(value, safe="")


class Registry:
    def __init__(self, base, user, token, owner, *, context=None):
        origin = urlsplit(base)
        if (origin.scheme != "https" or not origin.hostname or origin.username is not None
                or origin.password is not None or origin.query or origin.fragment):
            raise ValueError("registry URL must be an HTTPS base URL")
        if not user or not token or ":" in user or re.search(r"[\r\n]", user + token):
            raise ValueError("missing or invalid registry credentials")
        self._origin = origin.netloc
        self._prefix = origin.path.rstrip("/")
        self._context = context
        self._owner = segment(owner)
        self._rest_auth = "token " + token
        self._file_auth = "Basic " + base64.b64encode(f"{user}:{token}".encode()).decode("ascii")

    def _request(self, method, route, source=None):
        headers = {"User-Agent": "GetBible-SWORD-Backup/1", "Accept-Encoding": "identity"}
        headers["Authorization"] = self._rest_auth if route.startswith("/api/v1/") else self._file_auth
        if source is not None:
            headers["Content-Length"] = str(source.stat().st_size)
            headers["Content-Type"] = "application/octet-stream"
        connection = HTTPSConnection(self._origin, timeout=120, context=self._context, blocksize=128 * 1024)
        try:
            if source is None:
                connection.request(method, self._prefix + route, headers=headers)
            else:
                with source.open("rb") as stream:
                    try:
                        connection.request(method, self._prefix + route, body=stream, headers=headers)
                    except OSError:
                        # A server can send 413 and close before the client finishes sending.
                        # Read any queued HTTP response before treating it as a transport error.
                        pass
            with connection.getresponse() as response:
                return response.status, response.read() if method == "GET" and response.status == 200 else b""
        except (OSError, HTTPException):
            return 0, b""
        finally:
            connection.close()

    def _get(self, route):
        for attempt in range(3):
            status, body = self._request("GET", route)
            if status not in TRANSIENT or attempt == 2:
                return status, body
            time.sleep(2 ** attempt)

    def file_info(self, package, version, filename):
        """Read the stored checksum and byte count without downloading the file."""
        route = f"/api/v1/packages/{self._owner}/generic/{segment(package)}/{segment(version)}/files"
        status, body = self._get(route)
        if status == 404:
            return None
        if status != 200:
            raise RegistryError(f"file metadata lookup for {package}/{version} returned HTTP {status}", status)
        rows = json.loads(body)
        if not isinstance(rows, list):
            raise RegistryError("registry returned an invalid package file list")
        for row in rows:
            if row["name"] == filename:
                if not re.fullmatch(r"[a-fA-F0-9]{64}", row.get("sha256") or "") or type(row.get("size")) is not int:
                    raise RegistryError(f"missing registry SHA-256 or size for {package}/{version}/{filename}")
                return {"name": filename, "sha256": row["sha256"].lower(), "size": row["size"]}
        return None

    def put_file(self, package, version, filename, path, sha256, size):
        """Store and confirm the file. Return False when identical bytes already exist."""
        path = Path(path)
        if not re.fullmatch(r"[0-9a-f]{64}", sha256) or type(size) is not int or size < 0 or path.stat().st_size != size:
            raise ValueError("invalid upload size or SHA-256")
        route = f"/api/packages/{self._owner}/generic/{segment(package)}/{segment(version)}/{segment(filename)}"
        target = f"{package}/{version}/{filename}"
        status = None
        for attempt in range(4):
            existing = self.file_info(package, version, filename)
            if existing is not None:
                if existing["sha256"] != sha256 or existing["size"] != size:
                    if status is None or status == 409:
                        raise RegistryConflict(f"immutable registry content conflicts with {target}")
                    raise RegistryError(f"stored checksum or size differs after upload of {target}")
                return status is not None and status != 409
            if attempt == 3:
                break
            status, _ = self._request("PUT", route, source=path)
            if status not in TRANSIENT and status not in (200, 201, 202, 204, 409):
                raise RegistryError(f"upload of {target} returned HTTP {status}", status)
            if attempt or status != 201:
                time.sleep(2 ** attempt)
        raise RegistryError(f"could not verify uploaded file metadata for {target}", status)
