"""Verified uploads and recoverable single-file updates in the generic registry."""

import base64
import hashlib
import json
import re
import time
from http.client import HTTPException, HTTPSConnection
from pathlib import Path
from tempfile import TemporaryDirectory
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


def _matches(info, sha256, size):
    return info is not None and (info["sha256"], info["size"]) == (sha256, size)


def _verify(stream, sha256, size, destination=None):
    digest = hashlib.sha256()
    count = 0
    for chunk in iter(lambda: stream.read(1024 * 1024), b""):
        count += len(chunk)
        if count > size:
            raise RegistryError("file exceeds expected size")
        digest.update(chunk)
        if destination is not None:
            destination.write(chunk)
    if count != size or digest.hexdigest() != sha256:
        raise RegistryError("file SHA-256 or size failed verification")


def _rollback_prefix(filename):
    # Fixed length even for long filenames. Store both hashes in the temporary
    # asset name so a fresh runner can distinguish a commit from a foreign write.
    return "sword-rollback-" + hashlib.sha256(filename.encode()).hexdigest() + "-"


def _require_writable(version):
    if ".repack-" in version.lower():
        raise RegistryError("legacy repack versions are read-only")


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

    def _request(self, method, route, source=None, receive=None):
        headers = {"User-Agent": "SWORD-Backup/1", "Accept-Encoding": "identity"}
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
                if receive is not None and response.status == 200:
                    receive(response)
                    return response.status, b""
                return response.status, response.read() if method == "GET" and response.status == 200 else b""
        except (OSError, HTTPException):
            return 0, b""
        finally:
            connection.close()

    def _get(self, route, receive=None):
        for attempt in range(3):
            status, body = self._request("GET", route, receive=receive)
            if status not in TRANSIENT or attempt == 2:
                return status, body
            time.sleep(2 ** attempt)

    def _files(self, package, version):
        route = f"/api/v1/packages/{self._owner}/generic/{segment(package)}/{segment(version)}/files"
        status, body = self._get(route)
        if status == 404:
            return {}
        if status != 200:
            raise RegistryError(f"file metadata lookup for {package}/{version} returned HTTP {status}", status)
        rows = json.loads(body)
        if not isinstance(rows, list):
            raise RegistryError("registry returned an invalid package file list")
        files = {}
        for row in rows:
            if not isinstance(row, dict) or not isinstance(row.get("name"), str):
                raise RegistryError("invalid registry file metadata")
            name = row["name"]
            if (name in files or not isinstance(row.get("sha256"), str)
                    or not re.fullmatch(r"[a-fA-F0-9]{64}", row["sha256"])
                    or type(row.get("size")) is not int or row["size"] < 0):
                raise RegistryError(f"invalid registry metadata for {package}/{version}/{name}")
            files[name] = {"name": name, "sha256": row["sha256"].lower(), "size": row["size"]}
        return files

    def file_info(self, package, version, filename):
        """Read the stored checksum and byte count without downloading the file."""
        return self._files(package, version).get(filename)

    def _route(self, package, version, filename):
        return f"/api/packages/{self._owner}/generic/{segment(package)}/{segment(version)}/{segment(filename)}"

    def download_file(self, package, version, filename, path, sha256, size):
        """Expose only a complete, independently verified download at path."""
        path = Path(path)
        route = self._route(package, version, filename)
        with TemporaryDirectory(dir=path.parent) as directory:
            staged = Path(directory) / "download"

            def receive(response):
                with staged.open("wb") as target:
                    _verify(response, sha256, size, target)

            status, _ = self._get(route, receive)
            if status != 200:
                raise RegistryError(f"download of {package}/{version}/{filename} returned HTTP {status}", status)
            staged.replace(path)

    def _delete_file(self, package, version, filename):
        _require_writable(version)
        # Never retry a DELETE blindly after an ambiguous transport failure.
        status, _ = self._request("DELETE", self._route(package, version, filename))
        if status != 204:
            raise RegistryError(f"deletion of {package}/{version}/{filename} returned HTTP {status}", status)

    def recover_file(self, package, version, filename):
        """Return live file metadata after resolving an interrupted replacement."""
        segment(filename)
        files = self._files(package, version)
        current = files.get(filename)
        prefix = _rollback_prefix(filename)
        markers = [name for name in files if name.startswith(prefix)]
        if not markers or ".repack-" in version.lower():
            return current
        marker = markers[0]
        match = re.fullmatch(r"([0-9a-f]{64})-([0-9a-f]{64})", marker[len(prefix):])
        saved = files[marker]
        if len(markers) != 1 or not match or saved["sha256"] != match[1]:
            raise RegistryConflict(f"invalid rollback asset for {package}/{version}/{filename}")
        if current is None:
            with TemporaryDirectory() as directory:
                path = Path(directory) / "original"
                self.download_file(package, version, marker, path, saved["sha256"], saved["size"])
                self.put_file(package, version, filename, path, saved["sha256"], saved["size"])
            files = self._files(package, version)
            current = files.get(filename)
            if files.get(marker) != saved:
                raise RegistryConflict(f"rollback asset changed for {package}/{version}/{filename}")
        if current is None or current["sha256"] not in match.groups():
            raise RegistryConflict(f"unexpected content during recovery of {package}/{version}/{filename}")
        self._delete_file(package, version, marker)
        return current

    def replace_file(self, package, version, filename, path, sha256, size, original, previous):
        """Replace a verified file while retaining durable rollback bytes in the same version."""
        _require_writable(version)
        old_hash, old_size = previous["sha256"], previous["size"]
        with Path(original).open("rb") as source:
            _verify(source, old_hash, old_size)
        with Path(path).open("rb") as source:
            _verify(source, sha256, size)
        if not _matches(self.recover_file(package, version, filename), old_hash, old_size):
            raise RegistryConflict(f"registry changed before replacement of {package}/{version}/{filename}")
        if (old_hash, old_size) == (sha256, size):
            return False
        prefix = _rollback_prefix(filename)
        marker = prefix + old_hash + "-" + sha256
        self.put_file(package, version, marker, original, old_hash, old_size)
        try:
            # Staging can take time. Check the pending upload and both live
            # entries again before issuing the only destructive request.
            with Path(path).open("rb") as source:
                _verify(source, sha256, size)
            files = self._files(package, version)
            if (not _matches(files.get(filename), old_hash, old_size)
                    or not _matches(files.get(marker), old_hash, old_size)
                    or any(name.startswith(prefix) and name != marker for name in files)):
                raise RegistryConflict(f"registry changed while staging {package}/{version}/{filename}")
            self._delete_file(package, version, filename)
            self.put_file(package, version, filename, path, sha256, size)
        except Exception:
            # A request may have succeeded even if its response was lost. Read
            # the actual result, restoring the original only into an empty slot.
            if _matches(self.recover_file(package, version, filename), sha256, size):
                return True
            raise
        if not _matches(self.recover_file(package, version, filename), sha256, size):
            raise RegistryConflict(f"registry changed after replacement of {package}/{version}/{filename}")
        return True

    def put_file(self, package, version, filename, path, sha256, size):
        """Store and confirm the file. Return False when identical bytes already exist."""
        path = Path(path)
        if not re.fullmatch(r"[0-9a-f]{64}", sha256) or type(size) is not int or size < 0 or path.stat().st_size != size:
            raise ValueError("invalid upload size or SHA-256")
        route = self._route(package, version, filename)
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
            _require_writable(version)
            status, _ = self._request("PUT", route, source=path)
            if status not in TRANSIENT and status not in (200, 201, 202, 204, 409):
                raise RegistryError(f"upload of {target} returned HTTP {status}", status)
            if attempt or status != 201:
                time.sleep(2 ** attempt)
        raise RegistryError(f"could not verify uploaded file metadata for {target}", status)
