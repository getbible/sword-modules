"""Retrieve the upstream bytes of one backup item and reuse verified observations."""

import base64
import binascii
import hashlib
import re
import shutil
import tempfile
import time
import zipfile
from http.client import HTTPException
from pathlib import Path, PurePosixPath
from urllib.error import HTTPError, URLError
from urllib.parse import unquote, urlsplit
from urllib.request import Request, urlopen

if __package__:
    from .catalog import descriptor_sections
else:
    from catalog import descriptor_sections


CHUNK = 1024 * 1024
TIMEOUT = 90
SHA256 = re.compile(r"[a-fA-F0-9]{64}")
STRONG_ETAG = re.compile(r'"[\x21\x23-\x7e\x80-\xff]*"')
DEFAULT_HEADERS = {
    "User-Agent": "GetBible-SWORD-Backup/1",
    "Accept-Encoding": "identity",
    "Want-Repr-Digest": "sha-256=10",
}


def _request(url, headers=None):
    parts = urlsplit(url)
    if parts.scheme not in {"https", "http"} or not parts.hostname or parts.username or parts.password:
        raise ValueError("invalid upstream HTTP URL")
    return urlopen(Request(url, headers={**DEFAULT_HEADERS, **(headers or {})}), timeout=TIMEOUT)


def _single_digest(values):
    digests = set()
    for value in values:
        if value is None:
            continue
        if not isinstance(value, str) or not SHA256.fullmatch(value):
            raise ValueError("invalid published SHA-256")
        digests.add(value.lower())
    if len(digests) > 1:
        raise ValueError("conflicting published SHA-256 values")
    return next(iter(digests), None)


def _sidecar_digest(sidecar, filename):
    """Read a bare, GNU or BSD SHA-256 for the *exact* upstream filename."""
    with _request(sidecar) as response:
        data = response.read(8 * CHUNK + 1)
    if len(data) > 8 * CHUNK:
        raise ValueError("checksum manifest exceeds 8 MiB")
    lines = data.decode("utf-8-sig").splitlines()
    digests = []
    if len(lines) == 1 and SHA256.fullmatch(lines[0].strip()):
        # A plain digest names its subject only through its sidecar URL.
        sidecar_name = unquote(urlsplit(sidecar).path.rsplit("/", 1)[-1])
        if not (sidecar_name.startswith(filename + ".") and
                sidecar_name[len(filename) + 1:].lower() in {"sha256", "sha256sum", "sha256.txt"}):
            raise ValueError("unlabelled digest in a directory checksum manifest")
        digests.append(lines[0].strip())
    for line in lines:
        gnu = re.fullmatch(r"([a-fA-F0-9]{64})[ \t]+\*?(.+)", line)
        bsd = re.fullmatch(r"SHA256\s*\((.+)\)\s*=\s*([a-fA-F0-9]{64})", line, re.IGNORECASE)
        if gnu:
            digest, name = gnu.groups()
        elif bsd:
            name, digest = bsd.groups()
        else:
            continue
        if name.removeprefix("./") == filename:
            digests.append(digest)
    result = _single_digest(digests)
    if result is None:
        raise ValueError(f"published checksum manifest has no SHA-256 for {filename}")
    return result


def _http_digest(headers):
    """Full identity responses have equal representation and content digests."""
    values = []
    for field in ("Repr-Digest", "Content-Digest", "Digest"):
        for member in headers.get(field, "").split(","):
            name, separator, value = member.strip().partition("=")
            if name.lower() != "sha-256" or not separator:
                continue
            value = value.strip()
            if field != "Digest":
                if not (value.startswith(":") and value.endswith(":")):
                    raise ValueError(f"malformed {field} SHA-256")
                value = value[1:-1]
            try:
                values.append(base64.b64decode(value, validate=True).hex())
            except (binascii.Error, ValueError) as exc:
                raise ValueError(f"malformed {field} SHA-256") from exc
    return _single_digest(values)


def _archive_metadata(item, path, size):
    details = {"upstream_version": None, "module_ids": [], "placeholder": None, "archive_note": None}
    if item["kind"] != "module" or not urlsplit(item["url"]).path.lower().endswith(".zip"):
        return details
    if size == 0:
        details["placeholder"] = "zero-byte module archive"
        return details
    with zipfile.ZipFile(path) as archive:
        if not archive.infolist():
            details["placeholder"] = "empty ZIP archive"
            return details
        # The legacy Windows installer stores the module in a second ZIP.
        nested = next((entry for entry in archive.infolist() if entry.filename.lower() == "data.zip"), None)
        if nested is None:
            versions, has_data = _zip_sections(archive)
        else:
            with tempfile.TemporaryFile(dir=path.parent) as inner, archive.open(nested) as source:
                shutil.copyfileobj(source, inner, CHUNK)
                inner.seek(0)
                with zipfile.ZipFile(inner) as module_zip:
                    versions, has_data = _zip_sections(module_zip)
    details["module_ids"] = sorted(versions)
    module = item.get("module")
    if module in versions:
        details["upstream_version"] = versions[module]
    elif len(versions) == 1:
        details["upstream_version"] = next(iter(versions.values()))
    if not has_data or module not in versions:
        details["archive_note"] = "ZIP preserved with missing module data or differing descriptor ID"
    return details


def _zip_sections(archive):
    versions = {}
    has_data = False
    for entry in archive.infolist():
        parts = PurePosixPath(entry.filename.replace("\\", "/").lower()).parts
        if entry.is_dir() or not parts:
            continue
        if "modules" in parts[:-1]:
            has_data = True
        if not (len(parts) >= 2 and parts[-2] in {"mods.d", "newmods"} and parts[-1].endswith(".conf")):
            continue
        if entry.file_size > 8 * CHUNK:
            raise ValueError("SWORD descriptor exceeds 8 MiB")
        for module, fields in descriptor_sections(archive.read(entry)):
            version = fields.get("Version", [None])[-1]
            if module not in versions or versions[module] == version:
                versions[module] = version
            else:
                # Duplicate ID with conflicting version declarations has no single version.
                versions[module] = None
    return versions, has_data


def _reused(previous, validators):
    return {"unchanged": True, "path": None, "sha256": previous["sha256"], "size": previous["size"],
            "validators": validators, "upstream_version": previous.get("upstream_version"),
            "module_ids": previous.get("module_ids", []), "archive_note": previous.get("archive_note"),
            "placeholder": previous.get("placeholder")}


def _validators(response, published):
    etag = response.headers.get("ETag", "")
    return {"etag": etag if STRONG_ETAG.fullmatch(etag) else None,
            "last_modified": response.headers.get("Last-Modified"), "effective_url": response.geturl(),
            "published_sha256": published}


def _acquire(item, previous, temp_dir):
    url = item["url"]
    filename = unquote(urlsplit(url).path.rsplit("/", 1)[-1])
    sidecar = item.get("checksum_url")
    published = _single_digest((item.get("sha256"), _sidecar_digest(sidecar, filename) if sidecar else None))
    old_validators = previous.get("validators", {}) if previous else {}
    if previous and published == previous["sha256"]:
        return _reused(previous, {**old_validators, "published_sha256": published})

    # If-None-Match uses an opaque HTTP validator. Timestamps and weak ETags cannot
    # establish byte identity. A changed published checksum overrides any stale ETag.
    etag = old_validators.get("etag") or ""
    conditional = bool(STRONG_ETAG.fullmatch(etag) and not published)
    try:
        response = _request(url, {"If-None-Match": etag} if conditional else {})
    except HTTPError as exc:
        if exc.code != 304:
            raise
        with exc:
            returned_tag = exc.headers.get("ETag", etag)
            if (conditional and returned_tag == etag and exc.geturl() == old_validators.get("effective_url")
                    and _http_digest(exc.headers) in (None, previous["sha256"])):
                return _reused(previous, old_validators)
        # A weak or unrelated validator cannot prove the previous bytes are intact.
        response = _request(url)
    with response:
        if response.status != 200 or response.headers.get("Content-Encoding", "identity").lower() != "identity":
            raise ValueError("expected a complete, identity-encoded upstream response")
        published = _single_digest((published, _http_digest(response.headers)))
        validators = _validators(response, published)
        length = response.headers.get("Content-Length")
        expected_size = int(length) if length is not None else None
        if previous and (published == previous["sha256"] or (
                conditional and not published and validators["etag"] == etag
                and validators["effective_url"] == old_validators.get("effective_url"))):
            if expected_size is None or expected_size == previous["size"]:
                return _reused(previous, validators)
        digest = hashlib.sha256()
        size = 0
        with tempfile.NamedTemporaryFile(dir=temp_dir, delete=False) as target:
            path = Path(target.name)
            try:
                for block in iter(lambda: response.read(CHUNK), b""):
                    size += len(block)
                    digest.update(block)
                    target.write(block)
            except BaseException:
                path.unlink(missing_ok=True)
                raise
    try:
        checksum = digest.hexdigest()
        if expected_size is not None and size != expected_size:
            raise HTTPException(f"incomplete upstream transfer ({size} of {expected_size} bytes)")
        if published and published != checksum:
            raise ValueError("downloaded bytes disagree with the published SHA-256")
        if previous and previous["sha256"] == checksum and previous["size"] == size:
            path.unlink()
            return _reused(previous, validators)
        details = _archive_metadata(item, path, size)
        return {"unchanged": False, "path": path, "sha256": checksum, "size": size,
                "validators": validators, **details}
    except BaseException:
        path.unlink(missing_ok=True)
        raise


def acquire(item, previous, temp_dir):
    """Return source identity and a temporary path only for newly observed bytes.

    previous must refer to a verified archive in this mirror. The caller owns and
    removes a returned path after publishing. No registry credentials are used.
    """
    if previous and (previous.get("url", previous.get("source_url")) != item["url"]
                     or not SHA256.fullmatch(previous.get("sha256") or "")
                     or not isinstance(previous.get("size"), int)):
        previous = None
    for attempt in range(3):
        try:
            return _acquire(item, previous, temp_dir)
        except HTTPError as exc:
            exc.close()
            if exc.code not in {408, 425, 429} and not 500 <= exc.code < 600:
                raise
            if attempt == 2:
                raise
        except (URLError, TimeoutError, ConnectionError, HTTPException):
            if attempt == 2:
                raise
        time.sleep(2 ** attempt)
