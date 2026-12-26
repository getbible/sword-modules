"""Retrieve the upstream bytes of one backup item and reuse verified observations."""

import base64
import binascii
import hashlib
import re
import shutil
import stat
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
    "User-Agent": "SWORD-Backup/1",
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


def _members(archive):
    """Require unambiguous, relative file paths. Never extract an upstream path."""
    members = {}
    for entry in archive.infolist():
        name = entry.orig_filename.replace("\\", "/")
        path = PurePosixPath(name)
        kind = stat.S_IFMT(entry.external_attr >> 16)
        if (path.is_absolute() or ".." in path.parts or "\x00" in name or ":" in name
                or kind not in (0, stat.S_IFDIR, stat.S_IFREG)):
            raise ValueError("unsafe ZIP member")
        if name.endswith("/") and not entry.file_size:
            continue
        if not path.parts or name.endswith("/") or kind == stat.S_IFDIR or path in members:
            raise ValueError("ambiguous ZIP member")
        members[path] = entry
    if any(parent in members for path in members for parent in path.parents):
        raise ValueError("ZIP member is both file and directory")
    return members


def _has_data(descriptor, fields, files):
    # A DataPath can identify a directory, a file or a basename (e.g. dict.idx).
    value = fields.get("DataPath", ["modules/"])[-1].replace("\\", "/")
    data = PurePosixPath(value)
    if not data.parts or data.parts[0].lower() != "modules" or ".." in data.parts:
        return False
    target = (descriptor.parent.parent / data).as_posix().lower()
    if value.endswith("/") or len(data.parts) == 1:
        return any(name.startswith(target + "/") for name in files)
    return any(name == target or name.startswith((target + "/", target + ".")) for name in files)


def _fingerprint(archive, work_dir, *, installer=True):
    """Read every file through EOF for ZIP CRC verification, in stable path order."""
    members = _members(archive)
    files = [p.as_posix().lower() for p, e in members.items() if e.file_size]
    versions = {}
    nested = None
    tree = hashlib.sha256(b"sword-zip-v1\0")
    for path, entry in sorted(members.items(), key=lambda pair: pair[0].as_posix()):
        # Each record has a type, a NUL-terminated UTF-8 path and a fixed-size digest.
        name = path.as_posix()
        inner_zip = installer and name.lower() == "data.zip"
        tree.update((b"Z" if inner_zip else b"F") + name.encode() + b"\0")
        with archive.open(entry) as source:
            if inner_zip:
                # Keep installer files in the hash, but ignore how its payload ZIP was packed.
                if nested is not None:
                    raise ValueError("multiple Windows installer payloads")
                with tempfile.TemporaryFile(dir=work_dir) as inner:
                    shutil.copyfileobj(source, inner, CHUNK)
                    with zipfile.ZipFile(inner) as payload:
                        digest, nested = _fingerprint(payload, work_dir, installer=False)
                tree.update(digest)
            elif path.parent.name.lower() in {"mods.d", "newmods"} and path.suffix.lower() == ".conf":
                if entry.file_size > 8 * CHUNK:
                    raise ValueError("SWORD descriptor exceeds 8 MiB")
                data = source.read()
                tree.update(hashlib.sha256(data).digest())
                for module, fields in descriptor_sections(data):
                    if _has_data(path, fields, files):
                        versions.setdefault(module, set()).update(fields.get("Version", [None]))
            else:
                digest = hashlib.sha256()
                for block in iter(lambda: source.read(CHUNK), b""):
                    digest.update(block)
                tree.update(digest.digest())
    return tree.digest(), nested if nested is not None else versions


def inspect_archive(item, path):
    """Inspect a downloaded source or stored ZIP without modifying the original bytes."""
    details = {"upstream_version": None, "module_ids": [], "placeholder": None,
               "archive_note": None, "content_sha256": None}
    if item["kind"] != "module" or not urlsplit(item["url"]).path.lower().endswith(".zip"):
        return details
    if not path.stat().st_size:
        details["placeholder"] = "zero-byte module archive"
        return details
    with zipfile.ZipFile(path) as archive:
        if not archive.infolist():
            details["placeholder"] = "empty ZIP archive"
            return details
        digest, versions = _fingerprint(archive, path.parent)
    details["module_ids"] = sorted(versions)
    found = versions.get(item.get("module"))
    if not found:
        details["archive_note"] = "ZIP missing matching module descriptor or nonempty module data"
    elif len(found) != 1:
        details["archive_note"] = "ZIP has conflicting module versions"
    else:
        details["upstream_version"] = next(iter(found))
        details["content_sha256"] = digest.hex()
    return details


def _reused(previous, validators):
    return {"unchanged": True, "path": None, "sha256": previous["sha256"], "size": previous["size"],
            "content_sha256": previous.get("content_sha256"),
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
        details = inspect_archive(item, path)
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
