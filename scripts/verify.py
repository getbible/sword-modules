#!/usr/bin/env python3
"""Check upstream or locally restored module archives against the recorded SHA-256 and size."""

import argparse
import hashlib
import json
import re
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPException
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen


INVENTORY = Path(__file__).resolve().parents[1] / "inventory/getbible-modules.json"


def read_inventory(path):
    rows = json.loads(path.read_text(encoding="utf-8"))["modules"]
    if not isinstance(rows, list) or not rows:
        raise ValueError("expected a nonempty modules array")
    modules = {}
    for row in rows:
        module_id = row["id"]
        if not isinstance(module_id, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.+-]*", module_id):
            raise ValueError(f"invalid module ID {module_id!r}")
        if module_id in modules:
            raise ValueError(f"duplicate module ID {module_id!r}")
        modules[module_id] = row
    return modules


def fingerprint(stream):
    digest = hashlib.sha256()
    size = 0
    while chunk := stream.read(1024 * 1024):
        digest.update(chunk)
        size += len(chunk)
    return size, digest.hexdigest()


def download_fingerprint(url):
    if not isinstance(url, str) or urlsplit(url).scheme not in {"http", "https"}:
        raise ValueError("missing or invalid archive download URL")
    request = Request(url, headers={"User-Agent": "GetBible-SWORD-Verify/1", "Accept-Encoding": "identity"})
    for attempt in range(3):
        try:
            with urlopen(request, timeout=60) as response:
                if response.status != 200:
                    raise ValueError(f"expected HTTP 200, received {response.status}")
                size, digest = fingerprint(response)
                length = response.headers.get("Content-Length")
                if length is not None and size != int(length):
                    raise OSError(f"incomplete response, expected {length} bytes and received {size}")
                return size, digest
        except HTTPError as exc:
            exc.close()
            if exc.code in (404, 410):
                raise FileNotFoundError(f"HTTP {exc.code} at {url}") from exc
            if attempt == 2 or (exc.code not in (408, 429) and exc.code < 500):
                raise
        except (OSError, HTTPException):
            if attempt == 2:
                raise
        time.sleep(2 ** attempt)


def verify(module, directory):
    module_id = module["id"]
    archive = module.get("archive") or {}
    if not isinstance(archive, dict):
        return "ERROR", f"{module_id} invalid archive record"
    expected_size = archive.get("size_bytes")
    expected_digest = archive.get("sha256")
    if (type(expected_size) is not int or expected_size < 0 or
            not isinstance(expected_digest, str) or not re.fullmatch(r"[a-fA-F0-9]{64}", expected_digest)):
        return "UNVERIFIED", f"{module_id} inventory has no valid SHA-256 and size"
    try:
        if directory is None:
            size, digest = download_fingerprint(archive.get("download_url"))
        else:
            with (directory / f"{module_id}.zip").open("rb") as stream:
                size, digest = fingerprint(stream)
    except FileNotFoundError as exc:
        return "MISSING", f"{module_id} {exc}"
    except (OSError, HTTPException, ValueError) as exc:
        return "ERROR", f"{module_id} {exc}"
    if size != expected_size or digest != expected_digest.lower():
        return "CHANGED", f"{module_id} expected {expected_size} bytes {expected_digest}, found {size} bytes {digest}"
    return "OK", f"{module_id} {size} bytes {digest}"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ids", metavar="ID", nargs="*", help="case-sensitive module IDs (default: all)")
    parser.add_argument("--inventory", type=Path, default=INVENTORY, help="inventory JSON file")
    parser.add_argument("--directory", type=Path, help="verify local ID.zip files without network access")
    parser.add_argument("--workers", type=int, default=4, metavar="N", help="concurrent reads, 1 to 16 (default: 4)")
    args = parser.parse_args()
    if not 1 <= args.workers <= 16:
        parser.error("--workers must be between 1 and 16")
    if args.directory is not None and not args.directory.is_dir():
        parser.error(f"archive directory does not exist: {args.directory}")
    try:
        modules = read_inventory(args.inventory)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        parser.error(f"cannot read {args.inventory}: {exc}")
    unknown = set(args.ids) - modules.keys()
    if unknown:
        parser.error("unknown case-sensitive module ID(s): " + ", ".join(sorted(unknown)))
    selected = [modules[module_id] for module_id in dict.fromkeys(args.ids or modules)]
    failed = 0
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        for status, detail in pool.map(lambda row: verify(row, args.directory), selected):
            print(status, detail, flush=True)
            if status != "OK":
                failed += 1
    print(f"{len(selected) - failed}/{len(selected)} verified")
    return int(failed != 0)


if __name__ == "__main__":
    sys.exit(main())
