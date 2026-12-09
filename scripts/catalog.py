#!/usr/bin/env python3
"""Inventory CrossWire's released SWORD catalog and its independent ZIP listing."""

import argparse
import hashlib
import io
import json
import re
import tarfile
from collections import defaultdict
from html.parser import HTMLParser
from pathlib import Path
from tempfile import NamedTemporaryFile
from urllib.parse import quote, unquote, urljoin, urlsplit
from urllib.request import Request, urlopen


RAW = "https://crosswire.org/ftpmirror/pub/sword/raw/"
CATALOG_URL = RAW + "mods.d.tar.gz"
ZIP_DIRECTORY = "https://crosswire.org/ftpmirror/pub/sword/packages/rawzip/"
DEFAULT_OUTPUT = Path(__file__).resolve().parents[1] / "inventory/crosswire-catalog.json"
DRIVER_CLASSES = {
    **dict.fromkeys(("RawText", "RawText4", "zText", "zText4"), "Biblical Texts"),
    **dict.fromkeys(("RawCom", "RawCom4", "zCom", "zCom4", "RawFiles"), "Commentaries"),
    **dict.fromkeys(("RawLD", "RawLD4", "zLD", "zLD4"), "Lexicons / Dictionaries"),
    **dict.fromkeys(("RawGenBook", "zGenBook"), "Generic Books"),
}
ENTRY = re.compile(r"^([A-Za-z][A-Za-z0-9_.+-]*)=(.*)$")
SECTION = re.compile(r"^\[([^\[\]]+)\]$")
RIGHTS = re.compile(r"(?:DistributionLicense|DistributionNotes|ShortCopyright|Copyright(?:Holder|Notes|Date)?)(?:[_+].+)?$")


def sha256(data):
    return hashlib.sha256(data).hexdigest()


class ZipListing(HTMLParser):
    def __init__(self, base_url):
        super().__init__()
        self.base_url = base_url
        self.files = {}

    def handle_starttag(self, tag, attrs):
        if tag != "a":
            return
        href = dict(attrs).get("href")
        if not href:
            return
        address = urlsplit(urljoin(self.base_url, href))
        if address.query or address.fragment:
            return
        name = unquote(address.path.rsplit("/", 1)[-1])
        if not name.endswith(".zip") or "/" in name or "\\" in name:
            return
        # A directory index can also link to a parent or outside host.
        if address.geturl().rsplit("/", 1)[0] + "/" == self.base_url:
            self.files[name] = address.geturl()


def descriptor_sections(data):
    """Read each [module] separately. Preserve repeated keys and SWORD continuations."""
    try:
        source = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        # Early SWORD configuration files may use Latin-1.
        source = data.decode("latin-1")
    lines = iter(source.splitlines())
    fields = None
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith(("#", ";")):
            continue
        section = SECTION.fullmatch(line)
        if section:
            if fields is not None:
                yield module_id, fields
            module_id = section.group(1)
            fields = defaultdict(list)
            continue
        pair = ENTRY.fullmatch(line)
        if fields is not None and pair:
            key, value = pair.groups()
            while value.endswith("\\"):
                continuation = next(lines, None)
                if continuation is None:
                    break
                value = value[:-1] + "\n" + continuation
            fields[key].append(value.strip())
    if fields is not None:
        yield module_id, fields


def inventory(catalog, html):
    listing = ZipListing(ZIP_DIRECTORY)
    listing.feed(html.decode("utf-8"))
    listing.close()
    if not listing.files:
        raise ValueError("CrossWire ZIP listing contains no archive links")
    by_id = defaultdict(list)
    file_count = 0
    with tarfile.open(fileobj=io.BytesIO(catalog), mode="r:gz") as archive:
        for member in archive:
            path = member.name.removeprefix("./")
            if not member.isfile() or not re.fullmatch(r"mods\.d/[^/]+\.conf", path):
                continue
            file_count += 1
            data = archive.extractfile(member).read()
            sections = list(descriptor_sections(data))
            if not sections:
                raise ValueError(f"No SWORD module sections in {path}")
            for module_id, fields in sections:
                driver = fields.get("ModDrv", [None])[-1]
                descriptor = {
                    "config_url": urljoin(RAW, quote(path)),
                    "config_sha256": sha256(data),
                    "version": fields.get("Version", [None])[-1],
                    "version_date": fields.get("SwordVersionDate", [None])[-1],
                    "language": fields.get("Lang", [None])[-1],
                    "description": fields.get("Description", [None])[-1],
                    "driver": driver,
                    "driver_class": DRIVER_CLASSES.get(driver),
                    "category": fields.get("Category", [None])[-1],
                    "data_path": fields.get("DataPath", [None])[-1],
                    "rights": {key: vals for key, vals in fields.items() if RIGHTS.fullmatch(key)},
                }
                history = {k: v for k, v in fields.items() if k.startswith("History_")}
                if history:
                    descriptor["upstream_history"] = history
                by_id[module_id].append(descriptor)
    if not by_id:
        raise ValueError("CrossWire catalog contains no module descriptors")
    modules = [
        {
            "id": module_id,
            "listed_archive_url": listing.files.get(module_id + ".zip"),
            "descriptors": sorted(by_id[module_id], key=lambda d: d["config_url"]),
        }
        for module_id in sorted(by_id)
    ]
    missing = [mod["id"] for mod in modules if not mod["listed_archive_url"]]
    ancillary = sorted(set(listing.files) - {module_id + ".zip" for module_id in by_id})
    return {
        "schema_version": 1,
        "repository": "CrossWire",
        "catalog_url": CATALOG_URL,
        "catalog_sha256": sha256(catalog),
        "archive_listing_url": ZIP_DIRECTORY,
        "config_file_count": file_count,
        "section_count": sum(len(items) for items in by_id.values()),
        "unique_module_count": len(modules),
        "listed_zip_count": len(listing.files),
        "catalog_ids_without_listed_zip": missing,
        "listed_zips_without_catalog_id": ancillary,
        "modules": modules,
    }


def read_source(path, url):
    if path:
        return path.read_bytes()
    request = Request(url, headers={"User-Agent": "GetBible-SWORD-Catalog/1"})
    with urlopen(request, timeout=60) as response:
        return response.read()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--catalog", type=Path, help="Use a saved mods.d.tar.gz")
    parser.add_argument("--listing", type=Path, help="Use a saved rawzip directory listing (HTML)")
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()
    snapshot = inventory(read_source(args.catalog, CATALOG_URL), read_source(args.listing, ZIP_DIRECTORY))
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with NamedTemporaryFile(dir=args.output.parent, delete=False, mode="w", encoding="utf-8") as stream:
        temporary = Path(stream.name)
        try:
            json.dump(snapshot, stream, ensure_ascii=False, indent=2)
            stream.write("\n")
        except BaseException:
            temporary.unlink(missing_ok=True)
            raise
    try:
        temporary.chmod(0o644)
        temporary.replace(args.output)
    finally:
        temporary.unlink(missing_ok=True)


if __name__ == "__main__":
    main()
