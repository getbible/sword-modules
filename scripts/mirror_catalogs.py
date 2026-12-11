"""Discover SWORD module repositories and original files published by CrossWire."""
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from html.parser import HTMLParser
from http.client import HTTPException
from io import BytesIO
from pathlib import PurePosixPath
import re
import tarfile
import time
from urllib.error import HTTPError
from urllib.parse import quote, unquote, urljoin, urlsplit
from urllib.request import Request, urlopen

from catalog import descriptor_sections


PUB = "https://crosswire.org/ftpmirror/pub/"
SWORD = PUB + "sword/"
MASTER = SWORD + "masterRepoList.conf"
METADATA_LIMIT = 32 * 1024 * 1024


def fetch(url):
    """Read only small listing/catalog files. Module payloads go through the transfer worker."""
    for attempt in range(3):
        try:
            req = Request(url, headers={"User-Agent": "GetBible-SWORD-backup/1"})
            with urlopen(req, timeout=45) as response:
                data = response.read(METADATA_LIMIT + 1)
            if len(data) > METADATA_LIMIT:
                raise ValueError(f"metadata exceeds {METADATA_LIMIT} bytes")
            return data
        except (OSError, HTTPException) as exc:
            if attempt == 2 or isinstance(exc, HTTPError) and 400 <= exc.code < 500 and exc.code not in (408, 429):
                raise
            time.sleep(2 ** attempt)


@dataclass(frozen=True)
class Link:
    url: str
    name: str
    directory: bool
    listed_bytes: int = None


def child(base, href):
    url = urljoin(base, href)
    split = urlsplit(url)
    if split.query or split.fragment or not url.startswith(base):
        return None
    rest = url[len(base):]
    name = unquote(rest.removesuffix("/"))
    if not name or name in (".", "..") or any(c in name for c in ("/", "\\", "\0")):
        return None
    return Link(url, name, rest.endswith("/"))


class Directory(HTMLParser):
    """Parse direct children of an index. Retain exact byte lengths when Apache supplies one."""
    def __init__(self, base):
        super().__init__()
        self.base = base
        self.links = {}
        self.row_link = None
        self.cells = []
        self.in_cell = False

    def handle_starttag(self, tag, attrs):
        if tag == "tr":
            self.row_link = None
            self.cells = []
        elif tag == "td":
            self.cells.append("")
            self.in_cell = True
        elif tag == "a":
            href = dict(attrs).get("href")
            link = child(self.base, href) if href else None
            if link:
                self.links[link.name] = link
                self.row_link = link

    def handle_data(self, data):
        if self.in_cell:
            self.cells[-1] += data

    def handle_endtag(self, tag):
        if tag == "td":
            self.in_cell = False
        if tag == "tr" and self.row_link and len(self.cells) >= 4:
            size = self.cells[3].strip()
            link = self.row_link
            if size.isdecimal():
                self.links[link.name] = Link(link.url, link.name, link.directory, int(size))


def parse_listing(base, data):
    html = data.decode("utf-8", errors="replace")
    parser = Directory(base)
    parser.feed(html)
    # An empty autoindex is a valid source (e.g. the AV repository).
    if not parser.links and "index of " not in html.lower():
        raise ValueError(f"invalid directory listing at {base}")
    return parser.links


def source_roots(master):
    """Convert official HTTPS and legacy FTP install sources hosted by CrossWire to HTTPS."""
    roots = set()
    for line in master.decode("utf-8-sig").splitlines():
        match = re.fullmatch(r"\d+=(HTTPSPackagePreference|FTPSource)=[^|]+\|([^|]+)\|(/[^|]+)", line.strip())
        if not match:
            continue
        transport, host, path = match.groups()
        if host.lower() not in ("crosswire.org", "www.crosswire.org", "ftp.crosswire.org"):
            continue
        if transport == "FTPSource" and path.startswith("/pub/"):
            path = "/ftpmirror" + path
        if path.startswith("/ftpmirror/pub/") and not {"..", "."}.intersection(unquote(path).split("/")):
            roots.add("https://crosswire.org" + path.rstrip("/") + "/")
    return roots


def component(value):
    """A reversible case-sensitive name, flattened for a registry path component."""
    return "".join(chr(byte) if re.fullmatch(r"[A-Za-z0-9._-]", chr(byte)) else f"+{byte:02X}"
                   for byte in value.encode("utf-8"))


def package_name(module):
    return re.sub("[^a-z0-9._-]+", "-", module.lower()).strip("-._") or "module"


def repository_package(origin):
    return "repository" if origin == "crosswire" else origin.removeprefix("crosswire-") + "-repository"


def origin_name(root):
    if root == SWORD + "raw/":
        return "crosswire"
    relative = root[len(PUB):].strip("/")
    return "crosswire-" + re.sub("[^a-z0-9.-]+", "-", relative.lower()).strip("-")


def catalog_members(rows):
    modules = defaultdict(list)
    for path, data in rows:
        for key, fields in descriptor_sections(data):
            modules[key].append({
                "path": path,
                "version": fields.get("Version", [None])[-1],
                "data_path": fields.get("DataPath", [None])[-1],
            })
    return modules


def read_catalog(data):
    with tarfile.open(fileobj=BytesIO(data), mode="r:gz") as archive:
        rows = []
        total = 0
        for member in archive:
            path = member.name.removeprefix("./")
            if member.isfile() and re.fullmatch(r"mods\.d/[^/]+\.conf", path):
                total += member.size
                if total > METADATA_LIMIT:
                    raise ValueError("catalog expands beyond metadata limit")
                rows.append((path, archive.extractfile(member).read()))
    return catalog_members(rows)


def advertised_digests(links, read):
    claims = {}
    for name, link in links.items():
        if link.directory:
            continue
        lower = name.lower()
        if lower in ("sha256sums", "sha256sums.txt", "sha256sum", "checksums.sha256"):
            for line in read(link.url).decode("utf-8-sig").splitlines():
                match = re.fullmatch(r"([A-Fa-f0-9]{64})\s+\*?(?:\./)?(.+)", line.strip())
                if match and match[2] in links:
                    target = match[2]
                    if target in claims and claims[target].get("sha256", match[1].lower()) != match[1].lower():
                        raise ValueError(f"conflicting published SHA-256 for {target}")
                    claims.setdefault(target, {}).update(sha256=match[1].lower(), checksum_source=link.url)
        elif lower.endswith((".sha256", ".sha256sum")):
            target = name.rsplit(".", 1)[0]
            if target in links:
                claims.setdefault(target, {})["checksum_url"] = link.url
    return claims


class Discovery:
    def __init__(self, read):
        self.read = read
        self.items = {}
        self.errors = []
        self.listings = {}

    def listing(self, url):
        if url not in self.listings:
            self.listings[url] = parse_listing(url, self.read(url))
        return self.listings[url]

    def attempt(self, url, operation, *args, default=None):
        try:
            return operation(*args)
        except (OSError, HTTPException, ValueError, tarfile.TarError, EOFError) as exc:
            self.errors.append(f"{url}: {exc}")
            return default

    def add(self, origin, variant, link, *, module=None, kind, version=None, package=None, **meta):
        key = f"{origin}/{variant}/{link.name}"
        if kind == "module-file":
            key = f"{origin}/by-module/{component(module)}/{variant}/{link.name}"
        filename = component(link.name) if variant == "rawzip" else f"{component(variant)}--{component(link.name)}"
        self.items[key] = {
            "key": key, "url": link.url, "origin": origin, "variant": variant,
            "kind": kind, "module": module, "version": version,
            "package": package or package_name(module), "filename": filename,
            "upstream_filename": link.name, **meta,
        }
        if link.listed_bytes is not None:
            self.items[key]["listed_bytes"] = link.listed_bytes

    def archive_tree(self, base, variant, origin, descriptors, available):
        links = self.listing(base)
        claims = self.attempt(base, advertised_digests, links, self.read, default={})
        for name, link in links.items():
            if link.directory:
                self.attempt(link.url, self.archive_tree, link.url, f"{variant}/{name}",
                             origin, descriptors, available)
                continue
            if not name.lower().endswith(".zip"):
                self.add(origin, variant, link, kind="metadata", package=repository_package(origin), **claims.get(name, {}))
                continue
            module = name[:-4]
            declarations = descriptors.get(module, [])
            versions = {d["version"] for d in declarations}
            current = variant == "rawzip"
            version = next(iter(versions)) if len(versions) == 1 and current else None
            self.add(origin, variant, link, kind="module", module=module, version=version,
                     catalog_match=bool(declarations) and current,
                     catalog_versions=sorted(v for v in versions if v),
                     **claims.get(name, {}))
            if current and link.listed_bytes not in (0, 22):
                available.add(module)

    def loose_tree(self, base, variant, origin, module, version, relative, package=None):
        links = self.listing(base)
        claims = self.attempt(base, advertised_digests, links, self.read, default={})
        count = 0
        for name, link in links.items():
            path = relative + name
            if link.directory:
                count += self.loose_tree(link.url, variant, origin, module, version, path + "/", package)
                continue
            self.add(origin, variant + "/" + relative.rstrip("/"), link,
                     kind="metadata" if module is None else "module-file",
                     module=module, version=version, package=package,
                     install_path=path, **claims.get(name, {}))
            count += 1
        return count

    def loose_module(self, root, origin, module, descriptor):
        version = descriptor["version"]
        config = descriptor["path"]
        config_url = root + quote(config)
        link = Link(config_url, config.rsplit("/", 1)[-1], False)
        self.add(origin, "installed/mods.d", link, kind="module-file", module=module,
                 version=version, install_path=config)
        path = (descriptor["data_path"] or "").removeprefix("./")
        if not path.startswith("modules/") or any(p in ("..", ".") for p in path.split("/")):
            raise ValueError(f"{module} has unusable DataPath {path!r}")
        # For file-backed drivers DataPath may be a prefix (e.g. dict/foo/foo.idx,
        # foo.dat). Preserve its containing directory and the actual SWORD paths.
        directory = path if path.endswith("/") else str(PurePosixPath(path).parent) + "/"
        count = self.loose_tree(root + quote(directory), "installed", origin, module, version, directory)
        if not count:
            raise ValueError(f"{module} has no files at {directory}")

    def unclaimed_data(self, root, origin, descriptors):
        """Walk installed SWORD trees, pruning module directories covered by their own records."""
        known = set()
        for rows in descriptors.values():
            for row in rows:
                path = (row["data_path"] or "").removeprefix("./")
                if path.startswith("modules/"):
                    known.add(path if path.endswith("/") else str(PurePosixPath(path).parent) + "/")

        pending = [("modules/", None)]
        with ThreadPoolExecutor(max_workers=3) as pool:
            while pending:
                next_level = []
                batch = [(path, group, pool.submit(self.listing, root + quote(path)))
                         for path, group in pending]
                for path, group, future in batch:
                    links = self.attempt(root + quote(path), future.result)
                    if links is None:
                        continue
                    if group is None and len(PurePosixPath(path).parts) >= 4:
                        if not any(entry.startswith(path) for entry in known):
                            group = path
                    files = [link for link in links.values() if not link.directory]
                    if files:
                        package = package_name("loose-" + (group or path).rstrip("/"))
                        claims = self.attempt(root + quote(path), advertised_digests, links, self.read, default={})
                        for link in files:
                            self.add(origin, "uncatalogued/" + path.rstrip("/"), link,
                                     kind="uncatalogued-module-file", package=package,
                                     install_path=path + link.name, **claims.get(link.name, {}))
                    for link in links.values():
                        directory = path + link.name + "/"
                        if not link.directory or directory in known:
                            continue
                        if len(PurePosixPath(directory).parts) > 32:
                            self.errors.append(f"{link.url}: unusually deep installed tree")
                        else:
                            next_level.append((directory, group))
                pending = next_level

    def repository(self, root, layouts):
        origin = origin_name(root)
        listing = self.attempt(root, self.listing, root, default={})
        # The stable tree also hosts a separate staged installation (Eusebian).
        if root == SWORD + "raw/" and "tmp" in listing and listing["tmp"].directory:
            staged = listing["tmp"].url
            self.attempt(staged, self.repository, staged, {})
        info = {}
        for name, link in listing.items():
            if not link.directory and not name.lower().endswith(".zip"):
                self.add(origin, "metadata", link, kind="catalog" if name.startswith("mods.d.tar.gz") else "metadata",
                         package=repository_package(origin))
        if "mods.d.tar.gz" in listing:
            url = listing["mods.d.tar.gz"].url
            info = self.attempt(url, lambda: read_catalog(self.read(url)), default={})
        if "mods.d" in listing:
            directory = listing["mods.d"].url
            configs = self.attempt(directory, self.listing, directory, default={})
            covered = {row["path"] for rows in info.values() for row in rows}
            rows = []
            for name, link in configs.items():
                path = "mods.d/" + name
                if link.directory or path in covered:
                    continue
                self.add(origin, "metadata/mods.d", link, kind="metadata", package=repository_package(origin))
                if name.lower().endswith(".conf"):
                    data = self.attempt(link.url, self.read, link.url)
                    if data is not None:
                        rows.append((path, data))
            for module, added in catalog_members(rows).items():
                info.setdefault(module, []).extend(added)
        if not ("mods.d" in listing or "mods.d.tar.gz" in listing or layouts):
            self.errors.append(f"{root}: no module catalog or package listing")
        if "locales.d" in listing:
            url = listing["locales.d"].url
            self.attempt(url, self.loose_tree, url, "metadata", origin, None, None, "locales.d/", repository_package(origin))

        available = set()
        paths = dict(layouts)
        if "rawzip" not in paths and "packages" in listing:
            paths["rawzip"] = listing["packages"].url
        if not paths and any(name.lower().endswith(".zip") for name in listing):
            # An unstructured staging directory may contain both modules/ and ZIPs.
            # Recurse only into designated package trees, not the raw installation.
            for name, link in listing.items():
                if not link.directory and name.lower().endswith(".zip"):
                    module = name[:-4]
                    self.add(origin, "rawzip", link, kind="module", module=module,
                             catalog_match=module in info)
                    if link.listed_bytes not in (0, 22):
                        available.add(module)
        for variant, base in paths.items():
            self.attempt(base, self.archive_tree, base, variant, origin, info, available)
        for module in available.intersection(info):
            archive = self.items.get(f"{origin}/rawzip/{module}.zip")
            if archive and "modules" in listing:
                archive["installation"] = {"root": root, "descriptors": info[module]}
        for module in sorted(set(info) - available):
            for descriptor in info[module]:
                self.attempt(root + module, self.loose_module, root, origin, module, descriptor)
        if "modules" in listing:
            self.unclaimed_data(root, origin, info)

    def run(self):
        roots = self.attempt(MASTER, lambda: source_roots(self.read(MASTER)), default=set())
        index = self.attempt(SWORD, self.listing, SWORD, default={})
        packages = defaultdict(dict)
        for name, link in index.items():
            if not link.directory:
                continue
            match = re.fullmatch(r"([a-z0-9_-]*)raw(?:[.\-_]\d[.\w-]*)?", name, re.I)
            if match:
                roots.add(link.url)
            if name.endswith("packages"):
                raw = name.removesuffix("packages") + "raw"
                root = SWORD + raw + "/"
                roots.add(root)
                layout = self.attempt(link.url, self.listing, link.url, default={})
                if any(not target.directory and key.lower().endswith(".zip") for key, target in layout.items()):
                    packages[root]["rawzip"] = link.url
                else:
                    packages[root].update({k: v.url for k, v in layout.items() if v.directory})
        # This published collection has its own raw + rawzip roots outside /sword/.
        pub_index = self.attempt(PUB, self.listing, PUB, default={})
        if "modsword" in pub_index:
            other = pub_index["modsword"].url
            listing = self.attempt(other, self.listing, other, default={})
            if "raw" in listing:
                root = listing["raw"].url
                roots.add(root)
                if "rawzip" in listing:
                    packages[root]["rawzip"] = listing["rawzip"].url
        if "tmp" in index:
            roots.add(index["tmp"].url)
        if not roots:
            self.errors.append("CrossWire published no discoverable module repositories")

        def scan_root(root):
            scanner = Discovery(self.read)
            scanner.listings.update(self.listings)
            scanner.attempt(root, scanner.repository, root, packages[root])
            return scanner.items, scanner.errors

        with ThreadPoolExecutor(max_workers=4) as pool:
            for items, problems in pool.map(scan_root, sorted(roots)):
                self.items.update(items)
                self.errors.extend(problems)
        return sorted(self.items.values(), key=lambda r: r["key"]), sorted(set(self.errors))


def discover(read=fetch):
    """Return (original file records, discovery errors), retaining healthy sources on partial failure."""
    return Discovery(read).run()


def installed_files(archive, read=fetch):
    """List the original config and data files for a current module whose ZIP is unavailable."""
    source = archive["installation"]
    scanner = Discovery(read)
    for descriptor in source["descriptors"]:
        scanner.loose_module(source["root"], archive["origin"], archive["module"], descriptor)
    if not scanner.items or scanner.errors:
        raise ValueError("incomplete module installation listing")
    return scanner.items
