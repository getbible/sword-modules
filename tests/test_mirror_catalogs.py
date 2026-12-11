import io
import sys
import tarfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from mirror_catalogs import MASTER, PUB, SWORD, advertised_digests, discover, installed_files, parse_listing, source_roots


def listing(*names):
    return ("<h1>Index of /</h1>" + "".join(f'<a href="{name}">{name}</a>' for name in names)).encode()


def configs(rows):
    output = io.BytesIO()
    with tarfile.open(mode="w:gz", fileobj=output) as archive:
        for name, value in rows.items():
            data = value.encode()
            member = tarfile.TarInfo("mods.d/" + name)
            member.size = len(data)
            archive.addfile(member, io.BytesIO(data))
    return output.getvalue()


class CatalogTests(unittest.TestCase):
    def test_staged_installation_under_stable_raw(self):
        raw = SWORD + "raw/"
        stage = raw + "tmp/"
        inputs = {
            MASTER: b"[Repos]\n", PUB: listing("sword/"), SWORD: listing("raw/"),
            raw: listing("tmp/", "mods.d/"), raw + "mods.d/": listing(),
            stage: listing("mods.d/", "modules/"), stage + "mods.d/": listing("eusebian.conf"),
            stage + "mods.d/eusebian.conf": b"[Eusebian_vs]\nVersion=1.1\nDataPath=./modules/texts/ztext/eusebian/\n",
            stage + "modules/": listing("texts/"), stage + "modules/texts/": listing("ztext/"),
            stage + "modules/texts/ztext/": listing("eusebian/"),
            stage + "modules/texts/ztext/eusebian/": listing("nt.bzs"),
        }
        items, errors = discover(inputs.__getitem__)
        self.assertEqual(errors, [])
        payload = next(i for i in items if i["upstream_filename"] == "nt.bzs")
        self.assertEqual(payload["module"], "Eusebian_vs")
        self.assertEqual(payload["version"], "1.1")
        self.assertEqual(payload["origin"], "crosswire-sword-raw-tmp")

    def test_installation_for_unavailable_zip(self):
        root = SWORD + "betaraw/"
        directory = "modules/texts/ztext/yst/"
        conf = "[YST]\nVersion=1.0\nDataPath=./" + directory + "\n"
        inputs = {MASTER: b"[Repos]\n", PUB: listing("sword/"), SWORD: listing("betaraw/"),
                  root: listing("mods.d.tar.gz", "modules/", "packages/"),
                  root + "mods.d.tar.gz": configs({"yst.conf": conf}), root + "packages/": listing("YST.zip"),
                  root + "modules/": listing(), root + directory: listing("ot.bzz", "nt.bzz")}
        items, errors = discover(inputs.__getitem__)
        self.assertFalse(errors)
        archive = next(item for item in items if item["filename"] == "YST.zip")
        files = installed_files(archive, inputs.__getitem__).values()
        self.assertEqual({f["install_path"] for f in files}, {"mods.d/yst.conf", directory+"ot.bzz", directory+"nt.bzz"})
        self.assertEqual({(f["package"], f["version"]) for f in files}, {("yst", "1.0")})

    def test_shared_datapath_is_kept_for_both_modules(self):
        module_root = SWORD + "historicraw/"
        location = module_root + "modules/texts/source/"
        shared = "[Alpha]\nVersion=1\nDataPath=./modules/texts/source/\n[Beta]\nVersion=1\nDataPath=./modules/texts/source/\n"
        inputs = {MASTER: b"[Repos]\n", PUB: listing("sword/"), SWORD: listing("historicraw/"),
                  module_root: listing("mods.d.tar.gz"), module_root + "mods.d.tar.gz": configs({"pair.conf": shared}),
                  location: listing("nt.foo")}
        items, errors = discover(inputs.__getitem__)
        self.assertEqual(errors, [])
        payloads = [i for i in items if i["url"] == location + "nt.foo"]
        self.assertEqual({i["module"] for i in payloads}, {"Alpha", "Beta"})
        self.assertEqual(len({i["key"] for i in payloads}), 2)
        for item in items:
            self.assertRegex(item["filename"], r"^[A-Za-z0-9._+-]+$")

    def test_child_listing_and_advertised_hash(self):
        base = SWORD + "raw/packages/"
        data = listing("KJV.zip", "KJV.zip.sha256", "SHA256SUMS", "../Other.zip",
                       "https://thirdparty.example/out.zip", "nested%2Fsecret", "?C=M")
        links = parse_listing(base, data)
        self.assertEqual(set(links), {"KJV.zip", "KJV.zip.sha256", "SHA256SUMS"})
        sha = "ca" * 32
        self.assertEqual(advertised_digests(links, lambda u: (sha + "  KJV.zip\n").encode()),
                         {"KJV.zip": {"sha256": sha, "checksum_source": base + "SHA256SUMS",
                                      "checksum_url": base + "KJV.zip.sha256"}})

    def test_hosted_master_sources_and_future_source(self):
        text = b"""[Repos]
1=HTTPSPackagePreference=New hosted repo|www.crosswire.org|/ftpmirror/pub/hosted/sword
2=FTPSource=Legacy|ftp.crosswire.org|/pub/sword/newraw
3=HTTPSPackagePreference=Other|ebible.org|/sword
4=FTPSource=Bad|crosswire.org|/pub/../other
#5=HTTPSPackagePreference=Retired|crosswire.org|/ftpmirror/pub/sword/oldraw
"""
        self.assertEqual(source_roots(text), {PUB + "hosted/sword/", SWORD + "newraw/"})

    def test_archives_catalog_variants_orphans_and_unpacked_recovery(self):
        raw = SWORD + "raw/"
        staged = SWORD + "lockmanraw.20260305/"
        package = SWORD + "packages/"
        conf = "[KJV]\nVersion=3.1\nDataPath=./modules/texts/ztext/kjv/\n"
        loose = "[Old]\nVersion=6.5\nDataPath=./modules/lexdict/old/old\n"
        inputs = {
            MASTER: b"[Repos]\n", PUB: listing("sword/"),
            SWORD: listing("raw/", "packages/", "lockmanraw.20260305/"),
            raw: listing("packages/", "mods.d.tar.gz", "mods.d.tar.gz.bak"),
            raw + "mods.d.tar.gz": configs({"kjv.conf": conf}),
            package: listing("rawzip/", "win/"),
            package + "rawzip/": listing("KJV.zip", "KJV.zip.sha256", "Removed.zip", "archive/"),
            package + "rawzip/archive/": listing("KJV.zip"),
            package + "win/": listing("KJV.zip"),
            staged: listing("mods.d.tar.gz", "modules/"),
            staged + "mods.d.tar.gz": configs({"old.conf": loose}),
            staged + "modules/": listing("lexdict/", "texts/"),
            staged + "modules/lexdict/": listing("old/"),
            staged + "modules/texts/": listing("ztext/"),
            staged + "modules/texts/ztext/": listing("uncatalogued/"),
            staged + "modules/texts/ztext/uncatalogued/": listing("ot.bzs"),
            staged + "modules/lexdict/old/": listing("old.idx", "old.dat"),
        }
        items, errors = discover(inputs.__getitem__)
        self.assertEqual(errors, [])
        by_url = {i["url"]: i for i in items}
        kjv = by_url[package + "rawzip/KJV.zip"]
        self.assertEqual(kjv["version"], "3.1")
        self.assertEqual(kjv["package"], "kjv")
        self.assertEqual(by_url[raw + "mods.d.tar.gz"]["package"], "repository")
        self.assertFalse(any(item["package"].startswith("crosswire-") for item in items))
        self.assertEqual(kjv["filename"], "KJV.zip")
        self.assertEqual(kjv["checksum_url"], package + "rawzip/KJV.zip.sha256")
        for variant in ("win/", "rawzip/archive/"):
            alternate = by_url[package + variant + "KJV.zip"]
            self.assertIsNone(alternate["version"])
            self.assertEqual(alternate["package"], kjv["package"])
            self.assertNotEqual(alternate["filename"], kjv["filename"])
        self.assertFalse(by_url[package + "rawzip/Removed.zip"]["catalog_match"])
        orphan = by_url[staged + "modules/lexdict/old/old.idx"]
        self.assertEqual(orphan["install_path"], "modules/lexdict/old/old.idx")
        self.assertEqual(orphan["kind"], "module-file")
        self.assertEqual(orphan["package"], "old")
        self.assertEqual(orphan["version"], "6.5")
        self.assertEqual(by_url[staged + "mods.d/old.conf"]["package"], orphan["package"])
        extra = by_url[staged + "modules/texts/ztext/uncatalogued/ot.bzs"]
        self.assertEqual(extra["kind"], "uncatalogued-module-file")
        self.assertEqual(extra["install_path"], "modules/texts/ztext/uncatalogued/ot.bzs")
        self.assertIsNone(extra["version"])

    def test_failed_root_still_returns_available_catalog_and_archives(self):
        good = SWORD + "raw/"
        inputs = {
            MASTER: f"1=FTPSource=Fail|ftp.crosswire.org|/pub/sword/unreachable".encode(),
            PUB: listing("sword/"), SWORD: listing("raw/"),
            good: listing("mods.d.tar.gz", "packages/"),
            good + "mods.d.tar.gz": configs({}),
            good + "packages/": listing("Orphan.zip"),
        }
        def read(url):
            if url not in inputs:
                raise OSError("upstream unavailable")
            return inputs[url]
        items, errors = discover(read)
        self.assertTrue(any(i["url"].endswith("Orphan.zip") for i in items))
        self.assertTrue(any("upstream unavailable" in e for e in errors))

    def test_empty_archive_listing_size(self):
        page = b'<table><tr><td></td><td><a href="X.zip">X.zip</a></td><td>date</td><td> 22 </td></tr></table>'
        self.assertEqual(parse_listing(SWORD, page)["X.zip"].listed_bytes, 22)


if __name__ == "__main__":
    unittest.main()
