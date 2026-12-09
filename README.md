# GetBible SWORD module inventory

This inventory records the original archives needed to build GetBible and the software needed to read them. The first audit was completed on 9 December 2026. The monthly publisher and the changes to use VDM in downstream builds are proposed in the guides below.

| Inventory | What was checked |
| --- | --- |
| [GetBible modules](inventory/getbible-modules.json) | **174** unique production modules. The v2 and v3 builders map the same 117 Bible IDs to the same 117 published abbreviations. The study catalogs add 30 commentaries and 27 dictionaries. All 174 original ZIPs were downloaded and checked. |
| [CrossWire stable catalog](inventory/crosswire-catalog.json) | **431** distinct IDs. These cover 282 Bible, 42 commentary, 68 lexicon/dictionary and 39 general-book driver records when counted by distinct ID. Each entry includes the exact-case listed archive URL, driver, configuration hash, declared rights and available history. Additional categories such as devotionals and glossaries are preserved. Archive hashes are in the GetBible dependency inventory for the required subset. |
| [Engine and tools](inventory/engine.json) | SWORD 1.9.0, getBibleSword releases, PHP integration, existing VDM artifacts, hashes, and results of sample extractions. |
| [Historical QuotingPassages 1.2.1](inventory/quotingpassages-1.2.1.json) | Seven pinned, individually hashed installed files. Their projected text matched the published commentary at all 2,730 verse coordinates. The original release ZIP hash is unknown. |

## What the module audit found

The primary archives total 354,506,669 bytes. For every ZIP the audit checked the complete download, SHA-256, ZIP member CRCs, exact descriptor module ID, and presence of module data. GetBible abbreviations remain separate from the case-sensitive SWORD IDs. Per-module records contain the URL that worked, archive format, byte size, hash, upstream version, published version, and license field. The upstream catalog contains the individual configuration paths, hashes and history entries. Those history entries are descriptions. A retrievable older revision requires its files.

Five translations require the builders' Windows fallback. `Chamorro`, `FreMartin`, `GerLut1545` and `WEB` also have verified CrossWire Attic raw ZIPs, each with identical installed files after converting the Windows layout. `Cro`, published as `croatia`, was recovered from its Windows package. A download-only inventory of the current stable catalog would miss all five. Archive the original Windows bytes before unpacking the inner `data.zip`. Record any install-ready repack as a separate derivative.

The study builder approved and built 28 commentaries and 27 dictionaries on its December run. It retained the previous `Barnes` and `DutKant` outputs after text-decoding failures. Both remain dependencies. The publicly served November catalogs and the December build have the same 57 module IDs. The inventory includes the 52 study candidates skipped by that build and their recorded reasons. Current CrossWire `QuotingPassages` is version 2.0, while GetBible's published text is version 1.2.1.

The stable catalog includes two configurations declaring `BulCarigradNT`. The `eusebian.conf` file contains two separate IDs. The directory also lists 36 extra ZIP names with no matching active catalog ID. Both duplicate and unmatched records are preserved for inspection. Third-party SWORD repositories and arbitrary modules supplied by a user to a local extractor are outside the measured GetBible production set.

Of the 174 archives, 127 declare public domain, 18 use permission wording specific to CrossWire and five omit `DistributionLicense`. The other entries include GNU, Creative Commons and format-specific terms. Publishing the archive requires permission covering that module and its packaging. Keep the notices and review specific or missing grants before exposing the files through a public registry. [CrossWire's statement on mirroring](https://www.crosswire.org/pipermail/sword-devel/2013-January/038965.html)

## Run the inventory checks

Use Python 3.9 or newer. These commands use the standard library.

```sh
# Compare today's required IDs and aliases with the recorded scope.
python3 scripts/check_scope.py

# Verify the original ZIPs against the audit baseline. Omit the IDs to check all 174.
python3 scripts/verify.py KJV Cro MHCC StrongsGreek

# Check an existing directory containing case-sensitive ID.zip files, without network access.
python3 scripts/verify.py --directory ./restored-archives

# Generate the current stable catalog for comparison with the committed audit.
python3 scripts/catalog.py --output /tmp/crosswire-catalog.json
```

## Backup and recovery proposal

- [Monthly generic-package mirror](docs/monthly-mirror.md) explains how to record changes, publish immutable revisions and decide which packages may be public.
- [Switching GetBible to VDM](docs/using-the-mirror.md) identifies the acquisition paths, how to remove live CrossWire calls from scheduled builds, and how to validate the cutover.
- [Recovering the engine, builders and data](docs/continuity.md) distinguishes the software already available on VDM from the archives and offline tests still needed.

The repository's Apache license covers this project's original code and documentation. Module packages, engine source and release binaries retain their respective terms.
