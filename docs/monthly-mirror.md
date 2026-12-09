# Private CrossWire backup

The Python publisher runs monthly in GitHub Actions. VDM stores the original files, one generic package per upstream repository and SWORD module identity. Historical archives and alternate transport formats can share a package. Release software, repository metadata, and resumable checkpoints have separate packages. Existing GetBible builders continue to use their configured sources.

## Sources

Discovery starts with CrossWire's SWORD directory index and the installer master list. It scans the stable, beta, attic, Wycliffe, publisher-specific and historical module collections hosted by CrossWire. It inventories the available raw ZIP, Mac, Windows and archived layouts, including files that lack a current catalog entry. If the catalog identifies a module without a usable published ZIP, discovery follows its SWORD DataPath and preserves the configuration and individual installation files. Installed-data directories and configurations missing from a catalog are also inventoried. Empty upstream ZIP markers are recorded. The previous valid package remains recoverable.

The software scan covers the SWORD release server's source archives, patches, frontends, utilities, dependencies and installation media, including listed checksums and signatures. It avoids redundant expanded release trees where there is a corresponding archive. The original filenames, paths and provider names are recorded in the private checkpoint. External repositories operated on unrelated domains, upstream development-version-control history and private publisher material require their own sources. [CrossWire release server](https://crosswire.org/ftpmirror/pub/sword/) · [Installer master list](https://crosswire.org/ftpmirror/pub/sword/masterRepoList.conf)

## Change detection and versions

1. Read the latest private checkpoint and the current source listings. For each file, compare an upstream-published SHA-256 when available. An unchanged published digest allows reuse of the existing private archive.
2. When a source omits that digest, use its strong HTTP ETag and a conditional request. When the server confirms the same representation, reuse the previously verified SHA-256. File modification dates, weak ETags and the catalog file's hash alone cannot identify archive bytes. If the source provides neither a digest nor a usable validator, stream the body and compare it with the stored fingerprint.
3. For each new or changed download, compute SHA-256 while streaming once, and check any published SHA-256. Read the original module descriptor, including nested Windows installers. Store the original bytes. Confirm the stored digest and size using VDM's authenticated package-file metadata API. Repeated checks consult VDM metadata without re-downloading its archives.
4. Use the upstream version as the package version where available. A same-version replacement gets an immutable version with a full digest suffix, for example `1.2.1.repack-<sha256>`. A file without an upstream version uses `sha256-<sha256>`. Preserve the exact original version in the checkpoint even when URL-safe encoding is necessary. Source-origin and case-sensitive IDs distinguish modules with overlapping names.
5. Save immutable compressed checkpoints as `crosswire-backup-state/<snapshot>/state.json.gz`. A full, successful scan advances `last_complete`. Errors are recorded, independent files continue, prior versions stay available, and a failed scan does not advance that pointer. Each record identifies the source URL and its private package name, registry version, stored filename, checksum, and byte size. Records persist after an upstream withdrawal.

## Setup and operations

Under the GitHub repository's **Settings → Secrets and variables → Actions**, supply these values directly or make the organization values available to this repository.

| Setting | Value |
| --- | --- |
| `VDM_PACKAGES_USER` | VDM account with permission to write packages for the private `crosswire` owner. Accepts an Actions variable or secret. |
| `VDM_PACKAGES_TOKEN` | Actions secret containing that account's package-write token. The account must also be able to read its packages and file metadata. |
| `VDM_PACKAGES_URL` | Optional HTTPS origin. Defaults to `https://get.vastdevelopmentmethod.com`. |

The workflow requires an authenticated organization, owner profile, package-owner record or organization membership record to identify `crosswire` as private. It also checks that the publishing account can read a harmless probe file and that an anonymous reader cannot. If the token cannot read the owner's visibility through any of these endpoints, grant organization-read access alongside package-write access. The target owner is fixed to `crosswire`.

**Back up CrossWire** starts when its workflow first lands on `main`, retries an unsuccessful bootstrap when publisher changes land, and then runs at 02:27 UTC on the first day of each month. Use **Run workflow** for an immediate backup or discovery-only run. When a backup reaches its runner budget, it saves state and queues a continuation against the same cycle. A later manual retry can reuse a failed run's cycle ID. Successful backups, partial runs, source errors and empty placeholders are distinguished in the logs and the private state. PR CI uses local fixtures without VDM secrets.

Run these commands from the repository root. The publishing command expects the VDM account and token in the environment.

```sh
python3 -m unittest discover -s tests -v
python3 scripts/backup.py --list
python3 scripts/backup.py
```

## Recovery

Use the authenticated VDM package browser or list the `crosswire-backup-state` generic package versions. Read `state.json.gz` and select the snapshot identified by `last_complete`. Download the desired record from the Gitea generic endpoint using its recorded `package`, `registry_version`, and `filename`. Verify its `sha256` and `size`. For loose module files, rebuild their recorded `install_path` under one SWORD installation root. For Windows packages preserve the original ZIP and normalize its nested installer layout only when installing. The historical [engine recovery guide](continuity.md) describes how to test the restored library and tools. [Gitea generic registry](https://docs.gitea.com/usage/packages/generic/)
