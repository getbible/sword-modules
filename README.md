# CrossWire SWORD backup

This Python builder copies CrossWire's SWORD downloads into a Gitea or Forgejo generic package registry. It runs on the first day of each month at 02:27 UTC, on changes to the builder on main, and on demand.

## Run it

Configure these values under **Settings → Secrets and variables → Actions**.

| Name | Where | Value |
| --- | --- | --- |
| `VDM_PACKAGES_URL` | Variable | Registry base URL, defaults to `https://get.vastdevelopmentmethod.com` |
| `VDM_PACKAGES_OWNER` | Variable | Destination organization or user, defaults to `crosswire` |
| `VDM_PACKAGES_USER` | Variable or secret | Account with package access |
| `VDM_PACKAGES_TOKEN` | Secret | Account token with package read and write permissions |

On a fork, set the URL and owner to your own destination and enable Actions. Choose **Actions → Back up CrossWire → Run workflow** on the default branch. Leave **dry_run** off and **cycle** empty. Long runs continue automatically. Rerunning a failed job retries outstanding files. A new run checks the entire collection.

For local use, export the same four environment variables and run `python3 scripts/backup.py` with Python 3.10 or newer. Run `python3 scripts/backup.py --list` for a discovery summary without credentials. Tests run with `python3 -m unittest discover -s tests`.

## What gets backed up

The builder reads the [live CrossWire distribution](https://crosswire.org/ftpmirror/pub/) and [installer source list](https://crosswire.org/ftpmirror/pub/sword/masterRepoList.conf) each time. The [released catalog](inventory/crosswire-catalog.json) is a reference snapshot. It does not restrict discovery.

- CrossWire-hosted modules of every type, including released, beta, historical and staged collections. Every release of `SloKJV`, for example, goes into the same package named `slokjv`. Only the listed module ID determines the package name. The catalog records the source collection. Changes to its text, checksum, embedded description or version cannot rename the package. ZIP variants, descriptors, loose data for missing archives, uncatalogued files and repository indexes are included.
- SWORD engine sources, patches, utilities, frontends, dependencies, install media, JSword, BibleDesktop and SWORDWeb. Published checksum files and signatures are preserved.

A published SHA-256 or unchanged strong HTTP ETag can save a download. Otherwise the builder calculates SHA-256 while streaming the file once. It compares this with the registry's file metadata and uploads only missing or changed content. It keeps the upstream version when available, adds `.repack-<sha256>` when the same version and filename change, and uses `sha256-<digest>` for unversioned files. Previous releases remain in place.

## Recover a file

Download **crosswire-catalog** from a backup run and open `backup-catalog.json`. Look up the original URL or module in `records`. Each archived entry gives the package, registry version, filename, size and SHA-256. Download the file from the registry or use its generic package API. With the four variables above and the record's `package`, `registry_version`, `filename` and `sha256` set in the shell, run

```bash
curl -fS -u "$VDM_PACKAGES_USER:$VDM_PACKAGES_TOKEN" \
  "$VDM_PACKAGES_URL/api/packages/$VDM_PACKAGES_OWNER/generic/$package/$registry_version/$filename" \
  -o "$filename" && printf '%s  %s\n' "$sha256" "$filename" | sha256sum -c -
```

If the registry rejects a large upload, the same package version contains numbered 64 MiB pieces and a `.parts.json` manifest. Download those files, concatenate the pieces in manifest order and check the whole-file SHA-256. When a listed ZIP is unavailable, the builder tries the corresponding installed module. The catalog lists the ZIP under `unavailable_archives` and links to the original configuration and data files. Restore each file to its `install_path` under your SWORD directory. The next run retries the ZIP. Zero-byte files and empty module ZIPs are marked as placeholders with their exact bytes encoded in `empty_base64`.

The workflow reuses the previous catalog to speed up transfers. If it is missing, the builder compares downloads directly with registry checksums. A failed source is reported after the other sources have been processed. Keep a copy of the recovery catalog alongside your regular registry backups.
