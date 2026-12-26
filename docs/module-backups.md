# Module selection and recovery

## Which file should I use?

Use the module's package name, the SWORD version and the required filename. For example, the raw ZIP for NldOW 1.0 stays at `nldow/1.0/NldOW.zip`. A release of 1.1 adds `nldow/1.1/NldOW.zip` and leaves 1.0 available. Windows and macOS archives remain separate assets under the same package. The upstream collection stays in the catalog.

A version pin follows corrections to that version. A consumer that pins exact bytes must check the archive SHA-256 and approve a new digest after a real correction. Keep a separate copy if the original bytes must remain available indefinitely. Git history contains the backup code. The private registry stores the ZIPs.

## How a backup chooses a file

Each worker groups sources by package and filename before reading the archive. The matching embedded SWORD descriptor supplies the version, with the listing version as a fallback. Existing versionless module URLs remain usable. A new module with no declared version uses `unversioned`. Software and repository metadata retain their own naming conventions.

1. Validate the ZIP member paths and CRCs, module ID, configuration and presence of nonempty module data. Check Windows installers inside `data.zip`. Exclude placeholders, conflicting descriptors and archives missing the requested module. A corrupt download is a file error.
2. Compare candidates separately for each version and filename. Prefer regular collections, then beta, experimental and debug collections, then Attic and temporary sources. Include the previous verified publication in the comparison, even when its source has disappeared.
3. Within a tier, choose the newest upstream HTTP `Last-Modified` time. A tied, absent or invalid date with conflicting content preserves the verified copy. With no verified copy, the job reports an unresolved conflict. The runner's clock, upload order and ZIP entry dates never decide precedence.
4. Keep an identical file. If the archive SHA-256 differs, compare a second SHA-256 over the sorted normalized member paths and uncompressed file hashes. This includes descriptors and installer files. Entry order, timestamps and compression can change without affecting this comparison. The backup keeps the original ZIP bytes when the files match.
5. Publish a new upstream version or replace a verified older file only after the checks succeed. An upstream withdrawal never requests a package deletion.

When a ZIP is unavailable with HTTP 403, 404 or 410, the existing installed-file fallback still runs when discovery found an installation. These files share the same selection rules per filename. Large files retain ordered parts and a manifest when the registry rejects the full upload.

## What an operator should check

The monthly and manual **Back up CrossWire** workflow uses `VDM_PACKAGES_URL`, `VDM_PACKAGES_OWNER`, `VDM_PACKAGES_USER` and the secret `VDM_PACKAGES_TOKEN`. The account needs package read, upload and individual file deletion access. Use a single writer. The workflow serializes runs and lets an active replacement finish. Pushes to the backup workflow or Python scripts on `main` also start a backup.

Each run saves `backup-catalog.json` in the `crosswire-catalog` artifact for 75 days. The workflow reads the newest unexpired catalog from this repository on main by artifact creation time across all pages. If the latest catalog cannot be downloaded, the job stops to avoid reusing superseded references. Check `status`, `counts`, `failures` and `discovery_errors`. A rejected archive is recorded separately from an empty placeholder. The previous usable file remains in the registry. To inspect one module with jq, run

```sh
jq '.publications["nldow/1.0/NldOW.zip"]' backup-catalog.json
jq '.records[] | select(.package == "nldow") |
    {key, status, decision, selected_from, registry_version, sha256, source, archive_note}' backup-catalog.json
```

- `publications` records the verified asset for each clean package/version/filename, the selected source key, origin, source modification time and checksums.
- `records` retains each source URL and its own HTTP validators. For archived records, the top-level size and hash describe the stored file. If the source bytes differ, `source` carries their separate size and hashes for the next conditional check. `selected_from` identifies the source chosen for the publication.
- `content_sha256` describes installed content. Older records can lack this field. When a changed archive needs comparison, the worker downloads and verifies the original and computes its fingerprint.
- `metadata-only` means the ZIP changed but its files matched. `alternate` means another source won. `retained` and `ambiguous` preserve the previous selection. `replaced` means the registry confirmed the new contents.

### Old recovery catalogs

Existing `.repack-…` versions are read-only. The job does not promote, rename, recreate or remove them. An unchanged legacy record keeps its original reference. A later release can use its normal upstream version.

On the first upgrade, the workflow can also read an earlier complete catalog from the same repository and branch. Where a repack obscured a clean version's record, the job adopts the older metadata only when the clean file in the registry still matches both its SHA-256 and size. The earlier catalog supplies no files. A local run can pass an earlier trusted catalog using `--baseline` alongside `--catalog`.

If an existing file differs from all candidates and the job lacks a trusted baseline, it leaves the file alone and reports an error. Restore a verified catalog from a previous run before retrying. A changed non-module file that collides at a fixed version also fails safely.

## Replacement and interrupted runs

The [generic package API](https://docs.gitea.com/usage/packages/generic/) requires deleting a file before uploading a replacement under the same name. The URL can be briefly unavailable during this operation.

The worker downloads the old file, verifies both files, and stages the original as a temporary `sword-rollback-…` asset under the **same version**. It verifies that asset and rechecks the original before deleting just the target file. It verifies the uploaded size and SHA-256 before removing the temporary asset. Sibling files stay in place.

On failure, the worker reads the live state. It restores a missing file from the verified rollback asset, or recognizes a completed upload whose response was lost. If the registry is unreachable, keep the temporary asset and rerun after service returns. The next scan also checks previously published versions whose source was withdrawn or changed version. Unexpected third-party contents or inconsistent rollback assets stop recovery for that file. Inspect the registry and the last trusted catalog before retrying. Avoid a second writer during recovery.

## Local verification

Run from the repository root with Python 3.10 or later and OpenSSL. Tests use synthetic ZIPs, simulated source responses and a local HTTPS registry. They need no package credentials.

```sh
python3 -m unittest discover -s tests -v
```

To check upstream discovery without writing to the registry, run `python3 scripts/backup.py --list`. The workflow's dry run performs the same discovery check. Neither command simulates replacement.

If CrossWire explicitly lists a ZIP as **zero bytes**, denies access with HTTP 403, 404 or 410, and offers no installation fallback, the catalog records a placeholder and the HTTP status. The backup preserves any last verified archive and checks the source again next cycle. Unknown or positive sizes still require a successful download or a complete installed-file fallback.
