# Retiring the December 2026 module repacks

This is a one-time migration for the 32 archive pairs in the December 26 catalog. The monthly job continues to prohibit writes to legacy versions. The maintenance workflow shares the backup concurrency group. Only changes to the migration lock file trigger it.

## Scope and review

The lock identifies the original full set and a successful, current backup. The workflow downloads both catalogs from the specified runs on main and checks their exact SHA-256 values. It refuses to proceed if a more recent backup has superseded the reviewed inputs. A later run may have moved an active source back to a normal version while leaving an old registry entry behind. The original list keeps those entries in scope.

On the review branch, the job has only an audit step for registry access. It lists generic versions, checks every archive pair against its expected names, sizes and hashes, downloads the two files, and compares their installed contents. Any extra versions, unexpected assets, ambiguous decisions or unrecognized invalid modules stop the migration. The empty Didache Attic ZIP is excluded from selection. Its two directory entries contain no module data. The valid Didache 1.0 stays available. All other choices follow the [normal selection policy](../docs/module-backups.md).

The audit reports a plan digest covering the input, decisions, exact proposed recovery catalog and a reproducible rollback ZIP receipt. The receipt and digest are committed to [retirement.json](retirement.json). The review branch verifies them in a second read-only run. Only the reviewed digest on main enables changes. The workflow repeats the audit before creating a rollback copy. It never matches versions for deletion using a wildcard.

## Persistence and verification

1. Store byte-for-byte copies of the original and legacy ZIPs and the pre-migration catalog in a deterministic ZIP, split into 48 MiB parts under an existing private repository metadata version. Verify the uploaded parts and the full digest by downloading them. No new registry version is created.
2. Save the proposed catalog, decisions and private rollback location in the `retirement-checkpoint` workflow artifact. GitHub receives metadata only. Archive bytes stay in the private registry and the runner's temporary workspace.
3. Publish necessary changes with the normal verified file replacement mechanism. Keep all legacy entries until the clean catalog is published as `crosswire-catalog` and downloaded again for validation.
4. Verify the private rollback data, download and check all chosen ZIPs, and check the full inventory. Delete only each exact old file after confirming the expected clean file and the sole legacy asset. Confirm that each legacy version is gone, repeat the inventory and trigger a normal incremental backup.

## Interrupted run

Inspect the failed step and any reported differences first. Re-run the failed job on the same run after a transient error. It can reuse the checkpoint, recover an interrupted replacement and skip already retired entries. A changed registry file, lost rollback part or newer backup requires investigation. Do not bypass the checks.

For offline recovery, use the `recovery` field in [retirement.json](retirement.json) or the matching `recovery.json` in `retirement-checkpoint`. Download the listed assets from that private package and version, and concatenate them in the listed order. Check the combined size and SHA-256 before opening the ZIP. It contains `backup-catalog.json`, `original/` and `legacy/` with the archives indexed by package, upstream version and filename. The committed receipt remains available after GitHub expires the workflow artifacts. Keep those private registry assets for as long as rollback is required.
