#!/usr/bin/env python3
"""Back up CrossWire SWORD modules."""
import argparse
import base64
import hashlib
import json
import os
import re
import sys
import tempfile
import time
import uuid
from collections import Counter, defaultdict
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from pathlib import Path
from urllib.error import HTTPError

from mirror_catalogs import discover, installed_files
from mirror_registry import Registry, RegistryConflict, RegistryError
from mirror_parts import PART_SIZE, manifest_name, parts_present, put_parts
from mirror_selection import decide, identity, location, migrate, publication, reference, seed_originals, target
from mirror_software import discover_software
from mirror_transfer import acquire


def version_name(upstream, digest):
    if not upstream:
        return "sha256-" + digest
    if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,95}", upstream):
        return upstream
    # Keep a readable prefix and disambiguate versions that normalize identically.
    prefix = re.sub(r"[^A-Za-z0-9._-]+", "-", upstream).strip(".-_")[:64] or "version"
    return prefix + "-" + hashlib.sha256(upstream.encode()).hexdigest()[:16]


def stored(registry, record):
    args = record["package"], record["registry_version"], record["filename"]
    if record.get("manifest"):
        return parts_present(registry, *args, record["sha256"], record["size"])
    info = registry.file_info(*args)
    if info is None:
        return False
    if (info["sha256"], info["size"]) != (record["sha256"], record["size"]):
        raise RegistryError("stored file differs from its catalog checksum or size")
    return True


def publish(registry, record, path):
    """Initial publication only. A collision must never invent another version."""
    digest, size = identity(record)
    args = target(record)
    try:
        if size > PART_SIZE and parts_present(registry, *args, digest, size):
            record["manifest"] = manifest_name(record["filename"], digest)
            return "unchanged"
        return "archived" if registry.put_file(*args, path, digest, size) else "unchanged"
    except RegistryError as exc:
        # Some proxies close a large request before returning a response.
        if size <= PART_SIZE or exc.status not in (0, 413, 502, 504, 520, 522, 524):
            raise
        put_parts(registry, *args, path, digest, size)
        record["manifest"] = manifest_name(record["filename"], digest)
        return "archived"


def observe(item, previous, directory):
    old = previous or {}
    if (old.get("package"), old.get("filename")) != (item["package"], item["filename"]):
        old = {}
    # A mirror can serve different bytes from the selected file in the registry.
    upstream = {**old, **old.get("source", {})}
    try:
        result = acquire(item, upstream or None, directory)
    except HTTPError as exc:
        # Some withdrawn ZIPs are listed as exactly zero bytes and deny GET.
        # Record the observation without claiming a download or suppressing retries.
        if (item["kind"] != "module" or item.get("installation")
                or item.get("listed_bytes") != 0 or exc.code not in (403, 404, 410)):
            raise
        result = {"unchanged": False, "path": None, "placeholder": "listed zero-byte module archive",
                  "size": 0, "sha256": None, "validators": {}, "http_status": exc.code}
    if result["unchanged"]:
        embedded = old.get("embedded_version")
        if old.get("placeholder") or ".repack-" in old.get("registry_version", ""):
            return {**old, "validators": result["validators"]}, None
        if not embedded and old.get("version") != item.get("version"):
            result = acquire(item, None, directory)
        else:
            result = {**upstream, **result, "upstream_version": embedded}

    record = {k: v for k, v in item.items() if k != "installation"}
    embedded = result.get("upstream_version")
    record.update(sha256=result["sha256"], size=result["size"], validators=result["validators"],
                  embedded_version=embedded, upstream_version=embedded or item.get("version"))
    for field in ("archive_note", "module_ids", "placeholder", "content_sha256"):
        if result.get(field):
            record[field] = result[field]
    if item["kind"] == "module-file" and not record["size"] and old.get("size"):
        record["archive_note"] = "empty replacement for a nonempty installed module file"
    if record.get("placeholder") or record.get("archive_note"):
        record["status"] = "placeholder" if record.get("placeholder") else "rejected"
        if result.get("http_status"):
            record["http_status"] = result["http_status"]
            record.pop("sha256")
        elif record.get("placeholder"):
            record["empty_base64"] = base64.b64encode(result["path"].read_bytes()).decode("ascii")
        if old.get("status") == "archived":
            record["last_archive"] = {k: old[k] for k in ("package", "registry_version", "filename",
                                                          "sha256", "size", "manifest") if k in old}
        elif old.get("last_archive"):
            record["last_archive"] = old["last_archive"]
    else:
        if item["kind"] == "module-file":
            record["content_sha256"] = record["sha256"]
        if item["kind"] in ("module", "module-file") and not record["upstream_version"]:
            # Keep existing versionless URLs on upgrade, never mint a new digest version for a module.
            existing = old.get("registry_version") if not old.get("upstream_version") else None
            record["registry_version"] = existing or "unversioned"
        else:
            record["registry_version"] = version_name(record["upstream_version"], record["sha256"])
        if result["unchanged"] and old.get("manifest"):
            record["manifest"] = old["manifest"]
    return record, result["path"]


def process_group(items, records, publications, registry):
    """Resolve all origins together, after reading the versions inside their ZIPs."""
    outcomes, updates, paths = {}, {}, {}
    candidates = defaultdict(list)
    with tempfile.TemporaryDirectory(prefix="sword-backup-") as temporary:
        directory = Path(temporary)

        def materialize(record):
            key = record["key"]
            if paths[key] is None:
                result = acquire(items[key], None, directory)
                if identity(result) != identity(record) or result.get("archive_note") or result.get("placeholder"):
                    raise RegistryError("upstream changed or failed validation during selection")
                if result.get("content_sha256"):
                    record["content_sha256"] = result["content_sha256"]
                paths[key] = result["path"]
            return paths[key]

        def upload(record):
            if record.get("manifest") and stored(registry, record):
                return publication(record), "unchanged"
            status = publish(registry, record, materialize(record))
            return publication(record), status

        for key, item in items.items():
            try:
                record, paths[key] = observe(item, records.get(key), directory)
                if record.get("status") in ("placeholder", "rejected"):
                    outcomes[key] = record, record["status"]
                elif ".repack-" in record["registry_version"].lower():
                    # No promotion, recreation, repair or removal of legacy repacks.
                    if not records.get(key) or paths[key] is not None or not stored(registry, record):
                        raise RegistryError("legacy repack is read-only")
                    outcomes[key] = record, "unchanged"
                elif item["kind"] in ("module", "module-file"):
                    candidates[location(record)].append(record)
                else:
                    status = "unchanged"
                    if paths[key] is not None or not stored(registry, record):
                        status = publish(registry, record, materialize(record))
                    outcomes[key] = {**record, "status": "archived"}, status
            except Exception as exc:
                outcomes[key] = exc

        for name, options in candidates.items():
            try:
                selected, decision = decide(registry, options, publications.get(name), directory,
                                            materialize, upload)
                updates[name] = selected
                for record in options:
                    key = record["key"]
                    chosen = key == selected["key"]
                    result = reference(record, selected, decision if chosen else "alternate")
                    status = decision if chosen and decision in ("archived", "replaced") else "unchanged"
                    outcomes[key] = result, status
                if decision in ("ambiguous", "replaced", "metadata-only"):
                    print(f"{name} {decision}. Keeping {selected['key']}.", flush=True)
            except Exception as exc:
                for record in options:
                    outcomes[record["key"]] = exc
    return outcomes, updates


def inventory():
    items = {}
    errors = []
    for get_items in (discover, discover_software):
        try:
            found, problems = get_items()
        except Exception as exc:
            errors.append(f"{get_items.__module__}: {exc}")
            continue
        errors.extend(problems)
        for item in found:
            key = item["key"]
            if key in items and items[key] != item:
                errors.append("conflicting discovery records for " + key)
            else:
                items[key] = item
    if not items:
        errors.append("discovery produced no backup inputs")
    return items, sorted(set(errors))


def load_catalog(path, cycle):
    try:
        catalog = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(catalog, dict) or not isinstance(catalog.get("records"), dict):
            raise ValueError("invalid catalog")
    except (OSError, ValueError):
        catalog = {"records": {}}
    # Keep the hashes and HTTP validators when reusing an older catalog.
    catalog.pop("last_complete", None)
    catalog.pop("updated_at", None)
    for record in catalog["records"].values():
        for field in ("checked_at", "backed_up_at", "first_verified_at", "last_verified_at", "previous_backups"):
            record.pop(field, None)
    if "publications" not in catalog:
        catalog["publications"] = migrate(catalog["records"])
    if catalog.get("cycle") != cycle:
        catalog.update(cycle=cycle, failures={}, counts={})
    return catalog


def save_catalog(path, catalog):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(catalog, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    temporary.replace(path)


def run_backup(registry, items, errors, cycle, workers, deadline, path, baseline=None):
    state = load_catalog(path, cycle)
    records, failures = state["records"], state["failures"]
    if baseline is not None:
        earlier = json.loads(baseline.read_text(encoding="utf-8"))
        seed_originals(records, state["publications"], earlier["records"], registry)
    totals = Counter(state["counts"])
    state["status"] = "in-progress"
    state["discovery_errors"] = errors
    state["discovered"] = len(items)
    state["unavailable_archives"] = {}
    # Re-runs in the same cycle may repair previously failed items. Leave failures in
    # the queue after untouched work so a persistent upstream error cannot starve it.
    todo = [key for key in sorted(items) if records.get(key, {}).get("checked_cycle") != cycle
            or records[key].get("url") != items[key]["url"] or records[key].get("version") != items[key].get("version")
            or records[key].get("package") != items[key]["package"]]
    todo.sort(key=lambda k: (k in failures, items[k]["origin"] != "crosswire",
                             items[k]["kind"] not in {"catalog", "module", "module-file"}))
    # Different origins may address the same registry file, even when their
    # listing versions differ. The embedded version is known only after acquire.
    groups = defaultdict(list)
    for key in todo:
        item = items[key]
        groups[item["package"], item["filename"]].append(key)
    # Resolve dynamically discovered installation files alongside listed ones,
    # after every ZIP has had the chance to trigger an installed-files fallback.
    todo = [keys for keys in groups.values() if items[keys[0]]["kind"] == "module"]
    deferred = {pair: keys for pair, keys in groups.items() if items[keys[0]]["kind"] != "module"}
    completed = 0
    inflight = {}
    pos = 0
    written = False

    def checkpoint():
        nonlocal written
        state["counts"] = dict(totals)
        save_catalog(path, state)
        if not written and os.getenv("GITHUB_OUTPUT"):
            with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as stream:
                print("catalog_written=true", file=stream)
        written = True

    def accept(key, result):
        if not isinstance(result, Exception):
            record, status = result
            failures.pop(key, None)
            record["checked_cycle"] = cycle
            records[key] = record
            totals[status] += 1
            return
        failures[key] = str(result)
        item = items[key]
        if (item["kind"] == "module" and item.get("installation")
                and isinstance(result, HTTPError) and result.code in (403, 404, 410)):
            try:
                files = installed_files(item)
            except Exception as error:
                failures[key] += f", installed files unavailable: {error}"
            else:
                state["unavailable_archives"][key] = {
                    "url": item["url"], "http_status": result.code, "files": sorted(files),
                }
                print(f"{key} returned HTTP {result.code}. Backing up {len(files)} installed files.", flush=True)
                failures.pop(key)
                for file_key, source in files.items():
                    if file_key not in items:
                        items[file_key] = source
                        if records.get(file_key, {}).get("checked_cycle") != cycle:
                            pair = source["package"], source["filename"]
                            deferred.setdefault(pair, []).append(file_key)
                return
        print(f"Backup failed for {key}: {failures[key]}", file=sys.stderr, flush=True)

    with ThreadPoolExecutor(max_workers=workers) as pool:
        while inflight or pos < len(todo) or deferred:
            if not inflight and pos == len(todo):
                todo.extend(deferred.values())
                deferred.clear()
            while pos < len(todo) and len(inflight) < workers and time.monotonic() < deadline:
                keys = todo[pos]
                pos += 1
                batch = {key: items[key] for key in keys}
                future = pool.submit(process_group, batch, records, state["publications"], registry)
                inflight[future] = keys
            if not inflight:
                break
            done, _ = wait(inflight, return_when=FIRST_COMPLETED)
            before = completed
            for task in done:
                keys = inflight.pop(task)
                try:
                    results, updates = task.result()
                except Exception as exc:
                    results = dict.fromkeys(keys, exc)
                else:
                    state["publications"].update(updates)
                for key in keys:
                    accept(key, results[key])
                    completed += 1
            if completed // 50 != before // 50:
                checkpoint()
                print(f"Processed {completed}/{len(items)}. New {totals['archived']}. "
                      f"Replaced {totals['replaced']}. Errors {len(failures)}.", flush=True)
    if not errors:
        state["absent_from_catalogs"] = sorted(records.keys() - items.keys())
        for key in set(failures) - items.keys():
            del failures[key]
    state["discovered"] = len(items) - len(state["unavailable_archives"])
    pending = any(key not in failures for group in todo[pos:] + list(deferred.values()) for key in group)
    # A worker killed after DELETE may never see the same candidate again.
    # Also check retired versions and unavailable or withdrawn sources for
    # rollback assets. Healthy publications cost no extra request.
    if not pending:
        checked = {location(r) for r in records.values() if r.get("checked_cycle") == cycle
                   and r.get("status") == "archived"}
        for name, row in state["publications"].items():
            if name in checked:
                continue
            try:
                registry.recover_file(*target(row))
            except Exception as exc:
                failures["recovery/" + name] = str(exc)
                print(f"Recovery failed for {name}: {exc}", file=sys.stderr, flush=True)
    status = "in-progress" if pending else "incomplete" if errors or failures else "complete"
    state["status"] = status
    checkpoint()
    print(f"Backup {status}. Discovered {state['discovered']}. Archived {totals['archived']}. "
          f"Replaced {totals['replaced']}. Rejected {totals['rejected']}. "
          f"Unchanged {totals['unchanged']}. Empty placeholders {totals['placeholder']}. "
          f"Source errors {len(errors)}. File errors {len(failures)}.", flush=True)
    if pending and completed == 0:
        raise RuntimeError("time budget exhausted before processing any files")
    return status


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--list", action="store_true", help="discover sources without credentials or uploads")
    parser.add_argument("--catalog", type=Path, default=Path("backup-catalog.json"),
                        help="local transfer catalog for incremental runs and recovery")
    parser.add_argument("--baseline", type=Path, help="earlier trusted catalog for missing original version metadata")
    parser.add_argument("--workers", type=int, default=5, choices=range(1, 9), metavar="1-8")
    parser.add_argument("--time-budget", type=int, default=16200, metavar="SECONDS",
                        help="stop scheduling new downloads after this many seconds")
    args = parser.parse_args()
    if args.time_budget < 1:
        parser.error("--time-budget must be positive")
    deadline = time.monotonic() + args.time_budget
    registry = None
    if not args.list:
        required = ("VDM_PACKAGES_URL", "VDM_PACKAGES_USER", "VDM_PACKAGES_TOKEN", "VDM_PACKAGES_OWNER")
        missing = [name for name in required if not os.getenv(name)]
        if missing:
            parser.error("Missing environment variables: " + ", ".join(missing))
        registry = Registry(*(os.environ[name] for name in required))
    items, errors = inventory()
    print(json.dumps(dict(sorted(Counter(item["origin"] for item in items.values()).items())), indent=2))
    for error in errors:
        print("Discovery: " + error, file=sys.stderr)
    if args.list:
        print(f"Discovered {len(items)} inputs. Source errors: {len(errors)}.")
        return int(bool(errors))
    cycle = os.environ.get("BACKUP_CYCLE") or uuid.uuid4().hex
    status = run_backup(registry, items, errors, cycle, args.workers, deadline, args.catalog, args.baseline)
    output = os.environ.get("GITHUB_OUTPUT")
    if output:
        with open(output, "a", encoding="utf-8") as stream:
            print("pending=" + ("true" if status == "in-progress" else "false"), file=stream)
    return int(status == "incomplete")


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, RuntimeError, ValueError) as exc:
        sys.exit(f"Backup could not finish: {exc}")
