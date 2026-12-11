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
from collections import Counter
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from datetime import datetime, timezone
from pathlib import Path
from urllib.error import HTTPError

from mirror_catalogs import discover, installed_files
from mirror_registry import Registry, RegistryConflict, RegistryError
from mirror_parts import PART_SIZE, manifest_name, parts_present, put_parts
from mirror_software import discover_software
from mirror_transfer import acquire


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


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
    digest, size = record["sha256"], record["size"]
    package, filename = record["package"], record["filename"]
    version = version_name(record["upstream_version"], digest)
    for revision in (version, version + ".repack-" + digest):
        record["registry_version"] = revision
        args = package, revision, filename
        try:
            if size > PART_SIZE and parts_present(registry, *args, digest, size):
                record["manifest"] = manifest_name(filename, digest)
                return "unchanged"
            uploaded = registry.put_file(*args, path, digest, size)
            return "archived" if uploaded else "unchanged"
        except RegistryConflict:
            if revision != version:
                raise
        except RegistryError as exc:
            # Some proxies close a large request before returning a response.
            if size <= PART_SIZE or exc.status not in (0, 413, 502, 504, 520, 522, 524):
                raise
            put_parts(registry, *args, path, digest, size)
            record["manifest"] = manifest_name(filename, digest)
            return "archived"


def process_item(item, previous, registry):
    old = previous or {}
    if (old.get("package"), old.get("filename")) != (item["package"], item["filename"]):
        old = {}
    with tempfile.TemporaryDirectory(prefix="sword-backup-") as temporary:
        directory = Path(temporary)
        result = acquire(item, old or None, directory)
        if result["unchanged"]:
            if old.get("placeholder"):
                return old, "placeholder"
            if (old.get("embedded_version") or old.get("version") == item.get("version")) and stored(registry, old):
                return {**old, "validators": result["validators"]}, "unchanged"
            # The destination file disappeared, or the catalog assigned a new version.
            result = acquire(item, None, directory)

        record = dict(item)
        record.pop("installation", None)
        embedded = result.get("upstream_version")
        record.update(sha256=result["sha256"], size=result["size"], validators=result["validators"],
                      embedded_version=embedded, upstream_version=embedded or item.get("version"))
        for field in ("archive_note", "module_ids", "placeholder"):
            if result.get(field):
                record[field] = result[field]
        if record.get("placeholder"):
            # Preserve the actual empty source in the catalog without creating an empty module release.
            record["status"] = "placeholder"
            record["empty_base64"] = base64.b64encode(result["path"].read_bytes()).decode("ascii")
            if old.get("status") == "archived":
                record["last_archive"] = {k: old[k] for k in ("package", "registry_version", "filename",
                                                              "sha256", "size", "manifest") if k in old}
            elif old.get("last_archive"):
                record["last_archive"] = old["last_archive"]
            return record, "placeholder"
        status = publish(registry, record, result["path"])
        record["status"] = "archived"
        return record, status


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
    # Older catalogs recorded the confirmation time for the run as a whole.
    for record in catalog["records"].values():
        if record.get("status") == "archived" and record.get("checked_cycle") == catalog.get("cycle"):
            record.setdefault("first_verified_at", catalog.get("updated_at"))
            record.setdefault("last_verified_at", catalog.get("updated_at"))
            record.setdefault("backed_up_at", None)
    if catalog.get("cycle") != cycle:
        catalog.update(cycle=cycle, failures={}, counts={})
    return catalog


def record_backup(record, previous, status):
    stamp = now()
    record["checked_at"] = stamp
    history = list(previous.get("previous_backups", []))
    identity = ("package", "registry_version", "filename", "sha256")
    same = all(previous.get(field) == record.get(field) for field in identity)
    if previous.get("status") == "archived" and not same:
        fields = identity + ("size", "manifest", "backed_up_at", "first_verified_at", "last_verified_at")
        history.append({field: previous[field] for field in fields if field in previous})
    if record["status"] == "archived":
        prior = previous if same else {}
        for index, entry in enumerate(history):
            if all(entry.get(field) == record.get(field) for field in identity):
                prior = history.pop(index)
                break
        record["backed_up_at"] = stamp if status == "archived" else prior.get("backed_up_at")
        record["first_verified_at"] = prior.get("first_verified_at") or stamp
        record["last_verified_at"] = stamp
    if history:
        record["previous_backups"] = history
    else:
        record.pop("previous_backups", None)


def save_catalog(path, catalog):
    catalog["updated_at"] = now()
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(catalog, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    temporary.replace(path)


def run_backup(registry, items, errors, cycle, workers, deadline, path):
    state = load_catalog(path, cycle)
    records, failures = state["records"], state["failures"]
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

    with ThreadPoolExecutor(max_workers=workers) as pool:
        while inflight or pos < len(todo):
            while pos < len(todo) and len(inflight) < workers and time.monotonic() < deadline:
                key = todo[pos]
                pos += 1
                inflight[pool.submit(process_item, items[key], records.get(key), registry)] = key
            if not inflight:
                break
            done, _ = wait(inflight, return_when=FIRST_COMPLETED)
            for task in done:
                key = inflight.pop(task)
                try:
                    record, status = task.result()
                except Exception as exc:
                    failures[key] = str(exc)
                    item = items[key]
                    if (item["kind"] == "module" and item.get("installation")
                            and isinstance(exc, HTTPError) and exc.code in (403, 404, 410)):
                        try:
                            files = installed_files(item)
                        except Exception as error:
                            failures[key] += f", installed files unavailable: {error}"
                        else:
                            state["unavailable_archives"][key] = {
                                "url": item["url"], "http_status": exc.code, "files": sorted(files),
                            }
                            print(f"{key} returned HTTP {exc.code}. Backing up {len(files)} installed files.", flush=True)
                            failures.pop(key)
                            for file_key, source in files.items():
                                if file_key not in items:
                                    items[file_key] = source
                                    if records.get(file_key, {}).get("checked_cycle") != cycle:
                                        todo.append(file_key)
                    if key in failures:
                        print(f"Backup failed for {key}: {failures[key]}", file=sys.stderr, flush=True)
                else:
                    failures.pop(key, None)
                    record_backup(record, records.get(key, {}), status)
                    record["checked_cycle"] = cycle
                    records[key] = record
                    totals[status] += 1
                completed += 1
            if completed % 50 < len(done):
                checkpoint()
                print(f"Processed {completed}/{len(todo)}. New {totals['archived']}. Errors {len(failures)}.", flush=True)
    if not errors:
        state["absent_from_catalogs"] = sorted(records.keys() - items.keys())
        for key in set(failures) - items.keys():
            del failures[key]
    state["discovered"] = len(items) - len(state["unavailable_archives"])
    pending = any(key not in failures for key in todo[pos:])
    status = "in-progress" if pending else "incomplete" if errors or failures else "complete"
    state["status"] = status
    if status == "complete":
        state["last_complete"] = now()
    checkpoint()
    print(f"Backup {status}. Discovered {state['discovered']}. Archived {totals['archived']}. "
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
    status = run_backup(registry, items, errors, cycle, args.workers, deadline, args.catalog)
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
