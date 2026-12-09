#!/usr/bin/env python3
"""Back up the CrossWire SWORD repositories to the private VDM crosswire owner."""
import argparse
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

from mirror_catalogs import discover, package_name
from mirror_registry import Registry, RegistryError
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


def matches(stored, digest, size):
    return stored is not None and stored["sha256"] == digest and stored["size"] == size


def publish(registry, item, result, upstream):
    package, filename = item["package"], item["filename"]
    digest, size = result["sha256"], result["size"]
    version = version_name(upstream, digest)
    prior = registry.file_info(package, version, filename)
    if prior is None:
        try:
            registry.put_file(package, version, filename, result["path"], digest, size)
            return version
        except RegistryError:
            # A different archive can claim this version while our upload is in flight.
            prior = registry.file_info(package, version, filename)
            if prior is None:
                raise
    if matches(prior, digest, size):
        return version
    repack = version + ".repack-" + digest
    registry.put_file(package, repack, filename, result["path"], digest, size)
    return repack


def process_item(item, previous, registry):
    old = previous or {}
    # A change in mapping is a new destination even when the public URL is identical.
    reusable = old if (old.get("listed_package", old.get("package")), old.get("filename")) == (item["package"], item["filename"]) else None
    with tempfile.TemporaryDirectory(prefix="sword-backup-") as temporary:
        result = acquire(item, reusable, Path(temporary))
        if result["unchanged"] and old.get("status") == "archived":
            info = registry.file_info(old["package"], old["registry_version"], old["filename"])
            if info is None:
                result = acquire(item, None, Path(temporary))
            elif not matches(info, old["sha256"], old["size"]):
                raise RegistryError("stored checksum or size differs from the verified checkpoint")
        item = dict(item)
        ids = old.get("module_ids", []) if result["unchanged"] else result.get("module_ids", [])
        if item["kind"] == "module" and len(ids) == 1 and item.get("module") != ids[0]:
            item["listed_package"] = item["package"]
            item["listed_module"] = item.get("module")
            item["module"] = ids[0]
            item["package"] = package_name(item["origin"], ids[0])
        # Read version from the original module descriptor when available. A listing for
        # the current release can also advertise archives created years earlier.
        version = result.get("upstream_version") or item.get("version")
        embedded = (result.get("upstream_version") if item["kind"] == "module" and ids else None)
        if result["unchanged"]:
            embedded = old.get("embedded_version")
            version = embedded or item.get("version")
        record = dict(item)
        for key in ("path", "data"):
            record.pop(key, None)
        record.update(sha256=result["sha256"], size=result["size"],
                      validators=result.get("validators", {}), upstream_version=version)
        record["embedded_version"] = embedded
        for field in ("archive_note", "module_ids"):
            value = old.get(field) if result["unchanged"] else result.get(field)
            if value:
                record[field] = value
        placeholder = old.get("placeholder") if result["unchanged"] else result.get("placeholder")
        if placeholder:
            record.update(status="placeholder", placeholder=placeholder)
            if old.get("status") == "archived":
                record["last_archive"] = {k: old[k] for k in ("package", "registry_version", "filename", "sha256", "size")}
            elif old.get("last_archive"):
                record["last_archive"] = old["last_archive"]
            return record, "placeholder"
        if result["unchanged"] and old.get("upstream_version") == version:
            record.update(status="archived", registry_version=old["registry_version"])
            return record, "unchanged"
        if result["unchanged"]:
            # Same bytes with a new catalog-only version still need the new package coordinate.
            result = acquire(item, None, Path(temporary))
            if (result["sha256"], result["size"]) != (record["sha256"], record["size"]):
                raise ValueError("upstream changed between version lookup and transfer; retry this item")
        revision = publish(registry, item, result, version)
        record.update(status="archived", registry_version=revision)
        same = old.get("sha256") == result["sha256"] and old.get("registry_version") == revision
        return record, "unchanged" if same else "archived"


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


def restore_state(registry, cycle):
    state = registry.load_latest_state()
    if state is None:
        state = {"schema": 1, "records": {}, "last_complete": None}
    if state.get("schema") != 1 or not isinstance(state.get("records"), dict):
        raise ValueError("unrecognized backup checkpoint")
    if state.get("cycle") != cycle:
        state.update(cycle=cycle, started_at=now(), failures={}, counts={})
    return state


def checkpoint(registry, state, status):
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ") + "-" + uuid.uuid4().hex[:8]
    state.update(status=status, saved_at=now())
    if status == "complete":
        state["last_complete"] = stamp
    registry.save_state(state, stamp)


def run_backup(registry, items, errors, cycle, workers, deadline):
    state = restore_state(registry, cycle)
    records, failures = state["records"], state["failures"]
    totals = Counter(state["counts"])
    state["discovery_errors"] = errors
    state["discovered"] = len(items)
    # Re-runs in the same cycle may repair previously failed items. Leave failures in
    # the queue after untouched work so a persistent upstream error cannot starve it.
    todo = [key for key in sorted(items) if records.get(key, {}).get("checked_cycle") != cycle
            or records[key].get("url") != items[key]["url"] or records[key].get("version") != items[key].get("version")]
    todo.sort(key=lambda k: (k in failures, items[k]["origin"] != "crosswire",
                             items[k]["kind"] not in {"catalog", "module", "module-file"}))
    completed = 0
    since_save = time.monotonic()
    inflight = {}
    pos = 0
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
                    print(f"Backup failed for {key}: {exc}", file=sys.stderr, flush=True)
                else:
                    failures.pop(key, None)
                    record["checked_cycle"] = cycle
                    records[key] = record
                    totals[status] += 1
                completed += 1
            if time.monotonic() - since_save >= 900:
                state["counts"] = dict(totals)
                checkpoint(registry, state, "in-progress")
                since_save = time.monotonic()
                print(f"Verified {sum(totals.values())} inputs in this cycle", flush=True)
    if not errors:
        state["absent_from_catalogs"] = sorted(records.keys() - items.keys())
        for key in set(failures) - items.keys():
            del failures[key]
    state["counts"] = dict(totals)
    pending = any(key not in failures for key in todo[pos:])
    status = "in-progress" if pending else "incomplete" if errors or failures else "complete"
    checkpoint(registry, state, status)
    print(f"Backup {status}. Discovered {len(items)}. Archived {totals['archived']}. "
          f"Unchanged {totals['unchanged']}. Empty placeholders {totals['placeholder']}. "
          f"Source errors {len(errors)}. File errors {len(failures)}.", flush=True)
    if pending and completed == 0:
        raise RuntimeError("time budget exhausted before processing any files")
    return status


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--list", action="store_true", help="discover sources without credentials or uploads")
    parser.add_argument("--workers", type=int, default=3, choices=range(1, 9), metavar="1-8")
    parser.add_argument("--time-budget", type=int, default=16200, metavar="SECONDS",
                        help="stop scheduling new downloads after this many seconds")
    args = parser.parse_args()
    if args.time_budget < 1:
        parser.error("--time-budget must be positive")
    deadline = time.monotonic() + args.time_budget
    registry = None
    if not args.list:
        registry = Registry(os.environ.get("VDM_PACKAGES_URL") or "https://get.vastdevelopmentmethod.com",
                            os.environ.get("VDM_PACKAGES_USER", ""), os.environ.get("VDM_PACKAGES_TOKEN", ""))
        registry.check_private()
    items, errors = inventory()
    print(json.dumps(dict(sorted(Counter(item["origin"] for item in items.values()).items())), indent=2))
    for error in errors:
        print("Discovery: " + error, file=sys.stderr)
    if args.list:
        print(f"Discovered {len(items)} inputs. Source errors: {len(errors)}.")
        return int(bool(errors))
    cycle = os.environ.get("BACKUP_CYCLE") or uuid.uuid4().hex
    status = run_backup(registry, items, errors, cycle, args.workers, deadline)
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
