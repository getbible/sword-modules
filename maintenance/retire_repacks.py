"""One-time, catalog-scoped retirement of legacy CrossWire module repacks."""

import argparse
import hashlib
import json
import os
import sys
import tempfile
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from pathlib import Path
from zipfile import ZipFile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from backup import save_catalog
from mirror_registry import RegistryError
from mirror_selection import choose, identity, location, reference, target
from mirror_transfer import inspect_archive
from retirement_backup import build_bundle, save_bundle
from retirement_store import RetirementRegistry


def digest(path):
    checksum = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            checksum.update(block)
    return checksum.hexdigest()


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def require(condition, message):
    if not condition:
        raise RegistryError(message)


def inventory(registry):
    """Count all generic repack versions in the configured owner, including uncataloged entries."""
    found, seen = set(), set()
    for page in range(1, 1001):
        status, data = registry._get(f"/api/v1/packages/{registry._owner}?type=generic&page={page}&limit=50")
        require(status == 200, f"cannot enumerate packages (HTTP {status})")
        rows = json.loads(data)
        require(isinstance(rows, list), "invalid package listing")
        if not rows:
            require(seen, "registry unexpectedly empty")
            return found
        for row in rows:
            pair = row["name"], row["version"]
            require(pair not in seen, "unstable package pagination")
            seen.add(pair)
            if ".repack-" in pair[1].lower():
                found.add(pair)
    raise RegistryError("registry pagination did not terminate")


def scope(catalog, frozen, count):
    require(catalog["status"] == "complete" and not catalog["failures"] and not catalog["discovery_errors"],
            "expected a successful source backup")
    jobs = {}
    for key, row in frozen["records"].items():
        if ".repack-" not in row.get("registry_version", ""):
            continue
        version = row["upstream_version"]
        require(row["kind"] == "module" and row["status"] == "archived" and row["key"] == key
                and row["checked_cycle"] == frozen["cycle"] and not row.get("manifest")
                and row["registry_version"] == version + ".repack-" + row["sha256"], "invalid legacy record")
        clean = {**row, "registry_version": version}
        name = location(clean)
        old = catalog["publications"][name]
        require(target(old) == target(clean) and name not in jobs and not old.get("manifest"),
                "ambiguous clean target " + name)
        jobs[name] = (old, row)
    require(len(jobs) == count and count > 0, "unexpected repack scope")
    return jobs


def download(registry, record, path):
    registry.download_file(*target(record), path, *identity(record))
    require((digest(path), path.stat().st_size) == identity(record), "download mismatch " + location(record))


def compare(registry, old, legacy, directory):
    registry.verify_pair(old, legacy)
    directory.mkdir()
    before, candidate = directory / "before.zip", directory / "candidate.zip"
    download(registry, old, before)
    download(registry, legacy, candidate)
    original = inspect_archive(legacy, before)
    incoming = inspect_archive(legacy, candidate)
    version = legacy["upstream_version"]
    require(original["content_sha256"] and original["upstream_version"] == version,
            "invalid clean module " + location(old))
    current = {**old, "content_sha256": original["content_sha256"]}
    source = {**legacy, "registry_version": version, "content_sha256": incoming["content_sha256"]}
    if not incoming["content_sha256"]:
        # The historical Didache Attic placeholder contains only two directories.
        with ZipFile(candidate) as archive:
            require(legacy.get("archive_note") and all(x.is_dir() and not x.file_size for x in archive.infolist()),
                    "unexpected invalid legacy module " + location(legacy))
        selected, decision = current, "rejected"
    else:
        require(incoming["upstream_version"] == version, "unexpected version " + location(legacy))
        winner, reason = choose([source], current)
        require(reason != "ambiguous", "unresolved source priority " + location(old))
        if winner is current:
            selected, decision = current, "retained"
        elif incoming["content_sha256"] == original["content_sha256"]:
            selected, decision = {**winner, "sha256": old["sha256"], "size": old["size"]}, "metadata-only"
        else:
            selected, decision = winner, "replaced"
    return selected, source, decision, before, candidate


def update_catalog(catalog, changes):
    """Advance every recovery pointer while preserving each origin's conditional HTTP identity."""
    updated = deepcopy(catalog)
    for name, (selected, source, decision, *_paths) in changes.items():
        updated["publications"][name] = selected
        active = updated["records"][source["key"]]
        if ".repack-" not in active.get("registry_version", ""):
            # A later backup may have already advanced the clean file and its source.
            require(decision == "retained", "legacy entry overtakes a newer source " + name)
            continue
        require(identity(active) == identity(source), "changed source record " + name)
        source = {**source, "checked_cycle": active["checked_cycle"], "validators": active["validators"]}
        if decision == "rejected":
            result = {**source, "status": "rejected", "decision": decision}
            del result["registry_version"]
        else:
            result = reference(source, selected, decision)
        updated["records"][source["key"]] = result

    for key, record in updated["records"].items():
        archive = record.get("last_archive")
        if archive and location(archive) in changes:
            selected = changes[location(archive)][0]
            archive.update(sha256=selected["sha256"], size=selected["size"])
        if record["status"] != "archived" or location(record) not in changes:
            continue
        selected, source = changes[location(record)][:2]
        if key != source["key"]:
            observed = {**record, **record.get("source", {})}
            observed.pop("source", None)
            decision = "unchanged" if key == selected["key"] else "alternate"
            updated["records"][key] = reference(observed, selected, decision)
    require(".repack-" not in json.dumps(updated), "unresolved legacy reference in proposed catalog")
    return updated


def audit(registry, catalog_path, jobs, directory, stage):
    expected = {target(legacy)[:2] for _, legacy in jobs.values()}
    found = inventory(registry)
    print(f"Registry inventory: {len(found)} repacks, {len(found - expected)} outside the approved set.")
    if found != expected:
        print("Unexpected module names:", sorted(package for package, _ in found - expected))
        print("Missing module names:", sorted(package for package, _ in expected - found))
        raise RegistryError("legacy inventory changed")
    with ThreadPoolExecutor(max_workers=4) as pool:
        tasks = {name: pool.submit(compare, registry, old, legacy, directory / str(i))
                 for i, (name, (old, legacy)) in enumerate(sorted(jobs.items()))}
        changes = {name: task.result() for name, task in tasks.items()}
    catalog = read(catalog_path)
    updated = update_catalog(catalog, changes)
    files, decisions = {}, {}
    for name, (selected, source, decision, before, candidate) in changes.items():
        files["original/" + name] = before
        files["legacy/" + name] = candidate
        decisions[name] = decision
        print(f"{name} {decision} {selected['sha256'][:12]}")
        if name == "nldow/1.0/NldOW.zip":
            with ZipFile(before) as first, ZipFile(candidate) as second:
                left, right = ({entry.filename for entry in archive.infolist() if not entry.is_dir()}
                               for archive in (first, second))
                changed = [Path(f).name for f in left | right if f not in left or f not in right
                           or first.read(f) != second.read(f)]
                print("NldOW members with changed bytes:", sorted(changed))
    print("Decisions:", dict(Counter(decisions.values())))
    save_catalog(stage / "backup-catalog.json", updated)
    anchor = catalog["records"]["crosswire/metadata/mods.d.tar.gz"]
    receipt = build_bundle(anchor, catalog_path, files, directory / "preview.zip")
    print("Recovery receipt:", json.dumps(receipt, sort_keys=True))
    plan = {"source": digest(catalog_path), "result": digest(stage / "backup-catalog.json"),
            "decisions": decisions, "recovery": receipt}
    save_catalog(stage / "plan.json", plan)
    print("Plan SHA-256:", digest(stage / "plan.json"), flush=True)
    return files


def verify_stage(stage, approval, source_path, receipt=None):
    require(approval and digest(stage / "plan.json") == approval, "unapproved retirement plan")
    plan = read(stage / "plan.json")
    require(plan["source"] == digest(source_path) and plan["result"] == digest(stage / "backup-catalog.json"),
            "checkpoint does not match the audited catalogs")
    if receipt is not None:
        require(receipt == plan["recovery"], "unexpected recovery receipt")
    return read(stage / "backup-catalog.json")["publications"]


def prepare(registry, source_path, jobs, stage, approval, receipt=None):
    with tempfile.TemporaryDirectory() as temp:
        files = audit(registry, source_path, jobs, Path(temp), stage)
        if not approval:
            return
        verify_stage(stage, approval, source_path, receipt)
        anchor = read(source_path)["records"]["crosswire/metadata/mods.d.tar.gz"]
        bundle = save_bundle(registry, anchor, source_path, files, Path(temp),
                             expected=read(stage / "plan.json")["recovery"])
        save_catalog(stage / "recovery.json", bundle)
        print("Verified private rollback bundle", bundle["sha256"], bundle["size"])


def verify_bundle(registry, bundle):
    checksum = hashlib.sha256()
    total = 0
    with tempfile.TemporaryDirectory() as temp:
        for filename in bundle["files"]:
            part = {**bundle, "filename": filename}
            info = registry.file_info(*target(part))
            require(info, "rollback part missing")
            path = Path(temp) / "part"
            download(registry, {**part, **info}, path)
            total += path.stat().st_size
            with path.open("rb") as stream:
                for block in iter(lambda: stream.read(1024 * 1024), b""):
                    checksum.update(block)
    require((checksum.hexdigest(), total) == identity(bundle), "rollback data changed")


def publish(registry, jobs, selected):
    """Resume interrupted writes only at approved original or replacement checksums."""
    for name, (old, legacy) in sorted(jobs.items()):
        choice = selected[name]
        require(target(choice) == target(old) and identity(choice) in (identity(old), identity(legacy)),
                "unrecognized selection " + name)
        live = registry.recover_file(*target(old))
        require(live and identity(live) in (identity(old), identity(choice)), "registry drift " + name)
        if identity(live) != identity(choice):
            registry.verify_pair(old, legacy)
            with tempfile.TemporaryDirectory() as temp:
                before, after = Path(temp) / "original", Path(temp) / "replacement"
                download(registry, old, before)
                download(registry, legacy, after)
                registry.replace_file(*target(choice), after, *identity(choice), before, live)
            print("Verified replacement", name, flush=True)
        registry.verify_pair(choice, legacy, missing_ok=True)


def retire(registry, jobs, selected):
    """The workflow confirms persistence of the clean catalog before this step."""
    def verify(name):
        choice, legacy = selected[name], jobs[name][1]
        present = registry.verify_pair(choice, legacy, missing_ok=True)
        with tempfile.TemporaryDirectory() as temp:
            download(registry, choice, Path(temp) / "selected.zip")
        return name, present

    with ThreadPoolExecutor(max_workers=4) as pool:
        confirmed = dict(pool.map(verify, jobs))
    pending = {target(jobs[name][1])[:2] for name, present in confirmed.items() if present}
    require(inventory(registry) == pending, "unexpected inventory before retirement")
    for name, present in sorted(confirmed.items()):
        if present:
            registry.retire(selected[name], jobs[name][1])
            print("Retired legacy version for", name, flush=True)
    remaining = inventory(registry)
    print(f"Verified {len(jobs)} clean files, {sum(confirmed.values())} retired, {len(remaining)} repacks remaining.")
    require(not remaining, "registry still contains legacy entries")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=("audit", "prepare", "publish", "retire"))
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    config = read(Path(__file__).with_name("retirement.json"))
    root, stage = args.directory, args.directory / "stage"
    source, frozen = root / "current/backup-catalog.json", root / "original/backup-catalog.json"
    require(digest(source) == config["current_sha256"] and digest(frozen) == config["original_sha256"],
            "input catalog changed")
    jobs = scope(read(source), read(frozen), config["count"])
    registry = RetirementRegistry(*(os.environ["VDM_PACKAGES_" + field] for field in ("URL", "USER", "TOKEN", "OWNER")))
    approval = config["plan_sha256"]
    if args.phase == "audit":
        prepare(registry, source, jobs, stage, None)
        if approval:
            verify_stage(stage, approval, source, config["recovery"])
        return
    require(os.getenv("GITHUB_REF") == "refs/heads/main" and approval, "expected reviewed main deployment")
    if args.phase == "prepare":
        prepare(registry, source, jobs, stage, approval, config["recovery"])
        return
    selected = verify_stage(stage, approval, source, config["recovery"])
    require(read(stage / "recovery.json") == config["recovery"], "recovery checkpoint changed")
    verify_bundle(registry, config["recovery"])
    if args.phase == "publish":
        publish(registry, jobs, selected)
    else:
        require(digest(root / "persisted/backup-catalog.json") == digest(stage / "backup-catalog.json"),
                "clean recovery catalog was not persisted")
        retire(registry, jobs, selected)


if __name__ == "__main__":
    main()
