#!/usr/bin/env python3
"""Compare the inventory with the live builder maps and published study catalogs."""
import argparse
import json
import sys
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPException
from pathlib import Path
from urllib.parse import quote
from urllib.request import Request, urlopen

INVENTORY = Path(__file__).resolve().parents[1] / "inventory/getbible-modules.json"
RAW = "https://raw.githubusercontent.com/getbible"
BUILDERS = ("v2_builder", "v3_builder")
STUDY = {"commentaries": "commentary", "dictionaries": "dictionary"}


def read_json(url):
    try:
        request = Request(url, headers={"User-Agent": "getbible-sword-modules/scope-check"})
        with urlopen(request, timeout=45) as response:
            return json.load(response)
    except (OSError, HTTPException, ValueError) as exc:
        raise ValueError(f"cannot read {url}: {exc}") from exc


def add(mapping, key, alias, status=None):
    if not all(isinstance(value, str) and value.strip() for value in (*key, alias)):
        raise ValueError(f"invalid module identifier or alias: {key!r}, {alias!r}")
    if key in mapping:
        raise ValueError(f"duplicate module for builder: {key!r}")
    mapping[key] = (alias, status)


def from_inventory(path):
    scope = {}
    for row in json.loads(path.read_text(encoding="utf-8"))["modules"]:
        for builder, alias in row["consumers"].items():
            add(scope, (builder, row["kind"], row["id"]), alias, row.get("publication_status"))
    if not scope:
        raise ValueError("inventory has no module mappings")
    return scope


def live_scope():
    scope = {}
    with ThreadPoolExecutor(max_workers=4) as pool:
        configs = {b: pool.submit(read_json, f"{RAW}/{b}/HEAD/conf/CrosswireModulesMap.json")
                   for b in BUILDERS}
        snapshots = {r: f"https://{r}.getbible.net/v1" for r in STUDY}
        catalogs = {r: pool.submit(read_json, f"{url}/{r}.json") for r, url in snapshots.items()}
        reports = {r: pool.submit(read_json, f"{url}/build-report.json") for r, url in snapshots.items()}
        for builder, future in configs.items():
            config = future.result()
            if not isinstance(config, dict) or not config:
                raise ValueError(f"empty or invalid {builder} module map")
            for module, alias in config.items():
                add(scope, (builder, "bible", module), alias)

        requests = []
        statuses = {}
        for repo, kind in STUDY.items():
            catalog, report = catalogs[repo].result(), reports[repo].result()
            if len(catalog[repo]) != catalog["module_count"]:
                raise ValueError(f"{repo} catalog disagrees with its module_count")
            states = dict.fromkeys(report["built"][repo], "built")
            for record in report["retained"]:
                if record["resource"] == repo:
                    if record["module"] in states:
                        raise ValueError(f"{repo} report lists {record['module']} as both built and retained")
                    states[record["module"]] = "retained"
            statuses[repo] = states
            for row in catalog[repo]:
                alias = row["id"]
                url = f"{snapshots[repo]}/{quote(alias, safe='')}/metadata.json"
                requests.append((repo, kind, alias, pool.submit(read_json, url)))
        for repo, kind, alias, future in requests:
            metadata = future.result()
            module = metadata["module"]
            if metadata["id"] != alias or module not in statuses[repo]:
                raise ValueError(f"{repo}/{alias} disagrees with its build report or metadata")
            add(scope, ("v1_study_builder", kind, module), alias, statuses[repo].pop(module))
        for repo, remaining in statuses.items():
            if remaining:
                raise ValueError(f"{repo} report lists modules missing from catalog: {sorted(remaining)}")
    return scope


def compare(expected, current):
    changed = False
    for key in sorted(expected.keys() | current.keys()):
        label = " ".join(key)
        if key not in expected:
            print(f"ADDED {label} as {current[key][0]}")
        elif key not in current:
            print(f"REMOVED {label} (was {expected[key][0]})")
        elif current[key] != expected[key]:
            old_alias, old_state = expected[key]
            alias, state = current[key]
            if alias != old_alias:
                print(f"ALIAS {label}: {old_alias} -> {alias}")
            if state != old_state:
                print(f"PUBLICATION {label}: {old_state} -> {state}")
        else:
            continue
        changed = True
    retained = sorted(key[2] for key, (_, state) in current.items() if state == "retained")
    print("Published study modules retained from an earlier build: " + (", ".join(retained) or "none"))
    modules = {key[2] for key in current}
    print(f"{len(modules)} module IDs across {len(current)} builder mappings. "
          f"Inventory {'differs' if changed else 'matches'}.")
    return int(changed)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inventory", type=Path, default=INVENTORY)
    args = parser.parse_args()
    try:
        return compare(from_inventory(args.inventory), live_scope())
    except (KeyError, OSError, TypeError, ValueError) as exc:
        print(f"Scope check failed: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
