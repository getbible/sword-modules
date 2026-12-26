"""Choose a single verified publication for each module version and asset."""

from datetime import timezone
from email.utils import parsedate_to_datetime

from mirror_registry import RegistryError
from mirror_transfer import inspect_archive


def target(record):
    return record["package"], record["registry_version"], record["filename"]


def location(record):
    return "/".join(target(record))


def identity(row):
    return row["sha256"], row["size"]


def publication(record):
    """Only these fields describe bytes and provenance at the canonical URL."""
    return {**{k: record[k] for k in ("package", "registry_version", "filename", "key", "origin",
                                     "sha256", "size", "content_sha256", "manifest") if k in record},
            "last_modified": record["validators"].get("last_modified")}


def migrate(records):
    """Older catalogs stored only one record per upstream URL, including legacy repacks."""
    result = {}
    for row in records.values():
        if (row.get("kind") in ("module", "module-file") and row.get("status") == "archived"
                and ".repack-" not in row["registry_version"].lower() and not row.get("archive_note")):
            result[location(row)] = publication(row)
    return result


def seed_originals(records, publications, baseline, registry):
    """Recover only known, verified clean addresses obscured by an old repack record."""
    candidates = migrate(baseline)
    for row in records.values():
        version, token, _ = row.get("registry_version", "").partition(".repack-")
        if not token:
            continue
        name = location({**row, "registry_version": version})
        old = candidates.get(name)
        if old and name not in publications:
            live = registry.file_info(*target(old))
            if live and identity(live) == identity(old):
                publications[name] = old


def priority(origin):
    if any(name in origin for name in ("atticraw", "-tmp")):
        return 0
    if any(name in origin for name in ("betaraw", "experimentalraw", "dbgraw")):
        return 1
    return 2


def modified(source):
    try:
        stamp = parsedate_to_datetime(source.get("last_modified") or "")
        if stamp.tzinfo is not None:
            return stamp.astimezone(timezone.utc)
    except (TypeError, ValueError, OverflowError):
        pass
    return None


def choose(options, incumbent):
    """Compare only verified sources of the same version. Never use worker completion order."""
    choices = [publication(r) for r in options]
    if incumbent:
        choices.append(incumbent)
    tier = max(priority(row["origin"]) for row in choices)
    best = [row for row in choices if priority(row["origin"]) == tier]
    if len(best) > 1 and all(modified(row) for row in best):
        latest = max(modified(row) for row in best)
        best = [row for row in best if modified(row) == latest]
    if (len({identity(row) for row in best}) > 1 and
            (not all(row.get("content_sha256") for row in best)
             or len({row["content_sha256"] for row in best}) > 1)):
        if incumbent:
            return incumbent, "ambiguous"
        raise RegistryError("no unambiguous source for " + location(options[0]))
    # Deterministic even with mirrors serving identical data.
    if incumbent in best and any(modified(row) is None for row in best):
        return incumbent, "retained"
    return min(best, key=lambda row: row["key"]), "selected"


def decide(registry, options, previous, directory, materialize, upload):
    """Return (verified publication, decision). No replacement without a known baseline."""
    args = target(options[0])
    live = registry.recover_file(*args)
    matching = next((r for r in options if live and identity(r) == identity(live)), None)
    if live and previous and identity(previous) != identity(live):
        if not matching:
            raise RegistryError("stored file differs from its catalog checksum or size")
        # A successful write can precede its catalog checkpoint.
        previous = None
    if live and not previous and matching:
        previous = publication(matching)

    winner, reason = choose(options, previous)
    if winner is previous:
        if live:
            return previous, reason if reason == "ambiguous" else "retained"
        # A missing destination can be repaired only from the selected bytes.
        source = next((r for r in options if identity(r) == identity(previous)), None)
        if not source:
            raise RegistryError("selected archive missing and no matching source for " + location(previous))
    else:
        source = next(r for r in options if r["key"] == winner["key"])

    if not live:
        return upload(source)
    if identity(live) == identity(source):
        # Do not discard an existing content fingerprint on a conditional GET.
        if previous and previous.get("content_sha256"):
            winner.setdefault("content_sha256", previous["content_sha256"])
        return winner, "unchanged"

    if not previous:
        # Neither a registry upload date nor the absence of an Actions artifact
        # proves that a competing archive is newer. Keep the live file intact.
        raise RegistryError("unknown provenance for existing file " + location(source))

    if previous.get("content_sha256") and previous["content_sha256"] == source.get("content_sha256"):
        return {**winner, "sha256": live["sha256"], "size": live["size"]}, "metadata-only"

    new_path = materialize(source)
    original = directory / "original"
    registry.download_file(*args, original, live["sha256"], live["size"])
    if source["kind"] == "module":
        old = inspect_archive(source, original)
        if old.get("archive_note") or old.get("placeholder") or not old.get("content_sha256"):
            raise RegistryError("cannot validate original module for " + location(source))
        if old["content_sha256"] == source["content_sha256"]:
            return {**publication(source), "sha256": live["sha256"], "size": live["size"]}, "metadata-only"
    registry.replace_file(*args, new_path, source["sha256"], source["size"], original, live)
    return publication(source), "replaced"


def reference(record, selected, decision):
    """Keep recovery fields usable by old readers, with independent upstream validators."""
    result = {**record, "status": "archived", "selected_from": selected["key"], "decision": decision}
    if identity(record) != identity(selected):
        result["source"] = {k: record.get(k) for k in ("sha256", "size", "content_sha256")}
    for key in ("sha256", "size", "content_sha256", "manifest"):
        if key in selected:
            result[key] = selected[key]
        else:
            result.pop(key, None)
    return result
