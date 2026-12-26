"""One-off, exact-file retirement for the reviewed legacy module inventory."""

import re

from mirror_registry import Registry, RegistryError, TRANSIENT, segment


def _expected(record):
    digest, size = record.get("sha256"), record.get("size")
    if (not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest)
            or type(size) is not int or size <= 0):
        raise RegistryError("invalid planned file digest or size")
    return {"name": record["filename"], "sha256": digest, "size": size}


class RetirementRegistry(Registry):
    def verify_pair(self, clean, legacy, *, missing_ok=False):
        """Read both versions without invoking the normal writer's crash recovery."""
        package, version, name = clean["package"], clean["registry_version"], clean["filename"]
        repack = legacy["registry_version"]
        expected, old = _expected(clean), _expected(legacy)
        if (".repack-" in version.lower() or legacy["package"] != package or old["name"] != name
                or repack != version + ".repack-" + old["sha256"]):
            raise RegistryError("invalid clean and legacy package pair")

        files = self._files(package, version)
        if any(asset.startswith("sword-rollback-") for asset in files):
            raise RegistryError(f"unfinished replacement at {package}/{version}")
        if files.get(name) != expected:
            raise RegistryError(f"missing or changed clean file at {package}/{version}/{name}")

        assets = self._files(package, repack)
        if not assets and missing_ok:
            # _files treats an empty 200 response and a deleted version alike.
            # Only an explicit 404 confirms that the version itself is gone.
            route = f"/api/v1/packages/{self._owner}/generic/{segment(package)}/{segment(repack)}/files"
            status, _ = self._get(route)
            if status != 404:
                raise RegistryError(f"legacy version removal unconfirmed at {package}/{repack}", status)
            return False
        if assets != {name: old}:
            raise RegistryError(f"unexpected legacy inventory at {package}/{repack}")
        return True

    def retire(self, selected, legacy):
        """Delete only a verified legacy file and reconcile an ambiguous response once."""
        self.verify_pair(selected, legacy)
        route = self._route(legacy["package"], legacy["registry_version"], legacy["filename"])
        # Deliberately confined to maintenance. The regular writer still blocks repacks.
        status, _ = self._request("DELETE", route)
        remains = self.verify_pair(selected, legacy, missing_ok=True)
        if remains or (status not in (204, 404) and status not in TRANSIENT):
            raise RegistryError(f"could not confirm legacy file retirement (HTTP {status})", status)
        return True
