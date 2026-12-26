"""Test the filter used to select a recovery catalog from paginated GitHub results."""
import json
import shutil
import subprocess
import unittest
from pathlib import Path


@unittest.skipUnless(shutil.which("jq"), "requires jq, installed on the backup runner")
class CatalogRunTests(unittest.TestCase):
    def test_creation_time_wins_across_pages_and_untrusted_artifacts_are_ignored(self):
        def artifact(number, minute, repo=42, branch="main", expired=False, name="crosswire-catalog"):
            return {"id": 100 - number, "created_at": f"2026-12-26T12:{minute}:00Z",
                    "name": name, "expired": expired,
                    "workflow_run": {"id": number, "head_repository_id": repo, "head_branch": branch}}

        pages = [
            {"artifacts": [artifact(1, 45), artifact(4, 53, repo=27), artifact(5, 54, expired=True)]},
            {"artifacts": [artifact(2, 50), artifact(3, 50), artifact(6, 55, branch="other"),
                           artifact(7, 56, name="different")]},
        ]
        script = Path(__file__).resolve().parents[1] / ".github/catalog-runs.jq"
        result = subprocess.run(["jq", "-sr", "--argjson", "repo", "42", "-f", str(script)],
                                text=True, input="\n".join(map(json.dumps, pages)), capture_output=True, check=True)
        self.assertEqual(result.stdout.splitlines(), ["3", "2", "1"])
