import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import inventory
import report
import verify_cves
from _common import GITHUB_ADVISORY_SOURCE, load_json

REPO = "vllm-project/vllm"
UPSTREAM = "GHSA-q9v9-qpjp-fc24"
SHARED = "GHSA-h3rc-j82p-2c3h"
CVE = "CVE-2026-115915"


def advisory(ghsa, bounds, patched=None, name="vllm", ecosystem="pip", cve=None):
    return {
        "ghsa_id": ghsa, "cve_id": cve, "state": "published", "withdrawn_at": None,
        "severity": "high", "html_url": f"https://github.com/{REPO}/security/advisories/{ghsa}",
        "vulnerabilities": [{
            "package": {"ecosystem": ecosystem, "name": name},
            "vulnerable_version_range": bounds, "patched_versions": patched,
        }],
    }


def installed(*versions, ecosystem="PyPI"):
    return {
        "schema_version": 1, "host": "fixture", "collected_at": "2026-12-16T00:00:00Z",
        "environments": [{
            "path": f"/fixture/venv-{version}", "status": "inventory-only", "ecosystem": ecosystem,
            "packages": [{"name": "vLLM", "version": version}],
        } for version in versions],
    }


class GitHubAdvisoryTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.snapshot = self.root / "published.json"
        self.out = self.root / "out"

    def write_snapshot(self, *pages):
        self.snapshot.write_text(json.dumps(pages), encoding="utf-8")

    def scan(self, doc, offline=True, query=None):
        coverage = inventory.import_inventory(doc, self.out, offline=offline, query=query,
                                              github_advisories=(REPO, self.snapshot))
        return [entry for entry in coverage["entries"] if "repository" in entry]

    def test_offline_cli_matches_installed_versions_and_preserves_provenance(self):
        patched = advisory("GHSA-rh6f-3x46-j33q", "< 0.31.0", ">= 0.31.0")
        relevant = advisory(UPSTREAM, ">= 0.28.0, < 0.33.0", "0.33.0")
        self.write_snapshot([patched], [relevant])
        path = self.root / "inventory.json"
        path.write_text(json.dumps(installed("0.31.0", "0.33.0")), encoding="utf-8")
        with patch.object(inventory.urllib.request, "urlopen") as request:
            # Offline mode leaves OSV coverage incomplete, even with a usable snapshot.
            self.assertEqual(inventory.main(["import", str(path), "--out", str(self.out), "--offline",
                                             "--github-advisories", f"{REPO}={self.snapshot}"]), 2)
            self.assertEqual(verify_cves.main([str(self.out), "--offline", "--cache",
                                               str(self.root / "cache")]), 0)
            request.assert_not_called()
        self.assertEqual(report.main([str(self.out)]), 0)
        findings = load_json(self.out / "findings.json")
        finding, = findings
        self.assertEqual((finding["package"], finding["version"], finding["fixed"]), ("vllm", "0.31.0", "0.33.0"))
        self.assertEqual((finding["id"], finding["source"]), (UPSTREAM, GITHUB_ADVISORY_SOURCE))
        self.assertEqual(finding["verification_status"], "unavailable")
        evidence, = finding["advisory_evidence"]
        self.assertEqual(evidence["url"], relevant["html_url"])
        self.assertEqual(evidence["affected_range"], ">= 0.28.0, < 0.33.0")
        entries = load_json(self.out / "inventory.coverage.json")["entries"]
        github = [entry for entry in entries if "repository" in entry]
        self.assertTrue(all(entry["scope_complete"] for entry in github))
        self.assertEqual(evidence["snapshot_sha256"], github[0]["snapshot_sha256"])

    def test_package_ecosystem_and_withdrawal_filter(self):
        withdrawn = advisory(UPSTREAM, "< 0.33.0")
        withdrawn["withdrawn_at"] = "2026-12-16T00:00:00Z"
        self.write_snapshot([withdrawn, advisory(UPSTREAM, "< 0.33.0", name="other"),
                             advisory(UPSTREAM, "< 0.33.0", ecosystem="npm")])
        doc = installed("0.31.0")
        doc["environments"].extend(installed("0.31.0", ecosystem="npm")["environments"])
        entry, other = self.scan(doc)
        self.assertEqual(entry["status"], "scanned")
        self.assertEqual(other["status"], "unsupported")
        self.assertFalse(report.build_findings(self.out)[0])

    def test_absent_or_unsupported_ranges_leave_partial_coverage(self):
        self.write_snapshot([advisory(SHARED, None, "0.32.0"), advisory(SHARED, ">= 0.30.0", "0.32.0"),
                             advisory(SHARED, ">= 0.31.0rc1, < 0.32.0"),
                             advisory(UPSTREAM, ">= 0.28.0, < 0.33.0", "0.33.0")])
        entry, local = self.scan(installed("0.31.0", "0.31.0+local"))
        self.assertEqual(entry["status"], "unsupported")
        self.assertFalse(entry["scope_complete"])
        self.assertEqual(entry["unsupported_ranges"], 3)
        self.assertEqual(local["status"], "unsupported")
        self.assertEqual([f["id"] for f in report.build_findings(self.out)[0]], [UPSTREAM])

    def test_explicit_equality_and_inclusive_numeric_bounds(self):
        self.write_snapshot([advisory(SHARED, "== 0.31"), advisory(UPSTREAM, "> 0.30.0, <= 0.31.0.0")])
        for entry in self.scan(installed("0.30.0", "0.31.0", "0.31.1")):
            self.assertTrue(entry["scope_complete"])
        self.assertEqual({(f["id"], f["version"]) for f in report.build_findings(self.out)[0]},
                         {(SHARED, "0.31.0"), (UPSTREAM, "0.31.0")})

    def test_malformed_snapshot_fails_and_preserves_osv_match(self):
        self.snapshot.write_text('{"message":"error"}', encoding="utf-8")
        entry, = self.scan(installed("0.31.0"), offline=False, query=lambda *_: [{"id": SHARED}])
        self.assertEqual(entry["status"], "failed")
        self.assertFalse(entry["scope_complete"])
        self.assertEqual([f["id"] for f in report.build_findings(self.out)[0]], [SHARED])

    def test_unrelated_repository_record_is_rejected_and_aliases_merge(self):
        misplaced = advisory(UPSTREAM, "< 0.33.0")
        misplaced["html_url"] = misplaced["html_url"].replace(REPO, "other/repo")
        self.write_snapshot([misplaced, advisory(SHARED, "< 0.32.0", "0.32.0", cve=CVE)])
        entry, = self.scan(installed("0.31.0"), offline=False, query=lambda *_: [{"id": CVE}])
        self.assertEqual(entry["status"], "failed")
        self.assertEqual(entry["invalid_records"], 1)
        finding, = report.build_findings(self.out)[0]
        self.assertEqual(finding["id"], CVE)
        self.assertIn(SHARED, finding["aliases"])
        self.assertIn(GITHUB_ADVISORY_SOURCE, finding["source"])
        self.assertEqual(finding["advisory_evidence"][0]["repository"], REPO)
