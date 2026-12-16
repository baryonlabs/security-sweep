import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import coverage as cov
import inventory as inv
import report
import verify_cves
from _common import write_json, load_json

def vllm_inventory():
    return {
        "schema_version": 1,
        "host": "fixture",
        "collected_at": "2026-11-04T00:00:00Z",
        "environments": [{
            "path": "/fixture/venv",
            "status": "inventory-only",
            "ecosystem": "PyPI",
            "packages": [{"name": "vLLM", "version": "0.31.0"}],
        }],
    }


def osv_response(doc):
    return io.BytesIO(json.dumps(doc).encode())


class CoverageTest(unittest.TestCase):
    def test_journal_and_finalize(self):
        with tempfile.TemporaryDirectory() as out:
            cov.initialize(out)
            cov.record(out, "project", "webapp", "/path/webapp", "osv-scanner", "scanned", "scan ok", scope_complete=True)
            doc = cov.finalize(out)
            self.assertEqual(doc["status"], "complete")
            self.assertEqual(doc["counts"]["scanned"], 1)
            manifest = load_json(os.path.join(out, "manifest.json"))
            self.assertEqual(manifest["schema_version"], 1)

    def test_partial_status_on_failure(self):
        with tempfile.TemporaryDirectory() as out:
            cov.initialize(out)
            cov.record(out, "server", "host1", "host1", "rootfs", "failed", "timeout", scope_complete=False)
            doc = cov.finalize(out)
            self.assertEqual(doc["status"], "partial")
            self.assertEqual(doc["counts"]["failed"], 1)

class InventoryTest(unittest.TestCase):
    def test_collect_mock_venv(self):
        with tempfile.TemporaryDirectory() as venv_dir:
            sp = os.path.join(venv_dir, "lib", "python3.10", "site-packages")
            dist = os.path.join(sp, "requests-2.28.1.dist-info")
            os.makedirs(dist)
            with open(os.path.join(dist, "METADATA"), "w") as f:
                f.write("Metadata-Version: 2.1\nName: requests\nVersion: 2.28.1\n")
            res = inv.collect_venv(venv_dir)
            self.assertEqual(res["status"], "inventory-only")
            self.assertEqual(len(res["packages"]), 1)
            self.assertEqual(res["packages"][0]["name"], "requests")
            self.assertEqual(res["packages"][0]["version"], "2.28.1")

    def test_vllm_inventory_queries_all_pages(self):
        with tempfile.TemporaryDirectory() as out:
            with patch.object(inv.urllib.request, "urlopen", side_effect=[
                osv_response({"next_page_token": "second"}),
                osv_response({"vulns": [{"id": "PYSEC-2026-4346"}]}),
            ]) as request:
                entry = inv.import_inventory(vllm_inventory(), out)["entries"][0]
            self.assertEqual(request.call_count, 2)
            self.assertEqual([json.loads(call.args[0].data) for call in request.call_args_list], [
                {"package": {"name": "vllm", "ecosystem": "PyPI"}, "version": "0.31.0"},
                {"package": {"name": "vllm", "ecosystem": "PyPI"}, "version": "0.31.0",
                 "page_token": "second"},
            ])
            self.assertEqual(entry["status"], "scanned")
            self.assertEqual(entry["queried_count"], 1)
            finding, = report.build_findings(out)[0]
            self.assertEqual(finding["id"], "PYSEC-2026-4346")

    def test_vllm_inventory_verifies_embedded_match_offline(self):
        # Affected range and aliases from OSV's PYSEC-2026-4346 record.
        advisory = {
            "id": "PYSEC-2026-4346",
            "aliases": ["CVE-2026-115915", "GHSA-h3rc-j82p-2c3h"],
            "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
            "affected": [{
                "package": {"name": "vllm", "ecosystem": "PyPI"},
                "ranges": [{"type": "ECOSYSTEM", "events": [
                    {"introduced": "0.30.0"}, {"fixed": "0.32.0"},
                ]}],
            }],
        }
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "venv"
            site = root / "Lib" / "site-packages"
            dist = site / "vllm-0.31.0.dist-info"
            dist.mkdir(parents=True)
            (dist / "METADATA").write_text("Name: vLLM\nVersion: 0.31.0\n", encoding="utf-8")
            doc = vllm_inventory()
            doc["environments"] = [inv.collect_venv(root)]
            self.assertEqual(doc["environments"][0]["status"], "inventory-only")
            out = Path(tmp) / "report"
            with patch.object(inv.urllib.request, "urlopen", return_value=osv_response({"vulns": [advisory]})):
                inv.import_inventory(doc, out)
            self.assertEqual(verify_cves.main([str(out), "--offline", "--cache", str(Path(tmp) / "cache")]), 0)
            self.assertEqual(report.main([str(out)]), 0)
            finding, = load_json(out / "findings.json")
            self.assertEqual(finding["id"], advisory["id"])
            self.assertEqual(finding["version"], "0.31.0")
            self.assertEqual(finding["fixed"], "0.32.0")
            self.assertEqual(finding["verification_by_id"][advisory["id"]]["status"], "embedded")
            self.assertEqual(finding["severity"], "critical")
            self.assertEqual(finding["priority"], "P1")

    def test_vllm_inventory_distinguishes_no_match_from_query_failure(self):
        scenarios = [
            ("no-match", [osv_response({})], "scanned"),
            ("timeout", [osv_response({"next_page_token": "second"}), TimeoutError()], "failed"),
            ("repeated-token", [osv_response({"next_page_token": "second"}),
                                osv_response({"next_page_token": "second"})], "failed"),
            ("malformed", [osv_response({"error": "unexpected response"})], "failed"),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            for name, responses, status in scenarios:
                with self.subTest(name=name):
                    with patch.object(inv.urllib.request, "urlopen", side_effect=responses):
                        entry = inv.import_inventory(vllm_inventory(), Path(tmp) / name)["entries"][0]
                    self.assertEqual(entry["status"], status)
                    self.assertEqual(entry["scope_complete"], status == "scanned")
                    self.assertEqual(entry["queried_count"], int(status == "scanned"))

    def test_import_inventory_offline(self):
        with tempfile.TemporaryDirectory() as out:
            doc = {
                "schema_version": 1,
                "host": "gpu-server",
                "collected_at": "2026-11-04T00:00:00Z",
                "environments": [{
                    "path": "/opt/venv",
                    "status": "inventory-only",
                    "ecosystem": "PyPI",
                    "packages": [{"name": "requests", "version": "2.28.1"}],
                    "errors": []
                }]
            }
            res = inv.import_inventory(doc, out, offline=True)
            self.assertEqual(res["entries"][0]["status"], "inventory-only")
            cov_doc = load_json(os.path.join(out, "inventory.coverage.json"))
            self.assertIn("entries", cov_doc)

if __name__ == "__main__":
    unittest.main()
