import csv
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPTS = Path(__file__).resolve().parents[1]
FIXTURE = Path(__file__).parent / "fixtures" / "ledger"
sys.path.insert(0, str(SCRIPTS))
import ledger


def observation(kind, version, day, **changes):
    return dict({
        "scope": "database", "asset": "db-example", "ecosystem": "db",
        "package": "example-db", "advisory": "EX-DB-001", "role": "deployed",
        "kind": kind, "version": version, "observed_at": f"2026-01-{day}T00:00:00Z",
        "source": "https://evidence.example.invalid/db", "input_sha256": "a" * 64,
        "record_sha256": "b" * 64,
    }, **changes)


def row(*observations):
    result, = ledger.reconcile(list(observations), [], [])
    return result


class LedgerTest(unittest.TestCase):
    def test_offline_example_csv(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "ledger.csv"
            command = [sys.executable, str(SCRIPTS / "ledger.py"), "--output", str(out)]
            for flag in ("evidence", "advisories", "assignments", "findings"):
                filename = "observations" if flag == "evidence" else flag
                command.extend(["--" + flag, str(FIXTURE / (filename + ".json"))])
            subprocess.run(command, check=True, capture_output=True)
            contents = out.read_bytes()
            with out.open(encoding="utf-8", newline="") as file:
                rows = {item["asset"]: item for item in csv.DictReader(file)}
            duplicate = out.with_name("duplicate.csv")
            command[3] = str(duplicate)
            subprocess.run(command, check=True, capture_output=True)
            self.assertEqual(contents, duplicate.read_bytes())

        self.assertEqual(len(rows), 6)
        database = rows["db-example"]
        self.assertEqual(database["advisory"], "EX-DB-001")
        self.assertEqual(json.loads(database["aliases"]), ["EX-DB-ALIAS"])
        self.assertEqual(database["state"], "detected_open")
        self.assertEqual(json.loads(database["installed_versions"]), ["10.1"])
        self.assertEqual(json.loads(database["vendor_fixed_versions"]), ["10.2"])
        self.assertEqual(json.loads(database["candidate_versions"]), ["10.2"])
        self.assertEqual(database["published_at"], "2026-01-10T09:30:00Z")
        self.assertEqual(database["published_precision"], "second")
        self.assertEqual(database["reserved_at"], "2026-01-07")
        self.assertEqual(database["reserved_precision"], "day")
        self.assertEqual(database["confirmed_owner"], "Example Database Team")
        self.assertEqual(database["workflow_status"], "scheduled")
        self.assertEqual(database["due_date"], "2026-01-20")
        observations = json.loads(database["deployed_evidence"])
        self.assertEqual(len(observations), 2)
        source = next(item for item in observations if "artifact_sha256" in item)
        self.assertEqual(source["artifact_sha256"], "a" * 64)
        self.assertEqual(source["source"], "https://evidence.example.invalid/db-export")
        self.assertEqual(source["input_sha256"], hashlib.sha256((FIXTURE / "observations.json").read_bytes()).hexdigest())
        self.assertRegex(source["record_sha256"], r"^[0-9a-f]{64}$")

        self.assertEqual(rows["edge-example"]["state"], "no_match")
        self.assertEqual(rows["edge-example"]["published_at"], "unknown")
        self.assertEqual(rows["edge-unscanned"]["state"], "insufficient_evidence")
        self.assertEqual(rows["edge-unscanned"]["advisory"], rows["edge-example"]["advisory"])
        self.assertEqual(rows["inventory-only"]["state"], "insufficient_evidence")
        self.assertEqual(rows["inventory-only"]["advisory"], "")
        self.assertEqual(rows["image-example"]["state"], "confirmed_remediated")
        self.assertEqual(rows["image-example"]["deployed_scan"], "no_match")
        self.assertEqual(json.loads(rows["image-example"]["installed_versions"]), ["3.1"])
        self.assertEqual(rows["candidate-example"]["state"], "insufficient_evidence")
        self.assertEqual(rows["candidate-example"]["candidate_scan"], "detected")
        self.assertEqual(json.loads(rows["candidate-example"]["suggested_fixed_versions"]), ["3.1"])

    def test_deployed_normalized_finding(self):
        result, = ledger.reconcile(list(ledger.normalized_findings(FIXTURE / "findings.json", "deployed", "")), [], [])
        self.assertEqual(result["state"], "detected_open")
        self.assertEqual(result["vendor_fixed_versions"], [])
        self.assertEqual(result["suggested_fixed_versions"], ["3.1"])

    def test_no_match_does_not_clear_detection_or_cover_a_new_version(self):
        hit = observation("detected", "10.1", "10")
        clean = observation("no_match", "10.2", "11")
        result = row(hit, clean)
        self.assertEqual(result["deployed_scan"], "no_match")
        self.assertEqual(result["state"], "detected_open")
        inventory = observation("inventory", "10.3", "12", advisory="")
        self.assertEqual(row(clean, inventory)["state"], "insufficient_evidence")
        with self.assertRaisesRegex(ValueError, "source"):
            row(dict(clean, source=""))

    def test_remediation_requires_deployed_proof_and_no_conflicting_newer_evidence(self):
        hit = observation("detected", "10.1", "10")
        fix = observation("remediated", "10.2", "11")
        self.assertEqual(row(hit, fix)["state"], "confirmed_remediated")
        self.assertEqual(row(hit, fix, observation("detected", "10.2", "11"))["state"], "detected_open")
        self.assertEqual(row(dict(hit, observed_at=""), fix)["state"], "detected_open")
        inventory = observation("inventory", "10.3", "12", advisory="")
        self.assertEqual(row(hit, fix, inventory)["state"], "detected_open")
        with self.assertRaisesRegex(ValueError, "invalid evidence kind"):
            row(hit, dict(fix, role="candidate"))

    def test_transitive_aliases_canonicalized_independent_of_input_order(self):
        first = observation("detected", "10.1", "10", advisory="EX-A", aliases=["EX-B"])
        second = observation("detected", "10.1", "10", advisory="CVE-2099-00001", aliases=["EX-B"])
        self.assertEqual(row(first, second), row(second, first))
        self.assertEqual(row(first, second)["advisory"], "CVE-2099-00001")

    def test_reserved_time_does_not_fill_missing_publication(self):
        tracked = observation("tracked", "", "10")
        advisory = {key: tracked[key] for key in ("advisory", "input_sha256", "record_sha256")}
        advisory["reserved"] = {"at": "2026-01-10", "precision": "day", "source": "synthetic registry"}
        result, = ledger.reconcile([tracked], [advisory], [])
        self.assertEqual(result["published_at"], "unknown")
        self.assertEqual(result["reserved_at"], "2026-01-10")

    def test_csv_formula_guard(self):
        for value in ('=1+2",\r\n=3+4', "+12", "-1", " @sum", "\tvalue", "\rvalue", "\nvalue", "＝1"):
            with self.subTest(value=value):
                self.assertEqual(ledger.csv_cell(value), "text: " + value)
        self.assertEqual(ledger.csv_cell("ordinary"), "ordinary")
        self.assertEqual(json.loads(ledger.csv_cell(["=3"])), ["=3"])
