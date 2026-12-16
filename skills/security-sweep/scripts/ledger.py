#!/usr/bin/env python3
"""Reconcile trusted, local vulnerability evidence into a spreadsheet CSV."""
import argparse
from collections import defaultdict
import csv
from datetime import date, datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import sys
import unicodedata

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _common import norm_pkg
from operations import evidence_hash, target_key

SCOPES = ("project", "image", "server", "database", "network")
ROLES = ("deployed", "candidate", "upstream")
TIMESTAMP = r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2}(?:\.\d{1,6})?)?(?:Z|[+-]\d{2}:\d{2})"
FIELDS = (
    "scope", "asset", "ecosystem", "package", "advisory", "aliases", "state",
    "deployed_scan", "candidate_scan", "affected_deployed_versions",
    "affected_candidate_versions", "installed_versions", "candidate_versions",
    "vendor_fixed_versions", "suggested_fixed_versions",
    "published_at", "published_source", "published_precision",
    "reserved_at", "reserved_source", "reserved_precision",
    "workflow_status", "confirmed_owner", "due_date",
    "deployed_evidence", "candidate_evidence", "upstream_evidence", "assignment_evidence",
)


def field(record, key, required=False):
    value = record.get(key, "")
    if not isinstance(value, str) or (required and not value.strip()):
        raise ValueError(f"{key} must be a {'nonempty ' if required else ''}string")
    return value


def records(value, label):
    if not isinstance(value, list) or any(not isinstance(row, dict) for row in value):
        raise ValueError(f"{label} must be an array of objects")
    return value


def read(path, key=None):
    data = path.read_bytes()
    document = json.loads(data.decode("utf-8-sig"))
    if key:
        version = document.get("schema_version") if isinstance(document, dict) else None
        if type(version) is not int or version != 1:
            raise ValueError(f"{key} schema_version must be 1")
        document = document.get(key)
    elif isinstance(document, dict):
        document = document.get("findings")
    sha256 = hashlib.sha256(data).hexdigest()
    return [dict(row, input_sha256=sha256, record_sha256=evidence_hash(row))
            for row in records(document, key or "findings")]


def instant(value):
    if not re.fullmatch(TIMESTAMP, value):
        raise ValueError("observed_at must be an ISO 8601 timestamp with a time zone")
    return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(timezone.utc)


def day(value):
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
        raise ValueError("expected a YYYY-MM-DD date")
    date.fromisoformat(value)


def advisory_time(record, event):
    value = record.get(event)
    if value is None:
        return
    if not isinstance(value, dict):
        raise ValueError(f"{event} must be an object")
    timestamp = field(value, "at", True)
    source = field(value, "source", True)
    precision = field(value, "precision", True)
    if precision == "day":
        day(timestamp)
    else:
        instant(timestamp)
        time = re.split(r"Z|[+-]", timestamp[11:])[0]
        actual = "fraction" if "." in time else "second" if time.count(":") == 2 else "minute"
        if precision != actual:
            raise ValueError(f"{event} precision does not match its timestamp")
    return timestamp, source, precision


def package_key(record):
    ecosystem = field(record, "ecosystem", True)
    return ecosystem, norm_pkg(ecosystem, field(record, "package", True))


def asset_key(record):
    scope = field(record, "scope", True)
    if scope not in SCOPES:
        raise ValueError(f"unknown asset scope {scope!r}")
    return scope, field(record, "asset", True), *package_key(record)


def provenance(record):
    result = {key: record[key] for key in ("input_sha256", "record_sha256")}
    for key in ("source", "artifact_sha256"):
        value = field(record, key)
        if key == "artifact_sha256" and value and not re.fullmatch(r"[0-9a-fA-F]{64}", value):
            raise ValueError("artifact_sha256 must be a SHA-256 hex digest")
        if value:
            result[key] = value
    return result


def normalized_findings(path, role, observed_at):
    for finding in read(path):
        if finding.get("kind") != "vuln":
            continue
        scope, asset = target_key(finding)
        yield {
            "scope": scope, "asset": asset, "ecosystem": finding.get("ecosystem", ""),
            "package": finding.get("package", ""), "advisory": finding.get("id", ""),
            "aliases": finding.get("aliases") or [], "version": finding.get("version") or "",
            "suggested_fixed": finding.get("fixed") or "", "role": role, "kind": "detected",
            "observed_at": observed_at, **provenance(finding),
        }


def advisory_ids(record):
    advisory = field(record, "advisory")
    aliases = record.get("aliases", [])
    if not isinstance(aliases, list) or any(not isinstance(a, str) or not a.strip() for a in aliases):
        raise ValueError("aliases must be an array of nonempty strings")
    if not advisory and aliases:
        raise ValueError("aliases require an advisory ID")
    return sorted(set([advisory, *aliases])) if advisory else []


def advisory_index(observations, advisories, assignments):
    # Union explicit alias relationships across all sources before grouping by asset.
    parents = {}

    def root(advisory):
        parents.setdefault(advisory, advisory)
        while parents[advisory] != advisory:
            parents[advisory] = parents[parents[advisory]]
            advisory = parents[advisory]
        return advisory

    for row in observations + advisories + assignments:
        ids = advisory_ids(row)
        if ids:
            first = root(ids[0])
            for alias in ids[1:]:
                parents[root(alias)] = first

    groups = defaultdict(list)
    for advisory in parents:
        groups[root(advisory)].append(advisory)
    explicit = defaultdict(set)
    for row in advisories:
        advisory = field(row, "advisory", True)
        explicit[root(advisory)].add(advisory)

    canonical, aliases = {"": ""}, {"": []}
    for group, members in groups.items():
        cves = [a for a in sorted(members) if re.fullmatch(r"CVE-\d{4}-\d{4,}", a)]
        choices = explicit[group] or cves
        if len(choices) > 1:
            raise ValueError(f"ambiguous canonical advisory for {', '.join(sorted(members))}")
        primary = next(iter(choices)) if choices else min(members)
        canonical.update(dict.fromkeys(members, primary))
        aliases[primary] = sorted(set(members) - {primary})
    return canonical, aliases


def observation(record):
    role = field(record, "role", True)
    kind = field(record, "kind", True)
    allowed = {
        "deployed": ("inventory", "tracked", "detected", "no_match", "remediated"),
        "candidate": ("inventory", "tracked", "detected", "no_match"),
        "upstream": ("reference",),
    }
    if role not in ROLES or kind not in allowed[role]:
        raise ValueError(f"invalid evidence kind {kind!r} for role {role!r}")
    advisory = field(record, "advisory", kind != "inventory")
    if advisory and kind == "inventory":
        raise ValueError("inventory observations are package-level")
    decisive = kind in ("no_match", "remediated")
    observed_at = field(record, "observed_at", decisive)
    result = {
        "kind": kind, "version": field(record, "version", decisive),
        "suggested_fixed": field(record, "suggested_fixed"), **provenance(record),
    }
    if decisive:
        field(record, "source", True)
    if observed_at:
        result["observed_at"] = observed_at
    return role, result, instant(observed_at) if observed_at else None


def ordered(items):
    """Unique structured evidence in deterministic order."""
    serial = {json.dumps(item, sort_keys=True, ensure_ascii=False): item for item in items}
    return [serial[key] for key in sorted(serial)]


def versions(items, key="version"):
    return sorted({row[key] for row, _ in items if row[key]})


def current_versions(items):
    dated = [when for row, when in items if when is not None and row["version"]]
    latest = max(dated) if dated else None
    return versions([(row, when) for row, when in items if when is None or when == latest])


def scan_state(items, current):
    scans = [(row, when) for row, when in items if row["kind"] in ("detected", "no_match")]
    if not scans:
        return "insufficient_evidence"
    dated = [when for _, when in scans if when is not None]
    latest = max(dated) if dated else None
    matching = [(row, when) for row, when in scans if when is None or when == latest]
    if any(row["kind"] == "detected" for row, _ in matching):
        return "detected"
    if all([row["version"]] == current for row, _ in matching):
        return "no_match"
    return "insufficient_evidence"


def confirmed_remediated(deployed, detected, installed):
    # Require explicit version-specific deployment proof newer than each detection.
    return any(
        row["kind"] == "remediated" and [row["version"]] == installed
        and all(previous is not None and previous < when for _, previous in detected)
        for row, when in deployed
    )


def advisory_evidence(row):
    item = provenance(row)
    for event in ("published", "reserved"):
        value = advisory_time(row, event)
        if value:
            item[event] = dict(zip(("at", "source", "precision"), value))
    fixes = defaultdict(list)
    for fix in records(row.get("fixes", []), "fixes"):
        fixes[package_key(fix)].append({
            "version": field(fix, "version", True),
            "source": field(fix, "source", True),
        })
    return item, fixes


def advisory_details(rows, package):
    result = {}
    evidence = []
    fixes = set()
    for item, package_fixes in rows:
        relevant = ordered(package_fixes.get(package, []))
        fixes.update(fix["version"] for fix in relevant)
        evidence.append(dict(item, vendor_fixes=relevant) if relevant else item)
    for event in ("published", "reserved"):
        values = ordered(item[event] for item in evidence if event in item)
        selected = values[0] if len(values) == 1 else {}
        result.update({event + "_" + key: selected.get(key, "unknown")
                       for key in ("at", "source", "precision")})
    return result, sorted(fixes), evidence


def assignment_details(row):
    if not row:
        return "", "", "", []
    due = field(row, "due_date")
    if due:
        day(due)
    owner = field(row, "confirmed_owner")
    status = field(row, "workflow_status")
    field(row, "source", True)
    return status, owner, due, [provenance(row)]


def reconcile(observations, advisories, assignments):
    canonical, aliases = advisory_index(observations, advisories, assignments)
    metadata, assigned = defaultdict(list), {}
    inventory, tracked = defaultdict(lambda: defaultdict(list)), defaultdict(lambda: defaultdict(list))
    for row in advisories:
        metadata[canonical[row["advisory"]]].append(advisory_evidence(row))
    for row in assignments:
        key = (*asset_key(row), canonical[field(row, "advisory", True)])
        if key in assigned:
            raise ValueError(f"multiple assignments for {key!r}")
        assigned[key] = assignment_details(row)
        tracked.setdefault(key, defaultdict(list))
    for row in observations:
        asset = asset_key(row)
        role, fact, when = observation(row)
        bucket = inventory[asset] if fact["kind"] == "inventory" else tracked[(*asset, canonical[field(row, "advisory")])]
        bucket[role].append((fact, when))
    tracked_assets = {key[:4] for key in tracked}
    for asset in inventory.keys() - tracked_assets:
        tracked.setdefault((*asset, ""), defaultdict(list))

    for key, evidence in sorted(tracked.items()):
        scope, asset, ecosystem, package, advisory = key
        deployed = evidence["deployed"] + inventory[key[:4]]["deployed"]
        candidate = evidence["candidate"] + inventory[key[:4]]["candidate"]
        detected = [(row, when) for row, when in deployed if row["kind"] == "detected"]
        installed = current_versions(deployed)
        candidate_current = current_versions(candidate)
        deployed_scan = scan_state(deployed, installed)
        if confirmed_remediated(deployed, detected, installed):
            state = "confirmed_remediated"
        elif detected:
            state = "detected_open"
        elif deployed_scan == "no_match":
            state = "no_match"
        else:
            state = "insufficient_evidence"

        details, vendor_fixes, upstream = advisory_details(metadata[advisory], (ecosystem, package))
        workflow, owner, due, assignment = assigned.get(key, ("", "", "", []))
        yield {
            "scope": scope, "asset": asset, "ecosystem": ecosystem, "package": package,
            "advisory": advisory, "aliases": aliases[advisory], "state": state,
            "deployed_scan": deployed_scan, "candidate_scan": scan_state(candidate, candidate_current),
            "affected_deployed_versions": versions(detected),
            "affected_candidate_versions": versions([(row, when) for row, when in candidate if row["kind"] == "detected"]),
            "installed_versions": installed, "candidate_versions": candidate_current,
            "vendor_fixed_versions": vendor_fixes,
            "suggested_fixed_versions": versions(deployed + candidate, "suggested_fixed"),
            **details, "workflow_status": workflow, "confirmed_owner": owner, "due_date": due,
            "deployed_evidence": ordered(row for row, _ in deployed),
            "candidate_evidence": ordered(row for row, _ in candidate),
            "upstream_evidence": ordered([*upstream, *(row for row, _ in evidence["upstream"])]),
            "assignment_evidence": assignment,
        }


def csv_cell(value):
    if not isinstance(value, str):
        return json.dumps(value, sort_keys=True, ensure_ascii=False)
    normalized = unicodedata.normalize("NFKC", value)
    stripped = normalized.lstrip()
    if (normalized.startswith(("\t", "\r", "\n")) or stripped.startswith(("=", "+", "-", "@"))
            or (stripped and unicodedata.category(stripped[0]) in ("Cc", "Cf"))):
        return "text: " + value
    return value


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--findings", type=Path, action="append", default=[], help="Sweep findings.json")
    parser.add_argument("--findings-role", choices=("deployed", "candidate"), default="candidate")
    parser.add_argument("--findings-observed-at", default="", help="timestamp shared by all --findings")
    parser.add_argument("--evidence", type=Path, action="append", default=[], help="local observations JSON")
    parser.add_argument("--advisories", type=Path, help="advisory metadata JSON")
    parser.add_argument("--assignments", type=Path, help="confirmed assignments JSON")
    parser.add_argument("--output", type=Path, required=True, help="new CSV file")
    args = parser.parse_args(argv)
    if not (args.findings or args.evidence or args.assignments):
        parser.error("provide --findings, --evidence or --assignments")
    try:
        observations = [row for path in args.findings
                        for row in normalized_findings(path, args.findings_role, args.findings_observed_at)]
        observations += [row for path in args.evidence for row in read(path, "observations")]
        advisories = read(args.advisories, "advisories") if args.advisories else []
        assignments = read(args.assignments, "assignments") if args.assignments else []
        rows = list(reconcile(observations, advisories, assignments))
        with args.output.open("x", encoding="utf-8", newline="") as file:
            writer = csv.writer(file, quoting=csv.QUOTE_ALL)
            writer.writerow(FIELDS)
            writer.writerows([csv_cell(row[key]) for key in FIELDS] for row in rows)
    except (OSError, ValueError) as exc:
        parser.exit(1, f"ledger: {exc}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
