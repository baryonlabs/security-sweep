"""Match a local snapshot of published GitHub repository advisory metadata."""

import hashlib
import json
import operator
import re

from _common import norm_pkg

REPOSITORY = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9_.-]+")
GHSA = re.compile(r"GHSA(?:-[23456789cfghjmpqrvwx]{4}){3}")
CVE = re.compile(r"CVE-\d{4}-\d{4,}", re.ASCII)
PACKAGE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")
RELEASE = r"[0-9]+(?:\.[0-9]+)*"
BOUND = re.compile(rf"(<=|>=|==|<|>)\s*({RELEASE})")
COMPARE = {"<": operator.lt, "<=": operator.le, "==": operator.eq,
           ">=": operator.ge, ">": operator.gt}


def release(value):
    """Compare numeric final releases with zero padding (1.2 equals 1.2.0)."""
    if not isinstance(value, str) or len(value) > 256 or not re.fullmatch(RELEASE, value):
        raise ValueError("unsupported version")
    return tuple(int(part) for part in re.sub(r"(?:\.0+)+$", "", value).split("."))


def bounds(value):
    if not isinstance(value, str) or len(value) > 256:
        raise ValueError("unsupported affected range")
    result = []
    for term in value.split(","):
        match = BOUND.fullmatch(term.strip())
        if not match:
            raise ValueError("unsupported affected range")
        op, version = match.groups()
        result.append((op, release(version)))
    if not any(op in ("<", "<=", "==") for op, _ in result):
        raise ValueError("affected range has no upper bound")
    return result


class Snapshot:
    def __init__(self, repository, body):
        self.repository = repository
        self.sha256 = hashlib.sha256(body).hexdigest()
        self.by_package = {}
        self.invalid_records = 0
        pages = json.loads(body)
        if not isinstance(pages, list) or not pages or any(not isinstance(page, list) for page in pages):
            raise ValueError("expected paginated GitHub advisory arrays")
        for page in pages:
            for record in page:
                if not isinstance(record, dict) or not self.add_record(record):
                    self.invalid_records += 1

    def add_record(self, record):
        if record.get("state") == "withdrawn" or record.get("withdrawn_at"):
            return True
        ghsa, cve, url = record.get("ghsa_id"), record.get("cve_id"), record.get("html_url")
        rows = record.get("vulnerabilities")
        if (record.get("state") != "published" or not isinstance(ghsa, str) or not GHSA.fullmatch(ghsa)
                or not isinstance(url, str) or url.lower() !=
                f"https://github.com/{self.repository}/security/advisories/{ghsa}".lower()
                or not isinstance(rows, list) or not rows
                or (cve is not None and (not isinstance(cve, str) or not CVE.fullmatch(cve)))):
            return False
        valid = True
        for row in rows:
            package = row.get("package") if isinstance(row, dict) else None
            if not isinstance(package, dict) or not isinstance(package.get("ecosystem"), str):
                valid = False
                continue
            if package["ecosystem"] != "pip":
                continue
            name = package.get("name")
            if not isinstance(name, str) or not PACKAGE.fullmatch(name):
                valid = False
                continue
            self.by_package.setdefault(norm_pkg("pypi", name), []).append((record, row))
        return valid

    def match(self, name, version):
        found, skipped = [], 0
        for record, row in self.by_package.get(name, []):
            affected = row.get("vulnerable_version_range")
            fixed = row.get("patched_versions")
            try:
                installed = release(version)
                if not all(COMPARE[op](installed, bound) for op, bound in bounds(affected)):
                    continue
                # An explicit fix at or below the installed version conflicts with
                # this row's affected range. Other fix formats are display limits.
                if isinstance(fixed, str) and re.fullmatch(RELEASE, fixed):
                    if installed >= release(fixed):
                        raise ValueError("affected range conflicts with patched version")
                else:
                    fixed = ""
            except ValueError:
                skipped += 1
                continue
            cve = record.get("cve_id")
            found.append({
                "id": record["ghsa_id"], "aliases": [cve] if cve else [],
                "database_specific": {"severity": record.get("severity")},
                "affected": [{"package": {"ecosystem": "PyPI", "name": name},
                              "ranges": [{"type": "ECOSYSTEM", "events": [{"fixed": fixed}]}] if fixed else []}],
                "advisory_evidence": {"url": record["html_url"], "repository": self.repository,
                                      "snapshot_sha256": self.sha256, "affected_range": affected},
            })
        return found, skipped
