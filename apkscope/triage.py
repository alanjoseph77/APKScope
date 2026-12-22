"""Finding triage, risk score, and comparing two scans."""

from __future__ import annotations

from collections import Counter

from sqlalchemy import select
from sqlalchemy.orm import Session

from apkscope.models import FindingTriage, Scan
from apkscope.schemas import TRIAGE_STATES, FindingOut, ScanComparison, ScanSummary

# Findings with these verdicts no longer count towards severity totals or the risk score.
CLOSED_STATES = {"false_positive", "fixed"}
_WEIGHTS = {"critical": 40, "high": 20, "medium": 8, "low": 2, "info": 0}


def triage_map(session: Session, package: str | None) -> dict[str, tuple[str, str | None]]:
    if not package:
        return {}
    rows = session.scalars(select(FindingTriage).where(FindingTriage.package == package))
    return {r.key: (r.status, r.note) for r in rows}


def apply_triage(findings: list[FindingOut], verdicts: dict[str, tuple[str, str | None]]) -> list[FindingOut]:
    for f in findings:
        if f.key in verdicts:
            f.triage, f.triage_note = verdicts[f.key]
    return findings


def scan_findings(session: Session, scan: Scan) -> list[FindingOut]:
    return apply_triage([f.to_schema() for f in scan.findings], triage_map(session, scan.package))


def set_triage(session: Session, scan: Scan, key: str, status: str, note: str | None) -> FindingOut:
    if status not in TRIAGE_STATES:
        raise ValueError(f"status must be one of {', '.join(TRIAGE_STATES)}")
    if not scan.package:
        raise ValueError("this scan has no package name yet")
    finding = next((f for f in scan_findings(session, scan) if f.key == key), None)
    if finding is None:
        raise LookupError(f"finding {key} not found in scan {scan.id}")
    row = session.scalar(
        select(FindingTriage).where(FindingTriage.package == scan.package, FindingTriage.key == key)
    )
    if status == "open" and not note:
        if row:
            session.delete(row)
    elif row:
        row.status, row.note = status, note
    else:
        session.add(FindingTriage(package=scan.package, key=key, status=status, note=note))
    finding.triage, finding.triage_note = status, note
    return finding


def severity_counts(findings: list[FindingOut]) -> dict[str, int]:
    c = Counter(f.severity.value for f in findings if f.triage not in CLOSED_STATES)
    return {s: c.get(s, 0) for s in _WEIGHTS}


def risk_score(counts: dict[str, int]) -> int:
    """0 to 100. A single critical is 40, a high 20, a medium 8, a low 2; capped at 100."""
    return min(100, sum(_WEIGHTS[s] * n for s, n in counts.items()))


def summarize(session: Session, scan: Scan) -> ScanSummary:
    out = scan.summary()
    manifest = scan.manifest_json or {}
    out.version_name = manifest.get("version_name")
    out.app_label = manifest.get("app_label")
    out.endpoint_count = sum(1 for e in scan.endpoints if e.likely_api)
    if scan.status == "done":
        out.severity_counts = severity_counts(scan_findings(session, scan))
        out.risk_score = risk_score(out.severity_counts)
    return out


def compare(session: Session, base: Scan, head: Scan) -> ScanComparison:
    def eps(scan: Scan) -> set[str]:
        return {f"{e.method} {e.scheme}://{e.host}{e.path}" for e in scan.endpoints if e.likely_api}

    def hosts(scan: Scan) -> set[str]:
        return {h.host for h in scan.hosts}

    def perms(scan: Scan) -> set[str]:
        return {p["name"] for p in (scan.manifest_json or {}).get("permissions", [])}

    base_f = {f.key: f for f in scan_findings(session, base)}
    head_f = {f.key: f for f in scan_findings(session, head)}
    base_s = {x.fingerprint: x for x in base.secrets}
    head_s = {x.fingerprint: x for x in head.secrets}
    return ScanComparison(
        base_id=base.id,
        head_id=head.id,
        base_version=(base.manifest_json or {}).get("version_name"),
        head_version=(head.manifest_json or {}).get("version_name"),
        endpoints_added=sorted(eps(head) - eps(base)),
        endpoints_removed=sorted(eps(base) - eps(head)),
        hosts_added=sorted(hosts(head) - hosts(base)),
        hosts_removed=sorted(hosts(base) - hosts(head)),
        findings_new=[f for k, f in head_f.items() if k not in base_f],
        findings_resolved=[f for k, f in base_f.items() if k not in head_f],
        secrets_added=[x.to_schema() for k, x in head_s.items() if k not in base_s],
        secrets_removed=[x.to_schema() for k, x in base_s.items() if k not in head_s],
        permissions_added=sorted(perms(head) - perms(base)),
        permissions_removed=sorted(perms(base) - perms(head)),
    )
