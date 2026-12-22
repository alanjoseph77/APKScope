"""Feature 5: one findings model for static and active results, and the scan report."""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone

from pydantic import BaseModel, Field

from apkscope import __version__
from apkscope.owasp import API_TOP10_2023
from apkscope.schemas import (
    CheckRunOut,
    EndpointOut,
    FindingOut,
    FindingSource,
    HostOut,
    ManifestReport,
    ScanDetail,
    SecretFinding,
    Severity,
    StaticIssue,
)

SEVERITY_RANK = {Severity.critical: 0, Severity.high: 1, Severity.medium: 2, Severity.low: 3, Severity.info: 4}

ETHICS_NOTE = (
    "APKScope is for security research on apps you own or are explicitly authorised to test. "
    "Active checks ran only against hosts confirmed by the operator and only send GET, HEAD and "
    "OPTIONS requests. Findings are leads to verify, not proof of exploitability."
)

# Manifest / network-config rules that concern how the app talks to its API.
_TRANSPORT_RULES = {
    "MANIFEST_CLEARTEXT_ALLOWED", "NSC_BASE_CLEARTEXT", "NSC_DOMAIN_CLEARTEXT", "NSC_TRUSTS_USER_CA",
    "MANIFEST_TRUSTS_USER_CA_BY_DEFAULT", "NSC_PINS_EXPIRED", "NSC_SINGLE_PIN",
}


def sort_findings(findings: list[FindingOut]) -> list[FindingOut]:
    return sorted(findings, key=lambda f: (SEVERITY_RANK[f.severity], f.source != FindingSource.active, f.rule_id, f.location or ""))


def _from_issue(issue: StaticIssue) -> FindingOut:
    owasp = "API8:2023" if issue.id in _TRANSPORT_RULES else None
    return FindingOut(
        source=FindingSource.static,
        rule_id=issue.id,
        severity=issue.severity,
        title=issue.title,
        description=issue.detail,
        owasp=owasp,
        owasp_name=API_TOP10_2023.get(owasp) if owasp else None,
        location=issue.location,
        recommendation=issue.recommendation,
        evidence={"source": "AndroidManifest.xml / network security config"},
    )


def _from_secret(s: SecretFinding) -> FindingOut:
    return FindingOut(
        source=FindingSource.static,
        rule_id=f"STATIC_SECRET_{s.rule.upper()}",
        severity=s.severity,
        title=f"Hardcoded {s.title}",
        description=f"A value matching '{s.title}' is embedded in the app. Anything shipped in an APK "
        "can be extracted by anyone who downloads it.",
        owasp="API2:2023",
        owasp_name=API_TOP10_2023["API2:2023"],
        location=f"{s.location.file}:{s.location.line}",
        recommendation="Revoke and rotate the credential. Keep server-side secrets on the server; for "
        "client keys, restrict them (API restrictions, app signature, quotas) and assume they are public.",
        evidence={"redacted": s.redacted, "fingerprint": s.fingerprint, "entropy": s.entropy, "snippet": s.location.snippet},
    )


def static_findings(
    manifest: ManifestReport | None,
    secrets: list[SecretFinding],
    endpoints: list[EndpointOut],
    hosts: list[HostOut],
) -> list[FindingOut]:
    out: list[FindingOut] = []
    if manifest:
        out += [_from_issue(i) for i in manifest.issues]
    out += [_from_secret(s) for s in secrets]

    cleartext: dict[str, list[EndpointOut]] = {}
    for ep in endpoints:
        if ep.scheme in ("http", "ws") and ep.likely_api:
            cleartext.setdefault(ep.host, []).append(ep)
    for host, eps in cleartext.items():
        out.append(FindingOut(
            source=FindingSource.static,
            rule_id="STATIC_CLEARTEXT_ENDPOINT",
            severity=Severity.high,
            title="App calls an API over plain HTTP",
            description=f"The app sends {len(eps)} request(s) to {host} without TLS, so traffic and any "
            "tokens can be read or modified on the network.",
            owasp="API8:2023",
            owasp_name=API_TOP10_2023["API8:2023"],
            location=f"{eps[0].occurrences[0].file}:{eps[0].occurrences[0].line}" if eps[0].occurrences else host,
            endpoint=eps[0].url,
            recommendation="Use https:// URLs, serve the API over TLS only, and block cleartext in the "
            "network security config.",
            evidence={"endpoints": [f"{e.method} {e.url}" for e in eps[:20]]},
        ))

    for h in hosts:
        if h.non_production and h.endpoint_count and not h.third_party:
            out.append(FindingOut(
                source=FindingSource.static,
                rule_id="STATIC_NON_PRODUCTION_HOST",
                severity=Severity.low,
                title="Non-production host referenced in the release app",
                description=f"{h.host} looks like development, staging or internal infrastructure. Such "
                "hosts are often less protected, run older code or hold copies of real data.",
                owasp="API9:2023",
                owasp_name=API_TOP10_2023["API9:2023"],
                location=h.host,
                recommendation="Remove non-production URLs from release builds (build flavours), and "
                "keep an inventory of every API host and version that is reachable.",
                evidence={"endpoint_count": h.endpoint_count, "schemes": h.schemes},
            ))
    return sort_findings(out)


# --- report --------------------------------------------------------------------------


class Report(BaseModel):
    tool: str = "APKScope"
    version: str = __version__
    generated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    ethics_note: str = ETHICS_NOTE
    scan: ScanDetail
    severity_counts: dict[str, int]
    owasp_counts: dict[str, int]
    hosts: list[HostOut]
    endpoints: list[EndpointOut]
    secrets: list[SecretFinding]
    findings: list[FindingOut]
    check_runs: list[CheckRunOut]


def build_report(
    scan: ScanDetail,
    *,
    hosts: list[HostOut],
    endpoints: list[EndpointOut],
    secrets: list[SecretFinding],
    findings: list[FindingOut],
    check_runs: list[CheckRunOut],
) -> Report:
    findings = sort_findings(findings)
    counted = [f for f in findings if f.triage not in ("false_positive", "fixed")]
    sev = Counter(f.severity.value for f in counted)
    owasp = Counter(f.owasp for f in counted if f.owasp)
    return Report(
        scan=scan,
        severity_counts={s.value: sev.get(s.value, 0) for s in SEVERITY_RANK},
        owasp_counts={code: owasp[code] for code in API_TOP10_2023 if owasp.get(code)},
        hosts=hosts,
        endpoints=endpoints,
        secrets=secrets,
        findings=findings,
        check_runs=check_runs,
    )
