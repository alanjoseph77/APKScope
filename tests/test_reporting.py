import pytest

from apkscope.analysis.manifest import analyze_manifest_xml
from apkscope.extraction import extract
from apkscope.inventory import build_inventory
from apkscope.reporting import build_report, sort_findings, static_findings
from apkscope.reporting.pdf import render_pdf
from apkscope.schemas import FindingOut, FindingSource, ScanDetail, ScanStatus, Severity

from .conftest import manifest


@pytest.fixture
def parts(code_tree):
    ex = extract(sources_dir=code_tree["sources"], resources_dir=code_tree["resources"], apk_path=code_tree["apk"])
    endpoints, hosts = build_inventory(ex)
    m = analyze_manifest_xml(manifest('<application android:debuggable="true" android:usesCleartextTraffic="true"/>'))
    return m, ex.secrets, endpoints, hosts


def by_rule(findings):
    out = {}
    for f in findings:
        out.setdefault(f.rule_id, []).append(f)
    return out


def test_static_findings(parts):
    findings = static_findings(*parts)
    rules = by_rule(findings)
    assert rules["MANIFEST_DEBUGGABLE"][0].owasp is None
    assert rules["MANIFEST_CLEARTEXT_ALLOWED"][0].owasp == "API8:2023"
    assert rules["STATIC_SECRET_STRIPE_SECRET"][0].severity == Severity.critical
    assert rules["STATIC_SECRET_STRIPE_SECRET"][0].owasp == "API2:2023"
    cleartext = rules["STATIC_CLEARTEXT_ENDPOINT"]
    assert [f.endpoint for f in cleartext] == ["http://legacy.example-shop.io/status"]
    nonprod = rules["STATIC_NON_PRODUCTION_HOST"]
    assert nonprod[0].location == "staging-api.example-shop.io" and nonprod[0].owasp == "API9:2023"
    # Sorted most severe first
    ranks = [f.severity for f in findings]
    assert ranks[0] == Severity.critical


def test_sort_prefers_active_within_severity():
    mk = lambda src, sev: FindingOut(source=src, rule_id="R", severity=sev, title="t", description="d")  # noqa: E731
    out = sort_findings([mk(FindingSource.static, Severity.high), mk(FindingSource.active, Severity.high), mk(FindingSource.active, Severity.low)])
    assert [(f.source.value, f.severity.value) for f in out] == [("active", "high"), ("static", "high"), ("active", "low")]


def _report(parts):
    from datetime import datetime, timezone

    m, secrets, endpoints, hosts = parts
    scan = ScanDetail(id=1, filename="app.apk", sha256="0" * 64, size=1, status=ScanStatus.done,
                      package=m.package, created_at=datetime.now(timezone.utc), manifest=m)
    return build_report(scan, hosts=hosts, endpoints=endpoints, secrets=secrets,
                        findings=static_findings(*parts), check_runs=[])


def test_report_counts(parts):
    r = _report(parts)
    assert sum(r.severity_counts.values()) == len(r.findings)
    assert list(r.severity_counts) == ["critical", "high", "medium", "low", "info"]
    assert set(r.owasp_counts) <= {"API2:2023", "API8:2023", "API9:2023"}
    assert "authorised" in r.ethics_note


def test_pdf_renders(parts):
    pdf = render_pdf(_report(parts))
    assert pdf.startswith(b"%PDF") and len(pdf) > 3000


def test_pdf_without_findings_or_manifest():
    from datetime import datetime, timezone

    scan = ScanDetail(id=2, filename="x.apk", sha256="1" * 64, size=1, status=ScanStatus.failed, created_at=datetime.now(timezone.utc))
    r = build_report(scan, hosts=[], endpoints=[], secrets=[], findings=[], check_runs=[])
    assert render_pdf(r).startswith(b"%PDF")
