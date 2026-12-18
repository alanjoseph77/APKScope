"""Parse Android's network security config (res/xml/network_security_config.xml).

Reference: https://developer.android.com/privacy-and-security/security-config
The parser works on a plain lxml element so it can be unit tested without an APK;
`manifest.py` is responsible for pulling the decoded XML out of the APK.
"""

from __future__ import annotations

from datetime import date

from lxml import etree

from apkscope.schemas import (
    DomainConfig,
    NetworkSecurityConfig,
    Pin,
    PinSet,
    Severity,
    StaticIssue,
    TrustAnchors,
)


def _bool(value: str | None) -> bool | None:
    if value is None:
        return None
    return value.strip().lower() in {"true", "1"}


def _local(tag: object) -> str:
    """Tag name without namespace; comments and PIs return ''."""
    if not isinstance(tag, str):
        return ""
    return tag.rsplit("}", 1)[-1]


def _attr(el: etree._Element, name: str) -> str | None:
    """Network security config attributes are un-namespaced, but tolerate android:."""
    if name in el.attrib:
        return el.attrib[name]
    for key, value in el.attrib.items():
        if _local(key) == name:
            return value
    return None


def _children(el: etree._Element, name: str) -> list[etree._Element]:
    return [c for c in el if _local(c.tag) == name]


def _trust_anchors(parent: etree._Element) -> TrustAnchors | None:
    nodes = _children(parent, "trust-anchors")
    if not nodes:
        return None
    anchors = TrustAnchors()
    for cert in _children(nodes[0], "certificates"):
        src = (_attr(cert, "src") or "").strip()
        if src == "system":
            anchors.system = True
        elif src == "user":
            anchors.user = True
        elif src:
            anchors.custom.append(src)
    return anchors


def _pin_set(parent: etree._Element) -> PinSet | None:
    nodes = _children(parent, "pin-set")
    if not nodes:
        return None
    node = nodes[0]
    return PinSet(
        expiration=_attr(node, "expiration"),
        pins=[
            Pin(digest=_attr(p, "digest") or "SHA-256", value=(p.text or "").strip())
            for p in _children(node, "pin")
        ],
    )


def _domain_config(el: etree._Element) -> DomainConfig:
    cfg = DomainConfig(
        cleartext_permitted=_bool(_attr(el, "cleartextTrafficPermitted")),
        trust_anchors=_trust_anchors(el),
        pin_set=_pin_set(el),
    )
    for d in _children(el, "domain"):
        cfg.domains.append((d.text or "").strip())
        cfg.include_subdomains.append(bool(_bool(_attr(d, "includeSubdomains"))))
    cfg.nested = [_domain_config(c) for c in _children(el, "domain-config")]
    return cfg


def parse_network_security_config(
    root: etree._Element, source: str | None = None
) -> NetworkSecurityConfig:
    if _local(root.tag) != "network-security-config":
        return NetworkSecurityConfig(
            source=source, parse_error=f"unexpected root element <{_local(root.tag)}>"
        )
    nsc = NetworkSecurityConfig(source=source)
    base = _children(root, "base-config")
    if base:
        nsc.base_cleartext_permitted = _bool(_attr(base[0], "cleartextTrafficPermitted"))
        nsc.base_trust_anchors = _trust_anchors(base[0])
    nsc.domain_configs = [_domain_config(c) for c in _children(root, "domain-config")]
    debug = _children(root, "debug-overrides")
    if debug:
        nsc.debug_overrides = _trust_anchors(debug[0]) or TrustAnchors()
    return nsc


def parse_network_security_config_bytes(
    data: bytes, source: str | None = None
) -> NetworkSecurityConfig:
    try:
        root = etree.fromstring(data)
    except etree.XMLSyntaxError as exc:
        return NetworkSecurityConfig(source=source, parse_error=str(exc))
    return parse_network_security_config(root, source)


def _walk(configs: list[DomainConfig]):
    for cfg in configs:
        yield cfg
        yield from _walk(cfg.nested)


def _domains_label(cfg: DomainConfig) -> str:
    return ", ".join(
        f"{d} (+subdomains)" if sub else d
        for d, sub in zip(cfg.domains, cfg.include_subdomains, strict=False)
    ) or "(no domains)"


def network_security_issues(
    nsc: NetworkSecurityConfig, today: date | None = None
) -> list[StaticIssue]:
    """Static issues that come from the network security config alone."""
    today = today or date.today()
    issues: list[StaticIssue] = []

    if nsc.base_cleartext_permitted:
        issues.append(
            StaticIssue(
                id="NSC_BASE_CLEARTEXT",
                severity=Severity.high,
                title="Cleartext HTTP allowed for all domains",
                detail="<base-config cleartextTrafficPermitted=\"true\"> lets the app send "
                "unencrypted HTTP to any host.",
                location="base-config",
                recommendation="Set cleartextTrafficPermitted=\"false\" in base-config and allow "
                "HTTP only for the specific hosts that need it, if any.",
            )
        )
    if nsc.base_trust_anchors and nsc.base_trust_anchors.user:
        issues.append(
            StaticIssue(
                id="NSC_TRUSTS_USER_CA",
                severity=Severity.medium,
                title="User-installed CAs trusted for all domains",
                detail="base-config trusts certificates from the user store, so anyone who can "
                "install a CA on the device can intercept the app's TLS traffic.",
                location="base-config",
                recommendation="Trust user CAs only inside <debug-overrides>.",
            )
        )

    for cfg in _walk(nsc.domain_configs):
        label = _domains_label(cfg)
        if cfg.cleartext_permitted:
            issues.append(
                StaticIssue(
                    id="NSC_DOMAIN_CLEARTEXT",
                    severity=Severity.medium,
                    title="Cleartext HTTP allowed for specific domains",
                    detail=f"cleartextTrafficPermitted=\"true\" for {label}.",
                    location=f"domain-config: {label}",
                    recommendation="Serve these hosts over HTTPS and remove the exception.",
                )
            )
        if cfg.trust_anchors and cfg.trust_anchors.user:
            issues.append(
                StaticIssue(
                    id="NSC_TRUSTS_USER_CA",
                    severity=Severity.medium,
                    title="User-installed CAs trusted for specific domains",
                    detail=f"User certificate store is trusted for {label}.",
                    location=f"domain-config: {label}",
                    recommendation="Trust user CAs only inside <debug-overrides>.",
                )
            )
        if cfg.pin_set:
            exp = cfg.pin_set.expiration
            if exp:
                try:
                    expired = date.fromisoformat(exp) < today
                except ValueError:
                    expired = False
                if expired:
                    issues.append(
                        StaticIssue(
                            id="NSC_PINS_EXPIRED",
                            severity=Severity.low,
                            title="Certificate pins have expired",
                            detail=f"pin-set for {label} expired on {exp}; Android ignores "
                            "expired pins, so pinning is effectively off.",
                            location=f"domain-config: {label}",
                            recommendation="Rotate the pins and move the expiration date forward.",
                        )
                    )
            if len(cfg.pin_set.pins) == 1:
                issues.append(
                    StaticIssue(
                        id="NSC_SINGLE_PIN",
                        severity=Severity.info,
                        title="Only one certificate pin (no backup pin)",
                        detail=f"pin-set for {label} has a single pin; a key rotation would "
                        "break the app.",
                        location=f"domain-config: {label}",
                        recommendation="Add at least one backup pin.",
                    )
                )
    return issues
