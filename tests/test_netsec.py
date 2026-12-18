from datetime import date

from lxml import etree

from apkscope.analysis.netsec import (
    network_security_issues,
    parse_network_security_config,
    parse_network_security_config_bytes,
)

from .conftest import FIXTURES


def load():
    data = (FIXTURES / "network_security_config.xml").read_bytes()
    return parse_network_security_config_bytes(data, source="res/xml/network_security_config.xml")


def test_parses_base_config():
    nsc = load()
    assert nsc.parse_error is None
    assert nsc.base_cleartext_permitted is False
    assert nsc.base_trust_anchors.system is True
    assert nsc.base_trust_anchors.user is False


def test_parses_domain_configs_and_nesting():
    nsc = load()
    legacy, api = nsc.domain_configs
    assert legacy.domains == ["legacy.example.com", "10.0.2.2"]
    assert legacy.include_subdomains == [True, False]
    assert legacy.cleartext_permitted is True
    assert api.trust_anchors.user is True
    assert api.trust_anchors.custom == ["@raw/corp_ca"]
    assert api.pin_set.expiration == "2020-01-01"
    assert api.pin_set.pins[0].digest == "SHA-256"
    assert api.nested[0].domains == ["insecure.api.example.com"]
    assert api.nested[0].cleartext_permitted is True


def test_debug_overrides():
    assert load().debug_overrides.user is True


def test_issues():
    ids = [i.id for i in network_security_issues(load(), today=date(2026, 1, 1))]
    assert ids.count("NSC_DOMAIN_CLEARTEXT") == 2  # legacy + nested insecure.api
    assert "NSC_TRUSTS_USER_CA" in ids
    assert "NSC_PINS_EXPIRED" in ids
    assert "NSC_SINGLE_PIN" in ids
    assert "NSC_BASE_CLEARTEXT" not in ids


def test_debug_override_user_ca_is_not_an_issue():
    nsc = parse_network_security_config(
        etree.fromstring(
            b"<network-security-config><debug-overrides><trust-anchors>"
            b'<certificates src="user"/></trust-anchors></debug-overrides></network-security-config>'
        )
    )
    assert network_security_issues(nsc) == []


def test_base_cleartext_is_high():
    nsc = parse_network_security_config(
        etree.fromstring(b'<network-security-config><base-config cleartextTrafficPermitted="true"/></network-security-config>')
    )
    (issue,) = network_security_issues(nsc)
    assert issue.id == "NSC_BASE_CLEARTEXT"
    assert issue.severity.value == "high"


def test_wrong_root_and_bad_xml():
    assert parse_network_security_config(etree.fromstring(b"<foo/>")).parse_error
    assert parse_network_security_config_bytes(b"<not-closed").parse_error


def test_future_pins_not_expired():
    nsc = load()
    nsc.domain_configs[1].pin_set.expiration = "2999-01-01"
    assert "NSC_PINS_EXPIRED" not in [i.id for i in network_security_issues(nsc)]
