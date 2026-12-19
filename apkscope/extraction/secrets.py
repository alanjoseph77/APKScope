"""Hardcoded secrets: provider-specific regexes plus a generic, entropy-checked rule.

Values are never stored in clear: findings carry a redacted form and a sha256
fingerprint. Open the file at the reported line to see the full value.
"""

from __future__ import annotations

import hashlib
import math
import re
from collections import Counter
from dataclasses import dataclass

from apkscope.extraction.sources import SourceText
from apkscope.extraction.textutil import LineIndex
from apkscope.schemas import SecretFinding, Severity

GENERIC_MIN_ENTROPY = 3.5
GENERIC_MIN_LENGTH = 12


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    pattern: re.Pattern
    severity: Severity
    group: int = 0
    min_entropy: float = 0.0


def _r(p: str, flags: int = 0) -> re.Pattern:
    return re.compile(p, flags)


RULES: tuple[Rule, ...] = (
    Rule("private_key", "Private key", _r(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"), Severity.critical),
    Rule("aws_access_key", "AWS access key ID", _r(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b"), Severity.high, 1),
    Rule("aws_secret_key", "AWS secret access key", _r(r"(?i)aws.{0,20}?(?:secret|private).{0,20}?[\"'=:\s>]([A-Za-z0-9/+=]{40})\b"), Severity.critical, 1, 4.0),
    Rule("stripe_secret", "Stripe secret key", _r(r"\b((?:sk|rk)_live_[0-9a-zA-Z]{20,})\b"), Severity.critical, 1),
    Rule("github_token", "GitHub token", _r(r"\b(gh[pousr]_[A-Za-z0-9]{36,})\b"), Severity.high, 1),
    Rule("slack_token", "Slack token", _r(r"\b(xox[baprs]-[0-9A-Za-z-]{10,})\b"), Severity.high, 1),
    Rule("slack_webhook", "Slack webhook URL", _r(r"(https://hooks\.slack\.com/services/[A-Za-z0-9/_-]{20,})"), Severity.high, 1),
    Rule("sendgrid_key", "SendGrid API key", _r(r"\b(SG\.[\w-]{22}\.[\w-]{43})\b"), Severity.high, 1),
    Rule("twilio_key", "Twilio API key", _r(r"\b(SK[0-9a-fA-F]{32})\b"), Severity.medium, 1),
    Rule("mailgun_key", "Mailgun API key", _r(r"\b(key-[0-9a-zA-Z]{32})\b"), Severity.medium, 1),
    Rule("jwt", "JSON Web Token", _r(r"\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b"), Severity.high, 1),
    Rule("url_credentials", "Credentials embedded in URL", _r(r"((?:https?|ftp)://[^/\s:@\"']{1,64}:[^/\s:@\"']{1,128}@[^\s\"'/]+)"), Severity.high, 1),
    Rule("google_api_key", "Google API key", _r(r"\b(AIza[0-9A-Za-z_\-]{35})\b"), Severity.medium, 1),
    Rule("firebase_server_key", "Firebase Cloud Messaging server key", _r(r"\b(AAAA[A-Za-z0-9_-]{7}:[A-Za-z0-9_-]{140})\b"), Severity.high, 1),
)

# key = "value" in Java / JS / JSON / properties, and <string name="api_key">value</string>.
# Quantifiers are bounded and the key must start at an identifier boundary: an unbounded
# `[\w.-]*` here made the scan quadratic on long letter runs in minified bundles
# (a 2 MB bundle took ~50 s).
_KEY_WORDS = (
    r"(?:api[_-]?key|apikey|secret|client[_-]?secret|access[_-]?token|auth[_-]?token|"
    r"app[_-]?key|private[_-]?key|password|passwd|bearer)"
)
_GENERIC_ASSIGN = _r(
    r"(?i)(?<![\w.-])[\"']?([\w.-]{0,40}?%s[\w.-]{0,40})[\"']?\s*[:=]\s*[\"']([^\"'\s]{%d,512})[\"']"
    % (_KEY_WORDS, GENERIC_MIN_LENGTH)
)
_ANDROID_STRING = _r(
    r"<string\s+name=\"([^\"]{0,80}?(?:key|secret|token|password|passwd|credential)[^\"]{0,80})\"[^>]{0,200}>([^<\s]{%d,512})</string>" % GENERIC_MIN_LENGTH,
    re.IGNORECASE,
)
# "X-Api-Key: 9f8e..." inside a single string, e.g. Retrofit @Headers.
_HEADER_STRING = _r(
    r"[\"']([\w-]{0,40}?(?:key|token|secret|auth)[\w-]{0,40})\s*:\s*(?:Bearer\s+|Basic\s+)?([^\"'\s]{%d,512})[\"']" % GENERIC_MIN_LENGTH,
    re.IGNORECASE,
)
_PLACEHOLDER = _r(r"(?i)(your|example|xxxx|change.?me|placeholder|dummy|sample|test|todo|\$\{|%s|%d|\{\{|<)")
_JUST_A_NAME = _r(r"^[a-z_]+$|^[A-Z_]+$|^[a-z]+(?:[A-Z][a-z]+)+$")  # identifiers, not secrets


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    n = len(value)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def redact(value: str) -> str:
    if len(value) <= 8:
        return "*" * len(value)
    keep = 4 if len(value) < 24 else 6
    return f"{value[:keep]}…{value[-keep:]} ({len(value)} chars)"


def fingerprint(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def _looks_generic_secret(value: str) -> bool:
    if _PLACEHOLDER.search(value) or _JUST_A_NAME.match(value):
        return False
    if "://" in value or value.startswith(("/", "@string/", "@")):
        return False
    if len(set(value)) < 6:
        return False
    return shannon_entropy(value) >= GENERIC_MIN_ENTROPY


def find_secrets(src: SourceText) -> list[SecretFinding]:
    return [finding for finding, _value in find_secrets_with_values(src)]


def find_secrets_with_values(src: SourceText) -> list[tuple[SecretFinding, str]]:
    """Like find_secrets, but also returns the raw values so callers can scrub them
    from other output (snippets, URL literals). Never persist the second element."""
    text = src.text
    idx = LineIndex(text)
    out: list[tuple[SecretFinding, str]] = []
    seen: set[str] = set()

    def add(rule_id: str, title: str, severity: Severity, value: str, pos: int) -> None:
        fp = fingerprint(value)
        if fp in seen:
            return
        seen.add(fp)
        loc = idx.location(src.path, pos)
        if loc.snippet and value in loc.snippet:
            loc.snippet = loc.snippet.replace(value, redact(value))
        finding = SecretFinding(
            rule=rule_id,
            title=title,
            severity=severity,
            redacted=redact(value),
            fingerprint=fp,
            entropy=round(shannon_entropy(value), 2),
            location=loc,
        )
        out.append((finding, value))

    for rule in RULES:
        for m in rule.pattern.finditer(text):
            value = m.group(rule.group)
            if rule.min_entropy and shannon_entropy(value) < rule.min_entropy:
                continue
            add(rule.id, rule.title, rule.severity, value, m.start(rule.group))

    for pattern in (_GENERIC_ASSIGN, _ANDROID_STRING, _HEADER_STRING):
        for m in pattern.finditer(text):
            name, value = m.group(1), m.group(2)
            if not _looks_generic_secret(value):
                continue
            add("generic_secret", f"Possible hardcoded secret ({name})", Severity.medium, value, m.start(2))
    return out
