"""Host classification: is a hostname real, third-party (docs, libraries, vendors) or
non-production? Used by the inventory, base-URL picking and static findings."""

from __future__ import annotations

import ipaddress
import re

# Documentation, source hosting, framework and SDK hosts. URLs to these end up in every
# React Native / Expo / Android build (error messages, licence text, docs links) and are
# not the app's backend. They stay in the inventory, tagged third-party, but never become
# findings or base URLs.
THIRD_PARTY_DOMAINS = (
    # React / React Native / Expo
    "react.dev", "reactjs.org", "reactnative.dev", "reactnavigation.org", "expo.dev", "expo.io",
    "eascdn.net", "exp.host", "expo.fyi", "fb.me", "facebook.github.io", "metrobundler.dev",
    "hermesengine.dev", "callstack.com", "swmansion.com", "software-mansion.com",
    # Source hosting, package registries, Q&A
    "github.com", "githubusercontent.com", "github.io", "gitlab.com", "bitbucket.org",
    "npmjs.com", "npmjs.org", "unpkg.com", "jsdelivr.net", "yarnpkg.com", "stackoverflow.com",
    # Web / Android / Kotlin docs and specs
    "developer.mozilla.org", "mozilla.org", "w3.org", "whatwg.org", "ietf.org", "json-schema.org",
    "schema.org", "developer.android.com", "android.com", "source.android.com", "kotlinlang.org",
    "jetbrains.com", "oracle.com", "java.com", "apache.org", "opensource.org", "creativecommons.org",
    "gnu.org", "unicode.org", "goo.gl", "bit.ly", "youtu.be", "wikipedia.org",
    # Google / Firebase docs and consoles (not project-specific API hosts)
    "firebase.google.com", "console.firebase.google.com", "support.google.com", "policies.google.com",
    "play.google.com", "developers.google.com", "cloud.google.com",
    # SDK vendors' docs
    "docs.sentry.io", "sentry.io", "docs.swmansion.com", "lottiefiles.com", "airbnb.io",
    # Blogs and tutorials quoted in library error messages
    "dev.to", "medium.com", "reddit.com", "twitter.com", "x.com", "discord.gg", "discord.com",
)

# Platform domains where the app's own name sits in front of the suffix. "workers.dev" or
# "vercel.app" says nothing about whether the deployment is production.
PLATFORM_SUFFIXES = (
    "workers.dev", "pages.dev", "vercel.app", "netlify.app", "herokuapp.com", "web.app",
    "firebaseapp.com", "azurewebsites.net", "onrender.com", "fly.dev", "railway.app",
    "appspot.com", "run.app", "cloudfunctions.net", "supabase.co", "amplifyapp.com",
    "github.io", "glitch.me", "deno.dev", "replit.app", "ngrok.app", "ngrok.io", "ngrok-free.app",
)

NON_PROD = re.compile(
    r"(^|[.\-])(dev|develop|development|stg|stag|staging|stage|test|testing|qa|uat|sandbox|"
    r"preprod|pre-prod|beta|demo|local|internal|int)\d*([.\-]|$)",
    re.IGNORECASE,
)

# Reserved or obviously fake names that show up in code samples and string tables.
_RESERVED_TLDS = {"example", "test", "invalid", "local", "localhost", "localdomain", "lan", "home", "arpa"}
_FAKE_LABELS = {
    "example", "placeholder", "phony", "dummy", "fake", "sample", "hostname", "host", "domain",
    "yourdomain", "your-domain", "yoursite", "your-site", "yourserver", "your-server", "yourapp",
    "your-app", "mydomain", "my-domain", "foo", "bar", "baz", "acme", "server", "website",
}
_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
_TLD = re.compile(r"^(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$")


def _ip(host: str):
    try:
        return ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return None


def bare(host: str) -> str:
    """Lower-case host without port."""
    host = host.lower().strip()
    if host.startswith("["):
        return host.split("]", 1)[0] + "]"
    return host.rsplit(":", 1)[0] if host.count(":") == 1 else host


def is_valid_host(host: str) -> bool:
    """A real, routable-looking hostname or IP. Rejects '*', 'e', 'hostname',
    'placeholder.base', 'phony.example', 'filesystem.local' and the like."""
    host = bare(host)
    if not host or host == "unknown-host":
        return False
    if host == "localhost" or _ip(host) is not None:
        return True
    labels = host.rstrip(".").split(".")
    if len(labels) < 2 or not all(_LABEL.match(x) for x in labels):
        return False
    tld = labels[-1]
    if not _TLD.match(tld) or tld in _RESERVED_TLDS:
        return False
    if labels[-2] in _FAKE_LABELS or labels[0] in ("placeholder", "phony", "dummy", "fake"):
        return False
    return True


def _matches(host: str, domains: tuple[str, ...]) -> str | None:
    for d in domains:
        if host == d or host.endswith("." + d):
            return d
    return None


def is_third_party(host: str) -> bool:
    host = bare(host)
    if _matches(host, PLATFORM_SUFFIXES) and not _matches(host, ("github.io",)):
        return False  # an app deployed on a platform domain is the app's own backend
    return _matches(host, THIRD_PARTY_DOMAINS) is not None


def is_non_production(host: str) -> bool:
    host = bare(host)
    if host in ("localhost", "10.0.2.2"):
        return True
    ip = _ip(host)
    if ip is not None:
        return ip.is_private or ip.is_loopback or ip.is_link_local
    # Only look at the part the app owner chose: not the TLD (".dev" is a public TLD)
    # and not a hosting platform's suffix ("workers.dev", "vercel.app").
    platform = _matches(host, PLATFORM_SUFFIXES)
    if platform:
        own = host[: -len(platform)].rstrip(".")
    else:
        own = host.rsplit(".", 1)[0] if "." in host else host
    return bool(own and NON_PROD.search(own))


# Hosts where the first path segments name an owner and a repository, so a URL there can
# point at the app developer's own code or assets rather than a library's docs.
CODE_HOSTING = ("github.com", "raw.githubusercontent.com", "gitlab.com", "bitbucket.org", "github.io")
_GENERIC_NAME_PARTS = {
    "com", "org", "net", "io", "in", "co", "dev", "app", "apps", "android", "mobile", "www", "the",
    "main", "master", "release", "debug", "prod", "official",
}


def app_name_tokens(package: str | None, label: str | None = None) -> set[str]:
    """Distinctive lower-case tokens of the app's identity: package parts ("highlandtrails",
    "offroad") and the label squashed ("highlandtrailsoffroad")."""
    tokens: set[str] = set()
    for part in (package or "").lower().split("."):
        part = re.sub(r"[^a-z0-9]", "", part)
        if len(part) >= 5 and part not in _GENERIC_NAME_PARTS:
            tokens.add(part)
    squashed = re.sub(r"[^a-z0-9]", "", (label or "").lower())
    if len(squashed) >= 5:
        tokens.add(squashed)
    return tokens


def is_app_owned_url(host: str, path: str, tokens: set[str]) -> bool:
    """A code-hosting URL whose owner or repository matches the app's own name, e.g.
    raw.githubusercontent.com/<dev>/Highland-Trails-Offroad/... for com.highlandtrails.offroad."""
    host = bare(host)
    if not tokens or not any(host == d or host.endswith("." + d) for d in CODE_HOSTING):
        return False
    segments = [s for s in path.split("/") if s][:2]
    if host.endswith(".github.io"):
        segments.insert(0, host[: -len(".github.io")])
    names = [re.sub(r"[^a-z0-9]", "", s.lower()) for s in segments]
    return any(t in n for t in tokens for n in names if n)
