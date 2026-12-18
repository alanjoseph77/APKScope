import pytest

from apkscope.extraction import extract
from apkscope.extraction.api_calls import find_calls
from apkscope.extraction.secrets import find_secrets, redact, shannon_entropy
from apkscope.extraction.sources import SourceText, hermes_strings
from apkscope.extraction.textutil import resolve_concat, split_top_level


@pytest.fixture
def result(code_tree):
    return extract(sources_dir=code_tree["sources"], resources_dir=code_tree["resources"], apk_path=code_tree["apk"])


def calls(result, kind):
    return {(c.method, c.target): c for c in result.calls if c.kind == kind}


def test_scans_app_code_but_skips_libraries(result):
    files = {c.location.file for c in result.calls}
    assert not any("okhttp3/" in f for f in files)
    assert result.files_scanned == 4  # 2 java + strings.xml + JS bundle


def test_retrofit(result):
    r = calls(result, "retrofit")
    assert set(r) == {("GET", "v1/users/{id}"), ("POST", "v1/login"), ("GET", "v1/products"), ("DELETE", "v1/orders/{orderId}")}
    assert r[("GET", "v1/users/{id}")].auth_hints == ["header:Authorization"]
    products = r[("GET", "v1/products")]
    assert products.query_params == ["page", "api_key"]
    assert "header:X-Api-Key" in products.auth_hints and "query:api_key" in products.auth_hints
    assert r[("GET", "v1/users/{id}")].location.line == 5


def test_base_urls(result):
    urls = {(b.kind, b.url) for b in result.base_urls}
    assert ("retrofit-baseurl", "https://api.example-shop.io/") in urls
    assert ("constant", "https://staging-api.example-shop.io") in urls
    assert ("js-baseurl", "https://rn.example-shop.io/api") in urls


def test_okhttp_with_constants_and_methods(result):
    o = calls(result, "okhttp")
    assert ("POST", "https://api.example-shop.io/v2/ping/{userId}") in o
    assert ("GET", "http://legacy.example-shop.io/status") in o
    patch = o[("PATCH", "https://staging-api.example-shop.io/debug/config")]
    assert patch.auth_hints == ["header:X-Api-Key"]


def test_volley_method_codes(result):
    v = calls(result, "volley")
    assert ("POST", "https://api.example-shop.io/v1/feedback") in v
    assert ("GET", "https://api.example-shop.io/v1/cart/{id}") in v


def test_javascript(result):
    assert ("PUT", "https://rn.example-shop.io/api/v3/profile/{t}") in calls(result, "js-fetch")
    put = calls(result, "js-fetch")[("PUT", "https://rn.example-shop.io/api/v3/profile/{t}")]
    assert "bearer" in put.auth_hints
    axios = calls(result, "js-axios")
    assert ("POST", "https://rn.example-shop.io/api/v3/items/{id}/like") in axios
    assert ("GET", "/v3/feed") in axios
    assert ("POST", "/v3/search") in calls(result, "js-request")


def test_url_literals_filter_noise(result):
    lit = {c.target for c in result.calls if c.kind == "url-literal"}
    assert "https://help.example-shop.io/faq" in lit
    assert not any("schemas.android.com" in u for u in lit)
    assert not any("${" in u for u in lit)


def test_global_interceptor_auth(result):
    assert result.global_auth_hints == ["header:Authorization", "bearer"]


def test_secrets(result):
    by_rule = {}
    for s in result.secrets:
        by_rule.setdefault(s.rule, []).append(s)
    assert {"aws_access_key", "stripe_secret", "google_api_key", "slack_webhook", "generic_secret"} <= set(by_rule)
    assert by_rule["stripe_secret"][0].severity.value == "critical"
    generic_files = {s.location.file.rsplit("/", 1)[-1] for s in by_rule["generic_secret"]}
    assert generic_files == {"ApiService.java", "NetworkModule.java", "strings.xml"}
    for s in result.secrets:
        assert "…" in s.redacted
        assert s.location.line > 0


def test_secret_values_are_never_stored_in_clear(result, code_tree):
    from .conftest import FAKE_SECRETS

    dump = result.model_dump_json()
    for value in FAKE_SECRETS.values():
        assert value not in dump


@pytest.mark.parametrize(
    "line",
    [
        'String password = "Enter your password here";',
        'String apiKey = "YOUR_API_KEY_GOES_HERE";',
        'String secret = "aaaaaaaaaaaaaaaa";',
        'String token = "${TOKEN_FROM_ENV}xyz";',
        'String api_key = "com.example.SomeClassName";',
    ],
)
def test_generic_rule_ignores_placeholders(line):
    assert find_secrets(SourceText("java", "A.java", line)) == []


def test_entropy_and_redact():
    assert shannon_entropy("aaaa") == 0
    assert shannon_entropy("abcd") == 2
    assert redact("short") == "*****"
    assert redact("abcdefghijklmnop").startswith("abcd…mnop")


def test_hermes_strings():
    blob = b"\xc6\x1f\xbc\x03\x00\x01https://api.example.io/v1\x00\x02ab\x00authToken\x00"
    assert hermes_strings(blob).splitlines() == ["https://api.example.io/v1", "authToken"]


def test_hermes_bundle_urls_found():
    src = SourceText("hermes", "assets/index.android.bundle", "https://api.example.io/v1\n/users\nfoo")
    assert any(c.target == "https://api.example.io/v1" for c in find_calls(src))


def test_concat_helpers():
    assert split_top_level('a, f(b, c), "d,e"', ",") == ["a", "f(b, c)", '"d,e"']
    assert resolve_concat('BASE + "/x/" + user.getId()', {"BASE": "https://h"}) == ("https://h/x/{id}", True)
    assert resolve_concat("onlyVariable") == (None, False)
    assert resolve_concat('`/items/${item.id}/like`') == ("/items/{id}/like", True)
