import pytest

from apkscope.extraction import extract
from apkscope.inventory import build_inventory, guess_auth, is_non_production, join_url
from apkscope.schemas import ApiCall, AuthStyle, BaseUrl, ExtractionResult, SourceLocation


@pytest.fixture
def inventory(code_tree):
    ex = extract(sources_dir=code_tree["sources"], resources_dir=code_tree["resources"], apk_path=code_tree["apk"])
    endpoints, hosts = build_inventory(ex)
    return {(e.method, e.url): e for e in endpoints}, {h.host: h for h in hosts}


def test_retrofit_paths_join_base_url(inventory):
    eps, _ = inventory
    user = eps[("GET", "https://api.example-shop.io/v1/users/{id}")]
    assert user.auth_style == AuthStyle.bearer
    assert user.occurrences[0].file.endswith("ApiService.java") and user.occurrences[0].line == 5
    assert ("DELETE", "https://api.example-shop.io/v1/orders/{orderId}") in eps


def test_auth_guessing(inventory):
    eps, _ = inventory
    # Call-site evidence (X-Api-Key header, api_key query) wins over the interceptor default.
    assert eps[("GET", "https://api.example-shop.io/v1/products")].auth_style == AuthStyle.api_key
    login = eps[("POST", "https://api.example-shop.io/v1/login")]
    assert login.auth_style == AuthStyle.bearer and login.auth_evidence.startswith("interceptor:")
    assert eps[("PATCH", "https://staging-api.example-shop.io/debug/config")].auth_style == AuthStyle.api_key
    assert eps[("PUT", "https://rn.example-shop.io/api/v3/profile/{t}")].auth_style == AuthStyle.bearer


def test_js_relative_paths_use_js_base(inventory):
    eps, _ = inventory
    assert ("GET", "https://rn.example-shop.io/api/v3/feed") in eps
    assert ("POST", "https://rn.example-shop.io/api/v3/search") in eps


def test_dedup_and_literals(inventory):
    eps, _ = inventory
    urls = [u for (_m, u) in eps]
    assert "https://api.example-shop.io" not in urls  # base URL itself is not an endpoint
    faq = eps[("UNKNOWN", "https://help.example-shop.io/faq")]
    assert faq.likely_api is False
    assert eps[("GET", "http://legacy.example-shop.io/status")].scheme == "http"
    # "https://rn.../api/v3/items/" is just the start of `.../items/${id}/like`
    assert ("UNKNOWN", "https://rn.example-shop.io/api/v3/items") not in eps


def test_hosts(inventory):
    _, hosts = inventory
    assert hosts["api.example-shop.io"].endpoint_count >= 6
    assert hosts["staging-api.example-shop.io"].non_production
    assert not hosts["api.example-shop.io"].non_production
    assert hosts["legacy.example-shop.io"].schemes == ["http"]


@pytest.mark.parametrize(
    "base,target,style,expected",
    [
        ("https://h/api/", "v1/x", "retrofit", "https://h/api/v1/x"),
        ("https://h/api/", "/v1/x", "retrofit", "https://h/v1/x"),
        ("https://h/api", "/v1/x", "concat", "https://h/api/v1/x"),
    ],
)
def test_join_url(base, target, style, expected):
    assert join_url(base, target, style) == expected


@pytest.mark.parametrize(
    "hints,style",
    [
        (["bearer"], AuthStyle.bearer),
        (["header:Authorization"], AuthStyle.bearer),
        (["header:Authorization", "basic"], AuthStyle.basic),
        (["query:api_key"], AuthStyle.api_key),
        (["header:X-Api-Key"], AuthStyle.api_key),
        (["header:Cookie"], AuthStyle.none),
        ([], AuthStyle.none),
    ],
)
def test_guess_auth(hints, style):
    assert guess_auth(hints)[0] == style


@pytest.mark.parametrize(
    "host,expected",
    [("api-staging.x.com", True), ("dev.x.com", True), ("qa1.x.io", True), ("10.0.2.2", True), ("192.168.1.4", True),
     ("api.x.com", False), ("developer.x.com", False), ("contest.x.com", False)],
)
def test_non_production(host, expected):
    assert is_non_production(host) is expected


def test_relative_call_without_any_base():
    loc = SourceLocation(file="A.java", line=1)
    ex = ExtractionResult(calls=[ApiCall(kind="retrofit", method="GET", target="v1/x", location=loc)])
    (ep,), _hosts = build_inventory(ex)
    assert ep.host == "unknown-host" and ep.path == "/v1/x"


def test_multiple_bases_marks_inferred():
    loc = SourceLocation(file="A.java", line=1)
    other = SourceLocation(file="B.java", line=1)
    ex = ExtractionResult(
        base_urls=[
            BaseUrl(url="https://a.io/", kind="retrofit-baseurl", location=other),
            BaseUrl(url="https://a.io/", kind="retrofit-baseurl", location=other),
            BaseUrl(url="https://b.io/", kind="retrofit-baseurl", location=other),
        ],
        calls=[ApiCall(kind="retrofit", method="GET", target="v1/x", location=loc)],
    )
    (ep,), _ = build_inventory(ex)
    assert ep.host == "a.io" and ep.base_url_inferred
