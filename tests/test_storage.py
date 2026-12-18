import io

import pytest

from apkscope.storage import UploadError, safe_filename, store_apk

from .conftest import fake_apk_bytes


def test_store_is_content_addressed(tmp_path):
    data = fake_apk_bytes()
    p1, h1, size = store_apk(io.BytesIO(data), tmp_path, 10_000_000)
    p2, h2, _ = store_apk(io.BytesIO(data), tmp_path, 10_000_000)
    assert p1 == p2 and h1 == h2 and p1.name == f"{h1}.apk"
    assert size == len(data)
    assert not list(tmp_path.glob("*.part"))


@pytest.mark.parametrize("data,msg", [(b"MZ\x90\x00", "ZIP"), (b"", "empty")])
def test_rejects_non_apk(tmp_path, data, msg):
    with pytest.raises(UploadError, match=msg):
        store_apk(io.BytesIO(data), tmp_path, 1000)
    assert not list(tmp_path.iterdir())


def test_size_limit(tmp_path):
    with pytest.raises(UploadError, match="larger"):
        store_apk(io.BytesIO(b"PK\x03\x04" + b"0" * 5000), tmp_path, 1000)
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize(
    "name,expected",
    [("../../etc/passwd", "passwd"), ("my app.apk", "my app.apk"), (None, "upload.apk"), ("<>|", "upload.apk")],
)
def test_safe_filename(name, expected):
    assert safe_filename(name) == expected
