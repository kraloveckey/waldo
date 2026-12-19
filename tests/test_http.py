import httpx
import pytest

from waldo.sources.http import FetchError, fetch


def client_for(handler: object) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(handler))  # type: ignore[arg-type]


def test_size_cap_by_content_length() -> None:
    client = client_for(lambda r: httpx.Response(200, content=b"x" * 100))
    with pytest.raises(FetchError, match="exceeds cap"):
        fetch(client, ["https://a.example/"], max_bytes=10)


def test_size_cap_by_stream() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, stream=httpx.ByteStream(b"y" * 100))  # no content-length check path

    client = client_for(handler)
    with pytest.raises(FetchError, match="exceeds cap"):
        fetch(client, ["https://a.example/"], max_bytes=10)


def test_all_candidates_fail_lists_each() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "a.example":
            raise httpx.ConnectError("boom", request=request)
        return httpx.Response(404)

    with pytest.raises(FetchError) as exc:
        fetch(client_for(handler), ["https://a.example/", "https://b.example/"])
    assert exc.value.attempts == ["https://a.example/: ConnectError", "https://b.example/: HTTP 404"]


def test_no_urls() -> None:
    with pytest.raises(FetchError, match="no urls"):
        fetch(client_for(lambda r: httpx.Response(200)), [])
