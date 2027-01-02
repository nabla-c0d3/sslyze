from http.client import HTTPResponse

import pytest

from sslyze.connection_helpers import http_response_parser
from sslyze.connection_helpers.http_response_parser import (
    HttpResponseParser,
    NotAValidHttpResponseError,
)


class _FakeReader:
    """Stands in for socket.recv / SslClient.read, returning canned chunks."""

    def __init__(self, payload: bytes, chunk_size: int = 4096) -> None:
        self._buffer = payload
        self._chunk_size = chunk_size
        self.total_served = 0

    def read(self, size: int) -> bytes:
        # The parser asks for 4096 at a time; honor whatever size it requests.
        chunk = self._buffer[: self._chunk_size]
        self._buffer = self._buffer[self._chunk_size :]
        self.total_served += len(chunk)
        return chunk


class TestHttpResponseParser:
    def test_parses_a_valid_response(self) -> None:
        reader = _FakeReader(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nServer: test\r\n\r\n")

        response = HttpResponseParser._parse(reader.read)

        assert isinstance(response, HTTPResponse)
        assert response.status == 200
        assert response.getheader("Server") == "test"

    def test_raises_when_connection_closes_before_headers_end(self) -> None:
        # The peer sends a partial header block then closes the connection.
        reader = _FakeReader(b"HTTP/1.1 200 OK\r\nServer: test\r\n")

        with pytest.raises(ConnectionError):
            HttpResponseParser._parse(reader.read)

    def test_rejects_an_unbounded_header_block(self) -> None:
        # A malicious server streams header bytes forever without ever sending the
        # blank line that ends the header block. The parser must stop reading
        # instead of buffering the stream without limit. We offer far more data
        # than any legitimate server would send in its headers.
        offered = 8 * 1024 * 1024
        reader = _FakeReader(b"HTTP/1.1 200 OK\r\n" + b"X-Padding: " + b"A" * offered)

        with pytest.raises(NotAValidHttpResponseError):
            HttpResponseParser._parse(reader.read)

        # It must have bailed out well before consuming everything on offer.
        assert reader.total_served < offered

    def test_body_bytes_in_the_final_read_are_not_counted_against_the_cap(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # The read that completes the header block can also carry the first bytes of the response
        # body. Those body bytes must not be counted against the header-size cap, otherwise a valid
        # response whose headers fit under the cap gets rejected depending on how the reads split.
        monkeypatch.setattr(http_response_parser, "_MAX_HTTP_RESPONSE_HEADERS_SIZE", 6000)

        headers = b"HTTP/1.1 200 OK\r\nContent-Length: 3000\r\nX-Padding: " + b"a" * 5000 + b"\r\n\r\n"
        assert len(headers) < 6000  # headers alone stay under the cap
        payload = headers + b"b" * 3000  # headers + body together exceed it

        # chunk_size 4096 forces the terminator into a later read that also carries body bytes.
        reader = _FakeReader(payload)
        response = HttpResponseParser._parse(reader.read)

        assert response.status == 200
