from collections.abc import Callable
from http.client import HTTPResponse
from io import BytesIO
from socket import socket

from nassl.base_ssl_client import BaseSslClient


class _FakeSocket(BytesIO):
    def makefile(self, *args, **kw):  # type: ignore
        return self


class NotAValidHttpResponseError(Exception):
    pass


# Upper bound on the HTTP response header block we are willing to buffer. No legitimate server sends
# anywhere near this much, but a malicious or broken one can stream headers forever; the cap stops us
# from growing the buffer without limit while waiting for the end of the headers.
_MAX_HTTP_RESPONSE_HEADERS_SIZE = 1024 * 1024


class HttpResponseParser:
    """Utility to parse HTTP responses - http://pythonwise.blogspot.com/2010/02/parse-http-response.html."""

    @classmethod
    def parse_from_socket(cls, sock: socket) -> HTTPResponse:
        return cls._parse(sock.recv)

    @classmethod
    def parse_from_ssl_connection(cls, ssl_conn: BaseSslClient) -> HTTPResponse:
        return cls._parse(ssl_conn.read)

    @staticmethod
    def _parse(read_method: Callable) -> HTTPResponse:
        """Trick to standardize the API between sockets and SSLConnection objects."""
        response = read_method(4096)
        while b"HTTP/" not in response or b"\r\n\r\n" not in response:
            # Parse until the end of the headers. Refuse to keep buffering once the header block has
            # grown past the cap without the terminating blank line: a server that never sends the end
            # of the headers would otherwise make us read its stream without limit. The check stays
            # here (before reading more) so that once the terminator does arrive, any response body
            # bytes that rode along in the same read are never counted against the header limit.
            if len(response) > _MAX_HTTP_RESPONSE_HEADERS_SIZE:
                raise NotAValidHttpResponseError("The HTTP response headers exceeded the maximum allowed size")
            data = read_method(4096)
            if not data:
                # socket.recv() returns b"" forever once the peer has closed the connection
                raise ConnectionError("The connection was closed before the end of the HTTP response headers")
            response += data

        fake_sock = _FakeSocket(response)
        response = HTTPResponse(fake_sock)  # type: ignore
        response.begin()

        if response.version == 9:
            # HTTP 0.9 => Probably not an HTTP response
            raise NotAValidHttpResponseError()

        return response
