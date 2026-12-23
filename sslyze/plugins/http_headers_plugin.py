import logging
import string
from dataclasses import asdict, dataclass
from http.client import HTTPResponse
from traceback import TracebackException
from typing import Any
from urllib.parse import quote, urljoin, urlsplit

from nassl.errors import SslError
from pydantic import BaseModel, model_validator

from sslyze.connection_helpers.http_request_generator import HttpRequestGenerator
from sslyze.connection_helpers.http_response_parser import HttpResponseParser, NotAValidHttpResponseError
from sslyze.json.pydantic_utils import BaseModelWithOrmMode
from sslyze.json.scan_attempt_json import ScanCommandAttemptAsJson
from sslyze.plugins.plugin_base import (
    ScanCommandCliConnector,
    ScanCommandExtraArgument,
    ScanCommandImplementation,
    ScanCommandResult,
    ScanCommandWrongUsageError,
    ScanJob,
    ScanJobResult,
)
from sslyze.server_connectivity import ServerConnectivityInfo

_logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class StrictTransportSecurityHeader:
    """A Strict-Transport-Security header parsed from a server's HTTP response.

    Attributes:
        preload: ``True`` if the preload directive is set.
        include_subdomains: ``True`` if the includesubdomains directive is set.
        max_age: The content of the max-age field.
    """

    max_age: int | None
    preload: bool
    include_subdomains: bool


@dataclass(frozen=True)
class HttpHeadersScanResult(ScanCommandResult):
    """The result of testing a server for the presence of security-related HTTP headers.

    Each HTTP header described below will be ``None`` if the server did not return a valid HTTP response, or if the
    server returned an HTTP response without the HTTP header.

    Attributes:
        http_request_sent: The initial HTTP request sent to the server by SSLyze.
        http_error_trace: An error the server returned after receiving the initial HTTP request. If this field is set,
            all the subsequent fields will be ``None`` as SSLyze did not receive a valid HTTP response from the server.
        http_path_redirected_to: The path SSLyze was eventually redirected to after sending the initial HTTP request.
        strict_transport_security_header: The Strict-Transport-Security header returned by the server.
    """

    http_request_sent: str
    http_error_trace: TracebackException | None

    http_path_redirected_to: str | None
    strict_transport_security_header: StrictTransportSecurityHeader | None


class _StrictTransportSecurityHeaderAsJson(BaseModel):
    max_age: int | None
    preload: bool
    include_subdomains: bool


assert StrictTransportSecurityHeader.__doc__
_StrictTransportSecurityHeaderAsJson.__doc__ = StrictTransportSecurityHeader.__doc__


class HttpHeadersScanResultAsJson(BaseModelWithOrmMode):
    http_request_sent: str
    http_error_trace: str | None

    http_path_redirected_to: str | None
    strict_transport_security_header: _StrictTransportSecurityHeaderAsJson | None

    @model_validator(mode="before")
    @classmethod
    def _handle_object(cls, data: Any) -> Any:
        if not isinstance(data, HttpHeadersScanResult):
            return data

        result: HttpHeadersScanResult = data
        http_error_trace_as_str = None
        if result.http_error_trace:
            http_error_trace_as_str = ""
            for line in result.http_error_trace.format(chain=False):
                http_error_trace_as_str += line

        sts_header_json = None
        if result.strict_transport_security_header:
            sts_header_json = _StrictTransportSecurityHeaderAsJson(**asdict(result.strict_transport_security_header))

        return {
            "http_request_sent": result.http_request_sent,
            "http_error_trace": http_error_trace_as_str,
            "http_path_redirected_to": result.http_path_redirected_to,
            "strict_transport_security_header": sts_header_json,
        }


assert HttpHeadersScanResult.__doc__
HttpHeadersScanResultAsJson.__doc__ = HttpHeadersScanResult.__doc__


class HttpHeadersScanAttemptAsJson(ScanCommandAttemptAsJson):
    result: HttpHeadersScanResultAsJson | None


class _HttpHeadersCliConnector(ScanCommandCliConnector[HttpHeadersScanResult, None]):
    _cli_option = "http_headers"
    _cli_description = "Test a server for the presence of security-related HTTP headers."

    @classmethod
    def result_to_console_output(cls, result: HttpHeadersScanResult) -> list[str]:
        result_as_txt = [cls._format_title("HTTP Security Headers")]

        # If an error occurred after sending the HTTP request, just display it
        if result.http_error_trace:
            result_as_txt.append(
                cls._format_subtitle("Error: The server did not return a valid HTTP response. Is it an HTTP server?")
            )
            # Extract the last line which contains the reason
            last_line = None
            for line in result.http_error_trace.format(chain=False):
                last_line = line
            if last_line:
                result_as_txt.append(f"     Error details: {last_line.strip()}")

            return result_as_txt

        # HSTS
        result_as_txt.append(cls._format_subtitle("Strict-Transport-Security Header"))
        if not result.strict_transport_security_header:
            result_as_txt.append(cls._format_field("NOT SUPPORTED - Server did not return the header", ""))
        else:
            result_as_txt.append(cls._format_field("Max Age:", str(result.strict_transport_security_header.max_age)))
            result_as_txt.append(
                cls._format_field(
                    "Include Subdomains:", str(result.strict_transport_security_header.include_subdomains)
                )
            )
            result_as_txt.append(cls._format_field("Preload:", str(result.strict_transport_security_header.preload)))

        return result_as_txt


class HttpHeadersImplementation(ScanCommandImplementation[HttpHeadersScanResult, None]):
    """Test a server for HTTP headers related to security, including HSTS and HPKP."""

    cli_connector_cls = _HttpHeadersCliConnector

    @classmethod
    def scan_jobs_for_scan_command(
        cls, server_info: ServerConnectivityInfo, extra_arguments: ScanCommandExtraArgument | None = None
    ) -> list[ScanJob]:
        if extra_arguments:
            raise ScanCommandWrongUsageError("This plugin does not take extra arguments")

        if server_info.network_configuration.tls_opportunistic_encryption:
            raise ScanCommandWrongUsageError("Cannot scan for HTTP headers against a non-HTTP server.")

        return [ScanJob(function_to_call=_retrieve_and_analyze_http_response, function_arguments=[server_info])]

    @classmethod
    def result_for_completed_scan_jobs(
        cls, server_info: ServerConnectivityInfo, scan_job_results: list[ScanJobResult]
    ) -> HttpHeadersScanResult:
        if len(scan_job_results) != 1:
            raise RuntimeError(f"Unexpected number of scan jobs received: {scan_job_results}")

        return scan_job_results[0].get_result()


def _retrieve_and_analyze_http_response(server_info: ServerConnectivityInfo) -> HttpHeadersScanResult:
    # Send HTTP requests until we no longer received an HTTP redirection, but allow only 4 redirections max
    _logger.info(f"Retrieving HTTP headers from {server_info}")
    redirections_count = 0
    next_location_path: str | None = "/"
    http_error_trace = None

    while next_location_path and redirections_count < 4:
        _logger.info(f"Sending HTTP request to {next_location_path}")
        http_path_redirected_to = next_location_path

        # Perform the TLS handshake
        ssl_connection = server_info.get_preconfigured_tls_connection()
        ssl_connection.connect()

        try:
            # Send an HTTP GET request to the server
            ssl_connection.ssl_client.write(
                HttpRequestGenerator.get_request(
                    host=server_info.network_configuration.tls_server_name_indication,
                    path=next_location_path,
                    user_agent=server_info.network_configuration.http_user_agent,
                )
            )
            http_response = HttpResponseParser.parse_from_ssl_connection(ssl_connection.ssl_client)

        except (OSError, NotAValidHttpResponseError, SslError) as e:
            # The server closed/rejected the connection, or didn't return a valid HTTP response
            http_error_trace = TracebackException.from_exception(e)

        finally:
            ssl_connection.close()

        if http_error_trace:
            break

        # Handle redirection if there is one
        next_location_path = _detect_http_redirection(
            http_response=http_response,
            server_host_name=server_info.network_configuration.tls_server_name_indication,
            server_port=server_info.server_location.port,
            current_path=next_location_path,
        )
        redirections_count += 1

    # Prepare the results
    initial_http_request = HttpRequestGenerator.get_request(
        host=server_info.network_configuration.tls_server_name_indication,
        path="/",
        user_agent=server_info.network_configuration.http_user_agent,
    ).decode("ascii")

    if http_error_trace:
        # If the server errored when receiving an HTTP request, return the error as the result
        return HttpHeadersScanResult(
            http_request_sent=initial_http_request,
            http_error_trace=http_error_trace,
            http_path_redirected_to=None,
            strict_transport_security_header=None,
        )
    else:
        # If no HTTP error happened, parse and return each header
        return HttpHeadersScanResult(
            http_request_sent=initial_http_request,
            http_path_redirected_to=http_path_redirected_to,
            http_error_trace=None,
            strict_transport_security_header=_parse_hsts_header_from_http_response(http_response),
        )


def _detect_http_redirection(
    http_response: HTTPResponse, server_host_name: str, server_port: int, current_path: str = "/"
) -> str | None:
    """If the HTTP response contains a redirection to the same server, return the path to the new location."""
    if not 300 <= http_response.status < 400:
        return None

    location_header = http_response.getheader("Location", None)
    if not location_header:
        return None
    # HTTPResponse uses ", " to join headers defined multiple times: pick the first value. Do not split on "," as it is
    # a valid character in a URL
    location = location_header.split(", ")[0]

    try:
        parsed_location = urlsplit(location)
        location_port = parsed_location.port
    except ValueError:
        _logger.warning(f"Received an HTTP redirection to an invalid URL: {location!r}")
        return None

    if parsed_location.hostname:
        is_absolute_url_to_same_hostname = parsed_location.hostname == server_host_name.lower()
        absolute_url_port = 443 if location_port is None else location_port
        if not is_absolute_url_to_same_hostname or absolute_url_port != server_port:
            return None
        next_location_path = parsed_location.path or "/"
    elif parsed_location.scheme:
        # Not a relative URL nor a URL to a server, such as "mailto:"
        return None
    else:
        # A relative URL has to be resolved against the current URL
        # https://www.rfc-editor.org/rfc/rfc9110.html#section-10.2.2
        # The hostname does not matter here; it ensures that a path starting with "//" is not parsed as a hostname
        parsed_location = urlsplit(urljoin(f"https://server{current_path}", location))
        next_location_path = parsed_location.path or "/"

    if parsed_location.query:
        next_location_path += f"?{parsed_location.query}"

    # Percent-encode the characters that cannot be sent in an HTTP request, such as spaces or non-ASCII characters
    # The headers were decoded as latin-1 by HTTPResponse, so this returns the bytes that were sent by the server
    return quote(next_location_path, safe=string.punctuation, encoding="latin-1")


def _extract_first_header_value(response: HTTPResponse, header_name: str) -> str | None:
    raw_header = response.getheader(header_name, None)
    if not raw_header:
        return None

    # Handle headers defined multiple times by picking the first value
    if "," in raw_header:
        raw_header = raw_header.split(",")[0]
    return raw_header


def _parse_hsts_header_from_http_response(response: HTTPResponse) -> StrictTransportSecurityHeader | None:
    raw_hsts_header = _extract_first_header_value(response, "strict-transport-security")
    if not raw_hsts_header:
        return None

    max_age = None
    include_subdomains = False
    preload = False
    for hsts_directive in raw_hsts_header.split(";"):
        hsts_directive = hsts_directive.strip()
        if not hsts_directive:
            # Empty space at the end of the header
            continue

        # Directive names are case-insensitive, whitespace is allowed around the "=" and the value can be quoted
        # https://www.rfc-editor.org/rfc/rfc6797.html#section-6.1
        directive_name, _, directive_value = hsts_directive.partition("=")
        directive_name = directive_name.strip().lower()
        directive_value = directive_value.strip().strip('"')

        if directive_name == "max-age":
            try:
                max_age = int(directive_value)
            except ValueError:
                _logger.warning(f"Unexpected max-age value in HSTS header: {directive_value!r}")
        elif directive_name == "includesubdomains":
            # Some websites have a different case for IncludeSubDomains
            include_subdomains = True
        elif directive_name == "preload":
            preload = True
        else:
            _logger.warning(f"Unexpected value in HSTS header: {hsts_directive!r}")

    return StrictTransportSecurityHeader(max_age, preload, include_subdomains)
