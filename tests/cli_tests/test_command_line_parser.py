import sys
from pathlib import Path
from unittest import mock

import pytest

from sslyze.cli.command_line_parser import CommandLineParser, CommandLineParsingError

_TEST_TARGETS_FILE = Path(__file__).parent / "test_targets.txt"


class TestCommandLineParser:
    def test_targets_in_valid_file(self):
        # Given a command line that reads the targets from a file
        assert _TEST_TARGETS_FILE.exists()
        command_line = ["sslyze", "--targets_in", str(_TEST_TARGETS_FILE)]

        # When parsing it
        with mock.patch.object(sys, "argv", command_line):
            parsed_command_line = CommandLineParser(sslyze_version="test").parse_command_line()

        # Then the targets from the file are returned, and the comment line is ignored
        parsed_hostnames = {server_location.hostname for server_location, _ in parsed_command_line.servers_to_scans}
        assert parsed_hostnames == {"www.google.com", "www.facebook.com"}

    @pytest.mark.parametrize(
        "invalid_target",
        [
            pytest.param("www..com", id="empty label"),
            pytest.param(f"{'a' * 64}.com", id="label too long"),
            pytest.param("www..com{127.0.0.1}", id="empty label with IP address"),
            pytest.param("[::1", id="missing closing bracket"),
            pytest.param("localhost{[::1}", id="missing closing bracket in IP address"),
            pytest.param("{127.0.0.1}", id="no hostname"),
        ],
    )
    def test_invalid_target(self, invalid_target):
        # Given a command line with an invalid target and a valid one
        command_line = ["sslyze", invalid_target, "localhost{127.0.0.1}"]

        # When parsing it, it succeeds
        with mock.patch.object(sys, "argv", command_line):
            parsed_command_line = CommandLineParser(sslyze_version="test").parse_command_line()

        # Then the invalid target is returned as such
        assert len(parsed_command_line.invalid_servers) == 1
        assert parsed_command_line.invalid_servers[0].server_string in invalid_target
        assert parsed_command_line.invalid_servers[0].server_string

        # And the valid target will be scanned
        parsed_hostnames = [server_location.hostname for server_location, _ in parsed_command_line.servers_to_scans]
        assert parsed_hostnames == ["localhost"]

    def test_targets_in_file_not_found(self):
        # Given a command line that reads the targets from a file that does not exist
        missing_file = _TEST_TARGETS_FILE.parent / "does_not_exist.txt"
        assert not missing_file.exists()
        command_line = ["sslyze", "--targets_in", str(missing_file)]

        # When parsing it, it fails
        with mock.patch.object(sys, "argv", command_line):
            parser = CommandLineParser(sslyze_version="test")
            with pytest.raises(CommandLineParsingError, match="Can't read targets from input file"):
                parser.parse_command_line()

    def test_targets_in_file_and_in_commad_line(self):
        # Given a command line that reads targets from a file and also has a target on the command line
        command_line = ["sslyze", "--targets_in", str(_TEST_TARGETS_FILE), "www.example.com"]

        # When parsing it, it fails because targets can't be specified in both places
        with mock.patch.object(sys, "argv", command_line):
            parser = CommandLineParser(sslyze_version="test")
            with pytest.raises(CommandLineParsingError, match="please use one or the other"):
                parser.parse_command_line()
