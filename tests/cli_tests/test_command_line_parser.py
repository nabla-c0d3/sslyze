import sys
from pathlib import Path

from sslyze.cli.command_line_parser import CommandLineParser


class TestCommandLineParserTargetsIn:
    """Tests for the --targets_in command line option."""

    @staticmethod
    def _scan_targets(parsed_command_line) -> list[tuple[str, int]]:
        return [
            (location.hostname, location.port)
            for location, _ in parsed_command_line.servers_to_scans
        ]

    def test_targets_from_the_file_are_scanned(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        # Given a targets file with one target per line, a blank line and a comment line
        targets_file = tmp_path / "to_scan.txt"
        targets_file.write_text("www.google.com\n192.168.1.1:443\n\n# not a target\n")

        # When parsing a command line that only passes --targets_in
        monkeypatch.setattr(sys, "argv", ["sslyze", "--targets_in", str(targets_file)])
        parsed_command_line = CommandLineParser("7.0.0").parse_command_line()

        # Then every target in the file is scanned
        assert self._scan_targets(parsed_command_line) == [
            ("www.google.com", 443),
            ("192.168.1.1", 443),
        ]

    def test_targets_from_the_file_and_from_the_command_line_are_scanned(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        # Given a targets file with one target
        targets_file = tmp_path / "to_scan.txt"
        targets_file.write_text("www.google.com\n")

        # When parsing a command line that passes --targets_in and a positional target
        monkeypatch.setattr(
            sys, "argv", ["sslyze", "--targets_in", str(targets_file), "192.168.1.1"]
        )
        parsed_command_line = CommandLineParser("7.0.0").parse_command_line()

        # Then both the file target and the command line target are scanned
        assert self._scan_targets(parsed_command_line) == [
            ("www.google.com", 443),
            ("192.168.1.1", 443),
        ]
