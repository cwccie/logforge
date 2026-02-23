"""Tests for logforge.cli."""

from __future__ import annotations

from click.testing import CliRunner

from logforge.cli import cli


class TestCLIVersion:
    def test_version(self) -> None:
        runner = CliRunner()
        result = runner.invoke(cli, ["--version"])
        assert result.exit_code == 0
        assert "0.1.0" in result.output


class TestCLIParse:
    def test_parse_stdin(self) -> None:
        runner = CliRunner()
        input_data = '{"timestamp":"2026-02-22T14:00:00Z","level":"info","message":"hello"}\n'
        result = runner.invoke(cli, ["parse"], input=input_data)
        assert result.exit_code == 0
        assert "hello" in result.output

    def test_parse_with_entities(self) -> None:
        runner = CliRunner()
        input_data = "2026-02-22 14:00:00 ERROR Connection from 10.0.0.1 failed\n"
        result = runner.invoke(cli, ["parse", "--extract-entities"], input=input_data)
        assert result.exit_code == 0
        assert "10.0.0.1" in result.output

    def test_parse_file_not_found(self, tmp_path) -> None:
        runner = CliRunner()
        result = runner.invoke(cli, ["parse", "/nonexistent/file.log"])
        assert "File not found" in result.output


class TestCLIMine:
    def test_mine_basic(self) -> None:
        runner = CliRunner()
        lines = "\n".join([
            "User alice logged in from 10.0.0.1",
            "User bob logged in from 10.0.0.2",
            "User carol logged in from 10.0.0.3",
            "Connection established to database",
        ])
        result = runner.invoke(cli, ["mine"], input=lines)
        assert result.exit_code == 0
        assert "templates" in result.output
        assert "unique_templates" in result.output


class TestCLISearch:
    def test_search_basic(self) -> None:
        runner = CliRunner()
        lines = "2026-02-22 14:00:00 ERROR something broke\n2026-02-22 14:00:01 INFO all good\n"
        result = runner.invoke(cli, ["search", "-q", "ERROR"], input=lines)
        assert result.exit_code == 0
        assert "broke" in result.output

    def test_search_severity(self) -> None:
        runner = CliRunner()
        lines = "2026-02-22 14:00:00 ERROR fail\n2026-02-22 14:00:01 INFO ok\n"
        result = runner.invoke(cli, ["search", "--severity", "error"], input=lines)
        assert result.exit_code == 0

    def test_search_group_by_severity(self) -> None:
        runner = CliRunner()
        lines = "2026-02-22 14:00:00 ERROR fail\n2026-02-22 14:00:01 INFO ok\n"
        result = runner.invoke(cli, ["search", "--group-by", "severity"], input=lines)
        assert result.exit_code == 0


class TestCLIStats:
    def test_stats_basic(self) -> None:
        runner = CliRunner()
        lines = "\n".join([
            "2026-02-22 14:00:00 ERROR fail 1",
            "2026-02-22 14:00:01 INFO ok 1",
            "2026-02-22 14:00:02 ERROR fail 2",
            "2026-02-22 14:00:03 INFO ok 2",
        ])
        result = runner.invoke(cli, ["stats"], input=lines)
        assert result.exit_code == 0
        assert "total_count" in result.output
        assert "severity_breakdown" in result.output


class TestCLIAnomaly:
    def test_anomaly_basic(self) -> None:
        runner = CliRunner()
        lines = "\n".join([
            "2026-02-22 14:00:00 INFO event a",
            "2026-02-22 14:00:01 INFO event b",
            "2026-02-22 14:00:02 ERROR failure c",
        ])
        result = runner.invoke(cli, ["anomaly"], input=lines)
        assert result.exit_code == 0
        assert "anomaly_count" in result.output
