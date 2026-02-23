"""Tests for logforge.entities."""

from __future__ import annotations

from logforge.entities import ExtractedEntities, extract_entities


class TestExtractIPv4:
    def test_single_ip(self) -> None:
        result = extract_entities("Connection from 192.168.1.100 refused")
        assert "192.168.1.100" in result.ipv4_addresses

    def test_multiple_ips(self) -> None:
        result = extract_entities("src=10.0.0.1 dst=10.0.0.2")
        assert len(result.ipv4_addresses) == 2

    def test_no_false_positive(self) -> None:
        result = extract_entities("version 999.999.999.999")
        assert len(result.ipv4_addresses) == 0


class TestExtractHostnames:
    def test_fqdn(self) -> None:
        result = extract_entities("Connected to db01.corp.example.com")
        assert "db01.corp.example.com" in result.hostnames

    def test_email_domain_excluded(self) -> None:
        result = extract_entities("user@example.com sent mail")
        # example.com should not appear in hostnames since it's an email domain
        assert "example.com" not in result.hostnames


class TestExtractEmails:
    def test_basic_email(self) -> None:
        result = extract_entities("Sent to admin@company.org")
        assert "admin@company.org" in result.emails


class TestExtractTimestamps:
    def test_iso8601(self) -> None:
        result = extract_entities("At 2026-02-22T14:05:01Z the system rebooted")
        assert len(result.timestamps) == 1

    def test_syslog_timestamp(self) -> None:
        result = extract_entities("Feb 22 14:05:01 something happened")
        assert len(result.timestamps) == 1


class TestExtractErrorCodes:
    def test_http_status(self) -> None:
        result = extract_entities("Returned HTTP/500 to client")
        assert any("500" in code for code in result.error_codes)

    def test_errno(self) -> None:
        result = extract_entities("Failed with errno=13")
        assert any("13" in code for code in result.error_codes)


class TestExtractUsernames:
    def test_user_equals(self) -> None:
        result = extract_entities("Authentication failed for user=jdoe")
        assert "jdoe" in result.usernames

    def test_username_colon(self) -> None:
        result = extract_entities("login: admin attempted access")
        assert "admin" in result.usernames


class TestExtractPaths:
    def test_unix_path(self) -> None:
        result = extract_entities("Reading config from /etc/myapp/config.yml")
        assert any("/etc/myapp/config.yml" in p for p in result.paths)


class TestExtractURLs:
    def test_http_url(self) -> None:
        result = extract_entities("Fetching https://api.example.com/v1/data")
        assert "https://api.example.com/v1/data" in result.urls


class TestExtractStackTraces:
    def test_python_traceback(self) -> None:
        text = "Traceback (most recent call last):\n  File foo.py, line 10"
        result = extract_entities(text)
        assert len(result.stack_traces) > 0


class TestExtractedEntities:
    def test_to_dict_empty(self) -> None:
        e = ExtractedEntities()
        assert e.to_dict() == {}

    def test_to_dict_nonempty(self) -> None:
        e = ExtractedEntities(ipv4_addresses=["10.0.0.1"])
        d = e.to_dict()
        assert "ipv4_addresses" in d

    def test_total_count(self) -> None:
        e = ExtractedEntities(
            ipv4_addresses=["10.0.0.1"],
            emails=["a@b.com", "c@d.com"],
        )
        assert e.total_count == 3

    def test_empty_text(self) -> None:
        result = extract_entities("")
        assert result.total_count == 0
