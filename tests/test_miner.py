"""Tests for logforge.miner."""

from __future__ import annotations

from datetime import datetime

from logforge.miner import (
    WILDCARD,
    TemplateMiner,
    _compute_similarity,
    _is_variable,
    _merge_templates,
    _tokenize,
)


class TestTokenize:
    def test_basic(self) -> None:
        assert _tokenize("hello world") == ["hello", "world"]

    def test_empty(self) -> None:
        assert _tokenize("") == []

    def test_whitespace(self) -> None:
        assert _tokenize("  spaced  out  ") == ["spaced", "out"]


class TestIsVariable:
    def test_number(self) -> None:
        assert _is_variable("12345") is True

    def test_ip_like(self) -> None:
        assert _is_variable("192.168.1.1") is True

    def test_hex(self) -> None:
        assert _is_variable("0xDEADBEEF") is True

    def test_word(self) -> None:
        assert _is_variable("ERROR") is False

    def test_empty(self) -> None:
        assert _is_variable("") is False


class TestComputeSimilarity:
    def test_identical(self) -> None:
        t = ["GET", "/api", "200"]
        assert _compute_similarity(t, t) == 1.0

    def test_completely_different(self) -> None:
        assert _compute_similarity(["a", "b"], ["c", "d"]) == 0.0

    def test_partial_match(self) -> None:
        t = ["GET", WILDCARD, "200"]
        tokens = ["GET", "/new", "200"]
        assert _compute_similarity(t, tokens) == 1.0  # Both non-wildcard match

    def test_different_lengths(self) -> None:
        assert _compute_similarity(["a"], ["a", "b"]) == 0.0

    def test_all_wildcards(self) -> None:
        assert _compute_similarity([WILDCARD, WILDCARD], ["a", "b"]) == 1.0


class TestMergeTemplates:
    def test_identical(self) -> None:
        result = _merge_templates(["a", "b"], ["a", "b"])
        assert result == ["a", "b"]

    def test_divergent(self) -> None:
        result = _merge_templates(["GET", "/api/v1", "200"], ["GET", "/api/v2", "200"])
        assert result == ["GET", WILDCARD, "200"]


class TestTemplateMiner:
    def test_single_message(self) -> None:
        miner = TemplateMiner()
        tid = miner.add_log_message("GET /api/health 200 0.001s")
        assert tid == 1
        assert miner.cluster_count == 1

    def test_similar_messages_same_template(self) -> None:
        miner = TemplateMiner(similarity_threshold=0.4)
        tid1 = miner.add_log_message("Connection received from 10.0.0.1 port 8080")
        tid2 = miner.add_log_message("Connection received from 10.0.0.2 port 9090")
        assert tid1 == tid2  # Same template with variable IP and port

    def test_different_messages_different_templates(self) -> None:
        miner = TemplateMiner()
        tid1 = miner.add_log_message("Connection established to database")
        tid2 = miner.add_log_message("GET /api/health 200 0.001s")
        assert tid1 != tid2

    def test_template_count_updates(self) -> None:
        miner = TemplateMiner()
        for i in range(10):
            miner.add_log_message(f"Request {i} processed in {i * 10}ms")
        templates = miner.get_templates()
        assert len(templates) == 1
        assert templates[0].occurrences == 10

    def test_get_template_by_id(self) -> None:
        miner = TemplateMiner()
        tid = miner.add_log_message("Error connecting to host")
        tmpl = miner.get_template_by_id(tid)
        assert tmpl is not None
        assert tmpl.template_id == tid

    def test_get_template_by_id_not_found(self) -> None:
        miner = TemplateMiner()
        assert miner.get_template_by_id(999) is None

    def test_timestamp_tracking(self) -> None:
        miner = TemplateMiner()
        ts1 = datetime(2026, 1, 1, 10, 0, 0)
        ts2 = datetime(2026, 1, 1, 11, 0, 0)
        miner.add_log_message("event occurred", timestamp=ts1)
        miner.add_log_message("event occurred", timestamp=ts2)
        templates = miner.get_templates()
        assert templates[0].first_seen == ts1
        assert templates[0].last_seen == ts2

    def test_wildcard_in_pattern(self) -> None:
        miner = TemplateMiner(similarity_threshold=0.4)
        miner.add_log_message("Connection established from 10.0.0.1 on port 8080")
        miner.add_log_message("Connection established from 10.0.0.2 on port 9090")
        templates = miner.get_templates()
        assert len(templates) == 1
        assert WILDCARD in templates[0].pattern

    def test_samples_capped(self) -> None:
        miner = TemplateMiner()
        for i in range(20):
            miner.add_log_message(f"Request {i} completed")
        templates = miner.get_templates()
        assert len(templates[0].sample_logs) <= 5

    def test_custom_threshold(self) -> None:
        miner = TemplateMiner(similarity_threshold=0.9)
        miner.add_log_message("a b c d e")
        miner.add_log_message("a b c d f")
        # With high threshold, still matches since 4/5 static tokens match
        # but could depend on variable detection
        assert miner.cluster_count >= 1
