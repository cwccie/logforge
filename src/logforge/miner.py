"""Drain3-inspired log template mining algorithm.

The Drain algorithm uses a fixed-depth parse tree to efficiently group log
messages into templates. Each internal node partitions by log length or
leading token. Leaf nodes hold template clusters.

Reference: He et al., "Drain: An Online Log Parsing Approach with Fixed Depth Tree" (2017).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from logforge.models import LogTemplate

if TYPE_CHECKING:
    from datetime import datetime

# Wildcard token used to represent variable parts
WILDCARD = "<*>"

# Default similarity threshold (0.0 - 1.0)
DEFAULT_SIMILARITY_THRESHOLD = 0.5

# Default parse tree depth (excluding root and leaf)
DEFAULT_TREE_DEPTH = 4

# Maximum number of children per internal node
DEFAULT_MAX_CHILDREN = 100


@dataclass
class _LogCluster:
    """A cluster of log lines sharing a common template."""

    template_tokens: list[str]
    cluster_id: int
    count: int = 0
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    samples: list[str] = field(default_factory=list)
    max_samples: int = 5


@dataclass
class _Node:
    """An internal node in the Drain parse tree."""

    children: dict[str, _Node] = field(default_factory=dict)
    clusters: list[_LogCluster] = field(default_factory=list)


class TemplateMiner:
    """Drain3-inspired template miner for automatic log template extraction.

    Uses a fixed-depth parse tree to efficiently group similar log lines
    into templates by replacing variable tokens with wildcards.
    """

    def __init__(
        self,
        similarity_threshold: float = DEFAULT_SIMILARITY_THRESHOLD,
        tree_depth: int = DEFAULT_TREE_DEPTH,
        max_children: int = DEFAULT_MAX_CHILDREN,
    ) -> None:
        self._similarity_threshold = similarity_threshold
        self._tree_depth = tree_depth
        self._max_children = max_children
        self._root = _Node()
        self._next_id = 1
        self._clusters: list[_LogCluster] = []

    @property
    def cluster_count(self) -> int:
        """Return the number of discovered template clusters."""
        return len(self._clusters)

    def add_log_message(
        self,
        message: str,
        timestamp: datetime | None = None,
    ) -> int:
        """Add a log message to the miner and return its template ID.

        Args:
            message: The log message content (not the full raw line).
            timestamp: Optional timestamp for tracking first/last seen.

        Returns:
            The template ID assigned to this message.
        """
        tokens = _tokenize(message)
        if not tokens:
            return 0

        # Navigate the parse tree
        node = self._tree_search(tokens)

        # Find matching cluster at the leaf
        cluster = self._find_matching_cluster(node, tokens)

        if cluster is not None:
            # Update existing cluster
            cluster.template_tokens = _merge_templates(cluster.template_tokens, tokens)
            cluster.count += 1
            if timestamp:
                if cluster.first_seen is None or timestamp < cluster.first_seen:
                    cluster.first_seen = timestamp
                if cluster.last_seen is None or timestamp > cluster.last_seen:
                    cluster.last_seen = timestamp
            if len(cluster.samples) < cluster.max_samples:
                cluster.samples.append(message)
            return cluster.cluster_id

        # Create new cluster
        cluster_id = self._next_id
        self._next_id += 1
        new_cluster = _LogCluster(
            template_tokens=list(tokens),
            cluster_id=cluster_id,
            count=1,
            first_seen=timestamp,
            last_seen=timestamp,
            samples=[message],
        )
        node.clusters.append(new_cluster)
        self._clusters.append(new_cluster)
        return cluster_id

    def get_templates(self) -> list[LogTemplate]:
        """Return all discovered templates as LogTemplate objects."""
        templates: list[LogTemplate] = []
        for cluster in self._clusters:
            pattern = " ".join(cluster.template_tokens)
            templates.append(
                LogTemplate(
                    template_id=cluster.cluster_id,
                    pattern=pattern,
                    token_count=len(cluster.template_tokens),
                    occurrences=cluster.count,
                    first_seen=cluster.first_seen,
                    last_seen=cluster.last_seen,
                    sample_logs=list(cluster.samples),
                )
            )
        return templates

    def get_template_by_id(self, template_id: int) -> LogTemplate | None:
        """Retrieve a specific template by its ID."""
        for cluster in self._clusters:
            if cluster.cluster_id == template_id:
                return LogTemplate(
                    template_id=cluster.cluster_id,
                    pattern=" ".join(cluster.template_tokens),
                    token_count=len(cluster.template_tokens),
                    occurrences=cluster.count,
                    first_seen=cluster.first_seen,
                    last_seen=cluster.last_seen,
                    sample_logs=list(cluster.samples),
                )
        return None

    def _tree_search(self, tokens: list[str]) -> _Node:
        """Navigate the parse tree to find the appropriate leaf node."""
        current = self._root
        length_key = str(len(tokens))

        # Level 1: partition by token count
        if length_key not in current.children:
            if len(current.children) >= self._max_children:
                length_key = "*"
            if length_key not in current.children:
                current.children[length_key] = _Node()
        current = current.children[length_key]

        # Levels 2..depth: partition by token at position
        for depth in range(min(self._tree_depth - 1, len(tokens))):
            token = tokens[depth]
            if _is_variable(token):
                token = WILDCARD
            if token not in current.children:
                if len(current.children) >= self._max_children:
                    token = WILDCARD
                if token not in current.children:
                    current.children[token] = _Node()
            current = current.children[token]

        return current

    def _find_matching_cluster(
        self,
        node: _Node,
        tokens: list[str],
    ) -> _LogCluster | None:
        """Find the best matching cluster at a leaf node."""
        best_cluster: _LogCluster | None = None
        best_similarity = -1.0

        for cluster in node.clusters:
            if len(cluster.template_tokens) != len(tokens):
                continue
            similarity = _compute_similarity(cluster.template_tokens, tokens)
            if similarity > best_similarity and similarity >= self._similarity_threshold:
                best_similarity = similarity
                best_cluster = cluster

        return best_cluster


def _tokenize(message: str) -> list[str]:
    """Split a log message into tokens."""
    return message.strip().split()


def _is_variable(token: str) -> bool:
    """Heuristic: check if a token looks like a variable value.

    Variable tokens include numbers, hex strings, IPs, paths with digits, etc.
    """
    if not token:
        return False
    # Pure digits
    if token.isdigit():
        return True
    # Hex strings (like memory addresses, hashes)
    stripped = token.lstrip("0x").lstrip("0X")
    if stripped and all(c in "0123456789abcdefABCDEF" for c in stripped):
        return True
    # Contains digits mixed with special chars (IPs, ports, timestamps)
    has_digit = any(c.isdigit() for c in token)
    has_special = any(c in ".:/\\-_@" for c in token)
    return bool(has_digit and has_special)


def _compute_similarity(template: list[str], tokens: list[str]) -> float:
    """Compute the similarity between a template and a sequence of tokens.

    Similarity is the fraction of non-wildcard tokens that match exactly.
    """
    if len(template) != len(tokens):
        return 0.0

    match_count = 0
    total_non_wildcard = 0

    for t_tok, tok in zip(template, tokens, strict=False):
        if t_tok == WILDCARD:
            continue
        total_non_wildcard += 1
        if t_tok == tok:
            match_count += 1

    if total_non_wildcard == 0:
        return 1.0
    return match_count / total_non_wildcard


def _merge_templates(template: list[str], tokens: list[str]) -> list[str]:
    """Merge a template with new tokens, replacing divergent positions with wildcards."""
    merged: list[str] = []
    for t_tok, tok in zip(template, tokens, strict=False):
        if t_tok == tok:
            merged.append(t_tok)
        else:
            merged.append(WILDCARD)
    return merged
