"""
HCL-aware parser for Terraform files.

This is a lightweight static analyser — not a full HCL grammar parser.
It provides block extraction, variable resolution hints, and helper utilities
that rules can rely on instead of writing their own regex.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Optional


# ── Data structures ───────────────────────────────────────────────────────────


@dataclass
class Block:
    """Represents a parsed HCL block (resource, data, provider, locals…)."""

    block_type: str          # resource, data, provider, module, locals, terraform…
    labels: list[str]        # e.g. ["aws_s3_bucket", "my_bucket"]
    body: str                # raw content between outer braces
    start_line: int          # 1-indexed
    end_line: int
    attributes: dict[str, str] = field(default_factory=dict)
    nested: list[Block] = field(default_factory=list)

    # convenience

    @property
    def address(self) -> str:
        return ".".join([self.block_type] + self.labels)

    @property
    def resource_type(self) -> str:
        return self.labels[0] if self.labels else ""

    @property
    def resource_name(self) -> str:
        return self.labels[1] if len(self.labels) > 1 else ""

    def attr(self, key: str, default: str = "") -> str:
        """Case-insensitive attribute lookup."""
        return self.attributes.get(key.lower(), default)

    def has_attr(self, key: str) -> bool:
        return key.lower() in self.attributes

    def attr_bool(self, key: str) -> Optional[bool]:
        val = self.attributes.get(key.lower(), "").strip().lower()
        if val == "true":
            return True
        if val == "false":
            return False
        return None

    def attr_int(self, key: str) -> Optional[int]:
        val = self.attributes.get(key.lower(), "").strip()
        try:
            return int(val)
        except (ValueError, TypeError):
            return None

    def contains(self, pattern: str, flags: int = re.IGNORECASE) -> bool:
        return bool(re.search(pattern, self.body, flags))

    def nested_blocks(self, block_type: str) -> list[Block]:
        return [b for b in self.nested if b.block_type == block_type]

    def first_nested(self, block_type: str) -> Optional[Block]:
        for b in self.nested:
            if b.block_type == block_type:
                return b
        return None


# ── Parser ────────────────────────────────────────────────────────────────────

# Matches start of a block: type "label1" "label2" {
_BLOCK_START = re.compile(
    r'^(?P<type>[a-z][a-z0-9_]*)'          # block type
    r'(?P<labels>(?:\s+"[^"]*")*)'         # zero or more quoted labels
    r'\s*\{',
    re.MULTILINE,
)

# Matches  key = value  (values can be strings, bools, numbers, references)
_ATTR = re.compile(
    r'^\s*(?P<key>[a-z_][a-z0-9_]*)\s*=\s*(?P<value>.+?)\s*(?:#.*)?$',
    re.IGNORECASE | re.MULTILINE,
)

# Strip inline HCL comments
_COMMENT = re.compile(r'#[^\n]*|//[^\n]*')
_BLOCK_COMMENT = re.compile(r'/\*.*?\*/', re.DOTALL)


def _strip_comments(text: str) -> str:
    text = _BLOCK_COMMENT.sub("", text)
    text = _COMMENT.sub("", text)
    return text


_ATTR_INLINE = re.compile(
    r'\b([a-z_][a-z0-9_]*)\s*=\s*("(?:[^"\\]|\\.)*"|\[[^\]]*\]|true|false|-?\d+(?:\.\d+)?|[^\s{}\[\],"=]+)',
    re.IGNORECASE,
)


def _strip_nested(body: str) -> str:
    """Return body with nested {} content blanked out (preserving string literals)."""
    result = []
    depth = 0
    i = 0
    while i < len(body):
        c = body[i]
        if c == '"':
            result.append(c); i += 1
            while i < len(body):
                c2 = body[i]; result.append(c2)
                if c2 == '\\': i += 1; result.append(body[i]) if i < len(body) else None
                elif c2 == '"': break
                i += 1
        elif c == '{':
            depth += 1; result.append('\n')
        elif c == '}':
            depth -= 1; result.append('\n')
        else:
            result.append(c if depth == 0 else ' ')
        i += 1
    return ''.join(result)


def _extract_attributes(body: str) -> dict[str, str]:
    """Extract key = value pairs from a block body (top level only)."""
    attrs: dict[str, str] = {}
    top = _strip_nested(body)
    for m in _ATTR_INLINE.finditer(top):
        key = m.group(1).lower()
        val = m.group(2).strip()
        if val.startswith('"') and val.endswith('"'):
            val = val[1:-1]
        if key not in attrs:
            attrs[key] = val
    return attrs


def _find_matching_brace(text: str, start: int) -> int:
    """Return the index of the closing brace that matches the '{' at `start`."""
    depth = 0
    i = start
    while i < len(text):
        c = text[i]
        if c == '"':
            # skip string literals
            i += 1
            while i < len(text):
                if text[i] == '\\':
                    i += 2
                    continue
                if text[i] == '"':
                    break
                i += 1
        elif c == '{':
            depth += 1
        elif c == '}':
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def _extract_nested_blocks(body: str, parent_start_line: int) -> list[Block]:
    """Recursively extract nested blocks from a block body."""
    results: list[Block] = []
    # Match block headers: blocktype { or blocktype "label" {
    block_rx = re.compile(
        r'\b(?P<type>[a-z][a-z0-9_]*)(?P<labels>(?:\s+"[^"]*")*)\s*\{',
        re.IGNORECASE,
    )
    pos = 0
    while pos < len(body):
        m = block_rx.search(body, pos)
        if not m:
            break
        btype = m.group('type')
        raw_labels = m.group('labels').strip()
        labels = re.findall(r'"([^"]*)"', raw_labels)

        # Find matching closing brace
        open_pos = body.index('{', m.start())
        close_pos = _find_matching_brace(body, open_pos)
        if close_pos == -1:
            pos = m.end()
            continue

        inner = body[open_pos + 1:close_pos]
        start_line = parent_start_line + body[:m.start()].count('\n')
        end_line = parent_start_line + body[:close_pos].count('\n')

        block = Block(
            block_type=btype,
            labels=labels,
            body=inner,
            start_line=start_line,
            end_line=end_line,
            attributes=_extract_attributes(inner),
            nested=_extract_nested_blocks(inner, start_line + 1),
        )
        results.append(block)
        pos = close_pos + 1

    return results


def parse_file(content: str) -> list[Block]:
    """
    Parse a Terraform file and return a flat list of top-level blocks.
    Each block has its attributes pre-extracted and nested blocks resolved.
    """
    clean = _strip_comments(content)
    blocks: list[Block] = []
    pos = 0

    for m in _BLOCK_START.finditer(clean):
        btype = m.group("type")
        if btype in ("ingress", "egress", "rule", "lifecycle", "timeouts"):
            continue  # skip — these are parsed as nested blocks

        raw_labels = m.group("labels").strip()
        labels = re.findall(r'"([^"]*)"', raw_labels)

        open_brace = clean.find("{", m.start())
        if open_brace < m.start():
            continue
        close_brace = _find_matching_brace(clean, open_brace)
        if close_brace == -1:
            continue

        inner = clean[open_brace + 1:close_brace]
        start_line = clean[:m.start()].count("\n") + 1
        end_line = clean[:close_brace].count("\n") + 1

        block = Block(
            block_type=btype,
            labels=labels,
            body=inner,
            start_line=start_line,
            end_line=end_line,
            attributes=_extract_attributes(inner),
            nested=_extract_nested_blocks(inner, start_line + 1),
        )
        blocks.append(block)

    return blocks


def resources(blocks: list[Block], resource_type: str = "") -> list[Block]:
    """Filter blocks to resources, optionally by type prefix."""
    return [
        b for b in blocks
        if b.block_type == "resource"
        and (not resource_type or b.resource_type.startswith(resource_type))
    ]


def providers(blocks: list[Block], name: str = "") -> list[Block]:
    return [
        b for b in blocks
        if b.block_type == "provider"
        and (not name or (b.labels and b.labels[0] == name))
    ]


def locals_block(blocks: list[Block]) -> dict[str, str]:
    """Return merged attributes from all locals {} blocks."""
    result: dict[str, str] = {}
    for b in blocks:
        if b.block_type == "locals":
            result.update(b.attributes)
    return result


def terraform_block(blocks: list[Block]) -> Optional[Block]:
    for b in blocks:
        if b.block_type == "terraform":
            return b
    return None
