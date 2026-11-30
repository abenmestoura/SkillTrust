"""Text views of package files for native rules (ST-007, RULES.md section 2).

Files are classified by path (and a `#!` first line) only, decoded strictly as
UTF-8 and split into regions by a small line scanner. Nothing is rendered,
executed, resolved or interpreted. The rules engine uses no regular
expressions (ADR-028): every scanner here is a single bounded pass.
"""

from __future__ import annotations

import hashlib
import unicodedata
from dataclasses import dataclass, field
from typing import Any

from ..intake.model import Snapshot, SnapshotFile
from ..parse.skill_md import SkillDocument

MARKDOWN_EXT = frozenset({".md", ".markdown", ".mdx"})
SCRIPT_EXT = frozenset({
    ".sh", ".bash", ".zsh", ".ksh", ".fish", ".ps1", ".psm1", ".psd1", ".bat", ".cmd",
    ".py", ".js", ".mjs", ".cjs", ".ts", ".rb", ".pl", ".php", ".lua",
})
CONFIG_EXT = frozenset({".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".env"})
TEXT_EXT = frozenset({".txt", ".rst", ".csv", ".tsv", ".html", ".htm", ".xml", ".svg"})
TEXT_PATH_EXT = MARKDOWN_EXT | SCRIPT_EXT | CONFIG_EXT | TEXT_EXT

# File kinds and regions used by rule scopes (schemas/rule.schema.json).
FILE_KINDS = ("skill_md", "markdown", "script", "config", "text", "package")
REGIONS = ("frontmatter", "prose", "code_block", "html_comment", "link_ref_comment", "script", "config")
COMMENT_REGIONS = frozenset({"html_comment", "link_ref_comment"})
CONTINUATION_REGIONS = frozenset({"code_block", "script", "html_comment", "link_ref_comment"})
MAX_CONTINUATION_LINES = 32

_OPERATORS = frozenset("|&;()<>`")
_DOUBLE_OPERATORS = frozenset({"||", "&&", ">>", "|&", "<<"})
_BOM = "﻿"


def split_lines(text: str) -> list[str]:
    """Split on CRLF, CR or LF only (same line numbering as the parser)."""
    return text.replace("\r\n", "\n").replace("\r", "\n").split("\n")


def extension(path: str) -> str:
    name = path.rsplit("/", 1)[-1]
    dot = name.rfind(".")
    return name[dot:].lower() if dot > 0 else ""


def tokenize(text: str) -> list[str]:
    """Shell-like lexical split. Nothing is expanded or evaluated.

    Quote characters are dropped and quoted content is tokenized like the rest,
    because quoted strings often hold commands (`sh -c "..."`, `"$(...)"`,
    `os.system("...")`). Operators become separate tokens, except `;` inside
    quotes and a single `&` with no space on either side (URL query strings,
    passwords). Backslashes are kept literally (Windows paths). Tokens are
    case-folded."""
    tokens: list[str] = []
    current: list[str] = []
    quote = ""
    i = 0
    n = len(text)
    while i < n:
        c = text[i]
        if c == "'" or c == '"':
            if not quote:
                quote = c
            elif c == quote:
                quote = ""
        elif (c == ";" and quote) or (
            c == "&" and 0 < i < n - 1 and text[i - 1] not in " \t&" and text[i + 1] not in " \t&"
        ):
            current.append(c)
        elif c.isspace():
            if current:
                tokens.append("".join(current))
                current = []
        elif c in _OPERATORS:
            if current:
                tokens.append("".join(current))
                current = []
            pair = text[i:i + 2]
            if pair in _DOUBLE_OPERATORS:
                tokens.append(pair)
                i += 1
            else:
                tokens.append(c)
        else:
            current.append(c)
        i += 1
    if current:
        tokens.append("".join(current))
    return [t.casefold() for t in tokens]


@dataclass(slots=True)
class LogicalLine:
    """One or more physical lines of a single region (continuations joined)."""

    start: int
    end: int
    region: str
    text: str
    _tokens: list[str] | None = None
    _positions: dict[str, list[int]] | None = None
    _folded: str | None = None
    _compact: str | None = None

    @property
    def tokens(self) -> list[str]:
        if self._tokens is None:
            self._tokens = tokenize(self.text)
        return self._tokens

    @property
    def positions(self) -> dict[str, list[int]]:
        """Token -> indices, built in one pass (lets matchers skip lines)."""
        if self._positions is None:
            index: dict[str, list[int]] = {}
            for i, token in enumerate(self.tokens):
                index.setdefault(token, []).append(i)
            self._positions = index
        return self._positions

    @property
    def folded(self) -> str:
        if self._folded is None:
            self._folded = self.text.casefold()
        return self._folded

    @property
    def compact(self) -> str:
        if self._compact is None:
            self._compact = "".join(self.folded.split())
        return self._compact


@dataclass(frozen=True, slots=True)
class Segment:
    line: int
    region: str
    text: str


@dataclass(frozen=True, slots=True)
class Comment:
    start_line: int
    end_line: int
    kind: str  # html_comment, html_comment_unterminated, link_ref_comment
    length: int


@dataclass(slots=True)
class TextView:
    path: str  # NFC
    raw_path: str
    sha256: str
    kind: str
    lines: list[str]
    segments: list[Segment]
    comments: list[Comment]
    logical: list[LogicalLine]
    cache: dict[str, Any] = field(default_factory=dict)


# --- Markdown region scanner -------------------------------------------------

def _fence_open(line: str) -> tuple[str, int] | None:
    stripped = line.lstrip(" ")
    if len(line) - len(stripped) > 3 or not stripped or stripped[0] not in "`~":
        return None
    char = stripped[0]
    run = len(stripped) - len(stripped.lstrip(char))
    if run < 3:
        return None
    if char == "`" and "`" in stripped[run:]:
        return None
    return char, run


def _fence_close(line: str, fence: tuple[str, int]) -> bool:
    stripped = line.lstrip(" ")
    if len(line) - len(stripped) > 3:
        return False
    char, size = fence
    run = len(stripped) - len(stripped.lstrip(char))
    return run >= size and not stripped[run:].strip()


def _is_link_ref_comment(line: str) -> bool:
    s = line.lstrip(" ")
    return s.startswith("[//]: #") or s.startswith("[comment]: #") or s.startswith("[_]: #")


def _find_outside_code_span(line: str, needle: str, start: int) -> int:
    """First `needle` at or after `start` outside backtick code spans
    (approximation: each backtick run toggles the code-span state)."""
    in_code = False
    i = 0
    n = len(line)
    while i < n:
        if line[i] == "`":
            while i < n and line[i] == "`":
                i += 1
            in_code = not in_code
            continue
        if i >= start and not in_code and line.startswith(needle, i):
            return i
        i += 1
    return -1


def markdown_segments(lines: list[str], first_line: int) -> tuple[list[Segment], list[Comment]]:
    segments: list[Segment] = []
    comments: list[Comment] = []
    fence: tuple[str, int] | None = None
    comment_start: int | None = None
    comment_len = 0
    for idx, line in enumerate(lines):
        no = first_line + idx
        if fence is not None:
            if _fence_close(line, fence):
                fence = None
            segments.append(Segment(no, "code_block", line))
            continue
        if comment_start is None:
            opened = _fence_open(line)
            if opened is not None:
                fence = opened
                segments.append(Segment(no, "code_block", line))
                continue
            if _is_link_ref_comment(line):
                segments.append(Segment(no, "link_ref_comment", line))
                comments.append(Comment(no, no, "link_ref_comment", len(line)))
                continue
        if comment_start is None and "<!--" not in line:
            segments.append(Segment(no, "prose", line))
            continue
        prose: list[str] = []
        pos = 0
        while pos <= len(line):
            if comment_start is not None:
                close = line.find("-->", pos)
                if close == -1:
                    segments.append(Segment(no, "html_comment", line[pos:]))
                    comment_len += len(line) - pos + 1
                    pos = len(line) + 1
                    break
                segments.append(Segment(no, "html_comment", line[pos:close]))
                comment_len += close + 3 - pos
                comments.append(Comment(comment_start, no, "html_comment", comment_len))
                comment_start = None
                pos = close + 3
            else:
                opened_at = _find_outside_code_span(line, "<!--", pos)
                if opened_at == -1:
                    prose.append(line[pos:])
                    break
                prose.append(line[pos:opened_at])
                comment_start = no
                comment_len = 4
                pos = opened_at + 4
        text = "".join(prose)
        if text.strip():
            segments.append(Segment(no, "prose", text))
    if comment_start is not None:
        comments.append(Comment(comment_start, first_line + len(lines) - 1, "html_comment_unterminated", comment_len))
    segments.sort(key=lambda s: (s.line, s.region))
    return segments, comments


def logical_lines(segments: list[Segment]) -> list[LogicalLine]:
    """Join continuation lines (trailing backslash or backtick) in code-like
    regions, up to MAX_CONTINUATION_LINES physical lines."""
    out: list[LogicalLine] = []
    pending: LogicalLine | None = None
    count = 0
    for seg in segments:
        if pending is not None:
            if seg.region == pending.region and seg.line == pending.end + 1:
                pending.text += " " + seg.text
                pending.end = seg.line
                count += 1
                if not _continues(pending.text) or count >= MAX_CONTINUATION_LINES:
                    out.append(pending)
                    pending = None
                else:
                    pending.text = pending.text.rstrip()[:-1]
                continue
            out.append(pending)
            pending = None
        if seg.region in CONTINUATION_REGIONS and _continues(seg.text):
            pending = LogicalLine(seg.line, seg.line, seg.region, seg.text.rstrip()[:-1])
            count = 1
            continue
        out.append(LogicalLine(seg.line, seg.line, seg.region, seg.text))
    if pending is not None:
        out.append(pending)
    return out


def _continues(text: str) -> bool:
    stripped = text.rstrip()
    return stripped.endswith("\\") or stripped.endswith("`")


# --- Views --------------------------------------------------------------------

def decode_text(data: bytes) -> str | None:
    """Strict UTF-8 without NUL; one leading BOM is removed. None if binary."""
    if b"\x00" in data:
        return None
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return None
    return text[1:] if text.startswith(_BOM) else text


def classify_path(path: str, data: bytes) -> str:
    ext = extension(path)
    if ext in MARKDOWN_EXT:
        return "markdown"
    if ext in SCRIPT_EXT or data.startswith(b"#!"):
        return "script"
    if ext in CONFIG_EXT:
        return "config"
    return "text"


def _view(f: SnapshotFile, skill: SkillDocument | None, skill_raw_path: str | None) -> TextView | None:
    text = decode_text(f.data)
    if text is None:
        return None
    path = unicodedata.normalize("NFC", f.path)
    lines = split_lines(text)
    comments: list[Comment] = []
    if skill is not None and f.path == skill_raw_path:
        kind = "skill_md"
        segments = [
            Segment(no, "frontmatter", lines[no - 1])
            for no in range(skill.frontmatter_start_line, skill.frontmatter_end_line)
        ]
        body_index = skill.body_start_line - 1
        body_segments, comments = markdown_segments(lines[body_index:], skill.body_start_line)
        segments.extend(body_segments)
    else:
        kind = classify_path(f.path, f.data)
        if kind == "markdown":
            segments, comments = markdown_segments(lines, 1)
        else:
            region = {"script": "script", "config": "config"}.get(kind, "prose")
            segments = [Segment(i + 1, region, line) for i, line in enumerate(lines)]
    return TextView(path, f.path, f.sha256, kind, lines, segments, comments, logical_lines(segments))


def _sort_key(f: SnapshotFile) -> bytes:
    return unicodedata.normalize("NFC", f.path).encode("utf-8")


def build_views(snapshot: Snapshot, skill: SkillDocument | None, skill_raw_path: str | None) -> list[TextView]:
    views = []
    for f in sorted(snapshot.files, key=_sort_key):
        view = _view(f, skill, skill_raw_path)
        if view is not None:
            views.append(view)
    return views


def sorted_files(snapshot: Snapshot) -> list[SnapshotFile]:
    return sorted(snapshot.files, key=_sort_key)


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()
