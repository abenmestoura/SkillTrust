"""Host-independent relative-path rules (ADR-008, TT-001, TT-005).

The same rules apply to directory and ZIP intake on every operating system, so
a package accepted on Linux is also representable on Windows and macOS.
"""

from __future__ import annotations

import unicodedata

from .model import IntakeRejected, Limits

_BIDI = frozenset("‎‏‪‫‬‭‮⁦⁧⁨⁩")
# Characters Windows cannot store in a file name, plus the backslash separator
# and ':' (drive letters, NTFS alternate data streams).
_WINDOWS_FORBIDDEN = frozenset('<>:"|?*\\')
_DIGITS = "123456789¹²³"  # Windows also reserves COM¹ etc.
_RESERVED = frozenset(
    {"con", "prn", "aux", "nul", "conin$", "conout$"}
    | {f"com{d}" for d in _DIGITS}
    | {f"lpt{d}" for d in _DIGITS}
)


class PathRejected(IntakeRejected):
    """A path violates the intake path rules."""


def _is_control(ch: str) -> bool:
    o = ord(ch)
    return o < 0x20 or 0x7F <= o <= 0x9F


def _check_component(component: str, path: str) -> None:
    if component == "":
        raise PathRejected("empty_component", path)
    if component in (".", ".."):
        raise PathRejected("dot_component", path)
    if component[-1] in ". ":
        raise PathRejected("trailing_dot_or_space", path)
    # Windows resolves the device name from the part before the first dot,
    # ignoring trailing spaces: "CON.txt" and "nul .md" are devices.
    stem = component.split(".", 1)[0].rstrip(" ").casefold()
    if stem in _RESERVED:
        raise PathRejected("reserved_name", path)


def check_relpath(path: str, limits: Limits) -> None:
    """Raise PathRejected unless `path` is a safe '/'-separated relative path."""
    if not isinstance(path, str) or path == "":
        raise PathRejected("empty_path", None if not isinstance(path, str) else path)
    try:
        encoded = path.encode("utf-8")  # rejects lone surrogates (undecodable names)
    except UnicodeEncodeError:
        raise PathRejected("not_utf8", path) from None
    for ch in path:
        if _is_control(ch):
            raise PathRejected("control_char", path)
        if ch in _BIDI:
            raise PathRejected("bidi_char", path)
        if ch in _WINDOWS_FORBIDDEN:
            code = "backslash" if ch == "\\" else "forbidden_char"
            raise PathRejected(code, path)
    if path.startswith("/"):
        raise PathRejected("absolute_path", path)
    if len(encoded) > limits.max_path_bytes:
        raise PathRejected("path_too_long", path)
    components = path.split("/")
    if len(components) > limits.max_depth:
        raise PathRejected("path_too_deep", path)
    for component in components:
        _check_component(component, path)


def collision_key(path: str) -> str:
    """Caseless, normalization-insensitive key (SECURITY_REQUIREMENTS: casefold(NFC(path))).

    A final NFC pass is applied because case folding can produce text that is
    no longer NFC; this keeps canonically equivalent results equal.
    """
    return unicodedata.normalize("NFC", unicodedata.normalize("NFC", path).casefold())


class CollisionIndex:
    """Detects duplicates and case/Unicode collisions, including on parent
    directories ("A/x" vs "a/y") and file/directory clashes ("a" vs "a/b")."""

    def __init__(self) -> None:
        self._seen: dict[str, tuple[str, str]] = {}

    def _register(self, path: str, kind: str, full: str) -> None:
        key = collision_key(path)
        previous = self._seen.get(key)
        if previous is None:
            self._seen[key] = (path, kind)
            return
        prev_path, prev_kind = previous
        if prev_path == path and prev_kind == kind == "dir":
            return
        if prev_path == path and prev_kind == kind == "file":
            raise PathRejected("duplicate_path", full)
        if prev_path == path:
            raise PathRejected("file_directory_conflict", full)
        raise PathRejected("path_collision", full)

    def add(self, path: str, *, is_dir: bool) -> None:
        components = path.split("/")
        for i in range(1, len(components)):
            self._register("/".join(components[:i]), "dir", path)
        self._register(path, "dir" if is_dir else "file", path)
