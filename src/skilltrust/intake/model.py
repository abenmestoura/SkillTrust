"""Data model and errors for intake (SECURITY_REQUIREMENTS.md, Intake)."""

from __future__ import annotations

from dataclasses import dataclass, fields
from typing import Any, Literal, Mapping

# Defaults from SECURITY_REQUIREMENTS.md "Bounds"; field names match the
# policy schema `limits` object (schemas/policy.schema.json).
_MiB = 1024 * 1024


@dataclass(frozen=True, slots=True)
class Limits:
    max_files: int = 2000
    max_file_bytes: int = 5 * _MiB
    max_total_bytes: int = 50 * _MiB
    max_compression_ratio: int = 100
    max_path_bytes: int = 1024
    max_depth: int = 32
    max_wall_ms: int = 60_000

    def __post_init__(self) -> None:
        for f in fields(self):
            value = getattr(self, f.name)
            # bool is an int subclass; reject it explicitly.
            if type(value) is not int or value < 1:
                raise ValueError(f"limit {f.name} must be a positive integer")
        if self.max_path_bytes > 1024:
            raise ValueError("limit max_path_bytes must be <= 1024")

    @classmethod
    def from_policy(cls, limits: Mapping[str, Any]) -> "Limits":
        """Build from a schema-valid policy `limits` object (all keys required)."""
        names = {f.name for f in fields(cls)}
        if set(limits) != names:
            raise ValueError("policy limits must contain exactly the schema keys")
        return cls(**{name: limits[name] for name in names})


@dataclass(frozen=True, slots=True)
class SnapshotFile:
    """One regular file, read once. `path` is a validated relative path."""

    path: str
    data: bytes
    sha256: str

    @property
    def size(self) -> int:
        return len(self.data)


@dataclass(frozen=True, slots=True)
class Signal:
    """A non-fatal observation made during intake (e.g. a hardlink)."""

    code: str
    path: str


@dataclass(frozen=True, slots=True)
class Snapshot:
    """Immutable in-memory content of a package. Files are sorted by path."""

    kind: Literal["directory", "zip"]
    files: tuple[SnapshotFile, ...]
    signals: tuple[Signal, ...]
    archive_sha256: str | None = None

    @property
    def file_count(self) -> int:
        return len(self.files)

    @property
    def total_bytes(self) -> int:
        return sum(f.size for f in self.files)


class IntakeError(Exception):
    """Intake failed; no snapshot is produced (fail closed).

    `target_induced` is True when the target's content or structure caused the
    failure. Such failures become STT-024 findings and an INCOMPLETE result
    (ADR-013); the mapping happens in the check planner (ST-006).
    """

    target_induced: bool = False

    def __init__(self, code: str, path: str | None = None, detail: str = "") -> None:
        self.code = code
        self.path = path
        self.detail = detail
        # Target-derived text is never echoed raw: ascii() escapes control,
        # bidi and other non-ASCII characters (TT-008).
        where = f" at {ascii(path)}" if path is not None else ""
        suffix = f": {detail}" if detail else ""
        super().__init__(f"{code}{where}{suffix}")


class IntakeRejected(IntakeError):
    """The target was rejected because of its own content or structure."""

    target_induced = True


class IntakeUsageError(IntakeError):
    """The caller supplied an unusable input (missing root, not a directory)."""
