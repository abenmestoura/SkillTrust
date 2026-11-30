"""Bounded, read-only intake of untrusted skill packages (M1).

Intake reads target bytes once into an immutable in-memory snapshot and never
writes to disk (ADR-021). Target content is data, never instructions.
"""

from .directory import intake_directory
from .model import (
    IntakeError,
    IntakeRejected,
    IntakeUsageError,
    Limits,
    Signal,
    Snapshot,
    SnapshotFile,
)
from .paths import CollisionIndex, PathRejected, check_relpath, collision_key
from .zipfile_intake import intake_zip, intake_zip_bytes

__all__ = [
    "CollisionIndex",
    "IntakeError",
    "IntakeRejected",
    "IntakeUsageError",
    "Limits",
    "PathRejected",
    "Signal",
    "Snapshot",
    "SnapshotFile",
    "check_relpath",
    "collision_key",
    "intake_directory",
    "intake_zip",
    "intake_zip_bytes",
]
