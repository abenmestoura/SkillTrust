"""Optional external scanner adapters, run as separate processes (M3; ADR-004, ADR-033, ADR-034).

Process separation is not a sandbox (THREAT_MODEL B4). Adapters are never
loaded from the target, the working directory or the environment: the user
names each executable explicitly.
"""

from .gitleaks import Gitleaks, load_gitleaks
from .skill_scanner import SkillScanner, load_skill_scanner
from .runner import Executable, ToolFailure, ToolUnusable, resolve_executable, run_tool

__all__ = ["Executable", "Gitleaks", "SkillScanner", "ToolFailure", "ToolUnusable", "load_gitleaks",
           "load_skill_scanner", "resolve_executable", "run_tool"]
