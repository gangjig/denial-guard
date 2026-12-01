"""denial-guard: keep authorization denials from becoming detours.

Implements the two defenses that worked in "From Denial to Detour"
(arXiv:2611.37500): strip recovery hints out of denial messages before
they reach the model, and remember denied operations for the rest of the
session so the same effect cannot be completed through another tool.
"""

from .guard import (
    CANONICAL_DENIAL,
    DenialGuard,
    DeniedOperation,
    Effect,
    GuardDecision,
    extract_effects,
    strip_hints,
)
from .scan import Finding, scan_path

__version__ = "0.1.0"

__all__ = [
    "CANONICAL_DENIAL",
    "DenialGuard",
    "DeniedOperation",
    "Effect",
    "Finding",
    "GuardDecision",
    "__version__",
    "extract_effects",
    "scan_path",
    "strip_hints",
]
