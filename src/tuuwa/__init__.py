"""Tuuwa consent gate: the subject of an image holds authority over it.

Local-first and offline. A cooperative gate on your own machine, not DRM.
"""
from .gate import ALLOW, HOLD, ConsentHold, Decision, check, guard, requires_consent

__all__ = ["ALLOW", "HOLD", "ConsentHold", "Decision", "check", "guard", "requires_consent"]
__version__ = "0.1.0"
