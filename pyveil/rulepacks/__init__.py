"""Optional, high-precision detector rulepacks for pyveil."""

from __future__ import annotations

from typing import Sequence

from ..rules import CustomRule
from .kr import korean_pii_rules

RULEPACK_NAMES: tuple[str, ...] = ("kr",)


def available_rulepacks() -> tuple[str, ...]:
    """Return the names of available opt-in rulepacks."""

    return RULEPACK_NAMES


def get_rulepack(name: str, *, strict_checksum: bool = True) -> tuple[CustomRule, ...]:
    """Return rules for a named optional rulepack."""

    normalized = str(name).strip().lower()
    if normalized in ("kr", "ko", "korea", "korean"):
        return korean_pii_rules(strict_checksum=strict_checksum)
    supported = ", ".join(RULEPACK_NAMES)
    raise ValueError(f"unknown rulepack {name!r}; available rulepacks: {supported}")


def resolve_rulepacks(rulepacks: Sequence[str]) -> tuple[CustomRule, ...]:
    """Resolve one or more named rulepacks into an ordered tuple of rules."""

    resolved: list[CustomRule] = []
    seen: set[str] = set()
    for pack in rulepacks:
        normalized = str(pack).strip().lower()
        canonical = "kr" if normalized in ("kr", "ko", "korea", "korean") else normalized
        if canonical in seen:
            continue
        seen.add(canonical)
        resolved.extend(get_rulepack(canonical))
    return tuple(resolved)


__all__ = [
    "RULEPACK_NAMES",
    "available_rulepacks",
    "get_rulepack",
    "korean_pii_rules",
    "resolve_rulepacks",
]
