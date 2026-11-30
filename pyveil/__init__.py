"""pyveil: local PII and secret redaction for Python AI agents."""

__version__ = "0.4.0"
__author__ = "Hyeon Sang Jeon"
__license__ = "MIT"

from .audit import AuditEvent, AuditLogger
from .constants import Channel, Entity
from .core import Veil, redact_data, redact_text
from .exceptions import BlockedSensitiveData
from .findings import Finding, RedactionResult, RedactionStats
from .levels import Action, Level
from .policy import Policy
from .rulepacks import available_rulepacks, get_rulepack, korean_pii_rules
from .rules import CustomRule

__all__ = [
    "Action",
    "AuditEvent",
    "AuditLogger",
    "BlockedSensitiveData",
    "Channel",
    "CustomRule",
    "Entity",
    "Finding",
    "Level",
    "Policy",
    "RedactionResult",
    "RedactionStats",
    "Veil",
    "available_rulepacks",
    "get_rulepack",
    "korean_pii_rules",
    "redact_data",
    "redact_text",
]
