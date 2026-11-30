"""Optional clean-room Korean PII detector rulepack for pyveil."""

from __future__ import annotations

import datetime
import re

from ..detectors import (
    KOREAN_PHONE_RE,
    KR_BANK_ACCOUNT,
    KR_BRN,
    KR_RRN,
    LOCAL_PHONE_RE,
    PHONE,
    PRIORITY,
)
from ..rules import CustomRule

_RRN_SHAPE_RE = re.compile(r"^[0-9]{6}-?[1-8][0-9]{6}$")
_BRN_SHAPE_RE = re.compile(r"^(?:[0-9]{3}-[0-9]{2}-[0-9]{5}|[0-9]{10})$")

_RRN_WEIGHTS: tuple[int, ...] = (2, 3, 4, 5, 6, 7, 8, 9, 2, 3, 4, 5)
_BRN_WEIGHTS: tuple[int, ...] = (1, 3, 7, 1, 3, 7, 1, 3, 5)

_KR_RRN_HYPHENATED_RE = re.compile(r"(?<!\d)(?<!\d-)[0-9]{6}-[1-8][0-9]{6}(?!\d|-\d)")
_KR_RRN_CONTEXT_RE = re.compile(
    r"(?:주민등록번호|주민번호|외국인등록번호"
    r"|(?<![A-Za-z0-9_])(?:rrn|jumin)(?:_?(?:no|num|number))?(?![A-Za-z0-9_]))"
    r"[^\r\n0-9,;]{0,16}"
    r"(?<!\d)([0-9]{6}[1-8][0-9]{6})(?!\d)",
    re.IGNORECASE,
)

_KR_BRN_HYPHENATED_RE = re.compile(r"(?<!\d)(?<!\d-)[0-9]{3}-[0-9]{2}-[0-9]{5}(?!\d|-\d)")
_KR_BRN_CONTEXT_RE = re.compile(
    r"(?:사업자등록번호|사업자번호|사업자등록"
    r"|(?<![A-Za-z0-9_])brn(?:_?(?:no|num|number))?(?![A-Za-z0-9_]))"
    r"[^\r\n0-9,;]{0,16}"
    r"(?<!\d)([0-9]{10})(?!\d)",
    re.IGNORECASE,
)

_KR_BANK_CONTEXT_KEYWORDS = (
    r"(?:카카오뱅크|토스뱅크|케이뱅크|새마을금고|산업은행|우체국"
    r"|입금계좌|출금계좌|예금계좌|환불계좌|정산계좌|계좌번호|계좌"
    r"|국민|신한|우리|하나|농협|기업|씨티|대구|부산|광주|전북|경남|제주|수협|신협"
    r"|(?<![A-Za-z0-9_])SC제일"
    r"|(?<![A-Za-z0-9_])(?:KB|NH|IBK|KDB|bank[ \t]+account|account[ \t]+number|account_no)"
    r"(?![A-Za-z0-9_]))"
)
_KR_BANK_NON_ACCOUNT_LABELS = (
    r"주문번호|송장번호|운송장|추적번호|예약번호|청구서|인보이스|버전|카드"
    r"|전화번호|휴대전화|휴대폰|핸드폰|연락처"
    r"|주민등록번호|주민번호|외국인등록번호|사업자등록번호|사업자번호|사업자등록"
    r"|(?<![A-Za-z0-9_])(?:order|invoice|tracking|phone|mobile|tel|rrn|brn|card)(?![A-Za-z])"
)
_KR_BANK_ACCOUNT_CONTEXT_RE = re.compile(
    _KR_BANK_CONTEXT_KEYWORDS
    + r"(?:(?!"
    + _KR_BANK_NON_ACCOUNT_LABELS
    + r")[^\r\n0-9,;]){0,20}"
    + r"(?<!\d)(?<!\d-)([0-9]{2,6}(?:-[0-9]{1,8}){1,3}|[0-9]{10,14})(?!\d|-\d)",
    re.IGNORECASE,
)

_KR_MOBILE_CONTEXT_RE = re.compile(
    r"(?:휴대전화|휴대폰|핸드폰|연락처|전화번호|모바일"
    r"|(?<![A-Za-z0-9_])(?:phone|mobile|tel)(?:_?(?:no|num|number))?(?![A-Za-z0-9_]))"
    r"[^\r\n0-9,;]{0,16}"
    r"(?<!\d)(01[016789][0-9]{7,8})(?!\d)",
    re.IGNORECASE,
)


def is_valid_kr_rrn(value: str, *, strict_checksum: bool = True) -> bool:
    """Validate a Korean resident or foreign registration number.

    Validates shape (``YYMMDD-[1-8]XXXXXX`` or contiguous 13 digits), century-aware
    calendar date (1/2/5/6 -> 1900s, 3/4/7/8 -> 2000s), and when
    ``strict_checksum=True``, the legacy weighted mod-11 check digit for both
    Korean citizens (7th digit 1-4) and foreign residents (7th digit 5-8).
    """

    if not isinstance(value, str):
        return False
    candidate = value.strip()
    if not _RRN_SHAPE_RE.fullmatch(candidate):
        return False
    raw_digits = candidate.replace("-", "")
    digits = [int(char) for char in raw_digits]

    year_two = digits[0] * 10 + digits[1]
    month = digits[2] * 10 + digits[3]
    day = digits[4] * 10 + digits[5]
    gender_digit = digits[6]

    century = 1900 if gender_digit in (1, 2, 5, 6) else 2000
    try:
        datetime.date(century + year_two, month, day)
    except ValueError:
        return False

    if not strict_checksum:
        return True

    total = sum(digit * weight for digit, weight in zip(digits[:12], _RRN_WEIGHTS))
    base_check = (11 - (total % 11)) % 10
    expected_check = base_check if gender_digit <= 4 else (base_check + 2) % 10
    return digits[12] == expected_check


def is_valid_kr_brn(value: str) -> bool:
    """Validate a Korean business registration number (사업자등록번호).

    Validates shape (``NNN-NN-NNNNN`` or contiguous 10 digits), rejects trivial
    all-same-digit sequences such as ``000-00-00000``, and checks the official
    National Tax Service weighted checksum.
    """

    if not isinstance(value, str):
        return False
    candidate = value.strip()
    if not _BRN_SHAPE_RE.fullmatch(candidate):
        return False
    raw_digits = candidate.replace("-", "")
    digits = [int(char) for char in raw_digits]
    if len(set(digits)) == 1:
        return False

    total = sum(digits[index] * _BRN_WEIGHTS[index] for index in range(9)) + (digits[8] * 5) // 10
    expected_check = (10 - (total % 10)) % 10
    return digits[9] == expected_check


def _validate_rrn_strict(value: str) -> bool:
    return is_valid_kr_rrn(value, strict_checksum=True)


def _validate_rrn_relaxed(value: str) -> bool:
    return is_valid_kr_rrn(value, strict_checksum=False)


def _is_valid_kr_bank_account(value: str, *, strict_rrn_checksum: bool = True) -> bool:
    if not isinstance(value, str):
        return False
    candidate = value.strip()
    digits = "".join(char for char in candidate if char.isdigit())
    if not (10 <= len(digits) <= 14):
        return False
    if len(set(digits)) == 1:
        return False
    if KOREAN_PHONE_RE.fullmatch(candidate) or LOCAL_PHONE_RE.fullmatch(candidate):
        return False
    if "-" in candidate and is_valid_kr_brn(candidate):
        return False
    if "-" in candidate and is_valid_kr_rrn(candidate, strict_checksum=strict_rrn_checksum):
        return False
    return True


def _validate_bank_account_strict(value: str) -> bool:
    return _is_valid_kr_bank_account(value, strict_rrn_checksum=True)


def _validate_bank_account_relaxed(value: str) -> bool:
    return _is_valid_kr_bank_account(value, strict_rrn_checksum=False)


def _build_rules(*, strict_checksum: bool) -> tuple[CustomRule, ...]:
    rrn_validator = _validate_rrn_strict if strict_checksum else _validate_rrn_relaxed
    rrn_confidence = 0.99 if strict_checksum else 0.90
    bank_validator = (
        _validate_bank_account_strict if strict_checksum else _validate_bank_account_relaxed
    )
    return (
        CustomRule(
            entity=KR_RRN,
            pattern=_KR_RRN_HYPHENATED_RE,
            rule_id="kr_rrn_hyphenated",
            detector="kr_rulepack",
            confidence=rrn_confidence,
            priority=PRIORITY[KR_RRN],
            group=0,
            validator=rrn_validator,
        ),
        CustomRule(
            entity=KR_RRN,
            pattern=_KR_RRN_CONTEXT_RE,
            rule_id="kr_rrn_context_contiguous",
            detector="kr_rulepack",
            confidence=rrn_confidence,
            priority=PRIORITY[KR_RRN],
            group=1,
            validator=rrn_validator,
        ),
        CustomRule(
            entity=KR_BRN,
            pattern=_KR_BRN_HYPHENATED_RE,
            rule_id="kr_brn_hyphenated",
            detector="kr_rulepack",
            confidence=0.98,
            priority=PRIORITY[KR_BRN],
            group=0,
            validator=is_valid_kr_brn,
        ),
        CustomRule(
            entity=KR_BRN,
            pattern=_KR_BRN_CONTEXT_RE,
            rule_id="kr_brn_context_contiguous",
            detector="kr_rulepack",
            confidence=0.98,
            priority=PRIORITY[KR_BRN],
            group=1,
            validator=is_valid_kr_brn,
        ),
        CustomRule(
            entity=KR_BANK_ACCOUNT,
            pattern=_KR_BANK_ACCOUNT_CONTEXT_RE,
            rule_id="kr_bank_account_context",
            detector="kr_rulepack",
            confidence=0.92,
            priority=PRIORITY[KR_BANK_ACCOUNT],
            group=1,
            validator=bank_validator,
        ),
        CustomRule(
            entity=PHONE,
            pattern=_KR_MOBILE_CONTEXT_RE,
            rule_id="kr_mobile_context_contiguous",
            detector="kr_rulepack",
            confidence=0.90,
            priority=PRIORITY[PHONE],
            group=1,
        ),
    )


_STRICT_RULES: tuple[CustomRule, ...] = _build_rules(strict_checksum=True)
_RELAXED_RULES: tuple[CustomRule, ...] = _build_rules(strict_checksum=False)


def korean_pii_rules(*, strict_checksum: bool = True) -> tuple[CustomRule, ...]:
    """Return clean-room Korean PII detection rules.

    Set ``strict_checksum=False`` to relax the legacy RRN mod-11 check digit
    while still enforcing calendar date and 7th-digit validation (useful for
    randomized RRNs issued after October 2020).
    """

    return _STRICT_RULES if strict_checksum else _RELAXED_RULES


__all__ = [
    "is_valid_kr_brn",
    "is_valid_kr_rrn",
    "korean_pii_rules",
]
