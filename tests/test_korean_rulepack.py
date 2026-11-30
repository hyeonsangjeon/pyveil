"""Tests for pyveil's opt-in Korean PII rulepack and synthetic KR corpus."""

from __future__ import annotations

import json
import re
import time
from collections import Counter
from pathlib import Path
from typing import Any

import pytest

from pyveil import (
    Action,
    BlockedSensitiveData,
    Channel,
    Entity,
    Level,
    Policy,
    Veil,
    redact_data,
    redact_text,
)
from pyveil.rulepacks import available_rulepacks, get_rulepack, korean_pii_rules
from pyveil.rulepacks.kr import is_valid_kr_brn, is_valid_kr_rrn

CORPUS_KR_PATH = Path(__file__).resolve().parent.parent / "evaluation" / "corpus_kr.json"


# ---------------------------------------------------------------------------
# RRN checksum and calendar validation
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "value",
    [
        "850315-1000025",  # 1900s citizen male (1)
        "920724-2000027",  # 1900s citizen female (2)
        "010512-3000031",  # 2000s citizen male (3)
        "041108-4000043",  # 2000s citizen female (4)
        "000229-3000059",  # 2000 leap year citizen male (3)
        "240229-4000062",  # 2024 leap year citizen female (4)
        "880620-5000017",  # 1900s foreigner male (5)
        "950914-6000028",  # 1900s foreigner female (6)
        "020819-7000033",  # 2000s foreigner male (7)
        "061203-8000048",  # 2000s foreigner female (8)
        "9001011000118",  # contiguous citizen
        "9104105000121",  # contiguous foreigner
    ],
)
def test_is_valid_kr_rrn_accepts_valid_citizen_and_foreigner_values(value: str) -> None:
    assert is_valid_kr_rrn(value) is True
    assert is_valid_kr_rrn(value, strict_checksum=False) is True


@pytest.mark.parametrize(
    "value",
    [
        "",
        "920724-2000020",  # wrong check digit (citizen)
        "880620-5000015",  # wrong check digit (citizen check instead of foreigner +2)
        "991332-1234567",  # impossible month 13 and day 32
        "990230-1234567",  # impossible Feb 30
        "000229-1000011",  # 1900 was not a leap year (despite matching mod-11 check digit)
        "230229-3000015",  # 2023 was not a leap year (despite matching mod-11 check digit)
        "900101-0123456",  # 7th digit 0 not allowed
        "900101-9123456",  # 7th digit 9 not allowed
        "900101--1000118",  # malformed separator
        "900101 1000118",  # space separator rejected
        "900101-100011",  # too short
        "900101-10001189",  # too long
    ],
)
def test_is_valid_kr_rrn_rejects_invalid_values(value: str) -> None:
    assert is_valid_kr_rrn(value, strict_checksum=True) is False


def test_is_valid_kr_rrn_strict_checksum_false_allows_post_2020_randomized_rrn() -> None:
    randomized_rrn = "210515-3987650"  # valid 2021-05-15 date, non-legacy check digit
    assert is_valid_kr_rrn(randomized_rrn, strict_checksum=True) is False
    assert is_valid_kr_rrn(randomized_rrn, strict_checksum=False) is True

    # Calendar date and 7th-digit checks remain enforced even when strict_checksum=False.
    assert is_valid_kr_rrn("990230-1234560", strict_checksum=False) is False
    assert is_valid_kr_rrn("000229-1000011", strict_checksum=False) is False
    assert is_valid_kr_rrn("230229-3000015", strict_checksum=False) is False
    assert is_valid_kr_rrn("210515-9987650", strict_checksum=False) is False
    assert is_valid_kr_rrn("210515-0987650", strict_checksum=False) is False


def test_strict_checksum_false_rulepack_detects_post_2020_rrn_with_lower_confidence() -> None:
    randomized_rrn = "210515-3987650"
    strict_veil = Veil.high(secret=b"test-secret", rules=korean_pii_rules(strict_checksum=True))
    relaxed_veil = Veil.high(secret=b"test-secret", rules=korean_pii_rules(strict_checksum=False))

    strict_result = strict_veil.redact_text(f"출생신고 {randomized_rrn}")
    relaxed_result = relaxed_veil.redact_text(f"출생신고 {randomized_rrn}")

    assert strict_result.findings == ()
    assert len(relaxed_result.findings) == 1
    assert relaxed_result.findings[0].type == Entity.KR_RRN.value
    assert relaxed_result.findings[0].detector == "kr_rulepack"
    assert relaxed_result.findings[0].confidence == pytest.approx(0.90)
    assert randomized_rrn not in relaxed_result.text

    # Relaxed mode still keeps bank accounts distinct from hyphenated randomized RRNs.
    bank_with_rrn = relaxed_veil.redact_text(f"우리은행 본인확인 {randomized_rrn}")
    assert bank_with_rrn.stats.counts_by_type == {"KR_RRN": 1}

    contiguous_bank = relaxed_veil.redact_text("우리은행 계좌 1101234567890")
    assert contiguous_bank.stats.counts_by_type == {"KR_BANK_ACCOUNT": 1}


# ---------------------------------------------------------------------------
# BRN checksum validation
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "value",
    [
        "123-45-67891",
        "1234567891",
        "211-87-65434",
        "105-81-23457",
        "314-82-00017",
        "012-34-56782",
        "0123456782",
    ],
)
def test_is_valid_kr_brn_accepts_valid_values(value: str) -> None:
    assert is_valid_kr_brn(value) is True


@pytest.mark.parametrize(
    "value",
    [
        "",
        "000-00-00000",
        "0000000000",
        "111-11-11111",
        "999-99-99999",
        "123-45-67890",  # wrong check digit
        "1234567890",  # wrong check digit
        "12-345-67891",  # wrong hyphen placement
        "123-45-6789",  # 9 digits
        "123-45-678910",  # 11 digits
    ],
)
def test_is_valid_kr_brn_rejects_invalid_values(value: str) -> None:
    assert is_valid_kr_brn(value) is False


# ---------------------------------------------------------------------------
# Context-anchored RRN and BRN behavior
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "expected_prefix", "secret_value"),
    [
        ("주민등록번호: 9001011000118", "주민등록번호: ", "9001011000118"),
        ("주민번호 9001011000118", "주민번호 ", "9001011000118"),
        ("외국인등록번호: 9104105000121", "외국인등록번호: ", "9104105000121"),
        ("RRN=9207242000027", "RRN=", "9207242000027"),
        ("jumin: 9001011000118", "jumin: ", "9001011000118"),
    ],
)
def test_contiguous_rrn_preserves_keyword_label_and_redacts_only_value(
    text: str, expected_prefix: str, secret_value: str
) -> None:
    veil = Veil.high(secret=b"test-secret", rulepacks=("kr",))

    result = veil.redact_text(text)

    assert result.text.startswith(expected_prefix)
    assert secret_value not in result.text
    assert result.stats.counts_by_type == {"KR_RRN": 1}
    assert result.findings[0].detector == "kr_rulepack"
    assert result.findings[0].confidence == pytest.approx(0.99)
    assert result.findings[0].raw is None


@pytest.mark.parametrize(
    ("text", "expected_prefix", "secret_value"),
    [
        ("사업자등록번호: 1234567891", "사업자등록번호: ", "1234567891"),
        ("사업자번호 2118765434", "사업자번호 ", "2118765434"),
        ("사업자등록 1058123457", "사업자등록 ", "1058123457"),
        ("BRN=3148200017", "BRN=", "3148200017"),
        ("사업자등록번호: 0123456782", "사업자등록번호: ", "0123456782"),
    ],
)
def test_contiguous_brn_preserves_keyword_label_and_beats_local_phone(
    text: str, expected_prefix: str, secret_value: str
) -> None:
    veil = Veil.high(secret=b"test-secret", rulepacks=("kr",))

    result = veil.redact_text(text)

    assert result.text.startswith(expected_prefix)
    assert secret_value not in result.text
    assert result.stats.counts_by_type == {"KR_BRN": 1}
    assert result.findings[0].detector == "kr_rulepack"
    assert result.findings[0].confidence == pytest.approx(0.98)
    assert result.findings[0].raw is None


def test_unanchored_contiguous_rrn_and_brn_are_not_redacted() -> None:
    veil = Veil.high(secret=b"test-secret", rulepacks=("kr",))

    rrn_like = veil.redact_text("주문코드 9001011000118 접수")
    brn_like = veil.redact_text("발주번호 1234567891 확인")

    assert rrn_like.findings == ()
    assert brn_like.findings == ()


# ---------------------------------------------------------------------------
# Context-anchored Korean bank accounts vs negative controls
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "account"),
    [
        ("국민은행 123401-04-123457", "123401-04-123457"),
        ("KB 123401-04-123457", "123401-04-123457"),
        ("신한은행 110-123-456789", "110-123-456789"),
        ("우리은행 1002-123-456789", "1002-123-456789"),
        ("하나은행 123-456789-01234", "123-456789-01234"),
        ("농협 302-1234-5678-91", "302-1234-5678-91"),
        ("NH농협 302-1234-5678-91", "302-1234-5678-91"),
        ("기업은행 010-123456-01-012", "010-123456-01-012"),
        ("IBK 010-123456-01-012", "010-123456-01-012"),
        ("카카오뱅크 3333-01-1234567", "3333-01-1234567"),
        ("토스뱅크 1000-1234-5678", "1000-1234-5678"),
        ("케이뱅크 100-123-456789", "100-123-456789"),
        ("SC제일은행 110-20-345678", "110-20-345678"),
        ("씨티은행 123-45678-901-23", "123-45678-901-23"),
        ("대구은행 508-12-345678-9", "508-12-345678-9"),
        ("부산은행 101-2020-3030-01", "101-2020-3030-01"),
        ("광주은행 123-107-456789", "123-107-456789"),
        ("전북은행 101-21-3456789", "101-21-3456789"),
        ("경남은행 207-01-1234567", "207-01-1234567"),
        ("제주은행 701-01-123456", "701-01-123456"),
        ("수협은행 1010-2345-6789", "1010-2345-6789"),
        ("새마을금고 9002-1234-5678-1", "9002-1234-5678-1"),
        ("신협 131-012-345678", "131-012-345678"),
        ("우체국 100012-02-345678", "100012-02-345678"),
        ("산업은행 123-4567-8901-234", "123-4567-8901-234"),
        ("KDB 123-4567-8901-234", "123-4567-8901-234"),
        ("계좌번호: 110-123-456789", "110-123-456789"),
        ("입금계좌 1002-123-456789", "1002-123-456789"),
        ("출금계좌 110123456789", "110123456789"),
        ("예금계좌: 3333011234567", "3333011234567"),
        ("환불계좌(1000-1234-5678)", "1000-1234-5678"),
        ("정산계좌: 12345678901234", "12345678901234"),
        ("bank account: 110-123-456789", "110-123-456789"),
        ("account_no=110123456789", "110123456789"),
        ("account number 1002-123-456789", "1002-123-456789"),
    ],
)
def test_context_anchored_kr_bank_accounts_redacted_preserving_prefix(
    text: str, account: str
) -> None:
    veil = Veil.high(secret=b"test-secret", rulepacks=("kr",))

    result = veil.redact_text(text)

    assert account not in result.text
    assert result.stats.counts_by_type == {"KR_BANK_ACCOUNT": 1}
    assert result.findings[0].detector == "kr_rulepack"
    assert result.findings[0].confidence == pytest.approx(0.92)
    assert result.findings[0].raw is None
    prefix = text[: text.index(account)]
    assert result.text.startswith(prefix)


@pytest.mark.parametrize(
    "text",
    [
        "송장번호 110-123-456789",
        "주문번호 1002-123-456789",
        "우리 주문번호 110-123-456789",
        "부산 송장번호 110-123-456789",
        "파일크기 100KB 110123456789",
        "국민은행 1234-56789",  # 9 digits (too short)
        "국민은행 12345-67890-12345",  # 15 digits (too long)
        "국민은행 000-000-000000",  # all-same-digit trivial value
    ],
)
def test_bank_account_negative_controls_produce_zero_findings(text: str) -> None:
    veil = Veil.high(secret=b"test-secret", rulepacks=("kr",))

    result = veil.redact_text(text)

    assert result.findings == ()
    assert result.text == text


@pytest.mark.parametrize(
    ("text", "expected_entity"),
    [
        ("국민은행 고객센터 010-1234-5678", "PHONE"),
        ("신한은행 대표번호 02-1234-5678", "PHONE"),
        ("카카오뱅크 문의 031-123-4567", "PHONE"),
        ("하나은행 사업자 123-45-67891", "KR_BRN"),
        ("우리은행 본인확인 920724-2000027", "KR_RRN"),
    ],
)
def test_bank_account_rule_never_steals_phone_brn_or_rrn(text: str, expected_entity: str) -> None:
    veil = Veil.high(secret=b"test-secret", rulepacks=("kr",))

    result = veil.redact_text(text)

    assert result.stats.counts_by_type == {expected_entity: 1}


# ---------------------------------------------------------------------------
# Korean mobile phone variants
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "phone"),
    [
        ("휴대전화 010-1234-5678", "010-1234-5678"),
        ("연락처 010 1234 5678", "010 1234 5678"),
        ("핸드폰 010.1234.5678", "010.1234.5678"),
        ("국제번호 +82-10-1234-5678", "+82-10-1234-5678"),
        ("휴대전화: 01012345678", "01012345678"),
        ("휴대폰 01098765432", "01098765432"),
        ("핸드폰번호 0161234567", "0161234567"),
        ("연락처(01012345678)", "01012345678"),
        ("전화번호=01012345678", "01012345678"),
        ("모바일: 01012345678", "01012345678"),
        ("phone: 01012345678", "01012345678"),
        ("mobile_no=01012345678", "01012345678"),
        ("tel: 01012345678", "01012345678"),
    ],
)
def test_korean_mobile_variants_are_detected_preserving_prefix(text: str, phone: str) -> None:
    veil = Veil.high(secret=b"test-secret", rulepacks=("kr",))

    result = veil.redact_text(text)

    assert phone not in result.text
    assert result.stats.counts_by_type == {"PHONE": 1}
    prefix = text[: text.index(phone)]
    assert result.text.startswith(prefix)


def test_kr_mobile_context_rule_metadata_and_word_boundary() -> None:
    mobile_rules = [rule for rule in korean_pii_rules() if rule.entity == Entity.PHONE.value]
    assert len(mobile_rules) == 1
    rule = mobile_rules[0]
    assert rule.detector == "kr_rulepack"
    assert rule.priority == 50
    assert rule.confidence == pytest.approx(0.90)
    assert rule.group == 1

    matched = list(rule.finditer("연락처: 01012345678"))
    assert len(matched) == 1
    assert matched[0].group(1) == "01012345678"

    # Must not match partial ASCII words like "hotel" or unanchored labels.
    assert list(rule.finditer("hotel 01012345678")) == []
    assert list(rule.finditer("주문번호 01012345678")) == []


# ---------------------------------------------------------------------------
# LOW vs HIGH masking shapes
# ---------------------------------------------------------------------------


def test_low_masking_shapes_hide_dob_and_business_digits() -> None:
    veil = Veil.low(secret=b"test-secret", rulepacks=("kr",))

    rrn_hyphen = veil.redact_text("주민등록번호 850315-1000025")
    rrn_contiguous = veil.redact_text("주민등록번호: 9001011000118")
    brn_hyphen = veil.redact_text("사업자등록번호 123-45-67891")
    brn_contiguous = veil.redact_text("사업자번호: 1058123457")
    bank = veil.redact_text("신한은행 110-123-456789")

    assert rrn_hyphen.text == "주민등록번호 ******-*******"
    assert "850315" not in rrn_hyphen.text
    assert rrn_contiguous.text == "주민등록번호: *************"
    assert "900101" not in rrn_contiguous.text
    assert brn_hyphen.text == "사업자등록번호 ***-**-*****"
    assert brn_contiguous.text == "사업자번호: **********"
    assert bank.text == "신한은행 [KR_BANK_ACCOUNT]"


def test_high_masking_produces_deterministic_scoped_placeholders() -> None:
    veil_a1 = Veil.high(secret=b"test-secret", scope="tenant-a", rulepacks=("kr",))
    veil_a2 = Veil.high(secret=b"test-secret", scope="tenant-a", rulepacks=("kr",))
    veil_b = Veil.high(secret=b"test-secret", scope="tenant-b", rulepacks=("kr",))

    sample = "주민번호 850315-1000025, 사업자 123-45-67891, 신한 110-123-456789"
    res_a1 = veil_a1.redact_text(sample)
    res_a2 = veil_a2.redact_text(sample)
    res_b = veil_b.redact_text(sample)

    assert res_a1.text == res_a2.text
    assert res_a1.text != res_b.text
    assert re.search(r"\[KR_RRN:[0-9a-f]{12}\]", res_a1.text)
    assert re.search(r"\[KR_BRN:[0-9a-f]{12}\]", res_a1.text)
    assert re.search(r"\[KR_BANK_ACCOUNT:[0-9a-f]{12}\]", res_a1.text)
    assert all(finding.raw is None for finding in res_a1.findings)


# ---------------------------------------------------------------------------
# Opt-in API, rulepack registry, structured redaction, and Policy blocking
# ---------------------------------------------------------------------------


def test_rulepacks_are_opt_in_and_registry_exposes_kr() -> None:
    assert "kr" in available_rulepacks()
    assert get_rulepack("kr") == korean_pii_rules(strict_checksum=True)
    assert get_rulepack("korean") == korean_pii_rules(strict_checksum=True)
    assert get_rulepack("kr", strict_checksum=False) == korean_pii_rules(strict_checksum=False)

    with pytest.raises(ValueError, match="unknown rulepack"):
        get_rulepack("nonexistent")

    # Without opt-in, Korean-specific entities are NOT detected.
    default_veil = Veil.high(secret=b"test-secret")
    sample = "주민번호 850315-1000025 / 사업자 123-45-67891 / 신한 110-123-456789"
    assert default_veil.redact_text(sample).findings == ()


def test_veil_constructor_and_module_helpers_accept_kr_rulepack() -> None:
    sample = "주민번호 850315-1000025, 카카오뱅크 3333-01-1234567"

    via_ctor = Veil(secret=b"test-secret", level=Level.HIGH, rulepacks=("kr",)).redact_text(sample)
    via_helper = redact_text(sample, secret=b"test-secret", rulepacks=("kr",))
    via_data = redact_data(
        {"memo": sample},
        channel=Channel.PROMPT_INPUT,
        secret=b"test-secret",
        rulepacks=("kr",),
    )

    assert via_ctor.text == via_helper.text
    assert via_ctor.stats.counts_by_type == {"KR_RRN": 1, "KR_BANK_ACCOUNT": 1}
    assert via_data.data["memo"] == via_helper.text
    assert all(finding.path == "/memo" for finding in via_data.findings)
    assert all(finding.raw is None for finding in via_data.findings)


def test_policy_blocking_override_for_kr_rrn_never_leaks_raw_value() -> None:
    policy = Policy.default_high().override(
        Channel.PROMPT_INPUT,
        Entity.KR_RRN,
        Action.BLOCK,
    )
    veil = Veil.high(secret=b"test-secret", policy=policy, rulepacks=("kr",))
    rrn = "850315-1000025"

    with pytest.raises(BlockedSensitiveData) as exc_info:
        veil.redact_text(f"고객 주민번호 {rrn}", channel=Channel.PROMPT_INPUT)

    message = str(exc_info.value)
    assert "KR_RRN=1" in message
    assert rrn not in message
    assert "850315" not in message
    assert len(exc_info.value.findings) == 1
    assert exc_info.value.findings[0].type == Entity.KR_RRN.value
    assert exc_info.value.findings[0].raw is None


def test_rulepack_priorities_and_detectors_match_contract() -> None:
    rules = korean_pii_rules()
    by_entity: dict[str, set[int]] = {}
    for rule in rules:
        assert rule.detector == "kr_rulepack"
        by_entity.setdefault(rule.entity, set()).add(rule.priority)

    assert by_entity == {
        "KR_RRN": {72},
        "KR_BRN": {62},
        "KR_BANK_ACCOUNT": {71},
        "PHONE": {50},
    }


def test_luhn_colliding_kr_rrn_beats_credit_card_in_high_low_and_block() -> None:
    rrn = "900101-1000006"
    sample = f"고객 주민등록번호 {rrn}"

    high_result = Veil.high(secret=b"test-secret", rulepacks=("kr",)).redact_text(sample)
    assert high_result.stats.counts_by_type == {"KR_RRN": 1}
    assert high_result.findings[0].type == Entity.KR_RRN.value
    assert high_result.findings[0].detector == "kr_rulepack"
    assert high_result.findings[0].raw is None
    assert rrn not in high_result.text
    assert re.search(r"\[KR_RRN:[0-9a-f]{12}\]", high_result.text)

    low_result = Veil.low(secret=b"test-secret", rulepacks=("kr",)).redact_text(sample)
    assert low_result.stats.counts_by_type == {"KR_RRN": 1}
    assert low_result.text == "고객 주민등록번호 ******-*******"
    assert "0006" not in low_result.text

    policy = Policy.default_high().override(
        Channel.PROMPT_INPUT,
        Entity.KR_RRN,
        Action.BLOCK,
    )
    blocking_veil = Veil.high(secret=b"test-secret", policy=policy, rulepacks=("kr",))
    with pytest.raises(BlockedSensitiveData) as exc_info:
        blocking_veil.redact_text(sample, channel=Channel.PROMPT_INPUT)
    assert "KR_RRN=1" in str(exc_info.value)
    assert rrn not in str(exc_info.value)
    assert exc_info.value.findings[0].type == Entity.KR_RRN.value
    assert exc_info.value.findings[0].raw is None


def test_luhn_colliding_kr_bank_account_beats_credit_card_in_high_and_low() -> None:
    account = "110-123-0000007"
    sample = f"신한 계좌 {account}"

    high_result = Veil.high(secret=b"test-secret", rulepacks=("kr",)).redact_text(sample)
    assert high_result.stats.counts_by_type == {"KR_BANK_ACCOUNT": 1}
    assert high_result.findings[0].type == Entity.KR_BANK_ACCOUNT.value
    assert high_result.findings[0].detector == "kr_rulepack"
    assert high_result.findings[0].raw is None
    assert account not in high_result.text
    assert re.search(r"\[KR_BANK_ACCOUNT:[0-9a-f]{12}\]", high_result.text)

    low_result = Veil.low(secret=b"test-secret", rulepacks=("kr",)).redact_text(sample)
    assert low_result.stats.counts_by_type == {"KR_BANK_ACCOUNT": 1}
    assert low_result.text == "신한 계좌 [KR_BANK_ACCOUNT]"
    assert "0007" not in low_result.text


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("국민은행 카드 4532-1234-5678-96", {"CREDIT_CARD": 1}),
        ("KB card 4532-1234-56780", {"CREDIT_CARD": 1}),
        ("국민은행 카드 4532-0151-1283-0366", {"CREDIT_CARD": 1}),
        ("국민은행 카드 4532-1234-5678", {}),
    ],
)
def test_bank_name_with_card_label_is_not_classified_as_bank_account(
    text: str, expected: dict[str, int]
) -> None:
    veil = Veil.high(secret=b"test-secret", rulepacks=("kr",))

    result = veil.redact_text(text)

    assert result.stats.counts_by_type == expected


@pytest.mark.parametrize(
    ("text", "account"),
    [
        ("신한 계좌 1234567891", "1234567891"),  # contiguous 10-digit BRN-checksum-colliding
        ("신한 계좌 9001011000118", "9001011000118"),  # contiguous 13-digit RRN-checksum-colliding
        ("국민은행 계좌 050512345678", "050512345678"),  # 12-digit 050x bank account
    ],
)
def test_contiguous_colliding_and_050x_bank_accounts_are_not_dropped(
    text: str, account: str
) -> None:
    for strict_checksum in (True, False):
        veil = Veil.high(
            secret=b"test-secret",
            rules=korean_pii_rules(strict_checksum=strict_checksum),
        )
        result = veil.redact_text(text)

        assert result.stats.counts_by_type == {"KR_BANK_ACCOUNT": 1}
        assert account not in result.text
        assert result.findings[0].raw is None


@pytest.mark.parametrize(
    ("text", "expected_entity"),
    [
        ("하나은행 사업자등록 1058123457", "KR_BRN"),
        ("KB brn_no 1234567891", "KR_BRN"),
    ],
)
def test_bank_name_followed_by_contiguous_brn_label_stays_kr_brn(
    text: str, expected_entity: str
) -> None:
    veil = Veil.high(secret=b"test-secret", rulepacks=("kr",))

    result = veil.redact_text(text)

    assert result.stats.counts_by_type == {expected_entity: 1}


@pytest.mark.parametrize(
    "text",
    [
        "123-45-67891-00",
        "99-123-45-67891",
        "850315-1000025-1",
        "99-850315-1000025",
    ],
)
def test_longer_hyphenated_numeric_tokens_do_not_partially_match_rrn_or_brn(text: str) -> None:
    veil = Veil.high(secret=b"test-secret", rulepacks=("kr",))

    result = veil.redact_text(text)

    assert result.findings == ()
    assert result.text == text


def test_kr_rulepack_handles_large_repeated_keyword_input_in_linear_time() -> None:
    veil = Veil.high(secret=b"test-secret", rulepacks=("kr",))
    adversarial = ("국민은행 우리은행 신한은행 계좌번호 주민등록번호 사업자등록번호 " * 800).strip()

    started = time.perf_counter()
    result = veil.redact_text(adversarial)
    elapsed = time.perf_counter() - started

    assert result.findings == ()
    assert elapsed < 2.0


# ---------------------------------------------------------------------------
# Full evaluation against evaluation/corpus_kr.json
# ---------------------------------------------------------------------------


def test_evaluation_corpus_kr_achieves_perfect_precision_and_recall() -> None:
    payload: dict[str, Any] = json.loads(CORPUS_KR_PATH.read_text(encoding="utf-8"))
    assert payload.get("schema_version") == 1
    assert isinstance(payload.get("description"), str) and payload["description"]
    cases = payload["cases"]
    assert isinstance(cases, list)
    assert len(cases) >= 32

    veil = Veil.high(
        secret=b"synthetic-kr-evaluation-only",
        scope="evaluation/kr/v1",
        rulepacks=("kr",),
    )

    true_positive = 0
    false_positive = 0
    false_negative = 0
    mismatches: list[dict[str, Any]] = []
    seen_ids: set[str] = set()

    for case in cases:
        case_id = case["id"]
        assert case_id not in seen_ids, f"duplicate corpus case id: {case_id}"
        seen_ids.add(case_id)

        expected = Counter(case["expected"])
        result = veil.redact_text(case["text"], channel=Channel.PROMPT_INPUT)
        actual = Counter(result.stats.counts_by_type)

        true_positive += sum((expected & actual).values())
        false_positive += sum((actual - expected).values())
        false_negative += sum((expected - actual).values())

        leaked = [value for value in case["sensitive"] if value in result.text]
        raw_findings = [finding.type for finding in result.findings if finding.raw is not None]
        changed_negative = not expected and result.text != case["text"]
        if expected != actual or leaked or raw_findings or changed_negative:
            mismatches.append(
                {
                    "id": case_id,
                    "expected": dict(expected),
                    "actual": dict(actual),
                    "leaked_count": len(leaked),
                    "raw_findings": raw_findings,
                    "changed_negative": changed_negative,
                }
            )

    precision = true_positive / (true_positive + false_positive)
    recall = true_positive / (true_positive + false_negative)

    assert mismatches == []
    assert precision == 1.0
    assert recall == 1.0
