# Detector Provenance

pyveil uses a clean-room detector set. The legacy Java masking files in
`local.data/` are private reference material and are not copied into the package.

## Rules

- Use synthetic examples only.
- Prefer high precision over broad detection.
- Do not port proprietary telecom, billing, membership, device, or business-rule identifiers.
- Keep core detectors local and deterministic.
- Do not add network calls to core detection.
- Do not store raw findings by default.

## Built-in Detectors

| Detector | Entity | Provenance | Notes |
| --- | --- | --- | --- |
| `email` | `EMAIL` | Custom regex, synthetic tests | Shape-preserving LOW mask, HMAC HIGH placeholder |
| `phone` | `PHONE` | Custom regex, synthetic Korean, separated international, and compact E.164 tests | Not a complete phone-number parser |
| `credit_card` | `CREDIT_CARD` | Custom regex plus Luhn validation | Synthetic test numbers only |
| `jwt` | `JWT` | Structural compact JWT detector | Blocked by default in `tool.call.arguments` |
| `auth_header` | `AUTH_HEADER` | Authorization header regex for Bearer, Basic, Token, and ApiKey schemes | Blocked by default in `tool.call.arguments` |
| `private_key` | `PRIVATE_KEY` | PEM block pattern | Blocked by default in `tool.call.arguments` |
| `api_key` | `API_KEY` | High-signal provider prefixes | Blocked by default in `tool.call.arguments` |
| `url_query_secret` | `URL_QUERY_SECRET` | Sensitive query parameter names | Blocked by default in `tool.call.arguments` |
| `kv_secret` | `KV_SECRET` | Sensitive key-name patterns | Blocked by default in `tool.call.arguments` |

## Optional Rulepacks (`--rulepack kr`)

Optional rulepacks are opt-in and disabled by default so the core detector set
stays minimal and predictable. Enable the Korean PII rulepack via CLI
`--rulepack kr`, `Veil(..., rulepacks=("kr",))`, or
`korean_pii_rules(strict_checksum=...)` (implemented in
`pyveil/rulepacks/kr.py`, verified by 45 clean-room synthetic cases in
`evaluation/corpus_kr.json`).

All Korean rulepack patterns and validators are clean-room implementations. No
proprietary telecom, billing, membership, device, or legacy Java masking rules
were copied.

| Rule ID(s) | Entity | Provenance & Validation | Notes |
| --- | --- | --- | --- |
| `kr_rrn_hyphenated`, `kr_rrn_context_contiguous` | `KR_RRN` | Clean-room regex + century-aware calendar date validation (`1/2/5/6` -> 1900s, `3/4/7/8` -> 2000s, leap-year aware) + weighted mod-11 check digit for Korean citizens (`1-4`) and foreign residents (`5-8`) | Contiguous 13-digit form requires explicit RRN context keyword (`주민등록번호`, `주민번호`, `외국인등록번호`, `rrn`, `jumin`). Pass `korean_pii_rules(strict_checksum=False)` or `get_rulepack("kr", strict_checksum=False)` to relax mod-11 for randomized RRNs issued after October 2020 while keeping calendar date and 7th-digit checks. LOW mask replaces all 13 digits with `*` (zero DOB or gender leakage). |
| `kr_brn_hyphenated`, `kr_brn_context_contiguous` | `KR_BRN` | Clean-room regex + National Tax Service (NTS) weighted checksum; rejects trivial all-same-digit sequences (`000-00-00000`) | Contiguous 10-digit form requires explicit BRN context keyword (`사업자등록번호`, `사업자번호`, `사업자등록`, `brn`). LOW mask replaces all 10 digits with `*`. |
| `kr_bank_account_context` | `KR_BANK_ACCOUNT` | Clean-room context-anchored 10-14 digit pattern (hyphenated or contiguous) gated by Korean bank names or account keywords (`국민`, `신한`, `우리`, `하나`, `농협`, `기업`, `카카오뱅크`, `토스뱅크`, `케이뱅크`, `계좌`, `계좌번호`, `입금계좌`, `환불계좌`, `bank account`, `account_no`, etc.) | Excludes non-account labels (order/invoice/tracking/phone/RRN/BRN labels), all-same-digit values, phone shapes, valid BRNs, and valid RRNs. LOW mask emits `[KR_BANK_ACCOUNT]`. |
| `kr_mobile_context_contiguous` | `PHONE` | Clean-room context-anchored contiguous 10-11 digit Korean mobile (`01[016789]`) gated by phone/mobile keywords (`휴대전화`, `휴대폰`, `핸드폰`, `연락처`, `전화번호`, `모바일`, `phone`, `mobile`, `tel`) | Emits standard `PHONE` entity; unanchored 11-digit numbers are left untouched to avoid false positives on order or member IDs. |

## Adding A Detector

New detectors must include:

- a synthetic positive test
- a synthetic negative test
- a short provenance note in this file
- no proprietary source material
- no raw sensitive values in findings, exceptions, logs, or fixtures
