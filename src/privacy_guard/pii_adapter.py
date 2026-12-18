"""
Adapter integrating redmadrobot-rnd/pii-guard (Apache-2.0, ruBERT NER + checksum rules)
with Local Privacy Redaction Engine v2 (redactor_v2.py).

Design goals:
  - Keep email-safe defaults (omit DATE_TIME and generic URL to avoid redacting
    deadlines, invoice dates, and public documentation links).
  - Merge consecutive PERSON tokens (<=3 parts) just like pii-guard pseudonymizer.
  - Remap offsets safely back to the ORIGINAL immutable text via SequenceMatcher
    whenever pii-guard preprocessors alter text length (translit, en_numbers, base64).
  - Combine Regex (secrets + RU orgs/plates) + pii-guard NER + optional local LLM
    in a single non-corrupting pass with reversible local vault & demask().
"""

from __future__ import annotations

import difflib
import os
import re
import sys
import time
from pathlib import Path
from typing import Any

# Ensure HuggingFace weights stay off /home and telemetry stays disabled
os.environ.setdefault("HF_HUB_DISABLE_TELEMETRY", "1")
os.environ.setdefault("DO_NOT_TRACK", "1")

from . import redactor as r2

# 18 of 20 pii-guard entities suited for emails/docs (excludes DATE_TIME and URL
# so regular dates/deadlines and public doc URLs stay intact; secret URLs are
# handled by redactor_v2 regex + optional LLM).
EMAIL_SAFE_ENTITIES: tuple[str, ...] = (
    "PERSON",
    "LOCATION",
    "PHONE_NUMBER",
    "EMAIL_ADDRESS",
    "INN",
    "SNILS",
    "OMS",
    "PASSPORT",
    "DRIVER_LICENSE",
    "MILITARY_ID",
    "BIRTH_CERTIFICATE",
    "CREDIT_CARD",
    "BANK_ACCOUNT",
    "BIK",
    "POSTAL_CODE",
    "TELEGRAM",
    "IP_ADDRESS",
    "IP_PORT",
)

PII_GUARD_TO_V2_CATEGORY: dict[str, str] = {
    "PERSON": "PERSON",
    "LOCATION": "ADDRESS",
    "POSTAL_CODE": "ADDRESS",
    "PHONE_NUMBER": "PHONE",
    "EMAIL_ADDRESS": "EMAIL",
    "INN": "INN",
    "SNILS": "SNILS",
    "PASSPORT": "PASSPORT",
    "CREDIT_CARD": "BANK_ACCOUNT",
    "BANK_ACCOUNT": "BANK_ACCOUNT",
    "BIK": "BIK",
    "IP_ADDRESS": "IP",
    "IP_PORT": "IP",
    "TELEGRAM": "CONTACT",
    "DRIVER_LICENSE": "DRIVER_LICENSE",
    "OMS": "OMS",
    "MILITARY_ID": "MILITARY_ID",
    "BIRTH_CERTIFICATE": "BIRTH_CERTIFICATE",
    "DATE_TIME": "DOB",
    "URL": "SECRET_URL",
}


def create_anonymizer(
    entities: tuple[str, ...] | list[str] = EMAIL_SAFE_ENTITIES,
    ner_disabled: bool = False,
    device: str = "cpu",
    ner_score: float = 0.70,
):
    """Instantiate pii_guard.Anonymizer with explicit config (no GPL extras)."""
    from pii_guard import Anonymizer
    from pii_guard.config import Config

    cfg = Config.load(
        entities=tuple(entities),
        ner_disabled=ner_disabled,
        device=device,
        ner_score=ner_score,
    )
    return Anonymizer(config=cfg, ner=not ner_disabled)


def _merge_adjacent_ner_spans(entities: list[dict[str, Any]], norm_text: str) -> list[dict[str, Any]]:
    """Merge consecutive PERSON tokens (<=3 parts) and whitespace-separated LOCATION tokens."""
    if not entities:
        return []
    ordered = sorted(entities, key=lambda e: (e["start"], e["end"]))
    merged: list[dict[str, Any]] = []
    buf: dict[str, Any] | None = None
    parts = 0

    for ent in ordered:
        etype = ent.get("entity_type")
        if buf is None:
            buf = dict(ent)
            parts = 1
            continue

        gap = norm_text[buf["end"]:ent["start"]]
        same_type = etype == buf.get("entity_type")
        can_merge_person = (
            same_type and etype == "PERSON" and gap.strip() == "" and "\n" not in gap and parts < 3
        )
        can_merge_loc = (
            same_type
            and etype == "LOCATION"
            and gap in (" ", ", ", ",")
            and parts < 4
        )

        if can_merge_person or can_merge_loc:
            buf["end"] = max(buf["end"], ent["end"])
            buf["score"] = max(buf.get("score") or 0.0, ent.get("score") or 0.0)
            parts += 1
        else:
            merged.append(buf)
            buf = dict(ent)
            parts = 1

    if buf is not None:
        merged.append(buf)
    return merged


def _build_norm_to_orig_mapper(orig: str, norm: str):
    """Build start/end index mappers from normalized_text positions back to orig text."""
    sm = difflib.SequenceMatcher(None, orig, norm, autojunk=False)
    opcodes = sm.get_opcodes()

    def map_start(n_idx: int) -> int:
        for tag, i1, i2, j1, j2 in opcodes:
            if j1 <= n_idx < j2:
                if tag == "equal":
                    return i1 + (n_idx - j1)
                return i1
            if n_idx == j2 == len(norm):
                return i2
        return len(orig)

    def map_end(n_idx: int) -> int:
        for tag, i1, i2, j1, j2 in opcodes:
            if j1 < n_idx <= j2:
                if tag == "equal":
                    return i1 + (n_idx - j1)
                return i2
        return len(orig)

    return map_start, map_end


_CAPS_ABBREV_KEEP = frozenset({
    "ООО", "ПАО", "ОАО", "ЗАО", "НКО", "ИНН", "КПП", "БИК", "ОГРН", "ОКПО",
    "УФМС", "ОУФМС", "ОФМС", "ФМС", "МВД", "ОВД", "УВД", "РУВД", "ГОВД", "РОВД",
    "ЦФО", "РФ", "USD", "EUR",
})
_CAPS_WORD_RE = re.compile(r"[А-ЯЁ]{4,}")
_CAPS_HEADING_SKIP_RE = re.compile(
    r"(?:СТРАХОВАТЕЛЬ|ЗАЛОГОДЕРЖАТЕЛЬ|ВЫГОДОПРИОБРЕТАТЕЛЬ|СВЕДЕНИЯ\s+ОБ|ТЕРРИТОРИЯ\s+СТРАХОВ|"
    r"СТРАХОВАНИЕ\s+ИМУЩЕСТВА|СТРАХОВЫЕ\s+РИСКИ|ОСОБЫЕ\s+УСЛОВИЯ|СРОК\s+ДЕЙСТВИЯ|"
    r"СТРАХОВАЯ\s+ПРЕМИЯ|ПОДПИСИ\s+СТОРОН|ИПОТЕЧНОМУ\s+СТРАХОВАНИЮ)"
)


def _titlecase_caps_line(line: str) -> str:
    """Convert ALL-CAPS Russian words (>=4 chars) to Title Case while preserving exact 1:1 char length."""
    def _repl(m: re.Match[str]) -> str:
        w = m.group(0)
        if w in _CAPS_ABBREV_KEEP:
            return w
        return w[0] + w[1:].lower()
    return _CAPS_WORD_RE.sub(_repl, line)


def _extract_caps_ner_spans(
    text: str,
    chunk_offset: int,
    chunk_text: str,
    anonymizer: Any,
    min_score: float,
) -> list[r2.Span]:
    """Second lightweight NER pass strictly over ALL-CAPS Russian lines (title-cased 1:1)."""
    segments: list[tuple[int, int, int, str]] = []  # (buf_start, orig_start, length, tc_line)
    buf_parts: list[str] = []
    buf_pos = 0
    cursor = 0

    for raw_line in chunk_text.splitlines(keepends=True):
        line_body = raw_line.rstrip("\r\n")
        orig_line_start = chunk_offset + cursor
        cursor += len(raw_line)

        stripped = line_body.strip()
        if not stripped or len(stripped) > 300 or stripped.startswith("==="):
            continue
        if _CAPS_HEADING_SKIP_RE.search(stripped):
            continue
        cyr_letters = [ch for ch in stripped if ("А" <= ch <= "Я") or ("а" <= ch <= "я") or ch in ("Ё", "ё")]
        if len(cyr_letters) < 6:
            continue
        cyr_upper = sum(1 for ch in cyr_letters if ("А" <= ch <= "Я") or ch == "Ё")
        if (cyr_upper / len(cyr_letters)) < 0.85:
            continue

        tc = _titlecase_caps_line(line_body)
        if tc == line_body or len(tc) != len(line_body):
            continue
        segments.append((buf_pos, orig_line_start, len(line_body), tc))
        buf_parts.append(tc)
        buf_pos += len(line_body) + 1  # +1 for '\n'

    if not segments:
        return []

    caps_buf = "\n".join(buf_parts)
    try:
        res = anonymizer.anonymize(caps_buf, mode="tag", entities=["PERSON", "LOCATION", "PASSPORT"])
    except (RuntimeError, ValueError):
        return []

    raw_ents = res.entities[0] if res.entities else []
    norm_text = res.normalized_texts[0] if res.normalized_texts else caps_buf
    score_floor = max(min_score, 0.60 if min_score <= 0.55 else 0.72)
    filtered = [
        e for e in raw_ents
        if e.get("score") is None or float(e["score"]) >= score_floor
    ]
    merged = _merge_adjacent_ner_spans(filtered, norm_text)
    if norm_text != caps_buf:
        map_start, map_end = _build_norm_to_orig_mapper(caps_buf, norm_text)
    else:
        map_start = map_end = lambda idx: idx

    spans: list[r2.Span] = []
    for ent in merged:
        bs = map_start(int(ent["start"]))
        be = map_end(int(ent["end"]))
        if be <= bs:
            continue
        # Map only spans fully contained within a single segment line
        for seg_bs, orig_s, seg_len, _ in segments:
            if seg_bs <= bs and be <= seg_bs + seg_len:
                gs = orig_s + (bs - seg_bs)
                ge = orig_s + (be - seg_bs)
                if 0 <= gs < ge <= len(text):
                    cat = PII_GUARD_TO_V2_CATEGORY.get(ent["entity_type"], ent["entity_type"])
                    spans.append(r2.Span(gs, ge, text[gs:ge], cat, "pii_guard"))
                break
    return spans


def extract_pii_guard_spans(
    text: str,
    anonymizer: Any,
    entities: tuple[str, ...] | list[str] | None = EMAIL_SAFE_ENTITIES,
    min_score: float = 0.65,
) -> tuple[list[r2.Span], list[dict[str, str]], dict[str, Any]]:
    """Run pii-guard on *text* (chunked if >80k chars) and return v2 Spans on original offsets."""
    t0 = time.perf_counter()
    max_chunk = 1800
    ner_text = re.sub(r"(?<=[А-Яа-яЁёA-Za-z0-9])_(?=[А-Яа-яЁёA-Za-z0-9])", " ", text)
    ner_text = re.sub(r"(?:(?<=^)|(?<=[\s\n]))\d(?=[А-ЯЁ][а-яё]{3,})", " ", ner_text)
    chunks = r2.split_into_chunks(ner_text, max_chars=max_chunk) if len(ner_text) > max_chunk else [(0, ner_text)]

    spans: list[r2.Span] = []
    fallback_entities: list[dict[str, str]] = []
    raw_count = 0
    merged_count = 0
    norm_changed = False

    ent_list = list(entities) if entities is not None else None

    for chunk_offset, chunk_text in chunks:
        try:
            res = anonymizer.anonymize(chunk_text, mode="tag", entities=ent_list)
        except (RuntimeError, ValueError) as exc:  # fallback cleanly if Base64BudgetExceeded etc.
            return [], [], {
                "ner_ms": round((time.perf_counter() - t0) * 1000.0, 1),
                "error": str(exc),
                "raw_entities": 0,
                "merged_entities": 0,
            }

        raw_ents = res.entities[0] if res.entities else []
        norm_text = res.normalized_texts[0] if res.normalized_texts else chunk_text
        raw_count += len(raw_ents)
        min_digits_by_type = {
            "SNILS": 11,
            "INN": 10,
            "BANK_ACCOUNT": 13,
            "CREDIT_CARD": 13,
            "BIK": 9,
            "OMS": 16,
        }
        filtered_ents = []
        for ent in raw_ents:
            if ent.get("score") is not None and float(ent["score"]) < min_score:
                continue
            min_d = min_digits_by_type.get(ent.get("entity_type", ""))
            if min_d is not None:
                frag = norm_text[int(ent["start"]):int(ent["end"])]
                if sum(c.isdigit() for c in frag) < min_d:
                    continue
            filtered_ents.append(ent)

        merged_ents = _merge_adjacent_ner_spans(filtered_ents, norm_text)
        merged_count += len(merged_ents)

        if norm_text == chunk_text:
            for ent in merged_ents:
                s = chunk_offset + int(ent["start"])
                e = chunk_offset + int(ent["end"])
                if 0 <= s < e <= len(text):
                    cat = PII_GUARD_TO_V2_CATEGORY.get(ent["entity_type"], ent["entity_type"])
                    spans.append(r2.Span(s, e, text[s:e], cat, "pii_guard"))
        else:
            norm_changed = True
            map_start, map_end = _build_norm_to_orig_mapper(chunk_text, norm_text)
            for ent in merged_ents:
                ns = int(ent["start"])
                ne = int(ent["end"])
                cat = PII_GUARD_TO_V2_CATEGORY.get(ent["entity_type"], ent["entity_type"])
                os_idx = map_start(ns)
                oe_idx = map_end(ne)
                if 0 <= os_idx < oe_idx <= len(chunk_text):
                    g_s = chunk_offset + os_idx
                    g_e = chunk_offset + oe_idx
                    spans.append(r2.Span(g_s, g_e, text[g_s:g_e], cat, "pii_guard"))
                else:
                    frag = norm_text[ns:ne].strip()
                    if len(frag) >= 2:
                        fallback_entities.append({"text": frag, "category": cat})

        # Extra lightweight pass for ALL-CAPS Russian lines (passports/forms)
        if ent_list is None or any(e in ent_list for e in ("PERSON", "LOCATION", "PASSPORT")):
            spans.extend(_extract_caps_ner_spans(text, chunk_offset, chunk_text, anonymizer, min_score))

    meta = {
        "ner_ms": round((time.perf_counter() - t0) * 1000.0, 1),
        "raw_entities": raw_count,
        "merged_entities": merged_count,
        "norm_changed": norm_changed,
    }
    return spans, fallback_entities, meta


def redact_with_ner(
    text: str,
    anonymizer: Any | None = None,
    *,
    use_regex: bool = True,
    use_ner: bool = True,
    entities: tuple[str, ...] | list[str] | None = EMAIL_SAFE_ENTITIES,
    min_score: float = 0.65,
    llm_base_url: str | None = None,
    system_prompt: str | None = None,
    precomputed_llm: tuple[list[dict[str, str]], dict[str, Any]] | None = None,
    disable_thinking: bool = False,
    cache_prompt: bool = True,
    seed: int = 42,
    chunk_max_chars: int | None = None,
    max_tokens: int = 768,
    cbx_detector: Any | None = None,
    cbx_min_prob: float = 0.80,
    precomputed_cbx: tuple[list[r2.Span], dict[str, Any]] | None = None,
) -> r2.RedactionResult:
    """
    Unified redaction pipeline combining:
      Stage 1a: redactor_v2 deterministic regex (secrets, URLs, DSN, RU orgs/plates, Luhn)
      Stage 1b: redmadrobot-rnd/pii-guard (ruBERT NER + checksum PII validators)
      Stage 2:  optional local LLM JSON extractor (or precomputed LLM output)
      Stage 3:  offset-based merge, transliteration/inflection propagation, vault & demask()
    """
    t0 = time.perf_counter()

    t_reg0 = time.perf_counter()
    regex_spans = r2.extract_regex_spans(text) if use_regex else []
    regex_ms = round((time.perf_counter() - t_reg0) * 1000.0, 2)

    ner_spans: list[r2.Span] = []
    ner_fallbacks: list[dict[str, str]] = []
    ner_meta: dict[str, Any] = {}
    cbx_spans: list[r2.Span] = []
    cbx_meta: dict[str, Any] = {}

    if precomputed_cbx is not None:
        cbx_spans, cbx_meta = precomputed_cbx
        if use_ner and anonymizer is not None:
            ner_spans, ner_fallbacks, ner_meta = extract_pii_guard_spans(
                text, anonymizer, entities=entities, min_score=min_score
            )
    elif use_ner and anonymizer is not None and cbx_detector is not None:
        from . import cbx_adapter as csa
        from concurrent.futures import ThreadPoolExecutor

        with ThreadPoolExecutor(max_workers=2) as ex:
            f_ner = ex.submit(
                extract_pii_guard_spans, text, anonymizer, entities=entities, min_score=min_score
            )
            f_cbx = ex.submit(csa.extract_cbx_spans, text, cbx_detector, min_prob=cbx_min_prob)
            ner_spans, ner_fallbacks, ner_meta = f_ner.result()
            cbx_spans, cbx_meta = f_cbx.result()
    else:
        if use_ner and anonymizer is not None:
            ner_spans, ner_fallbacks, ner_meta = extract_pii_guard_spans(
                text, anonymizer, entities=entities, min_score=min_score
            )
        if cbx_detector is not None:
            from . import cbx_adapter as csa

            cbx_spans, cbx_meta = csa.extract_cbx_spans(text, cbx_detector, min_prob=cbx_min_prob)

    all_base_spans = regex_spans + ner_spans + cbx_spans

    llm_entities: list[dict[str, str]] = []
    llm_meta: dict[str, Any] = {}
    if precomputed_llm is not None:
        llm_entities, llm_meta = precomputed_llm
    elif llm_base_url:
        premask_mode = os.getenv("LLM_RESIDUAL_PREMASK", "all").strip().lower()
        is_strict_prompt = system_prompt == r2.STRICT_JSON_SYSTEM_PROMPT
        if premask_mode == "off":
            llm_input = text
        elif premask_mode == "regex" or (premask_mode == "smart" and is_strict_prompt):
            llm_input = r2.mask_spans_for_llm(text, regex_spans + cbx_spans)
        else:
            llm_input = r2.mask_spans_for_llm(text, all_base_spans)
        llm_entities, llm_meta = r2.call_llm_extract(
            base_url=llm_base_url,
            text=llm_input,
            system_prompt=system_prompt or r2.CLEAN_JSON_SYSTEM_PROMPT,
            max_tokens=max_tokens,
            disable_thinking=disable_thinking,
            cache_prompt=cache_prompt,
            seed=seed,
            chunk_max_chars=chunk_max_chars,
        )
    all_entity_dicts = ner_fallbacks + llm_entities
    res = r2.align_and_redact(text, all_base_spans, all_entity_dicts)

    res.stats["regex_spans_raw"] = len(regex_spans)
    res.stats["ner_spans_raw"] = len(ner_spans)
    res.stats["cbx_spans_raw"] = len(cbx_spans)
    res.stats["ner_fallbacks"] = len(ner_fallbacks)
    res.stats["regex_ms"] = regex_ms
    res.stats["ner_ms"] = ner_meta.get("ner_ms", 0.0)
    res.stats["cbx_ms"] = cbx_meta.get("cbx_ms", 0.0)
    res.stats["ner"] = ner_meta
    res.stats["cbx"] = cbx_meta
    res.stats["llm"] = llm_meta
    res.stats["total_wall_ms"] = round((time.perf_counter() - t0) * 1000.0, 1)
    return res


def _run_self_tests() -> None:
    # 1. SequenceMatcher mapper test (translit / altered length)
    orig = "Privet, Ivan Petrov, tel +7 916 123-45-67"
    norm = "Привет, Иван Петров, тел +7 916 123-45-67"
    map_start, map_end = _build_norm_to_orig_mapper(orig, norm)
    # "Иван Петров" in norm is [8:19]
    s, e = map_start(norm.index("Иван Петров")), map_end(norm.index("Иван Петров") + len("Иван Петров"))
    assert orig[s:e] == "Ivan Petrov", f"Expected 'Ivan Petrov', got {orig[s:e]!r}"

    # 2. Live anonymizer integration + round-trip
    anon = create_anonymizer()
    sample = (
        "Исполнитель: ИП Смирнов Виктор Андреевич, ИНН 772419384712.\n"
        "Пароль от архива: Secret!99. Повторяю: Secret!99.\n"
        "Код входа: 4829, заказ SKU-482910 на сумму 48290 руб."
    )
    res = redact_with_ner(sample, anon, use_regex=True, use_ner=True)
    assert "Смирнов" not in res.redacted_text, res.redacted_text
    assert "Secret!99" not in res.redacted_text, res.redacted_text
    assert "4829." not in res.redacted_text and "SKU-482910" in res.redacted_text
    assert "48290" in res.redacted_text
    assert r2.demask(res.redacted_text, res.vault) == sample
    print("pii_guard_adapter self-tests PASSED:", res.stats["ner_ms"], "ms")
    print("redacted:\n" + res.redacted_text)


if __name__ == "__main__":
    _run_self_tests()
