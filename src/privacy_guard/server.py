"""Stateless two-speed local privacy gateway (FastAPI) for email and document redaction."""

from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.request
from contextlib import asynccontextmanager
from typing import Any, Literal

import anyio
from . import cbx_adapter as csa
from . import pii_adapter as pga
from . import redactor as r2
from .doc_inspector import MAX_FILE_BYTES, SAFE_GATES, DocumentFormatError, inspect_document
from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from .ocr_engine import OcrEngine
from pydantic import BaseModel, Field

LLAMA_BASE_URL = os.getenv("LLAMA_BASE_URL", "http://llama-server:8080").rstrip("/")
LLM_MODEL_NAME = os.getenv("LLM_MODEL_NAME", "Qwen3-4B-Instruct-2507-Q4_K_M")
LLM_DISABLE_THINKING = os.getenv("LLM_DISABLE_THINKING", "0").strip().lower() in ("1", "true", "yes")

_VALID_CBX_MODES = ("off", "detector", "trigger", "both")
CBX_SECRETS_MODE = os.getenv("CBX_SECRETS_MODE", "off").strip().lower()
if CBX_SECRETS_MODE not in _VALID_CBX_MODES:
    raise ValueError(f"Invalid CBX_SECRETS_MODE={CBX_SECRETS_MODE!r}; expected one of {_VALID_CBX_MODES}")
CBX_MIN_PROB = float(os.getenv("CBX_MIN_PROB", "0.80"))
CBX_MODEL_DIR = os.getenv("CBX_MODEL_DIR", "/models/cbx-32m")

RISK_KEYWORDS = (
    "парол",
    "паспорт",
    "уфмс",
    "доступ",
    "секрет",
    "логин",
    "токен",
    "загран",
    "договор",
    "доверенност",
    "архив",
    "домофон",
    "вайфай",
    "wi-fi",
    "password",
    "passwd",
    "secret",
    "token",
    "credential",
    "private key",
    "api_key",
    "api key",
    "user key",
    "pushover",
    "bearer",
    "booking",
    "pnr",
    "e-ticket",
    "электронный билет",
    "маршрут-квитанц",
    "лицевой сч",
    "прибор уч",
    "счетчик",
    "счётчик",
    "bill to",
    "ship to",
    "form of identification",
)
HIGH_ENTROPY_CRED_RE = re.compile(
    r"(?<![A-Za-z0-9/+=_-])(?:"
    r"(?=(?:[a-z]*\d){5,})(?=(?:\d*[a-z]){12,})[a-z0-9]{24,48}"
    r"|(?=[^\s]*[a-z])(?=[^\s]*[A-Z])(?=[^\s]*\d)(?=[^\s]*[*#!@$%^&+=_-])[A-Za-z0-9*#!@$%^&+=_-]{8,32}"
    r")(?![A-Za-z0-9/+=_-])"
)
MIXED_SCRIPT_WORD_RE = re.compile(r"(?=\w*[A-Za-z])(?=\w*[А-Яа-яЁё])[A-Za-zА-Яа-яЁё]+")
TRANSLIT_HINT_RE = re.compile(
    r"\b(?:privet|telefon|adres|parol|pasport|imya|vosem|devyat)\b",
    re.IGNORECASE,
)

# High-sensitivity triggers: enforce deep + strict profile (and override mode='fast')
STRICT_TRIGGER_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "passport",
        re.compile(
            r"(?i)\b(?:паспорт\w*|пасп0рт\w*|загранпаспорт\w*|загранник\w*|passport\w*|form\s+of\s+identification|travel\s+document|удостоверени\w*\s+личности)\b"
        ),
    ),
    (
        "mvd_ufms",
        re.compile(r"(?i)\b(?:уфмс|оуфмс|офмс|гу\s+мвд|умвд|омвд|овд|увд|рувд|говд|ровд|мвд|ufms|oufms|fms\s+rossii|mvd\s+rossii)\b"),
    ),
    (
        "snils_tax",
        re.compile(
            r"(?i)\b(?:снилс|2-?ндфл|ндфл|справк\w*\s+о\s+доходах|налогов\w*\s+(?:агент\w*|баз\w*)|сумма\s+налога)\b"
        ),
    ),
    ("egrn_property", re.compile(r"(?i)\b(?:егрн|росреестр\w*|кадастров\w*\s+номер\w*)\b")),
    (
        "mortgage_credit",
        re.compile(
            r"(?i)\b(?:кредитн\w*\s+(?:договор\w*|карт\w*)|договор\w*\s+ипотек\w*|ипотечн\w*\s+(?:страхован\w*|договор\w*|кредит\w*)|задолженност\w*\s+по\s+(?:кредит\w*|карт\w*)|минимальн\w*\s+плат[её]ж\w*|выписк\w*\s+по\s+(?:сч[её]ту|карте)|общая\s+задолженност\w*)\b"
        ),
    ),
    (
        "medical",
        re.compile(
            r"(?i)\b(?:медкарт\w*|медицинск\w*\s+(?:карт\w*|заключени\w*|справк\w*|услуг\w*)|выписн\w*\s+эпикриз\w*|диагноз\s*[:—\-]|лабораторн\w*\s+(?:исследован\w*|заключени\w*|диагностик\w*|анализ\w*)|результат\w*\s+(?:анализ\w*|исследован\w*)|анализ\w*\s+(?:крови|мочи|кала|мазк\w*|пцр|биоматериал\w*)|клиническ\w*\s+анализ\w*|биохимич\w*|биоматериал\w*|пациент\w*|поликлиник\w*|медцентр\w*|инвитро|гемотест|хеликс|ситилаб)\b"
        ),
    ),
    (
        "civil_registry",
        re.compile(
            r"(?i)\b(?:военн\w*\s+билет\w*|свидетельств\w*\s+о\s+(?:рождении|браке|расторжении|регистрации|собственности))\b"
        ),
    ),
    (
        "employment_salary",
        re.compile(
            r"(?i)\b(?:трудов\w*\s+договор\w*|должностн\w*\s+оклад\w*|штатн\w*\s+расписани\w*)\b"
        ),
    ),
)


def detect_strict_triggers(text: str) -> list[str]:
    """Return safe category names of high-sensitivity keywords found in text (including OCR homoglyphs)."""
    norm = r2._norm_homoglyph(text)
    return [tag for tag, pat in STRICT_TRIGGER_RULES if pat.search(text) or pat.search(norm)]


def check_llm_health(timeout_s: float = 2.0) -> bool:
    """Return True if llama-server responds HTTP 200 on /health."""
    try:
        with urllib.request.urlopen(f"{LLAMA_BASE_URL}/health", timeout=timeout_s) as resp:
            if resp.status != 200:
                return False
            data = json.loads(resp.read().decode("utf-8"))
            return data.get("status") == "ok"
    except (urllib.error.URLError, TimeoutError, OSError, ValueError):
        return False


def should_escalate_to_deep(
    text: str,
    _fast_res: r2.RedactionResult | None = None,
    *,
    strict_triggers: list[str] | None = None,
) -> list[str]:
    """Return escalation reason tags when text should go through local Qwen3-4B as well."""
    reasons: list[str] = []
    lowered = text.lower()
    if strict_triggers:
        reasons.append("strict_keyword")
    if any(kw in lowered for kw in RISK_KEYWORDS):
        reasons.append("risk_keyword")
    if MIXED_SCRIPT_WORD_RE.search(text):
        reasons.append("mixed_script_ocr")
    if TRANSLIT_HINT_RE.search(text):
        reasons.append("ru_translit_suspect")
    if HIGH_ENTROPY_CRED_RE.search(text):
        reasons.append("high_entropy_cred")
    if len(text) > 1500:
        reasons.append("long_text")
    return reasons


class RedactRequest(BaseModel):
    text: str = Field(..., max_length=100_000)
    mode: Literal["auto", "fast", "deep"] = "auto"
    cache_prompt: bool = True


class DemaskRequest(BaseModel):
    text: str = Field(..., max_length=500_000)
    vault: dict[str, str]


@asynccontextmanager
async def lifespan(app: FastAPI):
    app.state.anonymizer = pga.create_anonymizer(device="cpu")
    ocr_engine = OcrEngine()
    app.state.ocr_engine = ocr_engine
    app.state.ocr_ready = ocr_engine.warmup()
    if CBX_SECRETS_MODE != "off":
        app.state.cbx_detector = csa.CbxSecretsDetector(CBX_MODEL_DIR, device="cpu")
    else:
        app.state.cbx_detector = None
    yield


app = FastAPI(title="privacy-guard", version="1.1.0", lifespan=lifespan)


def _sanitize_stats(raw_stats: Any) -> dict[str, Any]:
    if not isinstance(raw_stats, dict):
        return {}
    cleaned: dict[str, Any] = {}
    for key, val in raw_stats.items():
        if key in ("raw_chunks", "entities", "raw_text"):
            continue
        if isinstance(val, dict):
            cleaned[key] = _sanitize_stats(val)
        elif not isinstance(val, list):
            cleaned[key] = val
    return cleaned


def _prepare_cbx(
    text: str,
    cbx_detector: csa.CbxSecretsDetector | None,
) -> tuple[tuple[list[r2.Span], dict[str, Any]] | None, bool, dict[str, Any]]:
    """Run cbx-32M when enabled; return (precomputed_for_detector, trigger_suspect, cbx_meta)."""
    if CBX_SECRETS_MODE == "off" or cbx_detector is None:
        return None, False, {}

    cbx_spans, cbx_meta = csa.extract_cbx_spans(text, cbx_detector, min_prob=CBX_MIN_PROB)
    trigger_suspect = False
    if CBX_SECRETS_MODE in ("trigger", "both") and cbx_spans:
        regex_spans = r2.extract_regex_spans(text)
        trigger_suspect = any(
            not r2._is_already_covered(sp.start, sp.end, regex_spans) for sp in cbx_spans
        )

    precomputed = (cbx_spans, cbx_meta) if CBX_SECRETS_MODE in ("detector", "both") else None
    return precomputed, trigger_suspect, cbx_meta


def _run_fast(
    text: str,
    anonymizer: Any,
    *,
    precomputed_cbx: tuple[list[r2.Span], dict[str, Any]] | None = None,
) -> r2.RedactionResult:
    return pga.redact_with_ner(
        text,
        anonymizer,
        use_regex=True,
        use_ner=True,
        min_score=0.65,
        precomputed_cbx=precomputed_cbx,
    )


def _run_deep(
    text: str,
    anonymizer: Any,
    cache_prompt: bool,
    *,
    strict: bool = False,
    precomputed_cbx: tuple[list[r2.Span], dict[str, Any]] | None = None,
) -> r2.RedactionResult:
    try:
        return pga.redact_with_ner(
            text,
            anonymizer,
            use_regex=True,
            use_ner=True,
            min_score=0.50 if strict else 0.65,
            llm_base_url=LLAMA_BASE_URL,
            system_prompt=r2.STRICT_JSON_SYSTEM_PROMPT if strict else r2.CLEAN_JSON_SYSTEM_PROMPT,
            disable_thinking=LLM_DISABLE_THINKING,
            cache_prompt=cache_prompt,
            max_tokens=1280 if strict else 768,
            precomputed_cbx=precomputed_cbx,
        )
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
        raise HTTPException(
            status_code=503,
            detail=f"Local LLM backend unavailable (fail-closed): {exc}",
        ) from exc


@app.get("/health")
def health() -> dict[str, Any]:
    ner_ready = getattr(app.state, "anonymizer", None) is not None
    llm_ready = check_llm_health(timeout_s=2.0)
    ocr_ready = bool(getattr(app.state, "ocr_ready", False))
    cbx_ready = getattr(app.state, "cbx_detector", None) is not None
    ok = ner_ready and llm_ready and ocr_ready and (CBX_SECRETS_MODE == "off" or cbx_ready)
    return {
        "status": "ok" if ok else "degraded",
        "ner_ready": ner_ready,
        "llm_ready": llm_ready,
        "ocr_ready": ocr_ready,
        "ocr_engine": "ocria-nano-1.5",
        "cbx_mode": CBX_SECRETS_MODE,
        "cbx_ready": cbx_ready,
        "llm_model": LLM_MODEL_NAME,
        "modes": ["fast", "auto", "deep"],
    }


@app.post("/v1/redact")
def redact_text(req: RedactRequest) -> dict[str, Any]:
    anonymizer = app.state.anonymizer
    cbx_detector = getattr(app.state, "cbx_detector", None)
    reasons: list[str] = []
    cbx_meta_only: dict[str, Any] = {}
    strict_triggers = detect_strict_triggers(req.text)
    strict_profile = bool(strict_triggers)

    if req.mode == "fast" and not strict_profile:
        pre_cbx = None
        if CBX_SECRETS_MODE in ("detector", "both") and cbx_detector is not None:
            pre_cbx, _, _ = _prepare_cbx(req.text, cbx_detector)
        res = _run_fast(req.text, anonymizer, precomputed_cbx=pre_cbx)
        mode_used = "fast"
    elif req.mode == "fast" and strict_profile:
        reasons.append("strict_keyword_override_fast")
        if not check_llm_health(timeout_s=2.0):
            raise HTTPException(status_code=503, detail="Local LLM backend unavailable (fail-closed)")
        pre_cbx = None
        if CBX_SECRETS_MODE in ("detector", "both") and cbx_detector is not None:
            pre_cbx, _, _ = _prepare_cbx(req.text, cbx_detector)
        res = _run_deep(req.text, anonymizer, cache_prompt=req.cache_prompt, strict=True, precomputed_cbx=pre_cbx)
        mode_used = "deep"
    elif req.mode == "deep":
        if strict_profile:
            reasons.append("strict_profile")
        if not check_llm_health(timeout_s=2.0):
            raise HTTPException(status_code=503, detail="Local LLM backend unavailable (fail-closed)")
        pre_cbx = None
        if CBX_SECRETS_MODE in ("detector", "both") and cbx_detector is not None:
            pre_cbx, _, _ = _prepare_cbx(req.text, cbx_detector)
        res = _run_deep(
            req.text,
            anonymizer,
            cache_prompt=req.cache_prompt,
            strict=strict_profile,
            precomputed_cbx=pre_cbx,
        )
        mode_used = "deep"
    else:
        reasons = should_escalate_to_deep(req.text, strict_triggers=strict_triggers)
        pre_cbx, cbx_suspect, cbx_meta_only = _prepare_cbx(req.text, cbx_detector)
        if cbx_suspect:
            reasons.append("cbx_secret_suspect")
        if strict_profile:
            if not check_llm_health(timeout_s=2.0):
                raise HTTPException(status_code=503, detail="Local LLM backend unavailable (fail-closed)")
            res = _run_deep(req.text, anonymizer, cache_prompt=req.cache_prompt, strict=True, precomputed_cbx=pre_cbx)
            mode_used = "deep"
        elif reasons and check_llm_health(timeout_s=2.0):
            res = _run_deep(req.text, anonymizer, cache_prompt=req.cache_prompt, strict=False, precomputed_cbx=pre_cbx)
            mode_used = "deep"
        else:
            res = _run_fast(req.text, anonymizer, precomputed_cbx=pre_cbx)
            mode_used = "fast"
            if reasons:
                reasons.append("llm_unavailable_fallback_fast")

    stats = _sanitize_stats(res.stats)
    if cbx_meta_only and not stats.get("cbx"):
        stats["cbx"] = _sanitize_stats(cbx_meta_only)
        stats["cbx_ms"] = cbx_meta_only.get("cbx_ms", 0.0)

    return {
        "redacted_text": res.redacted_text,
        "vault": res.vault,
        "mode_requested": req.mode,
        "mode_used": mode_used,
        "strict_profile": strict_profile and mode_used == "deep",
        "strict_triggers": strict_triggers,
        "escalation_reasons": reasons,
        "stats": stats,
    }


def _process_document_sync(
    data: bytes,
    filename: str,
    mode: Literal["auto", "fast", "deep"],
    cache_prompt: bool,
    anonymizer: Any,
    ocr_engine: Any,
    cbx_detector: Any,
) -> dict[str, Any]:
    try:
        doc_res = inspect_document(data, filename, ocr_engine=ocr_engine)
    except DocumentFormatError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    gate = doc_res["gate_decision"]
    hazards = doc_res["hazards"]
    if gate not in SAFE_GATES:
        return {
            "gate_decision": gate,
            "redacted_text": "",
            "vault": {},
            "mode_requested": mode,
            "mode_used": "blocked",
            "strict_profile": False,
            "strict_triggers": [],
            "escalation_reasons": [],
            "hazards": hazards,
            "stats": {},
        }

    text = doc_res["extracted_text"]
    is_rich_doc = filename.lower().endswith((".docx", ".pdf", ".xlsx"))
    strict_triggers = detect_strict_triggers(text)
    strict_profile = bool(strict_triggers)
    reasons: list[str] = []
    cbx_meta_only: dict[str, Any] = {}

    if mode == "fast" and not strict_profile:
        pre_cbx = None
        if CBX_SECRETS_MODE in ("detector", "both") and cbx_detector is not None:
            pre_cbx, _, _ = _prepare_cbx(text, cbx_detector)
        res = _run_fast(text, anonymizer, precomputed_cbx=pre_cbx)
        mode_used = "fast"
    elif (
        mode == "deep"
        or (mode == "fast" and strict_profile)
        or (mode == "auto" and (is_rich_doc or gate == "SAFE_OCR_EXTRACTED" or strict_profile))
    ):
        if mode == "fast" and strict_profile:
            reasons.append("strict_keyword_override_fast")
        if gate == "SAFE_OCR_EXTRACTED":
            reasons.append("ocr_document")
        if is_rich_doc:
            reasons.append("rich_document")
        if strict_profile:
            reasons.append("strict_profile")
        if not check_llm_health(timeout_s=2.0):
            raise HTTPException(status_code=503, detail="Local LLM backend unavailable (fail-closed)")
        pre_cbx = None
        if CBX_SECRETS_MODE in ("detector", "both") and cbx_detector is not None:
            pre_cbx, _, _ = _prepare_cbx(text, cbx_detector)
        res = _run_deep(
            text,
            anonymizer,
            cache_prompt=cache_prompt,
            strict=strict_profile,
            precomputed_cbx=pre_cbx,
        )
        mode_used = "deep"
    else:
        reasons = should_escalate_to_deep(text, strict_triggers=strict_triggers)
        pre_cbx, cbx_suspect, cbx_meta_only = _prepare_cbx(text, cbx_detector)
        if cbx_suspect:
            reasons.append("cbx_secret_suspect")
        if reasons and check_llm_health(timeout_s=2.0):
            res = _run_deep(text, anonymizer, cache_prompt=cache_prompt, strict=False, precomputed_cbx=pre_cbx)
            mode_used = "deep"
        else:
            res = _run_fast(text, anonymizer, precomputed_cbx=pre_cbx)
            mode_used = "fast"
            if reasons:
                reasons.append("llm_unavailable_fallback_fast")

    stats = _sanitize_stats(res.stats)
    if cbx_meta_only and not stats.get("cbx"):
        stats["cbx"] = _sanitize_stats(cbx_meta_only)
        stats["cbx_ms"] = cbx_meta_only.get("cbx_ms", 0.0)

    return {
        "gate_decision": gate,
        "redacted_text": res.redacted_text,
        "vault": res.vault,
        "mode_requested": mode,
        "mode_used": mode_used,
        "strict_profile": strict_profile and mode_used == "deep",
        "strict_triggers": strict_triggers,
        "escalation_reasons": reasons,
        "hazards": hazards,
        "stats": stats,
    }


@app.post("/v1/redact-document")
async def redact_document(
    file: UploadFile = File(...),  # noqa: B008
    mode: Literal["auto", "fast", "deep"] = Form("auto"),
    cache_prompt: bool = Form(True),
) -> dict[str, Any]:
    data = await file.read(MAX_FILE_BYTES + 1)
    if len(data) > MAX_FILE_BYTES:
        raise HTTPException(status_code=413, detail="File exceeds 20 MiB limit")

    filename = file.filename or ""
    ocr_engine = app.state.ocr_engine if getattr(app.state, "ocr_ready", False) else None
    return await anyio.to_thread.run_sync(
        _process_document_sync,
        data,
        filename,
        mode,
        cache_prompt,
        app.state.anonymizer,
        ocr_engine,
        getattr(app.state, "cbx_detector", None),
    )


@app.post("/v1/demask")
def demask_text(req: DemaskRequest) -> dict[str, str]:
    return {"text": r2.demask(req.text, req.vault)}
