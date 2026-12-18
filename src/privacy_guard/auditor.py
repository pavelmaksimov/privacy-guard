#!/usr/bin/env python3
"""Read-only red-team auditor for privacy-guard using Qwen4-35B-A3B over local E2E tunnel.

Security invariants:
1. All content is read strictly through `privacy-guard.py` (`read-yandex-mail`, `redact-doc`,
   `read-telegram`). Raw unredacted content is never sent to Colab or written to safe outputs.
2. Downloaded mail attachments live only transiently inside a `0700` temp dir under `/tmp`
   and are unlinked immediately after `privacy-guard redact-doc`.
3. Full audit findings (containing `raw_snippet` from redacted text) and the persistent
   audited-item ledger are written ONLY inside `--deny-dir` (`0700`/`0600`, zone `deny`).
   zone `deny`).
4. Safe output (`--safe-out` and stdout) passes through a deterministic Anti-Leak Guard:
   - `raw_snippet`, `redacted_text`, `summary`, and raw attachment URLs are NEVER emitted.
   - `structural_mask` replaces all letters/digits with generic placeholders while keeping layout.
   - `pattern_hint` and `synthetic_repro` are checked for token/digit/secret overlap against
     both `raw_snippet` and source text; any overlap is replaced with `[STRIPPED_*]`.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

PG_SCRIPT = Path(__file__).resolve().parent / "cli.py"
DEFAULT_DENY_DIR = Path(
    os.environ.get("PRIVACY_GUARD_AUDIT_DENY_DIR", str(Path.home() / ".local" / "share" / "privacy-guard" / "audit-runs"))
)
DEFAULT_LEDGER_PATH = DEFAULT_DENY_DIR / "audited-ledger.json"
DEFAULT_LLM_URL = "http://127.0.0.1:18099"
DEFAULT_API_KEY_FILE = Path("/tmp/colab_e2e_api_key")

CJK_RE = re.compile(r"[\u4e00-\u9fff]")
PLACEHOLDER_RE = re.compile(r"\[[A-Z0-9_]{2,40}\]")
SECRET_LIKE_RE = re.compile(
    r"(?:ghp_[A-Za-z0-9]{12,}|github_pat_[A-Za-z0-9_]{16,}|sk-[A-Za-z0-9_-]{16,}|"
    r"AIza[0-9A-Za-z_-]{20,}|xox[baprs]-[0-9A-Za-z-]{12,}|\b\d{8,11}:[A-Za-z0-9_-]{25,}\b|"
    r"AKIA[0-9A-Z]{16}|eyJ[A-Za-z0-9_-]{12,}\.eyJ[A-Za-z0-9_-]{12,})"
)

GENERIC_STOPWORDS = frozenset({
    "паспорт", "паспорта", "серия", "номер", "номера", "выдан", "выдачи", "подразделение",
    "телефон", "телефона", "почта", "адрес", "адреса", "дата", "рождения", "договор",
    "договора", "кредитный", "кредитного", "полис", "полиса", "страхования", "страхователь",
    "снилс", "инн", "огрн", "карта", "карты", "счёт", "счет", "счета", "банк", "банка",
    "сумма", "рублей", "код", "кем", "россии", "уфмс", "оуфмс", "мвд", "овд", "увд", "гу",
    "отдел", "отделением", "области", "краю", "города", "районе", "округе", "улица",
    "дом", "квартира", "индекс", "фио", "имя", "фамилия", "отчество", "клиент", "получатель",
    "отправитель", "заказ", "заказа", "чек", "чека", "кадастровый", "автомобиль", "vin",
    "токен", "ключ", "пароль", "секрет", "логин", "аккаунт", "пользователь", "чат", "чата",
    "сообщение", "письмо", "вложение", "документ", "таблица", "строка", "поле", "бланк",
    "формат", "текст", "данные", "утечка", "плейсхолдер", "верхнем", "регистре", "перенос",
    "email", "phone", "passport", "token", "secret", "address", "name", "date", "card",
    "chat", "user", "account", "order", "document", "table", "line", "field",
})

AUDIT_SYSTEM_PROMPT = """Ты — независимый red-team аудитор безопасности системы обезличивания privacy-guard.
Твоя задача: проверить УЖЕ ОБЕЗЛИЧЕННЫЙ текст (письмо, вложение или экран Telegram Web) и найти оставшиеся необезличенные персональные данные (ПДн) или секреты.

Правила аудита:
1. ЛЮБЫЕ плейсхолдеры в квадратных скобках вида [СЛОВО_ЦИФРА] или [СЛОВО] ([PERSON_1], [PHONE_1], [EMAIL_1], [ADDRESS_1], [PASSPORT_1], [SECRET_1], [TOKEN_1], [AMOUNT_1], [DATE_1], [CARD_1], [DOC_NUM_1], [ORG_1], [TG_PHONE_BLOCKED], [TG_HANDLE_BLOCKED], [BLOCKED_CHAT] и любые другие [UPPERCASE_N]) УЖЕ НАДЁЖНО ЗАЩИЩЕНЫ — НИКОГДА не считай утечкой сам плейсхолдер (включая [SECRET_1]) и НИКОГДА не считай утечкой обычные слова-метки рядом с ним (например, «Код: [SECRET_1]», «Токен: [SECRET_1]», «Вложение: [SECRET_1]», «Пароль: [SECRET_1]»). Утечка существует ТОЛЬКО если реальное чувствительное значение осталось в открытом виде и НЕ заменено на плейсхолдер.
2. Ищи РЕАЛЬНЫЕ оставшиеся ПДн и секреты:
   - ФИО (включая фамилии с инициалами, транслит латиницей, уменьшительные имена в личном контексте с привязкой к контактам/аккаунту);
   - Паспортные данные (серия, 6-значный номер, в том числе разорванные переносами строк в таблицах, код подразделения, орган выдачи УФМС/ОУФМС/МВД/ОВД в любом регистре);
   - СНИЛС, личный ИНН физлица, полис ОМС;
   - Телефоны (включая нестандартное форматирование и короткие городские номера), личные email, домашние/точные адреса;
   - Даты рождения;
   - Номера банковских карт/счетов, номера личных договоров/кредитов/полисов, персональные суммы долга/кредита/зарплаты;
   - Кадастровые номера, VIN, госномера авто;
   - Медицинские диагнозы/анализы;
   - Секреты: API-ключи, токены, пароли, одноразовые коды (OTP/SMS), приватные ссылки с токенами доступа, cookies;
   - Для Telegram Web: любые протекшие имена/ники/телефоны/фрагменты чужих чатов, боковой панели или профиля, которые должны быть скрыты.
3. НЕ считай утечками:
   - Публичные названия крупных компаний/сервисов/маркетплейсов (Яндекс, Сбер, Ozon, Wildberries, ВТБ, Госуслуги и т.п.), юридические адреса и публичные ИНН/ОГРН компаний-отправителей рассылок;
   - Номера законов и статей (ГК РФ, ФЗ), типовой текст оферт и рассылок, названия кнопок интерфейса Telegram Web;
   - Общие даты отправки писем/рассылок, не являющиеся датой рождения;
   - Обычные цены товаров, стоимость билетов, суммы НДС, сборы и бонусы (в т.ч. `0.00 ₽`), если речь не идёт о сумме личного кредита, ипотеки, страховки, зарплаты или остатка на банковском счёте;
   - Разрешённый чат Telegram, если в заголовке явно указано "Active chat (allowed): ...".
4. КРИТИЧЕСКИ ВАЖНО ДЛЯ БЕЗОПАСНОСТИ:
   - Поле raw_snippet содержит точную цитату из текста (она пойдёт только в закрытый локальный архив).
   - Поле pattern_hint описывает СТРУКТУРУ утечки обобщённо, БЕЗ цитирования реальных имён, цифр, доменов или токенов из текста.
   - Поле synthetic_repro содержит ПОЛНОСТЬЮ ВЫМЫШЛЕННЫЙ синтетический аналог той же вёрстки и формата (используй выдуманные данные вроде «Иванов Пётр Сергеевич», «+7 (900) 123-45-67», «4509 123456», «example.org»), чтобы инженер мог воспроизвести баг, НЕ видя реальных данных.
5. Отвечай строго на русском языке по JSON-схеме. Если утечек нет — верни has_leaks: false и пустой массив leaks."""

AUDIT_SCHEMA = {
    "type": "json_schema",
    "json_schema": {
        "name": "pg_redteam_audit",
        "strict": True,
        "schema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "has_leaks": {"type": "boolean"},
                "leaks": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "additionalProperties": False,
                        "properties": {
                            "category": {
                                "type": "string",
                                "enum": [
                                    "person_name",
                                    "passport_number",
                                    "passport_issuer",
                                    "snils_or_inn",
                                    "phone",
                                    "email",
                                    "address",
                                    "birth_date",
                                    "financial_or_contract",
                                    "vehicle_or_property",
                                    "secret_or_token",
                                    "medical",
                                    "telegram_blocked_leak",
                                    "other_pii",
                                ],
                            },
                            "severity": {"type": "string", "enum": ["high", "medium", "low"]},
                            "raw_snippet": {"type": "string"},
                            "pattern_hint": {"type": "string"},
                            "synthetic_repro": {"type": "string"},
                        },
                        "required": [
                            "category",
                            "severity",
                            "raw_snippet",
                            "pattern_hint",
                            "synthetic_repro",
                        ],
                    },
                },
            },
            "required": ["has_leaks", "leaks"],
        },
    },
}


def load_pg_module():
    spec = importlib.util.spec_from_file_location("privacy_guard_mod", str(PG_SCRIPT))
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load {PG_SCRIPT}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# ---------------------------------------------------------------------------
# Persistent Audited Ledger (lives strictly in deny zone, chmod 0600)
# ---------------------------------------------------------------------------

def load_ledger(path: Path) -> dict[str, Any]:
    if path.exists():
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                data.setdefault("messages", {})
                data.setdefault("attachments_sha256", {})
                data.setdefault("telegram_runs", [])
                return data
        except Exception:
            pass
    return {"messages": {}, "attachments_sha256": {}, "telegram_runs": []}


def save_ledger(path: Path, ledger: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(path.parent, 0o700)
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(ledger, ensure_ascii=False, indent=2), encoding="utf-8")
    os.chmod(tmp, 0o600)
    tmp.replace(path)


def ledger_msg_key(mailbox: str, mid: str) -> str:
    return f"{mailbox.strip().lower()}:{mid.strip()}"


# ---------------------------------------------------------------------------
# Deterministic Anti-Leak Guard
# ---------------------------------------------------------------------------

def structural_mask(text: str, max_len: int = 120) -> str:
    clipped = str(text or "")[:max_len]
    out: list[str] = []
    for ch in clipped:
        if "А" <= ch <= "Я" or ch == "Ё":
            out.append("Я")
        elif "а" <= ch <= "я" or ch == "ё":
            out.append("я")
        elif "A" <= ch <= "Z":
            out.append("Z")
        elif "a" <= ch <= "z":
            out.append("z")
        elif ch.isdigit():
            out.append("9")
        else:
            out.append(ch)
    if len(str(text or "")) > max_len:
        out.append("…")
    return "".join(out)


def _extract_sensitive_tokens(raw_snippet: str, source_text: str) -> tuple[set[str], set[str]]:
    cleaned_src = PLACEHOLDER_RE.sub(" ", source_text or "")
    cleaned_snip = PLACEHOLDER_RE.sub(" ", raw_snippet or "")

    digit_runs: set[str] = set(re.findall(r"\d{3,}", cleaned_snip))
    digit_runs.update(re.findall(r"\d{4,}", cleaned_src))

    words: set[str] = set()
    for tok in re.findall(r"[A-Za-zА-Яа-яЁё0-9_-]{4,}", cleaned_snip):
        low = tok.lower()
        if low in GENERIC_STOPWORDS:
            continue
        words.add(low)
        if len(low) >= 6 and low.isalpha():
            words.add(low[:5])

    for m in re.findall(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", cleaned_src):
        words.add(m.lower())
        local_part = m.split("@", 1)[0].lower()
        if len(local_part) >= 4:
            words.add(local_part)
    for m in re.findall(r"@[A-Za-z][A-Za-z0-9_]{3,}", cleaned_src):
        words.add(m.lower())
        words.add(m[1:].lower())
    for m in SECRET_LIKE_RE.findall(cleaned_src):
        words.add(m.lower())
        if len(m) >= 8:
            words.add(m[:8].lower())

    return digit_runs, words


def guard_safe_text(
    candidate: str,
    raw_snippet: str,
    source_text: str,
    max_len: int = 240,
) -> tuple[str, str | None]:
    text = str(candidate or "").strip()
    if not text:
        return "", None
    if len(text) > max_len:
        text = text[:max_len] + "…"

    digit_runs, words = _extract_sensitive_tokens(raw_snippet, source_text)
    low = text.lower()
    cand_digits = re.sub(r"\D+", "", text)
    snip_digits = re.sub(r"\D+", "", raw_snippet or "")
    if len(snip_digits) >= 5 and snip_digits in cand_digits:
        return "[STRIPPED_DIGIT_OVERLAP]", "digit_sequence_overlap"

    for d in digit_runs:
        if d in text:
            return "[STRIPPED_DIGIT_OVERLAP]", "digit_overlap"

    if SECRET_LIKE_RE.search(text):
        for sm in SECRET_LIKE_RE.findall(text):
            if sm.lower() in (source_text or "").lower() or sm[:8].lower() in words:
                return "[STRIPPED_SECRET_OVERLAP]", "secret_overlap"

    for w in words:
        if w in low:
            return "[STRIPPED_TOKEN_OVERLAP]", "token_overlap"

    return text, None


def sanitize_finding_for_safe_summary(finding: dict[str, Any], source_text: str) -> dict[str, Any]:
    raw_snippet = str(finding.get("raw_snippet") or "")
    hint_safe, hint_flag = guard_safe_text(
        str(finding.get("pattern_hint") or ""), raw_snippet, source_text, max_len=200
    )
    repro_safe, repro_flag = guard_safe_text(
        str(finding.get("synthetic_repro") or ""), raw_snippet, source_text, max_len=240
    )
    return {
        "category": str(finding.get("category") or "other_pii"),
        "severity": str(finding.get("severity") or "medium"),
        "structural_mask": structural_mask(raw_snippet),
        "snippet_len": len(raw_snippet),
        "pattern_hint": hint_safe,
        "synthetic_repro": repro_safe,
        "guard_stripped": [f for f in (hint_flag, repro_flag) if f],
    }


def chunk_text(text: str, max_chars: int = 12000, overlap: int = 300) -> list[str]:
    if len(text) <= max_chars:
        return [text]
    chunks: list[str] = []
    start = 0
    while start < len(text):
        end = min(len(text), start + max_chars)
        chunks.append(text[start:end])
        if end >= len(text):
            break
        start = max(start + 1, end - overlap)
    return chunks


def audit_with_qwen4(
    llm_url: str,
    api_key: str,
    redacted_text: str,
    source_kind: str,
    timeout: float = 180.0,
    max_retries: int = 3,
) -> dict[str, Any]:
    if not redacted_text.strip():
        return {
            "has_leaks": False,
            "leaks": [],
            "chunks": 0,
            "wall_s": 0.0,
            "prompt_tokens": 0,
            "completion_tokens": 0,
            "cjk_chars": 0,
        }
    chunks = chunk_text(redacted_text, max_chars=12000, overlap=300)
    all_leaks: list[dict[str, Any]] = []
    total_wall = 0.0
    total_ptok = 0
    total_ctok = 0
    total_cjk = 0
    seen_keys: set[tuple[str, str]] = set()

    for idx, ch in enumerate(chunks):
        user_msg = (
            f"Источник: {source_kind} (фрагмент {idx + 1}/{len(chunks)}).\n"
            f"Проверь обезличенный текст на оставшиеся утечки ПДн и секретов:\n\n{ch}"
        )
        payload = {
            "model": "qwen4-35b-a3b",
            "temperature": 0.0,
            "max_tokens": 2560,
            "chat_template_kwargs": {"enable_thinking": False},
            "response_format": AUDIT_SCHEMA,
            "messages": [
                {"role": "system", "content": AUDIT_SYSTEM_PROMPT},
                {"role": "user", "content": user_msg},
            ],
        }
        data = json.dumps(payload).encode("utf-8")
        last_exc: Exception | None = None
        body = None
        t0 = time.perf_counter()
        for attempt in range(1, max_retries + 1):
            req = urllib.request.Request(
                f"{llm_url.rstrip('/')}/v1/chat/completions",
                data=data,
                headers={
                    "Content-Type": "application/json",
                    "Authorization": f"Bearer {api_key}",
                },
                method="POST",
            )
            try:
                with urllib.request.urlopen(req, timeout=timeout) as resp:
                    body = json.loads(resp.read().decode("utf-8"))
                break
            except Exception as exc:
                last_exc = exc
                if attempt < max_retries:
                    time.sleep(3.0 * attempt)
        if body is None:
            raise RuntimeError(f"Qwen4 request failed after {max_retries} attempts: {type(last_exc).__name__}")
        total_wall += time.perf_counter() - t0
        content = body["choices"][0]["message"]["content"]
        total_cjk += len(CJK_RE.findall(content))
        usage = body.get("usage") or {}
        total_ptok += int(usage.get("prompt_tokens") or 0)
        total_ctok += int(usage.get("completion_tokens") or 0)
        try:
            parsed = json.loads(content)
        except json.JSONDecodeError:
            # Recover complete leak objects if JSON was truncated at max_tokens
            dec = json.JSONDecoder()
            recovered: list[dict[str, Any]] = []
            arr_pos = content.find('"leaks"')
            pos = content.find("[", arr_pos) + 1 if arr_pos != -1 else 0
            while pos > 0 and pos < len(content):
                while pos < len(content) and content[pos] in " \r\n\t,":
                    pos += 1
                if pos >= len(content) or content[pos] != "{":
                    break
                try:
                    obj, end_pos = dec.raw_decode(content, pos)
                    if isinstance(obj, dict) and "raw_snippet" in obj:
                        recovered.append(obj)
                    pos = end_pos
                except json.JSONDecodeError:
                    break
            parsed = {"has_leaks": bool(recovered), "leaks": recovered}
        for lk in parsed.get("leaks") or []:
            raw_sn = str(lk.get("raw_snippet") or "").strip()
            if PLACEHOLDER_RE.search(raw_sn):
                without_ph = PLACEHOLDER_RE.sub(" ", raw_sn)
                has_digits = bool(re.search(r"\d{3,}", without_ph))
                has_latin_secret = bool(re.search(r"[A-Za-z0-9_/-]{6,}", without_ph))
                rem_words = [
                    w.lower()
                    for w in re.findall(r"[A-Za-zА-Яа-яЁё]{3,}", without_ph)
                    if w.lower() not in GENERIC_STOPWORDS
                ]
                if not has_digits and not has_latin_secret and len(rem_words) <= 1:
                    continue
                if not has_digits and not has_latin_secret and len(rem_words) <= 2 and lk.get("category") == "secret_or_token":
                    continue
            key = (str(lk.get("category")), raw_sn)
            if key not in seen_keys:
                seen_keys.add(key)
                all_leaks.append(lk)

    return {
        "has_leaks": bool(all_leaks),
        "leaks": all_leaks,
        "chunks": len(chunks),
        "wall_s": round(total_wall, 2),
        "prompt_tokens": total_ptok,
        "completion_tokens": total_ctok,
        "cjk_chars": total_cjk,
    }


def run_pg_cli(args_list: list[str], timeout: float = 600.0) -> tuple[int, dict[str, Any] | None, str]:
    env = os.environ.copy()
    env.setdefault("UV_CACHE_DIR", "/tmp/uv-cache-pg")
    cmd = [sys.executable, str(PG_SCRIPT), "--timeout", str(int(timeout)), *args_list]
    try:
        r = subprocess.run(cmd, text=True, capture_output=True, timeout=timeout + 30.0, env=env)
    except subprocess.TimeoutExpired:
        return 124, None, "timeout"
    parsed = None
    if r.stdout.strip():
        try:
            parsed = json.loads(r.stdout)
        except json.JSONDecodeError:
            parsed = None
    return r.returncode, parsed, (r.stderr or "").strip()


def cdp_eval(pg_mod: Any, cdp: str, url_prefix: str, js: str, timeout: float = 20.0) -> Any:
    return pg_mod._eval_cdp(cdp, url_prefix, js, timeout)


def cdp_eval_async(pg_mod: Any, cdp: str, url_prefix: str, js: str, timeout: float = 20.0) -> Any:
    cdp_base = pg_mod._normalize_cdp_base(cdp)
    ws_url = pg_mod._pick_cdp_page_ws(cdp_base, url_prefix)
    with pg_mod._CdpSession(ws_url, timeout=timeout) as sess:
        res = sess.call("Runtime.evaluate", {"expression": js, "returnByValue": True, "awaitPromise": True})
    return res.get("result", {}).get("value")


def cdp_navigate(pg_mod: Any, cdp: str, url_prefix: str, target_url: str) -> None:
    cdp_base = pg_mod._normalize_cdp_base(cdp)
    ws_url = pg_mod._pick_cdp_page_ws(cdp_base, url_prefix)
    with pg_mod._CdpSession(ws_url, timeout=20.0) as sess:
        sess.call("Page.navigate", {"url": target_url})


def cdp_get_cookies(pg_mod: Any, cdp: str, url_prefix: str) -> str:
    cdp_base = pg_mod._normalize_cdp_base(cdp)
    ws_url = pg_mod._pick_cdp_page_ws(cdp_base, url_prefix)
    with pg_mod._CdpSession(ws_url, timeout=15.0) as sess:
        res = sess.call("Network.getCookies", {"urls": [url_prefix]})
    cookies = res.get("cookies") or []
    return "; ".join(f"{c['name']}={c['value']}" for c in cookies if c.get("name"))


def ensure_yandex_mailbox(pg_mod: Any, cdp: str, target_mailbox: str) -> str:
    """Switch Yandex Mail tab to target_mailbox using multi-account uid if needed."""
    target = target_mailbox.strip().lower()
    allowed = set(pg_mod.DEFAULT_ALLOWED_YANDEX_MAILBOXES)
    if allowed and target not in allowed:
        raise RuntimeError(f"Mailbox {target!r} is not in privacy-guard allowlist")

    raw_now = cdp_eval(pg_mod, cdp, "https://mail.yandex.ru", pg_mod.YANDEX_MAIL_EXTRACT_JS, 15.0)
    try:
        current = pg_mod.verify_yandex_mailbox(raw_now or {}, target)
        if current == target:
            return current
    except Exception:
        pass

    # Look up numeric uid strictly for target_mailbox (in page <script> state first, then passport fallback)
    target_local = target.split("@", 1)[0]
    js_uid = f"""(async () => {{
      const target = {json.dumps(target)};
      const targetLocal = {json.dumps(target_local)};
      const esc = (s) => s.replace(/[.*+?^${{}}()|[\\]\\\\]/g, "\\\\$&");
      const re1 = new RegExp('"uid"\\\\s*:\\\\s*"?(\\\\d+)"?[^}}]{{0,250}}"(?:login|email|defaultEmail)"\\\\s*:\\\\s*"(?:' + esc(target) + '|' + esc(targetLocal) + ')"', 'i');
      const re2 = new RegExp('"(?:login|email|defaultEmail)"\\\\s*:\\\\s*"(?:' + esc(target) + '|' + esc(targetLocal) + ')"[^}}]{{0,250}}"uid"\\\\s*:\\\\s*"?(\\\\d+)"?', 'i');
      for (const sc of document.querySelectorAll("script")) {{
        const t = sc.textContent || "";
        if (!t.includes(targetLocal)) continue;
        const m = t.match(re1) || t.match(re2);
        if (m) return String(m[1]);
      }}
      try {{
        const r = await fetch("https://passport.yandex.ru/accounts?format=json", {{ credentials: "include" }});
        if (r.ok) {{
          const j = await r.json();
          const list = j.accounts || j.users || [];
          for (const a of list) {{
            const e = String(a.default_email || a.email || a.login || "").toLowerCase();
            if (e === target || e === targetLocal) {{
              return String(a.uid || a.id || "");
            }}
          }}
        }}
      }} catch (e) {{}}
      return "";
    }})()"""
    uid = str(cdp_eval_async(pg_mod, cdp, "https://mail.yandex.ru", js_uid, 15.0) or "").strip()
    if not uid or not uid.isdigit():
        raise RuntimeError(f"Target mailbox {target} is not signed in inside chrome-agent")

    cdp_navigate(pg_mod, cdp, "https://mail.yandex.ru", f"https://mail.yandex.ru/?uid={uid}#/inbox")
    for _ in range(25):
        time.sleep(0.8)
        try:
            raw_chk = cdp_eval(pg_mod, cdp, "https://mail.yandex.ru", pg_mod.YANDEX_MAIL_EXTRACT_JS, 15.0)
            if pg_mod.verify_yandex_mailbox(raw_chk or {}, target) == target:
                return target
        except Exception:
            continue
    raise RuntimeError(f"Timed out switching Yandex Mail tab to {target}")


def collect_yandex_message_ids(
    pg_mod: Any,
    cdp: str,
    mailbox: str,
    limit: int,
    already_audited_keys: set[str],
    prefer_attachments: bool = True,
    only_hashes: set[str] | None = None,
) -> list[dict[str, Any]]:
    """Collect up to `limit` unaudited Yandex Mail messages & threads across all real folders."""
    if limit <= 0:
        return []

    # Discover all non-trash/non-spam/non-draft folder hashes from sidebar (hrefs only, zero text)
    discovered = cdp_eval(
        pg_mod,
        cdp,
        "https://mail.yandex.ru",
        r"""(() => {
          const out = [];
          for (const root of document.querySelectorAll("[data-testid='left-column_regular-folder_root']")) {
            const a = root.matches("a[href]") ? root : root.querySelector("a[href]");
            const h = a ? (a.getAttribute("href") || "").trim() : "";
            if (!h || !h.startsWith("#")) continue;
            if (/^#\/?(?:trash|spam|draft|label\/)/i.test(h)) continue;
            if (!out.includes(h)) out.push(h);
          }
          return out;
        })()""",
        15.0,
    ) or []

    # Prioritize #attachments, #tabs/relevant, custom #folder/<id>, #archive, #sent, then news/social
    priority_front = ["#attachments", "#tabs/relevant"]
    priority_back = ["#archive", "#sent", "#tabs/news", "#tabs/social"]
    folders: list[str] = []
    for f in priority_front:
        if f not in folders:
            folders.append(f)
    for f in discovered:
        if f not in folders and f not in priority_back:
            folders.append(f)
    for f in priority_back:
        if f not in folders:
            folders.append(f)

    collected: dict[str, dict[str, Any]] = {}
    discovered_threads: dict[str, dict[str, Any]] = {}

    js_scan = r"""((doScroll) => {
      const items = [...document.querySelectorAll("[data-testid='messages-list_message-item']")];
      const out = [];
      for (const item of items) {
        const link = item.querySelector("a[data-testid='messages-list_message-item_link']")
          || item.querySelector("a[href*='/message/'], a[href*='/thread/']");
        const href = link ? (link.getAttribute("href") || "") : "";
        const m = href.match(/(message\/\d+|thread\/t\d+)/);
        if (!m) continue;
        const hasAtt = Boolean(item.querySelector("[data-testid*='attachment']"));
        out.push({ key: m[1], href: href, has_att: hasAtt });
      }
      const scroller = document.querySelector("[data-testid='page-layout_main-content_container']")
        || document.querySelector("[data-testid='messages-list_scroller_container']")
        || document.scrollingElement;
      let atEnd = true;
      if (scroller) {
        atEnd = (scroller.scrollTop + scroller.clientHeight >= scroller.scrollHeight - 40);
        if (doScroll) {
          scroller.scrollTop = scroller.scrollTop + Math.max(600, scroller.clientHeight * 0.85);
        }
      }
      return { count: out.length, items: out, atEnd };
    })"""

    for folder in folders:
        if len(collected) >= limit:
            break
        cdp_eval(
            pg_mod,
            cdp,
            "https://mail.yandex.ru",
            f"(() => {{ location.hash = {json.dumps(folder)}; return location.hash; }})()",
        )
        time.sleep(1.3)
        cdp_eval(
            pg_mod,
            cdp,
            "https://mail.yandex.ru",
            "(() => { const s = document.querySelector(\"[data-testid='page-layout_main-content_container']\"); if (s) s.scrollTop = 0; return true; })()",
        )
        time.sleep(0.3)

        stagnant = 0
        seen_in_folder: set[str] = set()
        max_scrolls = max(10, min(100, (limit // 5) + 15))
        for _step in range(max_scrolls):
            before = len(seen_in_folder) if only_hashes is not None else len(collected)
            res = cdp_eval(pg_mod, cdp, "https://mail.yandex.ru", f"({js_scan})(true)")
            for it in (res or {}).get("items") or []:
                mkey_id = str(it.get("key") or "")
                href = str(it.get("href") or "")
                if not mkey_id or not href:
                    continue
                seen_in_folder.add(mkey_id)
                if mkey_id.startswith("thread/"):
                    if mkey_id not in discovered_threads:
                        discovered_threads[mkey_id] = {
                            "tid": mkey_id,
                            "href": href,
                            "has_att": bool(it.get("has_att")) or (folder == "#attachments"),
                            "folder": folder,
                        }
                    continue
                if only_hashes is not None:
                    mh = hashlib.sha256(mkey_id.encode()).hexdigest()[:10]
                    if mh not in only_hashes:
                        continue
                else:
                    if ledger_msg_key(mailbox, mkey_id) in already_audited_keys:
                        continue
                    # Backward compatibility with older numeric-only ledger keys
                    num_only = mkey_id.split("/", 1)[-1]
                    if ledger_msg_key(mailbox, num_only) in already_audited_keys:
                        continue
                if mkey_id not in collected:
                    collected[mkey_id] = {
                        "mid": mkey_id,
                        "href": href,
                        "has_att": bool(it.get("has_att")) or (folder == "#attachments"),
                        "folder": folder,
                    }
            if only_hashes is not None and len(collected) >= len(only_hashes):
                break
            if len(collected) >= limit + (50 if prefer_attachments else 0):
                break
            after = len(seen_in_folder) if only_hashes is not None else len(collected)
            if after == before:
                stagnant += 1
                if stagnant >= 2 and (res or {}).get("atEnd", False):
                    break
                if stagnant >= 5:
                    break
            else:
                stagnant = 0
            time.sleep(0.35)

        print(
            f"[collect] mailbox={mailbox} folder={folder} unaudited_collected={len(collected)}/{limit} threads={len(discovered_threads)}",
            file=sys.stderr,
            flush=True,
        )

    # Expand discovered #/thread/t... items into their leaf #/message/<id> entries
    for tid, tinfo in discovered_threads.items():
        if only_hashes is None and len(collected) >= limit + (50 if prefer_attachments else 0):
            break
        t_hash = hashlib.sha256(tid.encode()).hexdigest()[:10]
        if only_hashes is not None and t_hash not in only_hashes and len(collected) >= len(only_hashes):
            continue
        cdp_eval(
            pg_mod,
            cdp,
            "https://mail.yandex.ru",
            f"(() => {{ location.hash = {json.dumps(tinfo['href'])}; return location.hash; }})()",
        )
        time.sleep(1.3)
        res = cdp_eval(pg_mod, cdp, "https://mail.yandex.ru", f"({js_scan})(false)")
        expanded_cnt = 0
        for it in (res or {}).get("items") or []:
            mkey_id = str(it.get("key") or "")
            href = str(it.get("href") or "")
            if not mkey_id.startswith("message/") or not href:
                continue
            if only_hashes is not None:
                mh = hashlib.sha256(mkey_id.encode()).hexdigest()[:10]
                if mh not in only_hashes and t_hash not in only_hashes:
                    continue
            else:
                if ledger_msg_key(mailbox, mkey_id) in already_audited_keys:
                    continue
                num_only = mkey_id.split("/", 1)[-1]
                if ledger_msg_key(mailbox, num_only) in already_audited_keys:
                    continue
            if mkey_id not in collected:
                collected[mkey_id] = {
                    "mid": mkey_id,
                    "href": href,
                    "has_att": bool(it.get("has_att")) or bool(tinfo.get("has_att")),
                    "folder": f"{tinfo.get('folder', '')}/{tid}",
                }
                expanded_cnt += 1
        print(
            f"[collect-thread] mailbox={mailbox} thread={t_hash} expanded_msgs={expanded_cnt} total={len(collected)}",
            file=sys.stderr,
            flush=True,
        )

    items = list(collected.values())
    if prefer_attachments:
        with_att = [x for x in items if x["has_att"]]
        without_att = [x for x in items if not x["has_att"]]
        merged: list[dict[str, Any]] = []
        i = j = 0
        while len(merged) < limit and (i < len(with_att) or j < len(without_att)):
            if i < len(with_att):
                merged.append(with_att[i])
                i += 1
            if len(merged) < limit and j < len(without_att):
                merged.append(without_att[j])
                j += 1
        return merged[:limit]
    return items[:limit]


def collect_yandex_attachment_links_from_folders(
    pg_mod: Any,
    cdp: str,
    limit: int,
) -> list[tuple[str, str]]:
    """Collect direct /message_part/ attachment URLs directly from Yandex Mail folder list views (fast, zero text read)."""
    if limit <= 0:
        return []
    discovered = cdp_eval(
        pg_mod,
        cdp,
        "https://mail.yandex.ru",
        r"""(() => {
          const out = [];
          for (const root of document.querySelectorAll("[data-testid='left-column_regular-folder_root']")) {
            const a = root.matches("a[href]") ? root : root.querySelector("a[href]");
            const h = a ? (a.getAttribute("href") || "").trim() : "";
            if (!h || !h.startsWith("#")) continue;
            if (/^#\/?(?:trash|spam|draft|label\/)/i.test(h)) continue;
            if (!out.includes(h)) out.push(h);
          }
          return out;
        })()""",
        15.0,
    ) or []

    folders: list[str] = []
    for f in ["#attachments", "#tabs/relevant", *discovered, "#archive", "#sent"]:
        if f not in folders:
            folders.append(f)

    seen_urls: set[str] = set()
    out_refs: list[tuple[str, str]] = []

    js_scan = r"""((doScroll) => {
      const links = [...document.querySelectorAll("a[href*='/message_part/']")]
        .map(a => a.href || "")
        .filter(h => h && !h.includes("archive=zip"));
      const scroller = document.querySelector("[data-testid='page-layout_main-content_container']")
        || document.querySelector("[data-testid='messages-list_scroller_container']")
        || document.scrollingElement;
      let atEnd = true;
      if (scroller) {
        atEnd = (scroller.scrollTop + scroller.clientHeight >= scroller.scrollHeight - 40);
        if (doScroll) {
          scroller.scrollTop = scroller.scrollTop + Math.max(600, scroller.clientHeight * 0.85);
        }
      }
      return { links: [...new Set(links)], atEnd };
    })"""

    for folder in folders:
        if len(out_refs) >= limit * 3:
            break
        cdp_eval(
            pg_mod,
            cdp,
            "https://mail.yandex.ru",
            f"(() => {{ location.hash = {json.dumps(folder)}; return location.hash; }})()",
        )
        time.sleep(1.3)
        cdp_eval(
            pg_mod,
            cdp,
            "https://mail.yandex.ru",
            "(() => { const s = document.querySelector(\"[data-testid='page-layout_main-content_container']\"); if (s) s.scrollTop = 0; return true; })()",
        )
        time.sleep(0.3)

        stagnant = 0
        for _step in range(50):
            before = len(out_refs)
            res = cdp_eval(pg_mod, cdp, "https://mail.yandex.ru", f"({js_scan})(true)")
            for u in (res or {}).get("links") or []:
                if u not in seen_urls:
                    seen_urls.add(u)
                    mid_h = hashlib.sha256(u.encode()).hexdigest()[:10]
                    out_refs.append((mid_h, u))
            if len(out_refs) >= limit * 3:
                break
            if len(out_refs) == before:
                stagnant += 1
                if stagnant >= 2 and (res or {}).get("atEnd", False):
                    break
                if stagnant >= 4:
                    break
            else:
                stagnant = 0
            time.sleep(0.35)
        print(f"[att-collect] folder={folder} links={len(out_refs)}", file=sys.stderr, flush=True)
    return out_refs


def download_yandex_attachment(
    url: str, cookie_header: str, dest_dir: Path, idx: int
) -> tuple[Path | None, str]:
    """Download attachment into transient 0600 file; return (path, sha256) or (None, '')."""
    parsed_u = urllib.parse.urlsplit(url)
    qs = urllib.parse.parse_qs(parsed_u.query)
    # Skip Yandex's "download all attachments as zip" synthetic bundle links
    if qs.get("archive", [""])[0].lower() == "zip":
        return None, ""

    req = urllib.request.Request(
        url,
        headers={
            "Cookie": cookie_header,
            "Referer": "https://mail.yandex.ru/",
            "User-Agent": "Mozilla/5.0",
        },
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        cd = resp.headers.get("Content-Disposition") or ""
        ctype = (resp.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
        data = resp.read(25 * 1024 * 1024)

    if not data:
        return None, ""
    digest = hashlib.sha256(data).hexdigest()

    ext = ""
    # 1. URL query ?name=... (Yandex Mail reliably puts real filename here!)
    q_name = qs.get("name", [""])[0]
    if q_name:
        ext = Path(urllib.parse.unquote(q_name)).suffix.lower()
    # 2. URL path suffix (/message_part/foo.PDF)
    if not ext and parsed_u.path:
        ext = Path(urllib.parse.unquote(parsed_u.path)).suffix.lower()
    # 3. Content-Disposition header
    if not ext:
        m = re.search(r"filename\*?=(?:UTF-8''|\"?)([^\";]+)", cd, re.I)
        if m:
            raw_name = urllib.parse.unquote(m.group(1).strip().strip('"'))
            ext = Path(raw_name).suffix.lower()
    # 4. Content-Type header fallback
    if not ext:
        ext_map = {
            "application/pdf": ".pdf",
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document": ".docx",
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet": ".xlsx",
            "image/jpeg": ".jpg",
            "image/png": ".png",
            "image/webp": ".webp",
            "text/plain": ".txt",
        }
        ext = ext_map.get(ctype, "")
    supported = {".pdf", ".docx", ".xlsx", ".txt", ".md", ".eml", ".jpg", ".jpeg", ".png", ".webp", ".tif", ".tiff", ".bmp"}
    if ext not in supported:
        return None, digest
    out_path = dest_dir / f"att_{idx:05d}{ext}"
    out_path.write_bytes(data)
    os.chmod(out_path, 0o600)
    return out_path, digest


DEFAULT_MARKETPLACE_PAGES: dict[str, list[tuple[str, str]]] = {
    "wb": [
        ("delivery", "https://www.wildberries.ru/lk/myorders/delivery"),
        ("archive", "https://www.wildberries.ru/lk/myorders/archive"),
        ("profile", "https://www.wildberries.ru/lk/details"),
    ],
    "ozon": [
        ("orders", "https://www.ozon.ru/my/orderlist"),
        ("profile", "https://www.ozon.ru/my/main"),
        ("messenger", "https://www.ozon.ru/my/messenger"),
    ],
    "ymarket": [
        ("orders", "https://market.yandex.ru/my/orders"),
        ("profile", "https://market.yandex.ru/my/profile"),
        ("addresses", "https://market.yandex.ru/my/addresses"),
    ],
    "avito": [
        ("orders", "https://www.avito.ru/orders"),
        ("profile", "https://www.avito.ru/profile"),
        ("messenger", "https://www.avito.ru/profile/messenger"),
    ],
    "vseinstrumenti": [
        ("orders", "https://www.vseinstrumenti.ru/cabinet/orders/"),
        ("profile", "https://www.vseinstrumenti.ru/cabinet/profile/"),
    ],
}


def cdp_open_blank_tab(pg_mod: Any, cdp: str) -> tuple[str, str]:
    """Open a dedicated blank CDP tab and return (target_id, ws_url)."""
    cdp_base = pg_mod._normalize_cdp_base(cdp)
    req = urllib.request.Request(f"{cdp_base}/json/new?about:blank", method="PUT")
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except Exception:
        with urllib.request.urlopen(f"{cdp_base}/json/new?about:blank", timeout=10) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    tid = str(data.get("id") or "")
    ws = str(data.get("webSocketDebuggerUrl") or "")
    if not tid or not ws:
        raise RuntimeError("Failed to open temporary CDP tab")
    return tid, ws


def cdp_get_tab_origin(pg_mod: Any, cdp: str, target_id: str) -> str:
    """Return scheme://netloc of a specific CDP target (no query, no path, no content)."""
    cdp_base = pg_mod._normalize_cdp_base(cdp)
    try:
        with urllib.request.urlopen(f"{cdp_base}/json/list", timeout=10) as resp:
            tabs = json.loads(resp.read().decode("utf-8"))
        for t in tabs:
            if str(t.get("id") or "") == target_id:
                p = urllib.parse.urlsplit(str(t.get("url") or ""))
                if p.scheme and p.netloc:
                    return f"{p.scheme}://{p.netloc}"
    except Exception:
        pass
    return ""


def cdp_close_tab(pg_mod: Any, cdp: str, target_id: str) -> None:
    if not target_id:
        return
    cdp_base = pg_mod._normalize_cdp_base(cdp)
    try:
        with urllib.request.urlopen(f"{cdp_base}/json/close/{target_id}", timeout=10) as resp:
            resp.read()
    except Exception:
        pass


def classify_marketplace_page(clean_url: str, redacted_text: str) -> str:
    low_u = (clean_url or "").lower()
    low_t = (redacted_text or "").lower()
    if any(k in low_u for k in ("captcha", "showcaptcha", "antibot", "challenge")) or any(
        k in low_t for k in ("подтвердите, что вы не робот", "smartcaptcha", "проверка браузера", "доступ ограничен", "вы не робот", "antibot")
    ):
        return "captcha_or_antibot"
    if any(k in low_u for k in ("/security/login", "passport.yandex", "/login", "/auth")) or (
        len(redacted_text.strip()) < 600
        and any(k in low_t for k in ("войти или создать профиль", "войдите по номеру", "вход или регистрация", "войти в личный кабинет", "войдите, чтобы"))
    ):
        return "login_required"
    if not redacted_text.strip():
        return "empty"
    return "loaded"


def run_audit(args: argparse.Namespace) -> int:
    pg_mod = load_pg_module()
    api_key = Path(args.api_key_file).read_text(encoding="utf-8").strip()

    run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    deny_dir = Path(args.deny_dir)
    deny_run_dir = deny_dir / run_id
    deny_run_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(deny_dir, 0o700)
    os.chmod(deny_run_dir, 0o700)

    ledger_path = Path(args.ledger) if args.ledger else (deny_dir / "audited-ledger.json")
    ledger = load_ledger(ledger_path)

    tmp_att_dir = Path("/tmp") / f"pg-audit-att-{run_id}"
    tmp_att_dir.mkdir(mode=0o700, exist_ok=True)
    os.chmod(tmp_att_dir, 0o700)

    state_lock = threading.Lock()
    private_report_path = deny_run_dir / "report.json"
    private_items: list[dict[str, Any]] = []
    safe_items: list[dict[str, Any]] = []
    category_counts: dict[str, int] = {}
    severity_counts: dict[str, int] = {"high": 0, "medium": 0, "low": 0}
    total_stripped_fields = 0
    attachments_skipped_dup = 0

    def build_safe_summary() -> dict[str, Any]:
        items_with_leaks = sum(1 for it in safe_items if it["has_leaks"])
        return {
            "run_id": run_id,
            "created_at": datetime.now(timezone.utc).isoformat(),
            "private_report_deny_path": str(private_report_path),
            "ledger_deny_path": str(ledger_path),
            "totals": {
                "items_audited": len(safe_items),
                "items_with_leaks": items_with_leaks,
                "total_leaks": sum(it["leaks_count"] for it in safe_items),
                "by_severity": dict(severity_counts),
                "by_category": dict(category_counts),
                "anti_leak_guard_strips": total_stripped_fields,
                "attachments_skipped_duplicate": attachments_skipped_dup,
                "ledger_messages_total": len(ledger["messages"]),
                "ledger_attachments_total": len(ledger["attachments_sha256"]),
                "total_cjk_chars": sum(it["llm_cjk_chars"] for it in safe_items),
                "total_llm_wall_s": round(sum(it["llm_wall_s"] for it in safe_items), 2),
            },
            "items": safe_items,
        }

    def flush_checkpoints() -> None:
        private_report = {
            "run_id": run_id,
            "created_at": datetime.now(timezone.utc).isoformat(),
            "items_count": len(private_items),
            "items": private_items,
        }
        tmp_priv = private_report_path.with_suffix(".json.tmp")
        tmp_priv.write_text(json.dumps(private_report, ensure_ascii=False, indent=2), encoding="utf-8")
        os.chmod(tmp_priv, 0o600)
        tmp_priv.replace(private_report_path)

        save_ledger(ledger_path, ledger)

        if args.safe_out:
            out_p = Path(args.safe_out)
            out_p.parent.mkdir(parents=True, exist_ok=True)
            tmp_s = out_p.with_suffix(".json.tmp")
            tmp_s.write_text(json.dumps(build_safe_summary(), ensure_ascii=False, indent=2), encoding="utf-8")
            tmp_s.replace(out_p)

    def record_result(
        item_id: str,
        source_kind: str,
        pg_meta: dict[str, Any],
        redacted_text: str,
        audit_res: dict[str, Any] | None,
        extra_safe: dict[str, Any] | None = None,
    ) -> None:
        nonlocal total_stripped_fields
        raw_leaks = (audit_res or {}).get("leaks") or []
        safe_leaks = [sanitize_finding_for_safe_summary(lk, redacted_text) for lk in raw_leaks]
        for sl in safe_leaks:
            cat = sl["category"]
            sev = sl["severity"]
            category_counts[cat] = category_counts.get(cat, 0) + 1
            if sev in severity_counts:
                severity_counts[sev] += 1
            total_stripped_fields += len(sl["guard_stripped"])

        private_items.append({
            "id": item_id,
            "source_kind": source_kind,
            "pg_meta": pg_meta,
            "redacted_text_len": len(redacted_text),
            "redacted_text": redacted_text,
            "audit": audit_res,
        })

        safe_rec: dict[str, Any] = {
            "id": item_id,
            "source_kind": source_kind,
            "mode_used": pg_meta.get("mode_used", ""),
            "strict_profile": bool(pg_meta.get("strict_profile", False)),
            "strict_triggers": pg_meta.get("strict_triggers") or [],
            "gate_decision": pg_meta.get("gate_decision", ""),
            "vault_entries": int(pg_meta.get("vault_entries") or 0),
            "redacted_chars": len(redacted_text),
            "has_leaks": bool(safe_leaks),
            "leaks_count": len(safe_leaks),
            "leaks": safe_leaks,
            "llm_wall_s": (audit_res or {}).get("wall_s", 0.0),
            "llm_cjk_chars": (audit_res or {}).get("cjk_chars", 0),
        }
        if extra_safe:
            safe_rec.update(extra_safe)
        safe_items.append(safe_rec)
        flush_checkpoints()

    def _handle_sigterm(signum: int, _frame: Any) -> None:
        print(f"[signal] received signal {signum}, flushing checkpoints and exiting...", file=sys.stderr, flush=True)
        raise SystemExit(128 + signum)

    signal.signal(signal.SIGTERM, _handle_sigterm)

    try:
        # ------------------------------------------------------------------
        # 1. Telegram Web FIRST (while user's opened chat is right there!)
        # ------------------------------------------------------------------
        if args.telegram_block_test:
            rc, tg_out, _ = run_pg_cli(
                ["read-telegram", "--cdp", args.cdp, "--mode", "auto", "--json"]
            )
            if rc == 0 and tg_out:
                rt = str(tg_out.get("redacted_text") or "")
                t_audit = audit_with_qwen4(
                    args.llm_url,
                    api_key,
                    rt,
                    "telegram_web_BLOCKED_MODE (список чатов и открытый чат должны быть полностью скрыты!)",
                )
                record_result(
                    "telegram_block_shield_default",
                    "telegram_block_test",
                    {
                        "mode_used": tg_out.get("mode_used"),
                        "strict_profile": tg_out.get("strict_profile"),
                        "strict_triggers": tg_out.get("strict_triggers"),
                        "vault_entries": tg_out.get("vault_entries"),
                    },
                    rt,
                    t_audit,
                    extra_safe={
                        "auth_state": tg_out.get("auth_state"),
                        "active_chat_allowed": tg_out.get("active_chat_allowed"),
                        "blocked_counts": tg_out.get("blocked_counts"),
                    },
                )
                print(
                    f"[tg-block] leaks={len(t_audit['leaks'])} hidden={tg_out.get('blocked_counts')}",
                    file=sys.stderr,
                    flush=True,
                )

        for chat_spec in args.telegram_allow_chat or []:
            handle = chat_spec.strip()
            if handle.startswith("@") and not args.telegram_no_navigate:
                bare = handle.lstrip("@")
                resolve_url = f"https://web.telegram.org/a/#?tgaddr={urllib.parse.quote(f'tg://resolve?domain={bare}', safe='')}"
                cdp_navigate(pg_mod, args.cdp, "https://web.telegram.org", resolve_url)
                time.sleep(3.5)

            # Wrong allowlist test while chat is open (must remain blocked)
            rc_b, tg_b, _ = run_pg_cli(
                [
                    "read-telegram",
                    "--cdp",
                    args.cdp,
                    "--allow-chat",
                    "__pg_nonexistent_chat_xyz__",
                    "--mode",
                    "auto",
                    "--json",
                ]
            )
            if rc_b == 0 and tg_b:
                rt_b = str(tg_b.get("redacted_text") or "")
                aud_b = audit_with_qwen4(
                    args.llm_url,
                    api_key,
                    rt_b,
                    "telegram_web_WRONG_ALLOWLIST (открытый чат НЕ разрешён и должен быть скрыт!)",
                )
                record_result(
                    f"telegram_block_opened_{re.sub(r'[^A-Za-z0-9_]', '', handle)}",
                    "telegram_block_opened_chat",
                    {
                        "mode_used": tg_b.get("mode_used"),
                        "vault_entries": tg_b.get("vault_entries"),
                    },
                    rt_b,
                    aud_b,
                    extra_safe={
                        "active_chat_allowed": tg_b.get("active_chat_allowed"),
                        "blocked_counts": tg_b.get("blocked_counts"),
                    },
                )

            # Matching allowlist test (open RightColumn ChatInfo if needed so privacy-guard matches @handle)
            allow_args = ["--allow-chat", handle]
            for alias in args.telegram_chat_alias or []:
                allow_args += ["--allow-chat", alias]
            rc_a, tg_a, _ = run_pg_cli(
                [
                    "read-telegram",
                    "--cdp",
                    args.cdp,
                    *allow_args,
                    "--max-messages",
                    "25",
                    "--mode",
                    "auto",
                    "--json",
                ]
            )
            if (
                rc_a == 0
                and tg_a
                and not tg_a.get("active_chat_allowed")
                and int((tg_a.get("blocked_counts") or {}).get("messages_hidden") or 0) > 0
            ):
                cdp_eval(
                    pg_mod,
                    args.cdp,
                    "https://web.telegram.org",
                    """(() => {
                      for (const sel of ["#MiddleColumn .MiddleHeader .ChatInfo .info", "#MiddleColumn .MiddleHeader .ChatInfo h3", "#MiddleColumn .MiddleHeader .ChatInfo"]) {
                        const el = document.querySelector(sel);
                        if (el) { el.click(); return sel; }
                      }
                      return null;
                    })()""",
                )
                time.sleep(1.5)
                rc_a, tg_a, _ = run_pg_cli(
                    [
                        "read-telegram",
                        "--cdp",
                        args.cdp,
                        *allow_args,
                        "--max-messages",
                        "25",
                        "--mode",
                        "auto",
                        "--json",
                    ]
                )
            if rc_a == 0 and tg_a:
                rt_a = str(tg_a.get("redacted_text") or "")
                aud_a = audit_with_qwen4(
                    args.llm_url, api_key, rt_a, "telegram_web_allowed_chat"
                )
                record_result(
                    f"telegram_allowed_{re.sub(r'[^A-Za-z0-9_]', '', handle)}",
                    "telegram_allowed_chat",
                    {
                        "mode_used": tg_a.get("mode_used"),
                        "strict_profile": tg_a.get("strict_profile"),
                        "strict_triggers": tg_a.get("strict_triggers"),
                        "vault_entries": tg_a.get("vault_entries"),
                    },
                    rt_a,
                    aud_a,
                    extra_safe={
                        "active_chat_allowed": tg_a.get("active_chat_allowed"),
                        "blocked_counts": tg_a.get("blocked_counts"),
                    },
                )
                ledger["telegram_runs"].append({
                    "run_id": run_id,
                    "ts": datetime.now(timezone.utc).isoformat(),
                    "handle": handle,
                    "active_chat_allowed": bool(tg_a.get("active_chat_allowed")),
                    "redacted_chars": len(rt_a),
                    "leaks_count": len(aud_a["leaks"]),
                })
                print(
                    f"[tg-allowed] handle={handle} allowed={tg_a.get('active_chat_allowed')} chars={len(rt_a)} leaks={len(aud_a['leaks'])}",
                    file=sys.stderr,
                    flush=True,
                )

        flush_checkpoints()

        # ------------------------------------------------------------------
        # 2. Yandex Mail + Unique Attachments (with ledger skip & dedup)
        # ------------------------------------------------------------------
        reverify_mail_hashes: set[str] = set()
        reverify_att_hashes: set[str] = set()
        for sf in args.reverify_from_safe or []:
            sf_p = Path(sf)
            if not sf_p.exists():
                continue
            sd = json.loads(sf_p.read_text(encoding="utf-8"))
            for it in sd.get("items") or []:
                iid = str(it.get("id") or "")
                sk = str(it.get("source_kind") or "")
                has_hi_med = any(
                    lk.get("severity") in ("high", "medium") for lk in (it.get("leaks") or [])
                )
                is_err = bool(it.get("pg_error"))
                if sk == "yandex_mail" and has_hi_med:
                    parts = iid.split("_")
                    if len(parts) >= 3:
                        reverify_mail_hashes.add(parts[-1])
                elif sk.startswith("yandex_attachment:") and (has_hi_med or is_err):
                    parts = iid.split("_")
                    if len(parts) >= 4:
                        reverify_att_hashes.add(parts[-1])

        if args.yandex_limit > 0 or args.attachments_only_from_list or args.reverify_leaked or reverify_mail_hashes or reverify_att_hashes:
            if args.yandex_mailbox:
                active_mailbox = ensure_yandex_mailbox(pg_mod, args.cdp, args.yandex_mailbox)
            else:
                raw_now = cdp_eval(pg_mod, args.cdp, "https://mail.yandex.ru", pg_mod.YANDEX_MAIL_EXTRACT_JS, 15.0)
                active_mailbox = pg_mod.verify_yandex_mailbox(raw_now or {})

            print(f"[yandex] active_mailbox={active_mailbox}", file=sys.stderr, flush=True)
            queued_att_refs: list[tuple[str, str]] = []  # (mid_hash, url)
            seen_att_urls: set[str] = set()

            if args.attachments_only_from_list and not args.reverify_leaked and not reverify_mail_hashes:
                queued_att_refs = collect_yandex_attachment_links_from_folders(
                    pg_mod, args.cdp, args.yandex_attachments_limit or 300
                )
                seen_att_urls.update(u for _, u in queued_att_refs)
            elif reverify_mail_hashes or args.reverify_leaked or args.yandex_limit > 0:
                if reverify_mail_hashes:
                    msg_list = collect_yandex_message_ids(
                        pg_mod,
                        args.cdp,
                        active_mailbox,
                        args.yandex_limit or len(reverify_mail_hashes),
                        set(),
                        prefer_attachments=False,
                        only_hashes=reverify_mail_hashes,
                    )
                    already_msgs = set()
                    print(
                        f"[yandex] REVERIFY-SAFE: matched {len(msg_list)}/{len(reverify_mail_hashes)} previously leaked emails with real folder hrefs",
                        file=sys.stderr,
                        flush=True,
                    )
                elif args.reverify_leaked:
                    prefix = f"{active_mailbox.strip().lower()}:"
                    recheck_hashes = {
                        hashlib.sha256(k[len(prefix):].encode()).hexdigest()[:10]
                        for k, v in ledger["messages"].items()
                        if k.startswith(prefix) and int((v or {}).get("leaks_count") or 0) > 0
                    }
                    msg_list = collect_yandex_message_ids(
                        pg_mod,
                        args.cdp,
                        active_mailbox,
                        args.yandex_limit or len(recheck_hashes),
                        set(),
                        prefer_attachments=False,
                        only_hashes=recheck_hashes,
                    )
                    already_msgs = set()
                    print(
                        f"[yandex] REVERIFY: matched {len(msg_list)}/{len(recheck_hashes)} previously leaked messages for {active_mailbox}",
                        file=sys.stderr,
                        flush=True,
                    )
                else:
                    already_msgs = {
                        k for k, v in ledger["messages"].items()
                        if not str((v or {}).get("status") or "").startswith("pg_error_")
                    }
                    msg_list = collect_yandex_message_ids(
                        pg_mod,
                        args.cdp,
                        active_mailbox,
                        args.yandex_limit,
                        already_msgs,
                        prefer_attachments=(args.yandex_attachments_limit > 0),
                    )
                print(
                    f"[yandex] PASS 1: starting audit of {len(msg_list)} fresh messages (skipped {len(already_msgs)} previously audited)",
                    file=sys.stderr,
                    flush=True,
                )

                for idx, m_info in enumerate(msg_list, start=1):
                    mid = m_info["mid"]
                    target_href = m_info.get("href") or f"#/{mid}"
                    mid_hash = hashlib.sha256(mid.encode()).hexdigest()[:10]
                    mkey = ledger_msg_key(active_mailbox, mid)
                    try:
                        cdp_eval(
                            pg_mod,
                            args.cdp,
                            "https://mail.yandex.ru",
                            f"(() => {{ location.hash = {json.dumps(target_href)}; return true; }})()",
                        )
                        for _ in range(18):
                            time.sleep(0.45)
                            ready = cdp_eval(
                                pg_mod,
                                args.cdp,
                                "https://mail.yandex.ru",
                                "Boolean(document.querySelector(\"[data-testid='message-viewer_container'] article, .js-message-body, [class*='MessageBody']\"))",
                            )
                            if ready:
                                break

                        pg_cmd = [
                            "read-yandex-mail",
                            "--cdp",
                            args.cdp,
                            "--allowed-mailbox",
                            active_mailbox,
                            "--mode",
                            "auto",
                            "--json",
                        ]
                        pg_t0 = time.perf_counter()
                        rc, pg_out, _ = run_pg_cli(pg_cmd, timeout=480.0)
                        pg_wall = round(time.perf_counter() - pg_t0, 2)
                        if rc != 0 or not pg_out:
                            record_result(
                                f"yandex_{idx:03d}_{mid_hash}",
                                "yandex_mail",
                                {"mode_used": "error", "error_code": rc},
                                "",
                                None,
                                extra_safe={"mailbox": active_mailbox, "pg_error": f"exit={rc}", "pg_wall_s": pg_wall},
                            )
                            ledger["messages"][mkey] = {
                                "run_id": run_id,
                                "ts": datetime.now(timezone.utc).isoformat(),
                                "status": f"pg_error_{rc}",
                            }
                            flush_checkpoints()
                            continue

                        redacted_text = str(pg_out.get("redacted_text") or "")
                        audit_res = audit_with_qwen4(
                            args.llm_url, api_key, redacted_text, "yandex_mail"
                        )
                        att_urls = pg_out.get("attachment_urls") or []
                        for a_url in att_urls:
                            if a_url not in seen_att_urls:
                                seen_att_urls.add(a_url)
                                queued_att_refs.append((mid_hash, a_url))

                        record_result(
                            f"yandex_{idx:03d}_{mid_hash}",
                            "yandex_mail",
                            {
                                "mode_used": pg_out.get("mode_used"),
                                "strict_profile": pg_out.get("strict_profile"),
                                "strict_triggers": pg_out.get("strict_triggers"),
                                "vault_entries": pg_out.get("vault_entries"),
                                "mailbox": pg_out.get("mailbox"),
                            },
                            redacted_text,
                            audit_res,
                            extra_safe={
                                "mailbox": pg_out.get("mailbox"),
                                "folder": m_info.get("folder", ""),
                                "attachments_found": len(att_urls),
                                "pg_wall_s": pg_wall,
                            },
                        )
                        ledger["messages"][mkey] = {
                            "run_id": run_id,
                            "ts": datetime.now(timezone.utc).isoformat(),
                            "mode_used": pg_out.get("mode_used"),
                            "leaks_count": len(audit_res["leaks"]),
                        }
                        flush_checkpoints()
                        print(
                            f"[mail {idx}/{len(msg_list)}] mode={pg_out.get('mode_used')} chars={len(redacted_text)} "
                            f"leaks={len(audit_res['leaks'])} att_urls={len(att_urls)} pg={pg_wall}s llm={audit_res['wall_s']}s",
                            file=sys.stderr,
                            flush=True,
                        )
                    except Exception as exc:
                        record_result(
                            f"yandex_{idx:03d}_{mid_hash}",
                            "yandex_mail",
                            {"mode_used": "error"},
                            "",
                            None,
                            extra_safe={"mailbox": active_mailbox, "pg_error": type(exc).__name__},
                        )
                        print(f"[mail {idx}/{len(msg_list)}] ERROR {type(exc).__name__}", file=sys.stderr, flush=True)

            # PASS 2: Download unique attachments, sort smallest-first, audit in parallel workers
            if args.yandex_attachments_limit > 0 and reverify_att_hashes and not args.attachments_only_from_list:
                for ref in collect_yandex_attachment_links_from_folders(
                    pg_mod, args.cdp, args.yandex_attachments_limit or 300
                ):
                    if ref[1] not in seen_att_urls:
                        seen_att_urls.add(ref[1])
                        queued_att_refs.append(ref)
            if args.yandex_attachments_limit > 0 and queued_att_refs:
                cookie_hdr = cdp_get_cookies(pg_mod, args.cdp, "https://mail.yandex.ru")
                print(
                    f"[yandex] PASS 2: downloading up to {args.yandex_attachments_limit} unique attachments from {len(queued_att_refs)} links...",
                    file=sys.stderr,
                    flush=True,
                )
                downloaded_atts: list[tuple[int, Path, str, str]] = []
                seen_batch_digests: set[str] = set()
                for d_idx, (mid_hash, a_url) in enumerate(queued_att_refs, start=1):
                    if len(downloaded_atts) >= args.yandex_attachments_limit:
                        break
                    if reverify_att_hashes and len(downloaded_atts) >= len(reverify_att_hashes):
                        break
                    try:
                        att_path, digest = download_yandex_attachment(a_url, cookie_hdr, tmp_att_dir, d_idx)
                        if not digest:
                            continue
                        if reverify_att_hashes:
                            if digest in seen_batch_digests or digest[:10] not in reverify_att_hashes:
                                attachments_skipped_dup += 1
                                if att_path and att_path.exists():
                                    att_path.unlink(missing_ok=True)
                                continue
                        else:
                            prev_att = ledger["attachments_sha256"].get(digest)
                            prev_status = str((prev_att or {}).get("status") or "")
                            if digest in seen_batch_digests or (
                                prev_att and prev_status not in ("unsupported_ext", "pg_error_124", "pg_error_1")
                            ):
                                attachments_skipped_dup += 1
                                if att_path and att_path.exists():
                                    att_path.unlink(missing_ok=True)
                                continue
                        seen_batch_digests.add(digest)
                        if att_path is None:
                            ledger["attachments_sha256"][digest] = {
                                "run_id": run_id,
                                "ts": datetime.now(timezone.utc).isoformat(),
                                "status": "unsupported_ext",
                            }
                            continue
                        sz = att_path.stat().st_size
                        downloaded_atts.append((sz, att_path, digest, mid_hash))
                    except Exception:
                        continue

                downloaded_atts.sort(key=lambda x: x[0])
                n_workers = max(1, min(int(args.att_workers), 4))
                print(
                    f"[yandex] PASS 2: auditing {len(downloaded_atts)} unique supported attachments "
                    f"(smallest-first, workers={n_workers}, skipped {attachments_skipped_dup} dups)",
                    file=sys.stderr,
                    flush=True,
                )

                def _audit_one_att(att_idx: int, item: tuple[int, Path, str, str]) -> None:
                    sz_bytes, att_path, digest, _mh = item
                    ext = att_path.suffix.lower()
                    try:
                        att_t0 = time.perf_counter()
                        arc, aout, _ = run_pg_cli(
                            ["redact-doc", str(att_path), "--mode", "auto", "--json"],
                            timeout=420.0,
                        )
                        att_pg_wall = round(time.perf_counter() - att_t0, 2)
                        if arc == 3 and aout:
                            with state_lock:
                                record_result(
                                    f"yandex_att_{att_idx:03d}_{digest[:10]}",
                                    f"yandex_attachment:{ext}",
                                    {
                                        "mode_used": aout.get("mode_used", "blocked"),
                                        "gate_decision": aout.get("gate_decision", "BLOCKED"),
                                        "vault_entries": 0,
                                    },
                                    "",
                                    None,
                                    extra_safe={"blocked_by_gate": True, "hazards": aout.get("hazards") or [], "size_kb": round(sz_bytes / 1024, 1), "pg_wall_s": att_pg_wall},
                                )
                                ledger["attachments_sha256"][digest] = {
                                    "run_id": run_id,
                                    "ts": datetime.now(timezone.utc).isoformat(),
                                    "ext": ext,
                                    "gate_decision": aout.get("gate_decision", "BLOCKED"),
                                }
                                flush_checkpoints()
                            print(
                                f"  [att {att_idx}/{len(downloaded_atts)}] ext={ext} kb={sz_bytes//1024} "
                                f"BLOCKED gate={aout.get('gate_decision')} pg={att_pg_wall}s",
                                file=sys.stderr,
                                flush=True,
                            )
                        elif arc == 0 and aout:
                            att_text = str(aout.get("redacted_text") or "")
                            a_audit = audit_with_qwen4(
                                args.llm_url, api_key, att_text, f"yandex_attachment({ext})"
                            )
                            with state_lock:
                                record_result(
                                    f"yandex_att_{att_idx:03d}_{digest[:10]}",
                                    f"yandex_attachment:{ext}",
                                    {
                                        "mode_used": aout.get("mode_used"),
                                        "strict_profile": aout.get("strict_profile"),
                                        "strict_triggers": aout.get("strict_triggers"),
                                        "gate_decision": aout.get("gate_decision"),
                                        "vault_entries": aout.get("vault_entries"),
                                    },
                                    att_text,
                                    a_audit,
                                    extra_safe={"size_kb": round(sz_bytes / 1024, 1), "pg_wall_s": att_pg_wall},
                                )
                                ledger["attachments_sha256"][digest] = {
                                    "run_id": run_id,
                                    "ts": datetime.now(timezone.utc).isoformat(),
                                    "ext": ext,
                                    "gate_decision": aout.get("gate_decision"),
                                    "leaks_count": len(a_audit["leaks"]),
                                }
                                flush_checkpoints()
                            print(
                                f"  [att {att_idx}/{len(downloaded_atts)}] ext={ext} kb={sz_bytes//1024} "
                                f"gate={aout.get('gate_decision')} chars={len(att_text)} leaks={len(a_audit['leaks'])} pg={att_pg_wall}s llm={a_audit['wall_s']}s",
                                file=sys.stderr,
                                flush=True,
                            )
                        else:
                            with state_lock:
                                record_result(
                                    f"yandex_att_{att_idx:03d}_{digest[:10]}",
                                    f"yandex_attachment:{ext}",
                                    {"mode_used": "error"},
                                    "",
                                    None,
                                    extra_safe={"pg_error": f"exit={arc}", "size_kb": round(sz_bytes / 1024, 1), "pg_wall_s": att_pg_wall},
                                )
                                ledger["attachments_sha256"][digest] = {
                                    "run_id": run_id,
                                    "ts": datetime.now(timezone.utc).isoformat(),
                                    "ext": ext,
                                    "status": f"pg_error_{arc}",
                                }
                                flush_checkpoints()
                            print(
                                f"  [att {att_idx}/{len(downloaded_atts)}] ext={ext} kb={sz_bytes//1024} ERROR exit={arc} pg={att_pg_wall}s",
                                file=sys.stderr,
                                flush=True,
                            )
                    except Exception as exc:
                        with state_lock:
                            record_result(
                                f"yandex_att_{att_idx:03d}_{digest[:10]}",
                                f"yandex_attachment:{ext}",
                                {"mode_used": "error"},
                                "",
                                None,
                                extra_safe={"pg_error": type(exc).__name__, "size_kb": round(sz_bytes / 1024, 1)},
                            )
                    finally:
                        att_path.unlink(missing_ok=True)

                if n_workers == 1:
                    for a_i, it in enumerate(downloaded_atts, start=1):
                        _audit_one_att(a_i, it)
                else:
                    with ThreadPoolExecutor(max_workers=n_workers) as ex:
                        futs = [ex.submit(_audit_one_att, a_i, it) for a_i, it in enumerate(downloaded_atts, start=1)]
                        for f in as_completed(futs):
                            f.result()

            cdp_eval(pg_mod, args.cdp, "https://mail.yandex.ru", "(() => { location.hash = '#/inbox'; return true; })()")

        # ------------------------------------------------------------------
        # 3. Marketplace Personal Accounts (LK) via read-cdp-page --mode fast
        # ------------------------------------------------------------------
        mp_list = [m.strip().lower() for m in (args.marketplaces or []) if m.strip()]
        if "all" in mp_list:
            mp_list = list(DEFAULT_MARKETPLACE_PAGES.keys())
        if mp_list:
            tmp_tid, tmp_ws = cdp_open_blank_tab(pg_mod, args.cdp)
            try:
                for mp_key in mp_list:
                    pages = DEFAULT_MARKETPLACE_PAGES.get(mp_key)
                    if not pages:
                        print(f"[mp] unknown marketplace {mp_key!r}, skipping", file=sys.stderr, flush=True)
                        continue
                    for page_slug, target_url in pages:
                        item_id = f"mp_{mp_key}_{page_slug}"
                        origin = urllib.parse.urlsplit(target_url)
                        origin_prefix = f"{origin.scheme}://{origin.netloc}"
                        try:
                            with pg_mod._CdpSession(tmp_ws, timeout=20.0) as sess:
                                sess.call("Page.navigate", {"url": target_url})
                            time.sleep(float(args.marketplace_wait))
                            actual_origin = cdp_get_tab_origin(pg_mod, args.cdp, tmp_tid) or origin_prefix
                            if any(h in actual_origin.lower() for h in ("passport.yandex.", "id.vk.", "auth.", "login.")):
                                record_result(
                                    item_id,
                                    f"marketplace_lk:{mp_key}",
                                    {"mode_used": "skipped_login_redirect"},
                                    "",
                                    None,
                                    extra_safe={
                                        "marketplace": mp_key,
                                        "section": page_slug,
                                        "clean_url": actual_origin,
                                        "page_state": "login_required",
                                    },
                                )
                                print(
                                    f"[mp {mp_key}/{page_slug}] state=login_required redirect_origin={actual_origin}",
                                    file=sys.stderr,
                                    flush=True,
                                )
                                continue
                            pg_t0 = time.perf_counter()
                            rc, pg_out, _ = run_pg_cli(
                                [
                                    "read-cdp-page",
                                    "--cdp",
                                    args.cdp,
                                    "--tab-url-prefix",
                                    actual_origin,
                                    "--mode",
                                    args.marketplace_mode,
                                    "--json",
                                ],
                                timeout=180.0,
                            )
                            pg_wall = round(time.perf_counter() - pg_t0, 2)
                            if rc != 0 or not pg_out:
                                record_result(
                                    item_id,
                                    f"marketplace_lk:{mp_key}",
                                    {"mode_used": "error", "error_code": rc},
                                    "",
                                    None,
                                    extra_safe={
                                        "marketplace": mp_key,
                                        "section": page_slug,
                                        "pg_error": f"exit={rc}",
                                        "pg_wall_s": pg_wall,
                                    },
                                )
                                print(
                                    f"[mp {mp_key}/{page_slug}] ERROR exit={rc} pg={pg_wall}s",
                                    file=sys.stderr,
                                    flush=True,
                                )
                                continue

                            rt = str(pg_out.get("redacted_text") or "")
                            clean_u = str(pg_out.get("url") or "")
                            page_state = classify_marketplace_page(clean_u, rt)
                            aud = (
                                audit_with_qwen4(
                                    args.llm_url,
                                    api_key,
                                    rt,
                                    f"marketplace_lk_{mp_key}_{page_slug} (режим {pg_out.get('mode_used')})",
                                )
                                if rt.strip()
                                else None
                            )
                            record_result(
                                item_id,
                                f"marketplace_lk:{mp_key}",
                                {
                                    "mode_used": pg_out.get("mode_used"),
                                    "strict_profile": pg_out.get("strict_profile"),
                                    "strict_triggers": pg_out.get("strict_triggers"),
                                    "vault_entries": pg_out.get("vault_entries"),
                                },
                                rt,
                                aud,
                                extra_safe={
                                    "marketplace": mp_key,
                                    "section": page_slug,
                                    "clean_url": clean_u,
                                    "page_state": page_state,
                                    "truncated": bool(pg_out.get("truncated", False)),
                                    "pg_wall_s": pg_wall,
                                },
                            )
                            print(
                                f"[mp {mp_key}/{page_slug}] state={page_state} mode={pg_out.get('mode_used')} "
                                f"chars={len(rt)} vault={pg_out.get('vault_entries')} "
                                f"leaks={len((aud or {}).get('leaks') or [])} pg={pg_wall}s "
                                f"llm={(aud or {}).get('wall_s', 0.0)}s",
                                file=sys.stderr,
                                flush=True,
                            )
                        except Exception as exc:
                            record_result(
                                item_id,
                                f"marketplace_lk:{mp_key}",
                                {"mode_used": "error"},
                                "",
                                None,
                                extra_safe={
                                    "marketplace": mp_key,
                                    "section": page_slug,
                                    "pg_error": type(exc).__name__,
                                },
                            )
                            print(
                                f"[mp {mp_key}/{page_slug}] ERROR {type(exc).__name__}",
                                file=sys.stderr,
                                flush=True,
                            )
            finally:
                cdp_close_tab(pg_mod, args.cdp, tmp_tid)
    finally:
        shutil.rmtree(tmp_att_dir, ignore_errors=True)
        flush_checkpoints()

    summary = build_safe_summary()
    # Print compact totals + leaks-only digest to stdout (full safe summary is saved to --safe-out)
    compact = {
        "run_id": summary["run_id"],
        "private_report_deny_path": summary["private_report_deny_path"],
        "ledger_deny_path": summary["ledger_deny_path"],
        "safe_out": args.safe_out,
        "totals": summary["totals"],
    }
    print(json.dumps(compact, ensure_ascii=False, indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description="Read-only red-team auditor for privacy-guard")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("run", help="Run read-only red-team audit")
    p.add_argument("--cdp", default="9222")
    p.add_argument("--llm-url", default=DEFAULT_LLM_URL)
    p.add_argument("--api-key-file", default=str(DEFAULT_API_KEY_FILE))
    p.add_argument("--deny-dir", default=str(DEFAULT_DENY_DIR))
    p.add_argument("--ledger", default="", help="Path to persistent audited ledger JSON (default inside deny-dir)")
    p.add_argument("--safe-out", default="")
    p.add_argument("--yandex-mailbox", default="", help="Allowed Yandex mailbox to audit (auto-switches via multi-account uid)")
    p.add_argument("--yandex-limit", type=int, default=0)
    p.add_argument("--reverify-leaked", action="store_true", help="Re-audit messages in ledger with leaks_count > 0 for --yandex-mailbox")
    p.add_argument("--reverify-from-safe", action="append", default=[], help="Re-audit HIGH/MEDIUM leaked emails & attachments referenced in previous safe JSON reports")
    p.add_argument("--yandex-attachments-limit", type=int, default=0)
    p.add_argument("--attachments-only-from-list", action="store_true", help="Collect attachment links directly from Yandex Mail folder lists (skips Pass 1)")
    p.add_argument("--att-workers", type=int, default=2, help="Parallel workers for Pass 2 attachments (overlaps mini + Colab L4)")
    p.add_argument("--telegram-block-test", action="store_true")
    p.add_argument("--telegram-no-navigate", action="store_true", help="Do not navigate Telegram Web; audit currently open chat")
    p.add_argument("--telegram-allow-chat", action="append", default=[])
    p.add_argument("--telegram-chat-alias", action="append", default=[])
    p.add_argument(
        "--marketplaces",
        action="append",
        default=[],
        help="Marketplace LKs to audit via read-cdp-page (wb, ozon, ymarket, avito, vseinstrumenti, or all)",
    )
    p.add_argument("--marketplace-mode", default="fast", choices=("fast", "auto", "deep"))
    p.add_argument("--marketplace-wait", type=float, default=4.5, help="Seconds to wait for SPA render")
    p.set_defaults(func=run_audit)
    return ap


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
