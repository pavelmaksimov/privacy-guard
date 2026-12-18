---
name: privacy-guard
description: Use privacy-guard whenever an agent needs to check file privacy zones (.guarded, allow/guard/deny), redact local documents (PDF, DOCX, XLSX, scans, text), read personal web accounts over Chrome CDP, or demask replies locally without exposing raw PII or secrets to cloud LLMs.
---

# Privacy Guard

Route personal documents, mailboxes, and account pages through a local fail-closed `privacy-guard` gateway so raw PII and secrets stay off cloud LLM contexts.

## Guardrails

- Keep `deny`-zone files (`.env`, `*.key`, `*.sops`, `~/.ssh`, `*pg-vault*.json`, audit deny folders) unread.
- Treat any non-zero exit code from `privacy-guard` as fail-closed: stop and report `gate_decision` or error status instead of falling back to raw reads.

## Workflow

1. **Check unfamiliar file paths before reading:**
   ```bash
   privacy-guard check-path /path/to/file --json
   ```
   Exit codes: `0` (`allow`), `10` (`guard`), `20` (`deny`). Run `check-path` standalone or with `;`, never with `&&` (code `10` stops `&&`).
   Completion: you know whether the file is directly readable (`0`), requires `redact`/`redact-doc` (`10`), or is forbidden (`20`).

2. **Check gateway health (when diagnosing errors or starting a batch):**
   ```bash
   privacy-guard health --json
   ```
   Completion: `status` is `"ok"` and required engines (`ner_ready`, `llm_ready`, `ocr_ready`) are active.

3. **Redact a `guard`-zone document or scan (`redact-doc`):**
   ```bash
   privacy-guard redact-doc /path/to/document.pdf --mode auto --vault-out /tmp/pg-vault.json --json
   ```
   Supported types: `.docx`, `.xlsx`, `.pdf`, `.txt`, `.md`, `.eml`, `.jpg`, `.jpeg`, `.png`, `.webp`, `.tif`, `.tiff`, `.bmp`.
   Exit code `3` indicates a fail-closed `BLOCKED_*` gate (garbled OCR, empty OCR, page/cell limit, unsupported embedded media). Stop and inform the user.

4. **Redact arbitrary text (`redact`):**
   ```bash
   privacy-guard redact --mode auto --file /path/to/notes.txt --vault-out /tmp/pg-vault.json --json
   ```

5. **Read personal web pages or mailboxes over loopback Chrome CDP:**
   ```bash
   # Account dashboards, orders, receipts (fast mode; auto-escalates to strict deep on passport/medical/credit triggers)
   privacy-guard read-cdp-page --cdp 9222 --mode fast --json

   # Mailboxes (explicit allowlist required via --allowed-mailbox or PRIVACY_GUARD_ALLOWED_*_MAILBOXES)
   privacy-guard read-gmail --cdp 9222 --allowed-mailbox user@gmail.com --mode auto --json
   privacy-guard read-yandex-mail --cdp 9222 --allowed-mailbox user@yandex.ru --mode auto --json
   ```

6. **Restore placeholders locally without printing secrets (`demask`):**
   ```bash
   privacy-guard demask --vault /tmp/pg-vault.json --file /tmp/reply-masked.txt --out /tmp/reply-final.txt --json
   ```
   Write `--out` directly to disk and keep both `--vault` and `--out` unread in LLM context.
