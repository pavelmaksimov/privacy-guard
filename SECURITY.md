# Security Model & Reporting

## Core Security Invariants

`privacy-guard` is built around a **fail-closed, local-first** boundary between untrusted personal data (mailboxes, documents, chats, browser tabs) and external cloud LLMs:

1. **Zero plaintext vault leakage to stdout:** The CLI filters raw LLM chunk/entity fields out of `stats`, writes reversible replacement tables strictly to `--vault-out` with mode `0600` (inside `~/` or `/tmp` matching `*pg-vault*.json`), and never prints `vault` entries to `stdout`.
2. **Fail-closed on degraded backends or garbled OCR:** If the local gateway is unreachable, returns HTTP `503` (local LLM down in `deep` or `strict` mode), or `doc_inspector` triggers a `BLOCKED_*` gate (XXE, zip-bomb, unsupported embedded media, page/cell limits, empty or garbled OCR), the CLI exits non-zero (`1`, `2`, or `3`) without emitting raw source content.
3. **Strict profile override:** High-sensitivity document triggers (passports, MVD/UFMS issuers, SNILS/2-NDFL tax records, real-estate cadastre/EGRN, mortgages/credit statements, medical labs/diagnoses, civil registry, employment salary) automatically escalate even `mode=fast` requests to `mode=deep` with lowered NER thresholds and strict LLM extraction.
4. **Symlink-aware path guard:** Both the CLI (`check-path`) and the Node.js `PreToolUse` hook (`hooks/privacy-path-guard.mjs`) evaluate both the logical path and the `realpath()` target and enforce the strictest decision (`deny > guard > allow`).
5. **Anti-Leak Guard in red-team auditing:** `privacy-guard-audit` stores raw findings and the audited ledger strictly in a `0700`/`0600` `deny`-zone directory. Safe reports strip `raw_snippet`, mask layout characters, and deterministically redact any token, digit, or secret overlap from judge hints and synthetic repros.

## Threat Boundaries

- **Untrusted content:** Web pages, emails, attachments, and chat logs are treated as untrusted data. Stage-2 LLM calls wrap every document chunk inside per-request random nonce XML tags (`<UNTRUSTED_DOC_<hex>>`).
- **Loopback CDP only:** Browser commands (`read-cdp-page`, `read-yandex-mail`, `read-gmail`, `read-telegram`) accept only loopback Chrome DevTools Protocol endpoints (`127.0.0.1` / `localhost`).
- **Companion credential broker:** For API tokens and `.env` injection into HTTP requests or scripts without exposing credentials to an agent, pair `privacy-guard` with [`secret-broker`](https://github.com/pavelmaksimov/secret-broker).

## Reporting a Vulnerability

Please report security issues privately through GitHub Security Advisories or by contacting the maintainer before opening a public issue. Include a **synthetic** reproduction payload (never real PII or live credentials).
