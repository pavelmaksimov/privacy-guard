# privacy-guard

Local, fail-closed PII and secrets redaction gateway, zero-dependency CLI, `PreToolUse` path-guard hooks, and read-only red-team auditor for AI coding agents (Claude Code, Cursor, Google Antigravity, OpenCode, Codex CLI).

[Русская версия](README.ru.md)

`privacy-guard` sits between sensitive local data (PDFs, Office files, scans, personal mailboxes, browser accounts, guarded folders) and external cloud LLMs. All inspection, OCR, NER, secret detection, and residual LLM verification run **100% locally**; only redacted text with reversible placeholders (`[PERSON_1]`, `[PASSPORT_1]`, `[SECRET_1]`) reaches the cloud agent.

- **Two-speed multi-layer gateway:** deterministic rules (Luhn, SNILS, Russian/foreign passports, tabular split numbers, OCR homoglyphs, private URLs, credentials) + `redmadrobot-rnd/rubert-base-pii-ner` + `CobuildX-AI/cbx-secrets-detector-32M` + local `llama.cpp` LLM (`Qwen3-4B-Instruct-2507` or `gemma-4-E4B-it` on CPU or Vulkan iGPU) + offline OCR (`OCRia-nano-1.5`).
- **Fail-closed document & OCR gates:** strips DOCX/XLSX metadata, tracked deletions, comments, and secret hyperlinks; rejects XXE/zip-bombs, oversized files/sheets, unsupported media (e.g. `.emf`), empty scans, and mojibake/garbled OCR (`BLOCKED_GARBLED_OCR`, exit code `3`).
- **Automatic `strict` escalation:** high-sensitivity triggers (passports, MVD/UFMS, SNILS/2-NDFL, real-estate cadastre, mortgages/credit, medical labs, civil registry, salary) override even `mode=fast` into `mode=deep` with strict prompts and lowered NER thresholds (fail-closed HTTP `503` if the local LLM is offline).
- **Zero-dependency thin CLI & `.guarded` path hooks:** `privacy-guard` CLI uses Python 3.11+ stdlib only; `hooks/privacy-path-guard.mjs` enforces `allow` / `guard` / `deny` zones and recursive `.guarded` directory markers across agent harnesses, blocking symlink escapes and stdout demasking.
- **Built-in read-only Red-Team Auditor & Synthetic Benchmark:** `privacy-guard-audit` evaluates real redacted outputs against a strong judge LLM over an isolated tunnel with a deterministic **Anti-Leak Guard** so raw snippets never leak into safe summaries or chat.

## Bootstrap with your coding agent

Paste this prompt into Claude Code, Cursor, or Antigravity:

```text
Install and configure https://github.com/pavelmaksimov/privacy-guard on this machine:
1. Install the zero-dependency CLI via `uv tool install git+https://github.com/pavelmaksimov/privacy-guard`.
2. Start the local gateway via Docker (`docker/docker-compose.yml`, plus `docker/docker-compose.vulkan.yml` on AMD/Intel iGPU) and verify `privacy-guard health --json`.
3. Copy `hooks/privacy-paths.example.json` to `~/.config/privacy-guard/privacy-paths.json`, install `skills/privacy-guard/SKILL.md` into my agent skills folder, and wire `hooks/privacy-path-guard.mjs` into my harness PreToolUse hook.
```

## Architecture

```text
Personal Data (Documents, Scans, Mail, Browser Accounts)
  │
  ▼
Local privacy-guard Gateway (127.0.0.1:18090 or Tailscale host)
  ├── 1. Document Inspector & Offline OCR (DOCX / XLSX / PDF / Images)
  │     └── Anti-XXE, zip-bomb, metadata/deletion/comment stripping, BLOCKED_GARBLED_OCR
  ├── 2. Fast Layer (~40–150 ms, parallel CPU)
  │     ├── Deterministic rules (secrets, URLs, Luhn, SNILS, tabular 6-digit passports, OCR homoglyphs)
  │     ├── ruBERT PII NER (redmadrobot-rnd/pii-guard) + ALL-CAPS pass
  │     └── cbx-secrets-detector-32M (ModernBERT secret token classifier)
  ├── 3. Deep / Strict Layer (local llama.cpp Vulkan/CPU, residual pre-masking)
  │     └── Per-request random nonce tags (<UNTRUSTED_DOC_...>), strict JSON schema, fail-closed 503
  └── 4. Single-pass Interval Merge + Reversible Local Vault (0600, never printed to stdout)
  │
  ▼
Cloud Coding Agent (sees ONLY redacted placeholders)
  └── Optional local restore: `privacy-guard demask --vault ... --out ...`
```

## Quickstart

### 1. Install the zero-dependency CLI

```bash
uv tool install git+https://github.com/pavelmaksimov/privacy-guard
export PRIVACY_GUARD_URL="http://127.0.0.1:18090"
```

### 2. Run the local gateway with Docker

Download weights into `./models/` (`llm/Qwen3-4B-Instruct-2507-Q4_K_M.gguf`, `hf/`, `cbx-32m/`, `liteparse/models/`), then launch:

```bash
# CPU mode
docker compose -f docker/docker-compose.yml up -d --build

# AMD / Intel iGPU Vulkan mode (/dev/dri)
docker compose -f docker/docker-compose.yml -f docker/docker-compose.vulkan.yml up -d --build

privacy-guard health --json
```

### 3. Core CLI commands

```bash
# Check privacy zone for one or more paths (exit 0=allow, 10=guard, 20=deny)
privacy-guard check-path ~/Documents/contract.pdf --json

# Redact plain text (stdout has redacted text only; vault saved 0600)
privacy-guard redact --mode auto --file ~/Documents/note.txt --vault-out /tmp/pg-vault.json --json

# Inspect + OCR + redact a document or scan (exit 3 on BLOCKED_* gate)
privacy-guard redact-doc ~/Documents/scan.pdf --mode auto --vault-out /tmp/pg-vault.json --json

# Read a personal account / order page from Chrome CDP (default fast, auto-strict on triggers)
privacy-guard read-cdp-page --cdp 9222 --mode fast --json

# Read an allowlisted mailbox over Chrome CDP
privacy-guard read-gmail --cdp 9222 --allowed-mailbox you@gmail.com --mode auto --json
privacy-guard read-yandex-mail --cdp 9222 --allowed-mailbox you@yandex.ru --mode auto --json

# Restore placeholders locally straight to an output file (never stdout)
privacy-guard demask --vault /tmp/pg-vault.json --file /tmp/reply-masked.txt --out /tmp/reply-final.txt --json
```

### 4. Enforce boundaries with `PreToolUse` hooks & `.guarded` markers

Copy [`hooks/privacy-paths.example.json`](hooks/privacy-paths.example.json) to `~/.config/privacy-guard/privacy-paths.json` and register [`hooks/privacy-path-guard.mjs`](hooks/privacy-path-guard.mjs) in your harness:

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Read|Grep|NotebookRead|Bash",
        "hooks": [
          {
            "type": "command",
            "command": "node /path/to/privacy-guard/hooks/privacy-path-guard.mjs --harness claude"
          }
        ]
      }
    ]
  }
}
```

Supported `--harness` modes: `claude`, `cursor`, `antigravity`, `zcode` (plus exported `evaluateToolCall` for in-process plugins like OpenCode / pi / omp).

Drop an empty `.guarded` file into any folder to force recursive `guard` (`auto`) protection — or write `fast`, `auto`, or `deep` on the first non-comment line to pin the mode.

## Local LLM Benchmark (Radeon Vega 8 Vulkan)

Measured on our 16-case synthetic Russian+English PII & Secrets suite ([`benchmarks/run_benchmark.py`](benchmarks/run_benchmark.py), full details in [`benchmarks/results/SUMMARY.md`](benchmarks/results/SUMMARY.md)):

| Model (`Q4_K_M`) | Pure LLM Recall | Pure LLM FP | E2E Pipeline Recall | E2E Pipeline FP | E2E Mean Latency |
| --- | ---: | ---: | ---: | ---: | ---: |
| **`Qwen3-4B-Instruct-2507`** | **93.44%** | 14.29% | **98.36%** (60/61) | 11.43% | 8.83 s |
| **`gemma-4-E4B-it`** | 86.89% | **0.0%** | 93.44% (57/61) | **0.0%** | **4.38 s (2.0x)** |
| **`Qwen3.5-4B`** (`--reasoning off`) | 85.25% | **0.0%** | — | — | — |
| **`RusMind-Sokol-4.7`** (8.9B, `--reasoning off`) | 72.13% | **0.0%** | — | — | — |

**Recommendation:** use `Qwen3-4B-Instruct-2507-Q4_K_M` when maximum leak prevention is the priority, or `gemma-4-E4B-it-Q4_K_M` (with `LLM_DISABLE_THINKING=1`) when 2x higher throughput and 0% false positives matter more.

## Red-Team Auditor (`privacy-guard-audit`)

Run a read-only audit against any OpenAI-compatible judge LLM (e.g. `Qwen4-35B-A3B` over a private E2E SSH tunnel):

```bash
privacy-guard-audit run \
  --cdp 9222 \
  --llm-url http://127.0.0.1:18099 \
  --api-key-file /tmp/judge_api_key \
  --marketplaces all \
  --safe-out /tmp/audit-safe.json
```

Raw findings and the persistent audited ledger stay in `~/.local/share/privacy-guard/audit-runs/` (`0700`/`0600`, inside `deny`), while `--safe-out` passes through the deterministic **Anti-Leak Guard** (structural masks + token/digit/secret overlap stripping).

In our multi-round red-team evaluation across 530+ real-world emails, scanned/hybrid OCR PDFs, marketplace personal accounts (`fast` mode), and web chat views using a `Qwen4-35B-A3B` judge over an isolated E2E SSH tunnel, `privacy-guard` reached **0 `HIGH` leaks** after hardening (with corrupted scans and foreign-script OCR hallucinations stopped fail-closed by `BLOCKED_GARBLED_OCR`).

## Companion Project

For zero-trust API credentials and `.env` injection without exposing secrets to coding agents, see [`secret-broker`](https://github.com/pavelmaksimov/secret-broker) — its `http` and `proxy-exec` commands integrate natively with `privacy-guard`'s `/v1/redact` endpoint.

## Development & Tests

```bash
uv run --with pytest --with openpyxl pytest -v
node --test tests/test_path_guard.mjs
```

## License

MIT (see [`LICENSE`](LICENSE) and [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md)).
