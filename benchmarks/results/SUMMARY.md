# Local LLM Benchmark Results (`privacy-guard`)

Measured on **AMD Ryzen 9 5900HX with Radeon Vega 8 iGPU (Vulkan, `/dev/dri`)**, `llama.cpp server-vulkan` (build `13409`, `-ngl 99 -fa on -ctk q8_0 -ctv q8_0 -np 4 -c 16384 --reasoning off --reasoning-budget 0 --jinja`), `temperature=0.0`, strict `json_schema`, across all **16 synthetic Russian+English PII & Secrets cases** (`61` ground-truth sensitive items, `35` benign must-keep items, `2` zero-PII benign controls) in [`../run_benchmark.py`](../run_benchmark.py).

## 1. Pure Stage-2 LLM Comparison (no Stage-1 regex/NER assistance)

This isolates raw model extraction recall, false-positive discipline, and Vulkan throughput:

| Model (GGUF `Q4_K_M`) | Size | Exact Pass | Recall (`61` items) | Keep Rate / FP Rate | Benign 0-PII | Total Wall | Prefill / Gen (tok/s) | Parse / CJK / Echo |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **`Qwen3-4B-Instruct-2507-Q4_K_M`** | **2.4 GiB** | 9 / 16 | **93.44%** (57/61) | 85.71% / 14.29% | 1 / 2 | **169.4 s** | 105.7 / **14.1** | 0 / 0 / 0 |
| **`gemma-4-E4B-it-Q4_K_M`** | 4.6 GiB | **10 / 16** | 86.89% (53/61) | **100.0% / 0.0%** | **2 / 2** | 184.7 s | **161.5** / 12.1 | 0 / 0 / 0 |
| **`Qwen3.5-4B-Q4_K_M`** | 2.6 GiB | 9 / 16 | 85.25% (52/61) | **100.0% / 0.0%** | **2 / 2** | 183.1 s | 115.5 / 12.7 | 0 / 0 / 0 |
| **`RusMind-Sokol-4.7-Q4_K_M`** (8.9B) | 5.2 GiB | 5 / 16 | 72.13% (44/61) | **100.0% / 0.0%** | **2 / 2** | 196.0 s | 66.4 / 7.8 | 0 / 0 / 0 |

## 2. Full End-to-End Pipeline Comparison (Regex + ruBERT NER + cbx-32M + Residual LLM)

Evaluating the top two contenders inside the live FastAPI gateway (`POST /v1/redact`, `mode=deep`, `LLM_RESIDUAL_PREMASK=all`):

| Model (E2E Gateway) | Exact Pass | Recall (`61` items) | Keep Rate / FP Rate | Total Wall | Mean Latency |
| --- | ---: | ---: | ---: | ---: | ---: |
| **`Qwen3-4B-Instruct-2507-Q4_K_M`** (recommended for max safety) | 12 / 16 | **98.36%** (60/61) | 88.57% / 11.43% | 141.2 s | 8.83 s |
| **`gemma-4-E4B-it-Q4_K_M`** (recommended for speed & zero FP) | 12 / 16 | 93.44% (57/61) | **100.0% / 0.0%** | **70.1 s (2.0x)** | **4.38 s** |

## Key Takeaways

- **`Qwen3-4B-Instruct-2507-Q4_K_M`** remains the best default for a **fail-closed security gateway**: highest recall both standalone (`93.44%`) and end-to-end (`98.36%`), smallest footprint (`2.4 GiB`), and strong catch rate on unlabelled residual secrets (intercom codes, ad-hoc logins, clinic card IDs).
- **`gemma-4-E4B-it-Q4_K_M`** is the strongest speed/precision runner-up: **2.0x faster end-to-end** (`4.38 s` mean latency, `161.5 tok/s` prefill) and **0.0% false positives**, at the cost of ~5 percentage points lower recall on subtle non-regex residual items.
- **`Qwen3.5-4B-Q4_K_M`** (with thinking disabled) trails both `Qwen3-4B-Instruct-2507` (recall & speed) and `gemma-4-E4B-it` (recall, prefill speed, exact pass).
- **`RusMind-Sokol-4.7-Q4_K_M`** is heavily tuned for chain-of-thought reasoning; disabling thinking for structured JSON extraction drops recall to `72.13%` (missing inflected Russian names and medical terms) while cutting speed nearly in half (`7.8 tok/s`).

Raw JSON reports for all runs live alongside this file (`bench_*.json` and `e2e_*.json`).
