# Third-Party Notices

`privacy-guard` itself is licensed under the MIT License (`LICENSE`).
When deployed with its full optional server stack, it integrates the following open-source projects and model weights under their respective licenses:

1. **Red Madrobot `pii-guard`** — Apache License 2.0
   - Copyright 2026 Red Madrobot
   - Repository: https://github.com/redmadrobot-rnd/pii-guard
   - Model weights: `redmadrobot-rnd/rubert-base-pii-ner`
   - Built on Microsoft Presidio (MIT) and spaCy (MIT).

2. **CobuildX `cbx-secrets-detector-32M`** — Apache License 2.0
   - Repository: https://huggingface.co/CobuildX-AI/cbx-secrets-detector-32M

3. **LiteParse & OCRia-nano-1.5** — Apache License 2.0 / upstream LiteParse license
   - Used for offline local OCR on raster images, scanned PDFs, hybrid PDFs, and OOXML embedded media.

4. **llama.cpp** — MIT License
   - Repository: https://github.com/ggml-org/llama.cpp
   - Local OpenAI-compatible inference server (CPU or Vulkan/CUDA GPU) for Stage-2 residual LLM redaction.

5. **Recommended Local GGUF Models** (downloaded separately by the operator):
   - `Qwen3-4B-Instruct-2507` / `Qwen3.5-4B` — Apache License 2.0
   - `RusMind-Sokol-4.7` — Apache License 2.0
   - `Gemma 4 E4B` — Gemma Terms of Use / Apache-2.0 GGUF conversion (check upstream model card before commercial deployment)
