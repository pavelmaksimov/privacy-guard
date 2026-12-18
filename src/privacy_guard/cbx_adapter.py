"""Offline adapter for CobuildX-AI/cbx-secrets-detector-32M (v0.2, Apache-2.0)."""

from __future__ import annotations

import json
import os
import re
import sys
import threading
import time
from pathlib import Path
from typing import Any

import torch
import torch.nn as nn
from safetensors.torch import load_file
from transformers import AutoConfig, AutoModel, AutoTokenizer

from . import redactor as r2

_EDGE_LEAD = "=.\"'*<:;,`"
_EDGE_TRAIL = ".,;:\"'*>`"

_UPU_TRACKING_RE = re.compile(r"^[A-Z]{2}\d{9}(?:[A-Z]{2})?$")
_BUSINESS_DOC_CODE_RE = re.compile(
    r"^(?:ORD|INV|SKU|SUP|PO|DOC|ACT|REQ|TICKET|TASK)[-_]?\d{3,}$",
    re.IGNORECASE,
)

CBX_TO_V2_CATEGORY: dict[str, str] = {
    "PASSWORD": "PASSWORD",
    "DATABASE_CREDENTIAL": "DB_URL",
    "JWT_TOKEN": "JWT",
    "PRIVATE_KEY": "PRIVATE_KEY",
    "CERTIFICATE_SECRET": "PRIVATE_KEY",
    "API_KEY": "SECRET",
    "ACCESS_TOKEN": "SECRET",
    "SESSION_SECRET": "SECRET",
    "WEBHOOK_SECRET": "SECRET",
    "CLOUD_CREDENTIAL": "SECRET",
    "ENCRYPTION_KEY": "SECRET",
    "GENERIC_SECRET": "SECRET",
}


class _Tagger(nn.Module):
    """Ettin / ModernBERT token classifier matching upstream cbx_secrets.py."""

    def __init__(self, config: Any, n_tags: int) -> None:
        super().__init__()
        with torch.device("meta"):
            self.backbone = AutoModel.from_config(config, attn_implementation="sdpa")
            self.head = nn.Linear(config.hidden_size, n_tags)
        rotary_cls = type(self.backbone.rotary_emb)
        try:
            self.backbone.rotary_emb = rotary_cls(config, device="cpu")
        except TypeError:
            # transformers >= 5.27 accepts only (config)
            self.backbone.rotary_emb = rotary_cls(config)

    def forward(self, input_ids: torch.Tensor) -> torch.Tensor:
        h = self.backbone(input_ids=input_ids, attention_mask=torch.ones_like(input_ids)).last_hidden_state
        return self.head(h.float())


class CbxSecretsDetector:
    """Thread-safe offline wrapper for cbx-secrets-detector-32M with span probabilities."""

    def __init__(
        self,
        model_dir: str | Path = "/models/cbx-32m",
        *,
        device: str = "cpu",
        overlap: int = 64,
    ) -> None:
        path = str(model_dir)
        with open(os.path.join(path, "secrets_config.json"), encoding="utf-8") as fh:
            self.cfg = json.load(fh)
        self.tags: list[str] = self.cfg["tags"]
        self.labels: list[str] = self.cfg["labels"]
        self.overlap = overlap
        self.min_len: dict[str, int] = self.cfg.get("min_len") or {}
        self.device = device
        self._lock = threading.Lock()

        self.tok = AutoTokenizer.from_pretrained(path, local_files_only=True)
        config = AutoConfig.from_pretrained(path, local_files_only=True)
        self.max_length = int(config.max_position_embeddings)

        self.model = _Tagger(config, len(self.tags))
        weights = load_file(os.path.join(path, "model.safetensors"), device="cpu")
        self.model.load_state_dict(weights, assign=True)
        self.model.to(self.device).eval()

    @torch.inference_mode()
    def _tag_with_probs(self, ids: list[int]) -> tuple[list[int], list[float]]:
        if not ids:
            return [], []
        step = self.max_length - 2
        if len(ids) <= step:
            starts = [0]
        else:
            stride = step - self.overlap
            starts = list(range(0, len(ids) - step, stride)) + [len(ids) - step]

        out_tags = [0] * len(ids)
        out_probs = [1.0] * len(ids)
        with self._lock:
            for k, s in enumerate(starts):
                e = min(s + step, len(ids))
                x = torch.tensor(
                    [[self.tok.cls_token_id] + ids[s:e] + [self.tok.sep_token_id]],
                    device=self.device,
                )
                logits = self.model(x)[0, 1:-1]
                probs_t = logits.softmax(-1)
                pred_t = logits.argmax(-1)
                pred = pred_t.tolist()
                chosen_probs = probs_t.gather(1, pred_t.unsqueeze(1)).squeeze(1).tolist()

                lo = s if k == 0 else s + self.overlap // 2
                hi = e if k == len(starts) - 1 else e - self.overlap // 2
                for i in range(lo, hi):
                    out_tags[i] = pred[i - s]
                    out_probs[i] = float(chosen_probs[i - s])
        return out_tags, out_probs

    def _spans(
        self,
        text: str,
        offsets: list[tuple[int, int]],
        tag_ids: list[int],
        tag_probs: list[float],
    ) -> list[dict[str, Any]]:
        spans: list[list[Any]] = []
        cur: list[Any] | None = None
        for (a, b), t, p in zip(offsets, tag_ids, tag_probs, strict=True):
            while a < b and text[a].isspace():
                a += 1
            while b > a and text[b - 1].isspace():
                b -= 1
            if a >= b:
                continue
            tag = self.tags[t]
            if tag == "O":
                if cur:
                    spans.append(cur)
                    cur = None
                continue
            prefix, label = tag.split("-", 1)
            if prefix == "B" or cur is None or cur[2] != label:
                if cur:
                    spans.append(cur)
                cur = [a, b, label, p, 1]
            else:
                cur[1] = b
                cur[3] += p
                cur[4] += 1
        if cur:
            spans.append(cur)

        out: list[dict[str, Any]] = []
        for a, b, label, prob_sum, tok_cnt in spans:
            while a < b and text[a] in _EDGE_LEAD:
                a += 1
            while b > a and text[b - 1] in _EDGE_TRAIL:
                b -= 1
            if b <= a:
                continue
            min_required = self.min_len.get(label, self.min_len.get("*", 1))
            if (b - a) < min_required:
                continue
            out.append(
                {
                    "label": label,
                    "text": text[a:b],
                    "start": a,
                    "end": b,
                    "prob": round(prob_sum / max(tok_cnt, 1), 4),
                }
            )
        return out

    def extract(self, text: str) -> list[dict[str, Any]]:
        if not text:
            return []
        enc = self.tok(text, add_special_tokens=False, return_offsets_mapping=True, verbose=False)
        tag_ids, tag_probs = self._tag_with_probs(enc["input_ids"])
        return self._spans(text, enc["offset_mapping"], tag_ids, tag_probs)


def _is_benign_non_secret(text: str, start: int, end: int, label: str) -> bool:
    frag = text[start:end]
    if label == "PASSWORD" and start > 0 and text[start - 1].isalpha():
        # Suppress mid-word translit splits such as "umenty" inside "Dokumenty"
        return True
    if _UPU_TRACKING_RE.fullmatch(frag):
        return True
    if _BUSINESS_DOC_CODE_RE.fullmatch(frag):
        return True
    return False


def extract_cbx_spans(
    text: str,
    detector: CbxSecretsDetector,
    min_prob: float = 0.80,
) -> tuple[list[r2.Span], dict[str, Any]]:
    """Run cbx-32M on *text*, apply prob & benign-ID filters, and return v2 Spans + stats."""
    t0 = time.perf_counter()
    raw = detector.extract(text)
    spans: list[r2.Span] = []
    filtered_fp = 0
    filtered_prob = 0

    for item in raw:
        if float(item["prob"]) < min_prob:
            filtered_prob += 1
            continue
        s = int(item["start"])
        e = int(item["end"])
        label = str(item["label"])
        if _is_benign_non_secret(text, s, e, label):
            filtered_fp += 1
            continue
        cat = CBX_TO_V2_CATEGORY.get(label, "SECRET")
        spans.append(r2.Span(s, e, text[s:e], cat, "cbx_secrets"))

    meta = {
        "cbx_ms": round((time.perf_counter() - t0) * 1000.0, 1),
        "raw_spans": len(raw),
        "kept_spans": len(spans),
        "filtered_prob": filtered_prob,
        "filtered_fp": filtered_fp,
    }
    return spans, meta
