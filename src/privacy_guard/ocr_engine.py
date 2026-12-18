"""Offline local OCR wrapper around LiteParse OCRia-nano-1.5 for privacy-guard."""

from __future__ import annotations

import io
import logging
import os
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

from PIL import Image, ImageDraw, ImageFont, ImageOps

logger = logging.getLogger("privacy_guard.ocr")

OCR_MODELS_DIR = Path(os.getenv("OCR_MODELS_DIR", "/home/appuser/.cache/liteparse/models/ocria-nano"))
OCR_MAX_PAGES = int(os.getenv("OCR_MAX_PAGES", "20"))
OCR_NUM_WORKERS = int(os.getenv("OCR_NUM_WORKERS", "4"))
MAX_IMAGE_PIXELS = 40_000_000
MIN_IMAGE_DIM_PX = 32
_REQUIRED_MODEL_FILES = ("det.onnx", "rec_world.onnx", "manifest.json")

Image.MAX_IMAGE_PIXELS = MAX_IMAGE_PIXELS


class OcrEngineError(RuntimeError):
    """Raised when local OCRia-nano runtime fails or model files are unavailable."""


class OcrEngine:
    """Thread-safe offline OCRia-nano-1.5 engine with bounded serialization lock."""

    def __init__(
        self,
        models_dir: Path | str | None = None,
        *,
        max_pages: int = OCR_MAX_PAGES,
        num_workers: int = OCR_NUM_WORKERS,
    ) -> None:
        self.models_dir = Path(models_dir) if models_dir is not None else OCR_MODELS_DIR
        self.max_pages = int(max_pages)
        self.num_workers = int(num_workers)
        self._lock = threading.Lock()
        self._parsers: dict[int, Any] = {}

    def is_model_present(self) -> bool:
        """Return True iff required OCRia-nano ONNX and manifest files exist locally."""
        return all((self.models_dir / fname).is_file() for fname in _REQUIRED_MODEL_FILES)

    def _is_liteparse_registered(self) -> bool:
        from liteparse import models

        return any(m.name == "ocria-nano" and bool(m.complete) for m in models.list())

    def _get_parser(self, page_limit: int) -> Any:
        if page_limit not in self._parsers:
            if not self.is_model_present():
                raise OcrEngineError(f"Missing ocria-nano weights in {self.models_dir}")
            if not self._is_liteparse_registered():
                raise OcrEngineError("ocria-nano not found complete in LiteParse model cache")
            from liteparse import LiteParse

            self._parsers[page_limit] = LiteParse(
                ocr_backend="ocria-nano",
                ocr_enabled=True,
                quiet=True,
                ocr_failure_fatal=True,
                num_workers=self.num_workers,
                max_pages=page_limit,
            )
        return self._parsers[page_limit]

    @staticmethod
    def normalize_image_bytes(raw: bytes) -> Image.Image | None:
        """Decode, EXIF-orient, flatten alpha to white RGB, and skip tiny/uniform images."""
        Image.MAX_IMAGE_PIXELS = MAX_IMAGE_PIXELS
        try:
            with Image.open(io.BytesIO(raw)) as opened:
                im = ImageOps.exif_transpose(opened)
                im.load()
        except (Image.DecompressionBombError, OSError, SyntaxError, ValueError) as exc:
            raise ValueError(f"Unreadable or oversized image: {exc}") from exc

        if im.mode in ("RGBA", "LA") or (im.mode == "P" and "transparency" in im.info):
            rgba = im.convert("RGBA")
            canvas = Image.new("RGB", rgba.size, "white")
            canvas.paste(rgba, mask=rgba.getchannel("A"))
            im = canvas
        elif im.mode != "RGB":
            im = im.convert("RGB")

        if im.width < MIN_IMAGE_DIM_PX or im.height < MIN_IMAGE_DIM_PX:
            return None

        extrema = im.getextrema()
        if isinstance(extrema, tuple) and extrema and all(lo == hi for lo, hi in extrema):
            return None

        return im

    def ocr_pdf(self, pdf_path: Path, max_pages: int | None = None) -> tuple[str, float]:
        """Run OCRia-nano on a PDF file under lock and return (text, elapsed_ms)."""
        limit = int(max_pages) if max_pages is not None else self.max_pages
        with self._lock:
            try:
                parser = self._get_parser(limit)
                t0 = time.perf_counter()
                res = parser.parse(str(pdf_path))
                elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 1)
                text = str(getattr(res, "text", "") or "").strip()
                return text, elapsed_ms
            except OcrEngineError:
                raise
            except Exception as exc:
                raise OcrEngineError(f"LiteParse OCR failed: {exc}") from exc

    def ocr_images(self, images: list[Image.Image]) -> tuple[str, float]:
        """Render normalized RGB images into a multi-page temp PDF and run OCRia-nano."""
        if not images:
            return "", 0.0
        with tempfile.TemporaryDirectory() as tmpdir:
            pdf_path = Path(tmpdir) / "frames.pdf"
            first, rest = images[0], images[1:]
            first.save(pdf_path, "PDF", resolution=200.0, save_all=True, append_images=rest)
            return self.ocr_pdf(pdf_path, max_pages=max(self.max_pages, len(images)))

    def warmup(self) -> bool:
        """Verify offline ocria-nano execution at startup on a tiny synthetic image."""
        if not self.is_model_present():
            logger.error("OCR warmup failed: required files missing in %s", self.models_dir)
            return False
        try:
            if not self._is_liteparse_registered():
                logger.error("OCR warmup failed: ocria-nano not registered in ~/.cache/liteparse/models")
                return False
            im = Image.new("RGB", (400, 80), "white")
            draw = ImageDraw.Draw(im)
            font = None
            for fp in (
                "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
                "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
            ):
                if Path(fp).exists():
                    font = ImageFont.truetype(fp, 28)
                    break
            if font is None:
                try:
                    font = ImageFont.load_default(size=28)
                except TypeError:
                    font = ImageFont.load_default()
            draw.text((24, 20), "Test 123", fill="black", font=font)
            text, ms = self.ocr_images([im])
            logger.info("OCR warmup OK in %.1f ms (chars=%d)", ms, len(text))
            return True
        except Exception as exc:
            logger.exception("OCR warmup failed: %s", exc)
            return False
