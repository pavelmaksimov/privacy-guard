"""Safe DOCX, XLSX, PDF, image, and plain-text extraction with anti-XXE, zip-bomb, and OCR gates."""

from __future__ import annotations

import datetime
import io
import re
import subprocess
import tempfile
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from typing import TYPE_CHECKING, Any

import openpyxl
from . import redactor as r2

if TYPE_CHECKING:
    from .ocr_engine import OcrEngine

MAX_FILE_BYTES = 20 * 1024 * 1024  # 20 MiB
MAX_DOCX_UNCOMPRESSED_BYTES = 20 * 1024 * 1024
MAX_XLSX_UNCOMPRESSED_BYTES = 20 * 1024 * 1024
MAX_XLSX_CELLS = 50_000
MAX_DOCX_EMBEDDED_IMAGES = 10
MAX_XLSX_EMBEDDED_IMAGES = 10
MAX_HYBRID_PDF_IMAGES = 20
W_NS = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"

IMAGE_EXTENSIONS = frozenset({".jpg", ".jpeg", ".png", ".webp", ".tif", ".tiff", ".bmp"})
DOCX_RASTER_EXTENSIONS = frozenset({".png", ".jpg", ".jpeg", ".webp", ".tif", ".tiff", ".bmp", ".gif"})
SAFE_GATES = frozenset({"SAFE_TEXT_EXTRACTED", "SAFE_OCR_EXTRACTED"})


class DocumentFormatError(ValueError):
    """Raised on malformed, oversized, or dangerous (XXE/zip-bomb) document inputs."""


def _check_safe_xml_bytes(raw: bytes, part_name: str) -> ET.Element:
    if b"<!entity" in raw.lower():
        raise DocumentFormatError(f"XXE entity declaration rejected in {part_name}")
    try:
        return ET.fromstring(raw)
    except ET.ParseError as exc:
        raise DocumentFormatError(f"Malformed XML in {part_name}: {exc}") from exc


def _extract_p_visible_text(p_elem: ET.Element) -> str:
    """Extract only visible <w:t> text (deliberately excluding <w:del>/<w:delText>)."""
    out: list[str] = []

    def _walk(node: ET.Element) -> None:
        if node.tag == f"{{{W_NS}}}del":
            return
        if node.tag == f"{{{W_NS}}}t" and node.text:
            out.append(node.text)
        for child in node:
            _walk(child)

    _walk(p_elem)
    return "".join(out).strip()


def inspect_and_extract_image(
    data: bytes, filename: str, ocr_engine: OcrEngine | None = None
) -> dict[str, Any]:
    """Safely normalize an uploaded raster image and extract text with local OCR."""
    _ = filename
    if ocr_engine is None:
        return {
            "gate_decision": "BLOCKED_OCR_UNAVAILABLE",
            "hazards": {"ocr_used": False},
            "extracted_text": "",
        }

    try:
        im = ocr_engine.normalize_image_bytes(data)
    except ValueError as exc:
        raise DocumentFormatError(str(exc)) from exc

    if im is None:
        return {
            "gate_decision": "BLOCKED_EMPTY_OCR_TEXT",
            "hazards": {"ocr_used": False, "ocr_mode": "image"},
            "extracted_text": "",
        }

    try:
        text, ocr_ms = ocr_engine.ocr_images([im])
    except Exception:
        return {
            "gate_decision": "BLOCKED_OCR_FAILED",
            "hazards": {"ocr_used": True, "ocr_engine": "ocria-nano-1.5", "ocr_mode": "image"},
            "extracted_text": "",
        }

    hazards: dict[str, Any] = {
        "ocr_used": True,
        "ocr_engine": "ocria-nano-1.5",
        "ocr_mode": "image",
        "ocr_pages": 1,
        "ocr_ms": ocr_ms,
    }
    if len("".join(text.split())) < 3:
        return {
            "gate_decision": "BLOCKED_EMPTY_OCR_TEXT",
            "hazards": hazards,
            "extracted_text": "",
        }

    return {
        "gate_decision": "SAFE_OCR_EXTRACTED",
        "hazards": hazards,
        "extracted_text": text,
    }


def _resolve_embedded_media_ocr(
    media_blobs: list[bytes],
    content_parts: list[str],
    hazards: dict[str, Any],
    ocr_engine: OcrEngine | None,
    mode_prefix: str,
) -> dict[str, Any]:
    """Handle embedded raster images inside OOXML (.docx / .xlsx) uniformly."""
    if ocr_engine is None:
        return {
            "gate_decision": "BLOCKED_EMBEDDED_IMAGES",
            "hazards": hazards,
            "extracted_text": "",
        }

    valid_imgs = []
    try:
        for blob in media_blobs:
            norm_im = ocr_engine.normalize_image_bytes(blob)
            if norm_im is not None:
                valid_imgs.append(norm_im)
    except ValueError:
        return {
            "gate_decision": "BLOCKED_OCR_FAILED",
            "hazards": hazards,
            "extracted_text": "",
        }

    if not valid_imgs:
        if not "".join(content_parts).strip():
            return {
                "gate_decision": "BLOCKED_EMPTY_OCR_TEXT",
                "hazards": hazards,
                "extracted_text": "",
            }
        hazards.update(
            {
                "ocr_used": False,
                "ocr_engine": "ocria-nano-1.5",
                "ocr_mode": f"{mode_prefix}_no_raster_text",
                "images_ocr_count": 0,
                "ocr_ms": 0.0,
            }
        )
        return {
            "gate_decision": "SAFE_OCR_EXTRACTED",
            "hazards": hazards,
            "extracted_text": "\n\n".join(content_parts),
        }

    try:
        ocr_text, ocr_ms = ocr_engine.ocr_images(valid_imgs)
    except Exception:
        return {
            "gate_decision": "BLOCKED_OCR_FAILED",
            "hazards": hazards,
            "extracted_text": "",
        }

    if ocr_text.strip():
        content_parts.append(f"=== OCR_EMBEDDED_MEDIA ===\n{ocr_text}")

    if not "".join(content_parts).strip():
        return {
            "gate_decision": "BLOCKED_EMPTY_OCR_TEXT",
            "hazards": hazards,
            "extracted_text": "",
        }

    hazards.update(
        {
            "ocr_used": True,
            "ocr_engine": "ocria-nano-1.5",
            "ocr_mode": mode_prefix,
            "images_ocr_count": len(valid_imgs),
            "ocr_ms": ocr_ms,
        }
    )
    return {
        "gate_decision": "SAFE_OCR_EXTRACTED",
        "hazards": hazards,
        "extracted_text": "\n\n".join(content_parts),
    }


def inspect_and_extract_docx(
    data: bytes, ocr_engine: OcrEngine | None = None
) -> dict[str, Any]:
    """Audit DOCX hazards (metadata, comments, deletions, secret links, media) and OCR raster images."""
    hazards: dict[str, Any] = {
        "stripped_metadata_keys": [],
        "stripped_deleted_count": 0,
        "stripped_comments_count": 0,
        "stripped_secret_hyperlinks_count": 0,
        "embedded_media_count": 0,
        "ignored_xml_parts": [],
        "ocr_used": False,
    }
    content_parts: list[str] = []
    media_blobs: list[bytes] = []
    unsupported_media_count = 0

    try:
        zf = zipfile.ZipFile(io.BytesIO(data), "r")
    except zipfile.BadZipFile as exc:
        raise DocumentFormatError("Invalid DOCX archive") from exc

    with zf:
        infos = sorted(zf.infolist(), key=lambda i: i.filename)
        total_uncompressed = 0
        allowed_re = re.compile(r"^word/(?:document|header\d*|footer\d*|footnotes|endnotes)\.xml$")

        def _read_bounded(name: str) -> bytes:
            nonlocal total_uncompressed
            raw = zf.read(name)
            total_uncompressed += len(raw)
            if total_uncompressed > MAX_DOCX_UNCOMPRESSED_BYTES:
                raise DocumentFormatError("DOCX uncompressed content exceeds 20 MiB limit")
            return raw

        for info in infos:
            name = info.filename
            if info.file_size > MAX_DOCX_UNCOMPRESSED_BYTES:
                raise DocumentFormatError(f"DOCX entry too large: {name}")

            if name.startswith("word/media/") and not info.is_dir():
                raw_media = _read_bounded(name)
                hazards["embedded_media_count"] += 1
                if Path(name).suffix.lower() in DOCX_RASTER_EXTENSIONS:
                    media_blobs.append(raw_media)
                else:
                    unsupported_media_count += 1
                continue

            if name.startswith("docProps/") and name.endswith(".xml"):
                root = _check_safe_xml_bytes(_read_bounded(name), name)
                for elem in root.iter():
                    if elem.text and elem.text.strip():
                        short_tag = elem.tag.split("}")[-1]
                        hazards["stripped_metadata_keys"].append(f"{name}:{short_tag}")
                continue

            if name.endswith(".rels"):
                root = _check_safe_xml_bytes(_read_bounded(name), name)
                for rel in root:
                    target = rel.attrib.get("Target", "")
                    if target.startswith(("http://", "https://")) and r2.extract_regex_spans(target):
                        hazards["stripped_secret_hyperlinks_count"] += 1
                continue

            if name == "word/comments.xml":
                c_root = _check_safe_xml_bytes(_read_bounded(name), name)
                hazards["stripped_comments_count"] = len(list(c_root.iter(f"{{{W_NS}}}comment")))
                hazards["ignored_xml_parts"].append(name)
                continue

            if name.startswith("word/") and name.endswith(".xml"):
                if not allowed_re.match(name):
                    hazards["ignored_xml_parts"].append(name)
                    continue
                root = _check_safe_xml_bytes(_read_bounded(name), name)
                for dt in root.iter(f"{{{W_NS}}}delText"):
                    if dt.text and dt.text.strip():
                        hazards["stripped_deleted_count"] += 1

                lines: list[str] = []
                body = root.find(f"{{{W_NS}}}body")
                container = body if body is not None else root
                for child in container:
                    if child.tag == f"{{{W_NS}}}p":
                        txt = _extract_p_visible_text(child)
                        if txt:
                            lines.append(txt)
                    elif child.tag == f"{{{W_NS}}}tbl":
                        for tr in child.findall(f"{{{W_NS}}}tr"):
                            cells = [
                                " ".join(
                                    _extract_p_visible_text(p)
                                    for p in tc.findall(f"{{{W_NS}}}p")
                                    if _extract_p_visible_text(p)
                                )
                                for tc in tr.findall(f"{{{W_NS}}}tc")
                            ]
                            if any(cells):
                                lines.append("| " + " | ".join(cells) + " |")
                if lines:
                    content_parts.append(f"=== {name} ===\n" + "\n".join(lines))

    if unsupported_media_count > 0:
        return {
            "gate_decision": "BLOCKED_UNSUPPORTED_EMBEDDED_MEDIA",
            "hazards": hazards,
            "extracted_text": "",
        }

    if len(media_blobs) > MAX_DOCX_EMBEDDED_IMAGES:
        return {
            "gate_decision": "BLOCKED_EMBEDDED_MEDIA_LIMIT_EXCEEDED",
            "hazards": hazards,
            "extracted_text": "",
        }

    if len(media_blobs) > 0:
        return _resolve_embedded_media_ocr(media_blobs, content_parts, hazards, ocr_engine, "docx_media")

    gate = "SAFE_TEXT_EXTRACTED" if "".join(content_parts).strip() else "BLOCKED_EMPTY_TEXT_LAYER"
    return {
        "gate_decision": gate,
        "hazards": hazards,
        "extracted_text": "\n\n".join(content_parts) if gate == "SAFE_TEXT_EXTRACTED" else "",
    }


def _format_xlsx_cell(val: Any) -> str:
    if val is None:
        return ""
    if isinstance(val, bool):
        return str(val)
    if isinstance(val, int):
        return str(val)
    if isinstance(val, float):
        return str(int(val)) if val.is_integer() else str(val)
    if isinstance(val, (datetime.datetime, datetime.date, datetime.time)):
        return val.isoformat()
    return " ".join(str(val).splitlines()).strip()


def inspect_and_extract_xlsx(
    data: bytes, ocr_engine: OcrEngine | None = None
) -> dict[str, Any]:
    """Audit XLSX hazards (XXE, zip-bomb, metadata, comments, links, media) and extract sheets."""
    hazards: dict[str, Any] = {
        "stripped_metadata_keys": [],
        "stripped_comments_count": 0,
        "stripped_secret_hyperlinks_count": 0,
        "embedded_media_count": 0,
        "sheets_count": 0,
        "cells_count": 0,
        "ocr_used": False,
    }
    media_blobs: list[bytes] = []
    unsupported_media_count = 0

    try:
        zf = zipfile.ZipFile(io.BytesIO(data), "r")
    except zipfile.BadZipFile as exc:
        raise DocumentFormatError("Invalid XLSX archive") from exc

    with zf:
        infos = sorted(zf.infolist(), key=lambda i: i.filename)
        total_uncompressed = 0

        def _read_bounded(name: str) -> bytes:
            nonlocal total_uncompressed
            raw = zf.read(name)
            total_uncompressed += len(raw)
            if total_uncompressed > MAX_XLSX_UNCOMPRESSED_BYTES:
                raise DocumentFormatError("XLSX uncompressed content exceeds 20 MiB limit")
            return raw

        for info in infos:
            name = info.filename
            if info.file_size > MAX_XLSX_UNCOMPRESSED_BYTES:
                raise DocumentFormatError(f"XLSX entry too large: {name}")

            if name.startswith("xl/media/") and not info.is_dir():
                raw_media = _read_bounded(name)
                hazards["embedded_media_count"] += 1
                if Path(name).suffix.lower() in DOCX_RASTER_EXTENSIONS:
                    media_blobs.append(raw_media)
                else:
                    unsupported_media_count += 1
                continue

            if name.endswith(".rels"):
                root = _check_safe_xml_bytes(_read_bounded(name), name)
                for rel in root:
                    target = rel.attrib.get("Target", "")
                    if target.startswith(("http://", "https://")) and r2.extract_regex_spans(target):
                        hazards["stripped_secret_hyperlinks_count"] += 1
                continue

            if name.startswith("docProps/") and name.endswith(".xml"):
                root = _check_safe_xml_bytes(_read_bounded(name), name)
                for elem in root.iter():
                    if elem.text and elem.text.strip():
                        short_tag = elem.tag.split("}")[-1]
                        hazards["stripped_metadata_keys"].append(f"{name}:{short_tag}")
                continue

            if name.endswith(".xml") and not info.is_dir():
                root = _check_safe_xml_bytes(_read_bounded(name), name)
                if name.startswith(("xl/comments", "xl/threadedComments/")):
                    for elem in root.iter():
                        if elem.tag.split("}")[-1] in ("comment", "threadedComment"):
                            hazards["stripped_comments_count"] += 1

    if unsupported_media_count > 0:
        return {
            "gate_decision": "BLOCKED_UNSUPPORTED_EMBEDDED_MEDIA",
            "hazards": hazards,
            "extracted_text": "",
        }

    if len(media_blobs) > MAX_XLSX_EMBEDDED_IMAGES:
        return {
            "gate_decision": "BLOCKED_EMBEDDED_MEDIA_LIMIT_EXCEEDED",
            "hazards": hazards,
            "extracted_text": "",
        }

    content_parts: list[str] = []
    cells_count = 0
    try:
        wb = openpyxl.load_workbook(io.BytesIO(data), read_only=True, data_only=True)
    except Exception as exc:
        raise DocumentFormatError(f"Invalid XLSX workbook: {exc}") from exc

    try:
        hazards["sheets_count"] = len(wb.sheetnames)
        for sheet_name in wb.sheetnames:
            ws = wb[sheet_name]
            lines: list[str] = []
            for row in ws.iter_rows(values_only=True):
                formatted = [_format_xlsx_cell(v) for v in row]
                while formatted and formatted[-1] == "":
                    formatted.pop()
                if not any(formatted):
                    continue
                non_empty = sum(1 for c in formatted if c != "")
                cells_count += non_empty
                if cells_count > MAX_XLSX_CELLS:
                    hazards["cells_count"] = cells_count
                    hazards["max_xlsx_cells"] = MAX_XLSX_CELLS
                    return {
                        "gate_decision": "BLOCKED_XLSX_CELL_LIMIT_EXCEEDED",
                        "hazards": hazards,
                        "extracted_text": "",
                    }
                lines.append("| " + " | ".join(formatted) + " |")
            if lines:
                content_parts.append(f"=== sheet: {sheet_name} ===\n" + "\n".join(lines))
    finally:
        wb.close()

    hazards["cells_count"] = cells_count

    if len(media_blobs) > 0:
        return _resolve_embedded_media_ocr(media_blobs, content_parts, hazards, ocr_engine, "xlsx_media")

    gate = "SAFE_TEXT_EXTRACTED" if "".join(content_parts).strip() else "BLOCKED_EMPTY_TEXT_LAYER"
    return {
        "gate_decision": gate,
        "hazards": hazards,
        "extracted_text": "\n\n".join(content_parts) if gate == "SAFE_TEXT_EXTRACTED" else "",
    }


def _dedup_ocr_lines_not_in_text(text_plain: str, ocr_text: str) -> str:
    existing_lines = {" ".join(line.split()).casefold() for line in text_plain.splitlines() if line.strip()}
    plain_norm = " ".join(text_plain.split()).casefold()
    seen: set[str] = set()
    unique_lines: list[str] = []
    for raw_line in ocr_text.splitlines():
        cleaned = raw_line.strip()
        if not cleaned:
            continue
        norm_line = " ".join(cleaned.split()).casefold()
        if norm_line in existing_lines or norm_line in seen:
            continue
        if len(norm_line) >= 8 and norm_line in plain_norm:
            continue
        seen.add(norm_line)
        unique_lines.append(cleaned)
    return "\n".join(unique_lines)


def inspect_and_extract_pdf(
    data: bytes, ocr_engine: OcrEngine | None = None
) -> dict[str, Any]:
    """Audit PDF metadata & images via poppler-utils and run local OCR for scans or hybrid PDFs."""
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_root = Path(tmpdir)
        pdf_path = tmp_root / "input.pdf"
        pdf_path.write_bytes(data)

        try:
            info_raw = subprocess.run(
                ["pdfinfo", str(pdf_path)], check=True, capture_output=True, text=True, timeout=30
            ).stdout
            img_raw = subprocess.run(
                ["pdfimages", "-list", str(pdf_path)], check=True, capture_output=True, text=True, timeout=30
            ).stdout
            text_plain = subprocess.run(
                ["pdftotext", str(pdf_path), "-"], check=True, capture_output=True, text=True, timeout=30
            ).stdout
        except (subprocess.SubprocessError, OSError) as exc:
            raise DocumentFormatError(f"PDF inspection failed: {exc}") from exc

        stripped_metadata_keys: list[str] = []
        pages_total = 0
        for line in info_raw.splitlines():
            if ":" not in line:
                continue
            k, v = line.split(":", 1)
            k, v = k.strip(), v.strip()
            if k in ("Title", "Author", "Subject", "Keywords", "Creator", "Producer") and v:
                stripped_metadata_keys.append(k)
            elif k == "Pages" and v.isdigit():
                pages_total = int(v)

        img_lines = [ln for ln in img_raw.splitlines()[2:] if ln.strip()]
        images_count = len(img_lines)
        non_ws_chars = len("".join(text_plain.split()))
        hazards: dict[str, Any] = {
            "stripped_metadata_keys": stripped_metadata_keys,
            "images_count": images_count,
            "pages_total": pages_total,
            "ocr_used": False,
        }

        if images_count == 0 and non_ws_chars >= 20:
            return {
                "gate_decision": "SAFE_TEXT_EXTRACTED",
                "hazards": hazards,
                "extracted_text": text_plain,
            }

        if ocr_engine is None:
            gate = "BLOCKED_CONTAINS_IMAGES_NEEDS_LOCAL_OCR_OR_VLM" if images_count > 0 else "BLOCKED_EMPTY_TEXT_LAYER"
            return {"gate_decision": gate, "hazards": hazards, "extracted_text": ""}

        if pages_total > ocr_engine.max_pages:
            hazards["max_ocr_pages"] = ocr_engine.max_pages
            return {
                "gate_decision": "BLOCKED_OCR_PAGE_LIMIT_EXCEEDED",
                "hazards": hazards,
                "extracted_text": "",
            }

        if non_ws_chars < 20:
            try:
                ocr_text, ocr_ms = ocr_engine.ocr_pdf(pdf_path)
            except Exception:
                return {
                    "gate_decision": "BLOCKED_OCR_FAILED",
                    "hazards": hazards,
                    "extracted_text": "",
                }

            hazards.update(
                {
                    "ocr_used": True,
                    "ocr_engine": "ocria-nano-1.5",
                    "ocr_mode": "scan_pdf",
                    "ocr_pages": pages_total,
                    "ocr_ms": ocr_ms,
                }
            )
            if len("".join(ocr_text.split())) < 3:
                return {
                    "gate_decision": "BLOCKED_EMPTY_OCR_TEXT",
                    "hazards": hazards,
                    "extracted_text": "",
                }
            return {
                "gate_decision": "SAFE_OCR_EXTRACTED",
                "hazards": hazards,
                "extracted_text": ocr_text,
            }

        # Hybrid PDF (text layer + embedded images)
        img_dir = tmp_root / "extracted_imgs"
        img_dir.mkdir(exist_ok=True)
        try:
            subprocess.run(
                ["pdfimages", "-png", str(pdf_path), str(img_dir / "img")],
                check=True,
                capture_output=True,
                text=True,
                timeout=30,
            )
        except (subprocess.SubprocessError, OSError) as exc:
            raise DocumentFormatError(f"PDF image extraction failed: {exc}") from exc

        extracted_files = sorted(p for p in img_dir.iterdir() if p.is_file())
        valid_imgs = []
        exceeded_hybrid_limit = False
        try:
            for img_file in extracted_files:
                norm_im = ocr_engine.normalize_image_bytes(img_file.read_bytes())
                if norm_im is not None:
                    valid_imgs.append(norm_im)
                    if len(valid_imgs) > MAX_HYBRID_PDF_IMAGES:
                        exceeded_hybrid_limit = True
                        break
        except (ValueError, OSError):
            return {
                "gate_decision": "BLOCKED_OCR_FAILED",
                "hazards": hazards,
                "extracted_text": "",
            }

        if not valid_imgs:
            hazards.update(
                {
                    "ocr_used": False,
                    "ocr_engine": "ocria-nano-1.5",
                    "ocr_mode": "hybrid_pdf_no_raster_text",
                    "images_ocr_count": 0,
                    "ocr_ms": 0.0,
                }
            )
            return {
                "gate_decision": "SAFE_OCR_EXTRACTED",
                "hazards": hazards,
                "extracted_text": text_plain,
            }

        if exceeded_hybrid_limit:
            try:
                ocr_text, ocr_ms = ocr_engine.ocr_pdf(pdf_path)
            except Exception:
                return {
                    "gate_decision": "BLOCKED_OCR_FAILED",
                    "hazards": hazards,
                    "extracted_text": "",
                }
            extra_ocr = _dedup_ocr_lines_not_in_text(text_plain, ocr_text)
            combined = text_plain.rstrip()
            if extra_ocr:
                combined = f"{combined}\n\n=== OCR_FULLPAGE_FALLBACK ===\n{extra_ocr}"
            hazards.update(
                {
                    "ocr_used": True,
                    "ocr_engine": "ocria-nano-1.5",
                    "ocr_mode": "hybrid_pdf_fullpage",
                    "ocr_pages": pages_total,
                    "ocr_ms": ocr_ms,
                }
            )
            return {
                "gate_decision": "SAFE_OCR_EXTRACTED",
                "hazards": hazards,
                "extracted_text": combined,
            }

        try:
            ocr_text, ocr_ms = ocr_engine.ocr_images(valid_imgs)
        except Exception:
            return {
                "gate_decision": "BLOCKED_OCR_FAILED",
                "hazards": hazards,
                "extracted_text": "",
            }

        combined = text_plain.rstrip()
        if ocr_text.strip():
            combined = f"{combined}\n\n=== OCR_EMBEDDED_IMAGES ===\n{ocr_text}"
        hazards.update(
            {
                "ocr_used": True,
                "ocr_engine": "ocria-nano-1.5",
                "ocr_mode": "hybrid_pdf",
                "images_ocr_count": len(valid_imgs),
                "ocr_ms": ocr_ms,
            }
        )
        return {
            "gate_decision": "SAFE_OCR_EXTRACTED",
            "hazards": hazards,
            "extracted_text": combined,
        }


def _is_garbled_ocr_word(w: str) -> bool:
    if w.startswith(("http://", "https://", "www.")):
        return False
    has_cyr = any("А" <= c <= "я" or c in "Ёё" for c in w)
    has_lat = any("A" <= c <= "Z" or "a" <= c <= "z" for c in w)
    has_dig = any(c.isdigit() for c in w)
    if any(("\u0590" <= c <= "\u06FF") or ("\u4E00" <= c <= "\u9FFF") for c in w):
        return True
    if has_cyr and has_lat:
        return True
    case_switches = sum(1 for a, b in zip(w, w[1:]) if a.islower() and b.isupper())
    weird_punct = sum(1 for c in w if c in "{}[]<>|~^`\\")
    if (case_switches >= 2) or (case_switches >= 1 and weird_punct >= 1) or (weird_punct >= 2):
        return True
    if has_lat and has_dig and any(c.islower() for c in w) and any(c.isupper() for c in w):
        # Allow normal alphanumeric codes/names like iPhone15 or UTF8, flag mojibake like 9zzZ9 / Zz9zzzz
        if not re.fullmatch(r"[A-Za-z]+[-_]?\d+", w):
            return True
    if has_lat and len(w) >= 8 and any(c in "({@" for c in w[1:-1]) and not re.fullmatch(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", w):
        if case_switches >= 1 or weird_punct >= 1 or w.count("(") + w.count("{") >= 2:
            return True
    return False


def _compute_garbled_ocr_ratio(text: str) -> tuple[float, int]:
    """Return (max_window_garbled_ratio, total_alpha_words) to fail-closed on mojibake/rotated OCR scans."""
    alpha_chars = [ch for ch in (text or "") if ch.isalpha()]
    foreign_chars = [ch for ch in alpha_chars if ("\u0590" <= ch <= "\u06FF") or ("\u4E00" <= ch <= "\u9FFF")]
    if len(alpha_chars) >= 4 and (len(foreign_chars) / len(alpha_chars)) >= 0.30:
        return 1.0, max(len(alpha_chars), 30)
    words = [w for w in re.findall(r"[^\s]+", text or "") if len(w) >= 4 and any(ch.isalpha() for ch in w)]
    if len(words) < 25:
        return 0.0, len(words)
    flags = [1 if _is_garbled_ocr_word(w) else 0 for w in words]
    global_ratio = sum(flags) / len(words)
    max_win = global_ratio
    win = 40
    if len(flags) >= win:
        cur = sum(flags[:win])
        max_win = max(max_win, cur / win)
        for i in range(win, len(flags)):
            cur += flags[i] - flags[i - win]
            if cur / win > max_win:
                max_win = cur / win
    return max_win, len(words)


def inspect_document(
    data: bytes, filename: str, ocr_engine: OcrEngine | None = None
) -> dict[str, Any]:
    """Dispatch document extraction and safety gate by file extension."""
    if len(data) > MAX_FILE_BYTES:
        raise DocumentFormatError("File exceeds 20 MiB limit")

    ext = Path(filename or "").suffix.lower()
    if ext == ".docx":
        return inspect_and_extract_docx(data, ocr_engine=ocr_engine)
    if ext == ".xlsx":
        return inspect_and_extract_xlsx(data, ocr_engine=ocr_engine)
    res: dict[str, Any] | None = None
    if ext == ".pdf":
        res = inspect_and_extract_pdf(data, ocr_engine=ocr_engine)
    elif ext in IMAGE_EXTENSIONS:
        res = inspect_and_extract_image(data, filename, ocr_engine=ocr_engine)
    if res is not None:
        if res.get("gate_decision") == "SAFE_OCR_EXTRACTED" and (res.get("hazards") or {}).get("ocr_used"):
            ratio, n_words = _compute_garbled_ocr_ratio(str(res.get("extracted_text") or ""))
            res["hazards"]["garbled_ocr_ratio"] = round(ratio, 3)
            if n_words >= 25 and ratio >= 0.22:
                return {
                    "gate_decision": "BLOCKED_GARBLED_OCR",
                    "hazards": res["hazards"],
                    "extracted_text": "",
                }
        return res
    if ext in (".txt", ".md", ".eml"):
        text = data.decode("utf-8", errors="replace")
        gate = "SAFE_TEXT_EXTRACTED" if text.strip() else "BLOCKED_EMPTY_TEXT_LAYER"
        return {
            "gate_decision": gate,
            "hazards": {"ocr_used": False},
            "extracted_text": text if gate == "SAFE_TEXT_EXTRACTED" else "",
        }
    raise DocumentFormatError(
        f"Unsupported file extension: {ext!r}. "
        "Allowed: .docx, .xlsx, .pdf, .txt, .md, .eml, .jpg, .jpeg, .png, .webp, .tif, .tiff, .bmp"
    )
