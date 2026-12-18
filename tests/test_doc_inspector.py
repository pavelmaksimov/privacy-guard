"""Unit tests for privacy_guard.doc_inspector (OOXML hazards, XXE, garbled OCR gate)."""
from __future__ import annotations

import io
import unittest
import zipfile

from privacy_guard import doc_inspector as di


def _make_docx_bytes(doc_xml: str, extra_files: dict[str, bytes] | None = None) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("word/document.xml", doc_xml.encode("utf-8"))
        for name, data in (extra_files or {}).items():
            zf.writestr(name, data)
    return buf.getvalue()


class DocInspectorTests(unittest.TestCase):
    def test_docx_strips_deleted_text_comments_and_metadata(self) -> None:
        w = di.W_NS
        xml = (
            f'<w:document xmlns:w="{w}"><w:body>'
            f"<w:p><w:r><w:t>Visible text</w:t></w:r>"
            f"<w:del><w:r><w:delText>DeletedSecret123</w:delText></w:r></w:del></w:p>"
            f"</w:body></w:document>"
        )
        props = b'<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:creator>SecretAuthor</dc:creator></cp:coreProperties>'
        comments = f'<w:comments xmlns:w="{w}"><w:comment><w:p><w:r><w:t>HiddenComment</w:t></w:r></w:p></w:comment></w:comments>'.encode()
        raw = _make_docx_bytes(xml, {"docProps/core.xml": props, "word/comments.xml": comments})
        res = di.inspect_document(raw, "sample.docx")
        self.assertEqual(res["gate_decision"], "SAFE_TEXT_EXTRACTED")
        self.assertIn("Visible text", res["extracted_text"])
        self.assertNotIn("DeletedSecret123", res["extracted_text"])
        self.assertNotIn("HiddenComment", res["extracted_text"])
        self.assertEqual(res["hazards"]["stripped_deleted_count"], 1)
        self.assertEqual(res["hazards"]["stripped_comments_count"], 1)
        self.assertTrue(res["hazards"]["stripped_metadata_keys"])

    def test_docx_rejects_xxe_entity(self) -> None:
        xxe = '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><w:document/>'
        raw = _make_docx_bytes(xxe)
        with self.assertRaises(di.DocumentFormatError):
            di.inspect_document(raw, "evil.docx")

    def test_docx_blocks_unsupported_embedded_media(self) -> None:
        w = di.W_NS
        xml = f'<w:document xmlns:w="{w}"><w:body><w:p><w:r><w:t>Hello</w:t></w:r></w:p></w:body></w:document>'
        raw = _make_docx_bytes(xml, {"word/media/image1.emf": b"\x01\x00\x00\x00"})
        res = di.inspect_document(raw, "vector.docx")
        self.assertEqual(res["gate_decision"], "BLOCKED_UNSUPPORTED_EMBEDDED_MEDIA")
        self.assertEqual(res["extracted_text"], "")

    def test_garbled_ocr_gate_catches_mojibake_and_short_foreign_hallucination(self) -> None:
        ratio_heb, n_heb = di._compute_garbled_ocr_ratio("יהל האב")
        self.assertGreaterEqual(ratio_heb, 0.99)
        self.assertGreaterEqual(n_heb, 30)

        mojibake = "Zzzzzzzzzz Zz9zzzzZzZz9z zzzzz 9zzZ9 (ZzZzzzz[z Z{z 99999\\999/9z99z " * 8
        ratio_moj, n_moj = di._compute_garbled_ocr_ratio(mojibake)
        self.assertGreaterEqual(ratio_moj, 0.22)
        self.assertGreaterEqual(n_moj, 25)

        clean = (
            "Договор оказания услуг между двумя организациями в Москве. "
            "Все расчёты осуществляются в рублях в течение десяти рабочих дней. "
            "Technical note: UTF8 and iPhone15 identifiers stay valid. "
        ) * 3
        ratio_clean, _ = di._compute_garbled_ocr_ratio(clean)
        self.assertLess(ratio_clean, 0.05)

    def test_plain_text_and_unsupported_ext(self) -> None:
        ok = di.inspect_document(b"Hello plain text", "note.txt")
        self.assertEqual(ok["gate_decision"], "SAFE_TEXT_EXTRACTED")
        empty = di.inspect_document(b"   \n  ", "empty.txt")
        self.assertEqual(empty["gate_decision"], "BLOCKED_EMPTY_TEXT_LAYER")
        with self.assertRaises(di.DocumentFormatError):
            di.inspect_document(b"data", "archive.zip")


if __name__ == "__main__":
    unittest.main()
