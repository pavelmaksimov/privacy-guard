"""Unit tests for privacy_guard.redactor (pure stdlib core engine)."""
from __future__ import annotations

import unittest

from privacy_guard import redactor as r2


class RedactorCoreTests(unittest.TestCase):
    def test_secrets_urls_passwords_and_demask_roundtrip(self) -> None:
        sample = (
            "User Key: u1a2b3c4d5e6f7g8h9j0k1m2n3p4q5\n"
            "Email: alice.smith@example.org\n"
            "Пароль:\nAbC12deF9*#\n"
            "Private: https://portal.example.org/orders/550e8400-e29b-41d4-a716-446655440000/view\n"
            "Public: https://docs.example.org/rules/\n"
            "Заказ ORD-11820, сумма 34 990 руб."
        )
        spans = r2.extract_regex_spans(sample)
        res = r2.align_and_redact(sample, spans, [])
        for leak in (
            "u1a2b3c4d5e6f7g8h9j0k1m2n3p4q5",
            "alice.smith@example.org",
            "AbC12deF9*#",
            "550e8400-e29b-41d4-a716-446655440000",
        ):
            self.assertNotIn(leak, res.redacted_text)
        self.assertIn("https://docs.example.org/rules/", res.redacted_text)
        self.assertIn("ORD-11820", res.redacted_text)
        self.assertIn("34 990", res.redacted_text)
        self.assertEqual(r2.demask(res.redacted_text, res.vault), sample)

    def test_tabular_interleaved_and_rzd_6digit_passports(self) -> None:
        sample = (
            "Паспортные данные страхователя\n"
            "Серия\n4512\n"
            "номер\nE-mail *\n\n654321\n"
            "Билет № 12 345 678 901 234\n"
            "071ГА 09К Москва - Казань 4518 Иванов Иван Иванович 778899\n"
            "Договор № 1234-5678, диспетчер 12-34-56, служба 123-456\n"
            "Сумма вычета\n1500.00\n250000.00\n"
            "Вложение: a1b2c3d4-e5f6\n-4789-a012-1234567890ab.pdf\n"
            "Заказ ORD-11820, оклад 140000 руб."
        )
        spans = r2.extract_regex_spans(sample)
        # Simulate NER catching person name in the RZD ticket row
        idx = sample.index("Иванов Иван Иванович")
        spans.append(r2.Span(idx, idx + len("Иванов Иван Иванович"), "Иванов Иван Иванович", "PERSON", "pii_guard"))
        res = r2.align_and_redact(sample, spans, [])
        for leak in (
            "4512",
            "654321",
            "12 345 678 901 234",
            "4518",
            "778899",
            "1234-5678",
            "12-34-56",
            "123-456",
            "250000.00",
            "1234567890ab",
        ):
            self.assertNotIn(leak, res.redacted_text, f"Leaked {leak!r} in:\n{res.redacted_text}")
        self.assertIn("ORD-11820", res.redacted_text)
        self.assertIn("140000", res.redacted_text)
        self.assertEqual(r2.demask(res.redacted_text, res.vault), sample)

    def test_tabular_6digit_passport_without_passport_word(self) -> None:
        sample = (
            "Страхователь (Заёмщик)\n"
            "Серия\n4512\n"
            "номер\nE-mail *\n\n654321\n"
            "Заказ ORD-11820, сумма 250000 руб."
        )
        res = r2.align_and_redact(sample, r2.extract_regex_spans(sample), [])
        self.assertNotIn("4512", res.redacted_text)
        self.assertNotIn("654321", res.redacted_text)
        self.assertIn("ORD-11820", res.redacted_text)
        self.assertIn("250000", res.redacted_text)
        self.assertEqual(r2.demask(res.redacted_text, res.vault), sample)

    def test_marketplace_pickup_codes_tracking_and_mortgage_agreement(self) -> None:
        sample = (
            "Ozon: 1234 5678 * 9012 — код для получений в ПВЗ. "
            "Avito трек P05 987 654 321 и 801 987 654 30500. "
            "По ипотечному договору № ИП-99210/25.\n"
            "Свидетельство о браке І-МЮ №654321.\n"
            "=== OCR_EMBEDDED_IMAGES ===\n0987654321098\nЗаказ ORD-11820."
        )
        res = r2.align_and_redact(sample, r2.extract_regex_spans(sample), [])
        for leak in ("1234 5678 * 9012", "P05 987 654 321", "801 987 654 30500", "ИП-99210/25", "І-МЮ №654321", "0987654321098"):
            self.assertNotIn(leak, res.redacted_text, f"Leaked {leak!r}")
        self.assertIn("ORD-11820", res.redacted_text)
        self.assertEqual(r2.demask(res.redacted_text, res.vault), sample)

    def test_fuzzy_alignment_transliteration_and_homoglyphs(self) -> None:
        sample = "Договор с Иваном Петровым (Ivan Petrov). Код входа: 4829, артикул SKU-482910."
        spans = r2.extract_regex_spans(sample)
        res = r2.align_and_redact(
            sample,
            spans,
            [{"text": "Иван Петров", "category": "PERSON"}],
        )
        self.assertNotIn("Иваном Петровым", res.redacted_text)
        self.assertNotIn("Ivan Petrov", res.redacted_text)
        self.assertNotIn("4829,", res.redacted_text)
        self.assertIn("SKU-482910", res.redacted_text)
        self.assertEqual(r2.demask(res.redacted_text, res.vault), sample)

    def test_validators_luhn_snils_and_business_code_protection(self) -> None:
        self.assertTrue(r2.luhn_valid("4242424242424242"))
        self.assertFalse(r2.luhn_valid("4242424242424243"))
        self.assertTrue(r2.snils_valid("11223344595"))
        self.assertFalse(r2.snils_valid("11223344599"))
        # LLM trying to over-redact ORD-11820 or echo [PERSON_1] must be rejected
        sample = "Заказ ORD-11820 от [PERSON_1] готов."
        res = r2.align_and_redact(
            sample,
            [],
            [
                {"text": "ORD-11820", "category": "SECRET"},
                {"text": "[PERSON_1]", "category": "PERSON"},
                {"text": "example.org", "category": "EMAIL"},
            ],
        )
        self.assertEqual(res.redacted_text, sample)


if __name__ == "__main__":
    unittest.main()
