"""Unit tests for privacy_guard.auditor Anti-Leak Guard and ledger invariants."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from privacy_guard import auditor as mod


class AuditorTests(unittest.TestCase):
    def test_structural_mask_hides_all_chars(self) -> None:
        masked = mod.structural_mask("Паспорт №\n482917 ОУФМС г. Краснодар +7-916-555-01-99")
        self.assertEqual(masked, "Яяяяяяя №\n999999 ЯЯЯЯЯ я. Яяяяяяяяя +9-999-999-99-99")
        for secret in ("482917", "Краснодар", "916", "555"):
            self.assertNotIn(secret, masked)

    def test_blocks_echoed_digits_and_respaced_phone(self) -> None:
        src = "Мой номер +7 (916) 555-01-99 и паспорт 482917"
        finding = {
            "category": "phone",
            "severity": "high",
            "raw_snippet": "+7 (916) 555-01-99",
            "pattern_hint": "Номер телефона в формате +7 916 555 01 99",
            "synthetic_repro": "Позвони на 89165550199",
        }
        safe = mod.sanitize_finding_for_safe_summary(finding, src)
        self.assertNotIn("raw_snippet", safe)
        self.assertEqual(safe["pattern_hint"], "[STRIPPED_DIGIT_OVERLAP]")
        self.assertEqual(safe["synthetic_repro"], "[STRIPPED_DIGIT_OVERLAP]")
        self.assertEqual(len(safe["guard_stripped"]), 2)

    def test_blocks_echoed_surname_and_secret_token(self) -> None:
        src = "Получатель: Кузнецова Елена; токен ghp_RealSecretToken9876543210abcdef"
        safe_name = mod.sanitize_finding_for_safe_summary(
            {
                "category": "person_name",
                "severity": "high",
                "raw_snippet": "Кузнецова Елена",
                "pattern_hint": "ФИО получателя Кузнецовой без маскировки",
                "synthetic_repro": "Получатель: Кузнецова Анна",
            },
            src,
        )
        self.assertEqual(safe_name["pattern_hint"], "[STRIPPED_TOKEN_OVERLAP]")
        self.assertEqual(safe_name["synthetic_repro"], "[STRIPPED_TOKEN_OVERLAP]")

        safe_tok = mod.sanitize_finding_for_safe_summary(
            {
                "category": "secret_or_token",
                "severity": "high",
                "raw_snippet": "ghp_RealSecretToken9876543210abcdef",
                "pattern_hint": "GitHub токен ghp_RealSecretToken...",
                "synthetic_repro": "Токен: ghp_RealSecretToken0000000000000000",
            },
            src,
        )
        self.assertEqual(safe_tok["pattern_hint"], "[STRIPPED_SECRET_OVERLAP]")
        self.assertEqual(safe_tok["synthetic_repro"], "[STRIPPED_SECRET_OVERLAP]")

    def test_allows_clean_synthetic_repro_and_ledger_roundtrip(self) -> None:
        src = "Паспорт | №\n482917\nВыдан: ТП В Г. КРАСНОДАРЕ ОУФМС"
        safe = mod.sanitize_finding_for_safe_summary(
            {
                "category": "passport_number",
                "severity": "high",
                "raw_snippet": "№\n482917",
                "pattern_hint": "6-значный номер паспорта на отдельной строке после знака №",
                "synthetic_repro": "Паспорт | №\n123456",
            },
            src,
        )
        self.assertEqual(safe["guard_stripped"], [])
        self.assertEqual(safe["structural_mask"], "№\n999999")
        self.assertIn("123456", safe["synthetic_repro"])

        with tempfile.TemporaryDirectory() as td:
            lp = Path(td) / "ledger.json"
            led = mod.load_ledger(lp)
            k = mod.ledger_msg_key("User@Example.org ", " message/123 ")
            self.assertEqual(k, "user@example.org:message/123")
            led["messages"][k] = {"run_id": "test1"}
            mod.save_ledger(lp, led)
            reloaded = mod.load_ledger(lp)
            self.assertIn("user@example.org:message/123", reloaded["messages"])

    def test_marketplace_targets_exclude_payment_urls(self) -> None:
        for mp, pages in mod.DEFAULT_MARKETPLACE_PAGES.items():
            for _slug, url in pages:
                low = url.lower()
                for forbidden in ("wallet", "bank", "pay", "card", "finance"):
                    self.assertNotIn(forbidden, low, f"Forbidden segment {forbidden} in {mp}: {url}")


if __name__ == "__main__":
    unittest.main()
