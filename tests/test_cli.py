"""Unit tests for privacy_guard.cli (mock HTTP gateway, mock CDP, path policy, fail-closed)."""
from __future__ import annotations

import contextlib
import io
import json
import os
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

from privacy_guard import cli as pg


class _MockGatewayHandler(BaseHTTPRequestHandler):
    status_code = 200
    next_doc_response: dict | None = None

    def log_message(self, _format: str, *_args) -> None:
        return

    def do_GET(self) -> None:
        if self.path == "/health":
            payload = {
                "status": "ok",
                "ner_ready": True,
                "llm_ready": True,
                "ocr_ready": True,
                "cbx_ready": True,
            }
            self._send_json(200, payload)
            return
        self._send_json(404, {"detail": "not found"})

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length)
        if self.status_code != 200:
            self._send_json(self.status_code, {"detail": "backend unavailable"})
            return
        if self.path == "/v1/redact":
            req = json.loads(body.decode("utf-8"))
            txt = req["text"]
            redacted = txt.replace("SecretPass!9", "[PASSWORD_1]").replace("user@example.org", "[EMAIL_1]")
            self._send_json(
                200,
                {
                    "redacted_text": redacted,
                    "vault": {"[PASSWORD_1]": "SecretPass!9", "[EMAIL_1]": "user@example.org"},
                    "mode_requested": req.get("mode", "auto"),
                    "mode_used": req.get("mode", "auto"),
                    "strict_profile": False,
                    "strict_triggers": [],
                    "escalation_reasons": [],
                    "stats": {"total_wall_ms": 12.3, "raw_chunks": ["SHOULD_BE_STRIPPED"]},
                },
            )
            return
        if self.path == "/v1/redact-document":
            resp = self.next_doc_response or {
                "gate_decision": "SAFE_TEXT_EXTRACTED",
                "redacted_text": "Clean [PERSON_1]",
                "vault": {"[PERSON_1]": "Alice"},
                "mode_requested": "auto",
                "mode_used": "deep",
                "strict_profile": False,
                "strict_triggers": [],
                "escalation_reasons": ["rich_document"],
                "hazards": {"ocr_used": False},
                "stats": {"total_wall_ms": 42.0},
            }
            self._send_json(200, resp)
            return
        if self.path == "/v1/demask":
            req = json.loads(body.decode("utf-8"))
            out = req["text"]
            for k, v in req.get("vault", {}).items():
                out = out.replace(k, v)
            self._send_json(200, {"text": out})
            return
        self._send_json(404, {"detail": "not found"})

    def _send_json(self, code: int, payload: dict) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class PrivacyGuardCliTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _MockGatewayHandler)
        cls.base_url = f"http://127.0.0.1:{cls.server.server_address[1]}"
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self) -> None:
        _MockGatewayHandler.status_code = 200
        _MockGatewayHandler.next_doc_response = None

    def _run_cli(self, argv: list[str]) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = pg.main(argv)
        return rc, out.getvalue(), err.getvalue()

    def test_health_and_redact_hides_vault_and_raw_chunks(self) -> None:
        rc, out, _ = self._run_cli(["--url", self.base_url, "health", "--json"])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(out)["status"], "ok")

        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "mail.txt"
            vault = Path(td) / "pg-vault.json"
            src.write_text("From user@example.org, pass: SecretPass!9", encoding="utf-8")
            rc, out, _ = self._run_cli(
                ["--url", self.base_url, "redact", "--file", str(src), "--vault-out", str(vault), "--json"]
            )
            self.assertEqual(rc, 0)
            self.assertNotIn("SecretPass!9", out)
            self.assertNotIn("SHOULD_BE_STRIPPED", out)
            self.assertEqual(os.stat(vault).st_mode & 0o777, 0o600)

            restored_file = Path(td) / "restored.txt"
            masked_file = Path(td) / "masked.txt"
            masked_file.write_text(json.loads(out)["redacted_text"], encoding="utf-8")
            rc_d, out_d, _ = self._run_cli(
                [
                    "--url",
                    self.base_url,
                    "demask",
                    "--vault",
                    str(vault),
                    "--file",
                    str(masked_file),
                    "--out",
                    str(restored_file),
                    "--json",
                ]
            )
            self.assertEqual(rc_d, 0)
            self.assertNotIn("SecretPass!9", out_d)
            self.assertIn("SecretPass!9", restored_file.read_text(encoding="utf-8"))

    def test_fail_closed_on_503_and_blocked_doc_gate(self) -> None:
        _MockGatewayHandler.status_code = 503
        with tempfile.TemporaryDirectory() as td:
            f = Path(td) / "a.txt"
            f.write_text("hello", encoding="utf-8")
            rc, out, _ = self._run_cli(["--url", self.base_url, "redact", "--file", str(f), "--json"])
            self.assertEqual(rc, 1)
            self.assertEqual(out.strip(), "")

        _MockGatewayHandler.status_code = 200
        _MockGatewayHandler.next_doc_response = {
            "gate_decision": "BLOCKED_GARBLED_OCR",
            "redacted_text": "",
            "vault": {},
            "mode_requested": "auto",
            "mode_used": "blocked",
            "hazards": {"garbled_ocr_ratio": 0.61},
            "stats": {},
        }
        with tempfile.TemporaryDirectory() as td:
            pdf = Path(td) / "bad.pdf"
            pdf.write_bytes(b"%PDF-1.4\n")
            rc, out, _ = self._run_cli(["--url", self.base_url, "redact-doc", str(pdf), "--json"])
            self.assertEqual(rc, 3)
            self.assertEqual(json.loads(out)["gate_decision"], "BLOCKED_GARBLED_OCR")

    def test_check_path_exit_codes_and_guarded_marker(self) -> None:
        example_policy = Path(__file__).resolve().parent.parent / "hooks" / "privacy-paths.example.json"
        with tempfile.TemporaryDirectory() as td:
            gdir = Path(td) / "private"
            gdir.mkdir()
            (gdir / ".guarded").write_text("deep\n", encoding="utf-8")
            gfile = gdir / "doc.txt"
            gfile.write_text("hi", encoding="utf-8")
            env_file = Path(td) / ".env"
            env_file.write_text("KEY=1\n", encoding="utf-8")

            rc_g, out_g, _ = self._run_cli(["check-path", str(gfile), "--policy", str(example_policy), "--json"])
            self.assertEqual(rc_g, 10)
            self.assertEqual(json.loads(out_g)["mode"], "deep")

            rc_d, _, _ = self._run_cli(["check-path", str(env_file), "--policy", str(example_policy), "--json"])
            self.assertEqual(rc_d, 20)

    def test_read_cdp_page_blocks_telegram_and_strips_query(self) -> None:
        with mock.patch.object(
            pg,
            "_eval_cdp",
            return_value={
                "url": "https://shop.example.org/orders?token=secret123",
                "title": "My Orders",
                "text": "Order from user@example.org",
                "truncated": False,
            },
        ):
            rc, out, _ = self._run_cli(["--url", self.base_url, "read-cdp-page", "--cdp", "9222", "--json"])
            self.assertEqual(rc, 0)
            data = json.loads(out)
            self.assertEqual(data["url"], "https://shop.example.org/orders")
            self.assertNotIn("secret123", out)
            self.assertNotIn("user@example.org", out)

        rc_tg, _, _ = self._run_cli(
            ["--url", self.base_url, "read-cdp-page", "--tab-url-prefix", "https://web.telegram.org"]
        )
        self.assertEqual(rc_tg, 2)


if __name__ == "__main__":
    unittest.main()
