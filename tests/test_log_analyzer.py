"""Testes unitários para o analisador offline scripts/log_analyzer.py."""

from __future__ import annotations

import ast
import csv
import json
from pathlib import Path
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
EXAMPLES_DIR = REPO_ROOT / "logs" / "examples"

if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import log_analyzer  # noqa: E402


class TestLogAnalyzerSecurityAndParsing(unittest.TestCase):
    """Valida garantias de segurança, sanitização, parsers e exportação."""

    def test_no_offensive_or_network_imports(self) -> None:
        """Garante estaticamente que log_analyzer.py é 100% offline e não executa comandos."""
        source = (SCRIPTS_DIR / "log_analyzer.py").read_text(encoding="utf-8")
        tree = ast.parse(source)
        forbidden = {
            "subprocess",
            "socket",
            "urllib",
            "http",
            "ftplib",
            "requests",
            "paramiko",
            "pty",
        }
        found_imports: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    found_imports.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                found_imports.add(node.module.split(".")[0])

        self.assertTrue(
            found_imports.isdisjoint(forbidden),
            f"Importações proibidas detectadas: {found_imports & forbidden}",
        )

    def test_sanitize_line_masks_secrets(self) -> None:
        """Verifica mascaramento de senhas, cookies, tokens e cabeçalhos de autorização."""
        samples = [
            (
                "ACCOUNT FOUND: [ftp] Host: 192.168.56.101 User: demo Password: SYNTHETIC_SECRET_VALUE [SUCCESS]",
                "SYNTHETIC_SECRET_VALUE",
            ),
            (
                "Set-Cookie: PHPSESSID=SYNTHETIC_COOKIE_ABC123; path=/; HttpOnly",
                "SYNTHETIC_COOKIE_ABC123",
            ),
            (
                "Cookie: security=low; PHPSESSID=SYNTHETIC_SESS_999",
                "SYNTHETIC_SESS_999",
            ),
            (
                "Authorization: Bearer SYNTHETIC_JWT_TOKEN_XYZ",
                "SYNTHETIC_JWT_TOKEN_XYZ",
            ),
            (
                "WARNING: failed check user_token=SYNTHETIC_CSRF_456 on login",
                "SYNTHETIC_CSRF_456",
            ),
        ]

        for raw, secret in samples:
            sanitized, changed = log_analyzer.sanitize_line(raw)
            self.assertTrue(changed, f"Deveria ter sanitizado: {raw}")
            self.assertNotIn(secret, sanitized)
            self.assertIn(log_analyzer.REDACTED, sanitized)

    def test_analyze_examples_directory(self) -> None:
        """Testa a análise completa sobre os logs sintéticos em logs/examples/."""
        files = log_analyzer.collect_input_files(EXAMPLES_DIR)
        self.assertEqual(len(files), 5)

        report = log_analyzer.analyze_paths(files)

        self.assertEqual(len(report.files_processed), 5)
        self.assertEqual(len(report.nmap_services), 6)
        self.assertEqual(len(report.enum4linux_records), 1)

        enum_rec = report.enum4linux_records[0]
        self.assertEqual(enum_rec.target, "192.168.56.101")
        self.assertEqual(enum_rec.workgroup, "WORKGROUP")
        self.assertTrue(enum_rec.null_session_detected)
        self.assertEqual(len(enum_rec.users), 3)
        self.assertEqual(len(enum_rec.shares), 3)

        # Verifica classificação obrigatória de validação independente e falsos positivos
        self.assertEqual(len(report.medusa_findings), 5)
        by_user = {}
        for item in report.medusa_findings:
            by_user.setdefault(item.user, []).append(item)

        self.assertEqual(by_user["lab_ftp_user"][0].validation_status, "PENDENTE_VALIDACAO_INDEPENDENTE")
        self.assertEqual(by_user["lab_smb_user"][0].validation_status, "PENDENTE_VALIDACAO_INDEPENDENTE")
        self.assertEqual(by_user["lab_guest_check"][0].validation_status, "SUSPEITA_FALSO_POSITIVO")
        self.assertEqual(len(by_user["lab_web_user"]), 2)
        for web_item in by_user["lab_web_user"]:
            self.assertEqual(web_item.validation_status, "SUSPEITA_FALSO_POSITIVO")

        # Deve gerar alertas de múltiplos sucessos, guest e erro de conexão/timeout
        self.assertGreaterEqual(len(report.false_positive_alerts), 3)

    def test_cli_exports_markdown_json_csv_without_leaking_secrets(self) -> None:
        """Valida exportação em Markdown, JSON e CSV garantindo sanitização de saída."""
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            raw_log = tmp_dir / "medusa_temp.log"
            raw_log.write_text(
                "\n".join(
                    [
                        "Medusa v2.3 [http://www.foofus.net]",
                        "WARNING: Cookie: PHPSESSID=TEMP_SECRET_COOKIE_001",
                        "ACCOUNT FOUND: [ftp] Host: 192.168.56.101 User: lab_user Password: TEMP_SECRET_PASSWORD_002 [SUCCESS]",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )

            md_out = tmp_dir / "out.md"
            json_out = tmp_dir / "out.json"
            csv_out = tmp_dir / "out.csv"

            self.assertEqual(
                log_analyzer.main(["--input", str(raw_log), "--output", str(md_out), "--format", "markdown", "--quiet"]),
                0,
            )
            self.assertEqual(
                log_analyzer.main(["--input", str(raw_log), "--output", str(json_out), "--format", "json", "--quiet"]),
                0,
            )
            self.assertEqual(
                log_analyzer.main(["--input", str(raw_log), "--output", str(csv_out), "--format", "csv", "--quiet"]),
                0,
            )

            md_text = md_out.read_text(encoding="utf-8")
            self.assertNotIn("TEMP_SECRET_COOKIE_001", md_text)
            self.assertNotIn("TEMP_SECRET_PASSWORD_002", md_text)
            self.assertIn("PENDENTE_VALIDACAO_INDEPENDENTE", md_text)

            json_data = json.loads(json_out.read_text(encoding="utf-8"))
            self.assertEqual(json_data["summary"]["medusa_findings_count"], 1)
            self.assertNotIn("TEMP_SECRET_PASSWORD_002", json.dumps(json_data))

            with csv_out.open("r", encoding="utf-8", newline="") as fh:
                rows = list(csv.DictReader(fh))
            self.assertEqual(len(rows), 2)
            self.assertEqual(rows[0]["password"], log_analyzer.REDACTED)
            self.assertEqual(rows[0]["validation_status"], "PENDENTE_VALIDACAO_INDEPENDENTE")

    def test_missing_input_returns_nonzero(self) -> None:
        """Retorna código de erro limpo quando o caminho de entrada não existe."""
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "nao_existe.log"
            out = Path(tmp) / "out.md"
            code = log_analyzer.main(["--input", str(missing), "--output", str(out), "--quiet"])
            self.assertEqual(code, 1)


if __name__ == "__main__":
    unittest.main()
