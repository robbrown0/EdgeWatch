from __future__ import annotations

import re
import unittest
from pathlib import Path


class DistributionSanitizationTests(unittest.TestCase):
    def test_public_distribution_contains_no_runtime_files_or_credentials(self) -> None:
        root = Path(__file__).resolve().parents[1]
        excluded = {"venv", ".venv", ".git", "__pycache__", ".pytest_cache"}
        findings = []
        patterns = [
            re.compile(r"-----BEGIN (?:RSA |OPENSSH |EC )?PRIVATE KEY-----"),
            re.compile(r"(?:ghp_|github_pat_)[A-Za-z0-9_]{25,}"),
            re.compile(r"AKIA[A-Z0-9]{16}"),
        ]
        for path in root.rglob("*"):
            if excluded.intersection(path.parts) or not path.is_file() or path.resolve() == Path(__file__).resolve():
                continue
            if path.suffix in {".db", ".sqlite", ".sqlite3", ".log"}:
                findings.append(str(path.relative_to(root)))
            if "static/maps" in path.as_posix() or "static/vendor" in path.as_posix():
                continue
            try:
                text = path.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
            if any(pattern.search(text) for pattern in patterns):
                findings.append(str(path.relative_to(root)))
        self.assertEqual(findings, [])
