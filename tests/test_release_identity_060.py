from __future__ import annotations

import unittest
from pathlib import Path

import edgewatch

ROOT = Path(__file__).resolve().parents[1]


class ReleaseIdentity060Tests(unittest.TestCase):
    def test_runtime_and_package_identity_are_consistent(self) -> None:
        self.assertEqual(edgewatch.__version__, "0.6.1")
        self.assertEqual(edgewatch.__revision__, "R9")
        self.assertEqual((ROOT / "VERSION").read_text().strip(), edgewatch.__version__)
        self.assertEqual((ROOT / "REVISION").read_text().strip(), edgewatch.__revision__)
        pyproject = (ROOT / "pyproject.toml").read_text()
        self.assertIn('version = "0.6.1"', pyproject)

    def test_runtime_components_use_central_identity(self) -> None:
        collector = (ROOT / "edgewatch/collector.py").read_text()
        operations = (ROOT / "edgewatch/operations.py").read_text()
        web = (ROOT / "edgewatch/web.py").read_text()
        helper = (ROOT / "edgewatch/admin_helper.py").read_text()
        self.assertIn('"version": __version__', collector)
        self.assertIn('"version": __version__', operations)
        self.assertIn('"version": __version__', web)
        self.assertIn('"revision": __revision__', web)
        self.assertIn('health.get("version") == __version__', helper)
        self.assertNotIn('"version": "0.5.9"', collector)


if __name__ == "__main__":
    unittest.main()
