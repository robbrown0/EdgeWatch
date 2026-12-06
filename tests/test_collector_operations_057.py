from __future__ import annotations

import unittest
from pathlib import Path


class CollectorOperations057Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.root = Path(__file__).resolve().parents[1]
        cls.collector = (cls.root / "edgewatch/collector.py").read_text(encoding="utf-8")
        cls.operations = (cls.root / "edgewatch/operations.py").read_text(encoding="utf-8")

    def test_collector_attaches_current_snapshot_operations_intelligence(self) -> None:
        self.assertIn("from .operations import build_operations", self.collector)
        self.assertIn('snapshot["operations"] = build_operations(', self.collector)
        self.assertIn('"version": __version__', self.collector)

    def test_operations_module_has_no_persistence_or_network_polling(self) -> None:
        prohibited = (
            "sqlite3",
            "Storage(",
            "atomic_write",
            "urlopen(",
            "requests.",
            "subprocess",
            "journalctl",
        )
        for marker in prohibited:
            self.assertNotIn(marker, self.operations)
        self.assertIn('"scope": "current_snapshot_only"', self.operations)
        self.assertIn('"storage_impact": "none"', self.operations)

    def test_operations_module_documents_no_new_retention(self) -> None:
        self.assertIn("does not write files, create tables, retain events", self.operations)
        self.assertIn("No new event retention", self.operations)


if __name__ == "__main__":
    unittest.main()
