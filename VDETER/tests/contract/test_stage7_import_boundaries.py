"""Check package boundaries without requiring a Git checkout."""

import re
import unittest
from pathlib import Path


class Stage7ImportBoundariesTest(unittest.TestCase):
    def test_core_imports_respect_package_boundaries(self):
        root = Path(__file__).resolve().parents[2] / "src" / "vdeter"
        self.assertTrue(root.is_dir())
        test_only = re.compile(r"(?:from|import)\s+\S*b210_system\.testing")
        system = re.compile(r"(?:from|import)\s+\S*(?<![A-Za-z0-9_])b210_system(?![A-Za-z0-9_])")
        for path in root.rglob("*.py"):
            parts = path.relative_to(root).parts
            if parts[:2] == ("b210_system", "testing"):
                continue
            source = path.read_text(encoding="utf-8")
            self.assertIsNone(test_only.search(source), str(path))
            if parts[0] != "b210_system":
                self.assertIsNone(system.search(source), str(path))
