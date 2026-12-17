"""The old BULLA names keep working for one release, with a deprecation notice."""
import contextlib
import importlib
import io
import os
import subprocess
import sys
import tempfile
import unittest
import warnings
from pathlib import Path

from huddlekey import compat

ROOT = Path(__file__).resolve().parents[1]


class OldImportPath(unittest.TestCase):
    def test_import_warns_and_reexports(self):
        sys.modules.pop("bulla", None)
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            bulla = importlib.import_module("bulla")
        self.assertTrue(any(issubclass(w.category, DeprecationWarning) for w in caught))
        import huddlekey
        import huddlekey.core
        self.assertEqual(bulla.__version__, huddlekey.__version__)
        self.assertIs(importlib.import_module("bulla.core"), huddlekey.core)
        self.assertIs(huddlekey.core.Bulla, huddlekey.core.Huddlekey)


class OldCommand(unittest.TestCase):
    def test_python_m_bulla_prints_notice_and_runs(self):
        r = subprocess.run([sys.executable, "-m", "bulla", "--help"], cwd=ROOT,
                           capture_output=True, text=True, timeout=120)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("renamed to 'huddlekey'", r.stderr)
        self.assertIn("huddlekey", r.stdout)


class OldEnvAndHome(unittest.TestCase):
    def test_old_env_name_is_an_alias(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(compat.getenv("HUDDLEKEY_KMS", {"BULLA_KMS": "aws-kms"}), "aws-kms")
            self.assertEqual(compat.getenv("HUDDLEKEY_KMS", {"BULLA_KMS": "a", "HUDDLEKEY_KMS": "b"}), "b")
        self.assertIn("BULLA_KMS is deprecated", err.getvalue())

    def test_old_home_directory_is_used_with_warning(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(compat.default_home(Path(d)), Path(d) / ".huddlekey")
            os.mkdir(Path(d) / ".bulla")
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                self.assertEqual(compat.default_home(Path(d)), Path(d) / ".bulla")
            self.assertIn(".huddlekey", err.getvalue())
            os.mkdir(Path(d) / ".huddlekey")
            self.assertEqual(compat.default_home(Path(d)), Path(d) / ".huddlekey")

    def test_old_header_names_fill_new_names(self):
        h = compat.gateway_headers({"x-bulla-caller": "a", "x-huddlekey-purpose": "p"})
        self.assertEqual((h["x-huddlekey-caller"], h["x-huddlekey-purpose"]), ("a", "p"))


if __name__ == "__main__":
    unittest.main()
