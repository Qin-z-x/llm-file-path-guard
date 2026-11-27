"""CLI behaviour tests for filepath-guard."""

from __future__ import annotations

import contextlib
import io
import json
import pathlib
import unittest

from filepath_guard.cli import main

ROOT = pathlib.Path(__file__).resolve().parent.parent
VULNERABLE = str(ROOT / "examples" / "vulnerable_code.py")
SAFE = str(ROOT / "examples" / "safe_code.py")
EXAMPLES = str(ROOT / "examples")


def run(args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(args)
    return code, out.getvalue(), err.getvalue()


class CliTests(unittest.TestCase):
    def test_scan_json(self):
        code, out, _ = run(["scan", VULNERABLE, "--json"])
        self.assertEqual(code, 0)
        payload = json.loads(out)
        self.assertGreaterEqual(payload["summary"]["counts"]["high"], 4)
        self.assertIn("fix", payload["files"][0]["findings"][0])

    def test_gate_blocks_vulnerable(self):
        code, _, err = run(["scan", VULNERABLE, "--fail-on", "high"])
        self.assertEqual(code, 1)
        self.assertIn("FAIL", err)

    def test_safe_passes(self):
        code, _, _ = run(["scan", SAFE, "--fail-on", "low"])
        self.assertEqual(code, 0)

    def test_directory_scan(self):
        code, out, _ = run(["scan", EXAMPLES, "--json"])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["summary"]["files"], 2)

    def test_report_prints_fixes(self):
        code, out, _ = run(["report", VULNERABLE])
        self.assertEqual(code, 0)
        self.assertIn("sandboxing fixes:", out)

    def test_extension_filter(self):
        code, out, _ = run(["scan", EXAMPLES, "--ext", ".txt", "--json"])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["summary"]["files"], 0)

    def test_missing_path_exits_2(self):
        code, _, err = run(["scan", str(ROOT / "nope")])
        self.assertEqual(code, 2)
        self.assertIn("error", err)
