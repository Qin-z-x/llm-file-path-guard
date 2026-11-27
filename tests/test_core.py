"""Unit tests for the filepath_guard core."""

from __future__ import annotations

import pathlib
import unittest

from filepath_guard import scan_file, scan_paths, scan_text, summarize

ROOT = pathlib.Path(__file__).resolve().parent.parent


def codes(text):
    return [finding.code for finding in scan_text(text)]


class TraversalTests(unittest.TestCase):
    def test_traversal_literal_in_open_is_high(self):
        findings = scan_text('data = open("../../etc/passwd").read()\n')
        self.assertIn("PATH-TRAVERSAL", [finding.code for finding in findings])
        self.assertEqual([finding.severity for finding in findings if finding.code == "PATH-TRAVERSAL"], ["high"])

    def test_windows_traversal_is_high(self):
        self.assertIn("PATH-TRAVERSAL", codes('open("..\\\\..\\\\secret.txt")\n'))

    def test_encoded_traversal_is_high(self):
        self.assertIn("PATH-TRAVERSAL", codes('open("%2e%2e/secret.txt")\n'))

    def test_traversal_without_file_op_is_ignored(self):
        self.assertEqual(codes('note = "../docs"\n'), [])

    def test_sensitive_absolute_read_is_high(self):
        self.assertIn("PATH-SENSITIVE-PATH", codes('open("/etc/passwd")\n'))

    def test_ssh_key_path_is_high(self):
        self.assertIn("PATH-SENSITIVE-PATH", codes('Path("~/.ssh/id_rsa").read_text()\n'))

    def test_system32_path_is_high(self):
        self.assertIn("PATH-SENSITIVE-PATH", codes('open("C:/Windows/System32/drivers/etc/hosts", "w")\n'))

    def test_normal_relative_path_is_clean(self):
        self.assertEqual(codes('open("data/report.csv")\n'), [])


class UserInputTests(unittest.TestCase):
    def test_join_with_user_input_without_guard_is_high(self):
        findings = scan_text('path = os.path.join("/srv/data", filename)\nreturn open(path, "rb").read()\n')
        self.assertIn("PATH-USER-INPUT-UNSAFE", [finding.code for finding in findings])

    def test_join_with_guard_is_not_flagged(self):
        code = (
            "def safe_path(name):\n"
            "    candidate = (ROOT / name).resolve()\n"
            "    if not candidate.is_relative_to(ROOT):\n"
            "        raise ValueError('escape')\n"
            "    return candidate\n"
            "path = os.path.join(ROOT, filename)\n"
        )
        self.assertNotIn("PATH-USER-INPUT-UNSAFE", codes(code))

    def test_join_without_user_input_is_clean(self):
        self.assertEqual(codes('path = os.path.join(ROOT, "config.toml")\n'), [])


class ZipSlipTests(unittest.TestCase):
    def test_extractall_without_validation_is_high(self):
        code = 'with zipfile.ZipFile(archive) as zf:\n    zf.extractall(destination)\n'
        findings = scan_text(code)
        self.assertIn("PATH-ZIP-SLIP", [finding.code for finding in findings])
        self.assertEqual([finding.severity for finding in findings if finding.code == "PATH-ZIP-SLIP"], ["high"])

    def test_extract_with_member_validation_is_clean(self):
        code = (
            "with zipfile.ZipFile(archive) as zf:\n"
            "    for member in zf.namelist():\n"
            "        target = (root / member).resolve()\n"
            "        if not target.is_relative_to(root):\n"
            "            raise ValueError('zip slip')\n"
            "        zf.extract(member, target)\n"
        )
        self.assertNotIn("PATH-ZIP-SLIP", codes(code))

    def test_no_extraction_is_clean(self):
        self.assertEqual(codes('name = "archive.zip"\n'), [])


class DestructiveTests(unittest.TestCase):
    def test_rmtree_root_is_high(self):
        self.assertIn("PATH-DESTRUCTIVE-ROOT", codes('shutil.rmtree("/")\n'))

    def test_remove_windows_root_is_high(self):
        self.assertIn("PATH-DESTRUCTIVE-ROOT", codes('os.remove("C:\\\\")\n'))

    def test_rmtree_normal_directory_is_clean(self):
        self.assertEqual(codes('shutil.rmtree("./build")\n'), [])


class FileAndCorpusTests(unittest.TestCase):
    def test_vulnerable_example_has_high_findings(self):
        report = scan_file(ROOT / "examples" / "vulnerable_code.py")
        self.assertGreaterEqual(report["summary"]["counts"]["high"], 4)
        self.assertTrue(all(finding["fix"] for finding in report["findings"] if finding["severity"] == "high"))

    def test_safe_example_is_clean(self):
        report = scan_file(ROOT / "examples" / "safe_code.py")
        self.assertEqual(report["summary"]["total"], 0)

    def test_scan_paths_directory(self):
        report = scan_paths([ROOT / "examples"])
        self.assertEqual(report["summary"]["files"], 2)
        self.assertGreaterEqual(report["summary"]["counts"]["high"], 4)
        self.assertFalse(report["clean"])

    def test_missing_path_raises(self):
        with self.assertRaises(FileNotFoundError):
            scan_paths([ROOT / "no-such-dir"])

    def test_summary_counts(self):
        summary = summarize(scan_text('open("/etc/passwd")\n'))
        self.assertEqual(summary["counts"]["high"], 1)
        self.assertEqual(summary["max_severity"], "high")

    def test_line_and_column_are_accurate(self):
        findings = scan_text('x = 1\ny = 2\nopen("/etc/passwd")\n')
        self.assertTrue(findings)
        self.assertEqual(findings[0].line, 3)
        self.assertGreaterEqual(findings[0].column, 1)
