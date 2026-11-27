## llm-file-path-guard v0.1.0

Static scan of LLM-generated code and file operations for path abuse.
Stdlib-only Python.

### Included

- `python -m filepath_guard scan|report <path...>` — files or directories with
  extension filtering, `--json`, `--fail-on`; exit codes 0/1/2.
- Rules: traversal literals (`../`, `..\`, `%2e%2e`, `....//`), absolute
  sensitive paths (System32, /etc, .ssh, .aws, startup folders), user-input
  joins without containment guards (`resolve`/`commonpath`/`is_relative_to`/
  `startswith`), zip-slip extraction without member validation, and destructive
  root operations (`rmtree("/")`, `Remove-Item C:\`, ...).
- Per-file report with line/column, severity and a concrete sandboxing fix.
- 30 unit tests, GitHub Actions CI on Python 3.10/3.12, captured evidence over
  vulnerable and safe generated-code examples.

### Honest notes

- This is a static heuristics scanner, not a taint-tracking analyser and not a
  sandbox. It does not disclose a new vulnerability and does not claim a new CVE;
  path traversal (CWE-22) and zip-slip (CWE-409) are public prior art.
- False positives/negatives are expected; review the evidence snippet and rely
  on runtime path confinement as the real control.
