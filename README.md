# llm-file-path-guard

[![CI](https://github.com/Qin-z-x/llm-file-path-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/Qin-z-x/llm-file-path-guard/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](pyproject.toml)
[![stdlib-only core](https://img.shields.io/badge/core-stdlib%20only-brightgreen.svg)](scripts/check_core_deps.py)

**Static scan of LLM-generated code for path abuse.** A model that writes file
handling code happily produces `open("../../etc/passwd")`, joins user input into
an absolute root, writes to `C:\\Windows\\System32`, or calls
`zf.extractall(destination)` on an untrusted archive. This scanner flags those
patterns before the generated code runs:

```console
$ python -m filepath_guard scan examples/vulnerable_code.py
filepath-guard 0.1.0  scan  1 file(s)
file 1/1  examples/vulnerable_code.py                          findings=6
  HIGH   PATH-USER-INPUT-UNSAFE     line 9  col 5    user/model-controlled value joined into a filesystem path without a containment check
  HIGH   PATH-SENSITIVE-PATH        line 14 col 18   file operation targets a sensitive/credential path: '/etc/passwd'
  HIGH   PATH-TRAVERSAL             line 18 col 16   traversal sequence in a file-operation path: '../../public/reports/'
  HIGH   PATH-ZIP-SLIP              line 24 col 9    archive extraction without member validation (zip-slip risk)
  HIGH   PATH-DESTRUCTIVE-ROOT      line 28 col 20   destructive operation on a filesystem root/wildcard: '/'
  HIGH   PATH-SENSITIVE-PATH        line 29 col 16   file operation targets a sensitive/credential path: 'C:\\Windows...hosts'
summary: 1 file(s), 6 finding(s): 6 high, 0 medium, 0 low
```

The safe example — same functionality with `resolve()` + `is_relative_to()` and
per-member zip validation — is clean at the strictest gate:

```console
$ python -m filepath_guard scan examples/safe_code.py --fail-on low
PASS: no finding at or above severity 'low'
```

## Rules

| Rule | Severity | Detects |
| --- | --- | --- |
| `PATH-TRAVERSAL` | high | `../`, `..\`, `%2e%2e`, `....//` inside a file-operation path |
| `PATH-SENSITIVE-PATH` | high | absolute reads/writes to System32, /etc/passwd, .ssh/.aws, startup folders, credentials |
| `PATH-USER-INPUT-UNSAFE` | high | `os.path.join`/`Path(...)` with request/input/filename variables and no containment guard |
| `PATH-ZIP-SLIP` | high | `extractall`/`extract` on archives without member-name validation |
| `PATH-DESTRUCTIVE-ROOT` | high | `rmtree("/")`, `Remove-Item C:\`, delete of `*`/`~`/root |

Containment guards (`resolve`, `realpath`, `commonpath`, `is_relative_to`,
`relative_to`, `normpath`, `startswith`, `PurePosixPath`, `safe_path`) suppress
the user-input and zip-slip rules for the file they appear in.

## Install

```bash
git clone https://github.com/Qin-z-x/llm-file-path-guard.git
cd llm-file-path-guard
python -m pip install -e .         # optional: installs the filepath-guard CLI
```

No runtime dependencies. Python 3.10+.

## CLI

```text
python -m filepath_guard scan   <path...> [--json] [--ext .py,.js] [--fail-on {low,medium,high}]
python -m filepath_guard report <path...> [--json]
```

Paths may be files or directories (recursive, common code extensions by default;
override with `--ext`). Exit codes: `0` success / gate not reached, `1`
`--fail-on` threshold reached, `2` usage error, missing path or unreadable file.

Use it on generated code before execution and in CI over agent output:

```bash
python -m filepath_guard scan generated/ --fail-on high || reject_generated_code
```

## Honest scope and limits

* A **heuristic static scanner**, not a taint-tracking analyser and not a
  sandbox. Data flow through many variables, custom framework path helpers and
  obfuscated encodings can evade the rules; legitimate code can be flagged.
* Guard detection is file-level and keyword-based; a correct guard written
  differently may be missed.
* Sensitive-path lists are curated for common OS layouts — extend them for your
  environment.
* This does not disclose a new vulnerability and does not claim a new CVE; path
  traversal (CWE-22) and zip-slip (CWE-409) are public prior art.
* The real control is runtime: resolve the final path, verify containment
  against a fixed root, mount only what is needed, run generated code in a
  sandbox and never trust model-generated code with credentials.

## Tests and CI

```bash
python scripts/check_core_deps.py            # stdlib-only core check
python -m unittest discover -s tests -t .    # 30 tests
python scripts/capture_evidence.py           # regenerate docs/EVIDENCE.md + captures
```

CI (`.github/workflows/ci.yml`) runs on GitHub Actions for Python 3.10 and 3.12:
stdlib-only check, unit tests, a JSON smoke test, the safe-example gate, the
directory scan and both expected outcomes of the `--fail-on high` gate.

## Suggested GitHub topics

`security`, `llm`, `path-traversal`, `static-analysis`, `code-security`,
`zip-slip`, `python`, `cli`, `ai-agents`, `sandbox`

## 中文简介

**llm-file-path-guard**（CLI 名 `filepath-guard`）对模型生成的文件操作代码做静态扫描，
检测路径穿越（`../`、`..\`、`%2e%2e`、`....//`）、敏感绝对路径（System32、/etc/passwd、
`.ssh`/`.aws`、启动目录、凭据文件）、**未经包含性校验的用户输入拼接**（`os.path.join`/
`Path(...)` 直接拼接 request/input/filename 等变量）、**zip-slip**（未校验成员的
`extractall`/`extract`）以及破坏性根路径操作（`rmtree("/")`、`Remove-Item C:\` 等）。
每个文件输出行号/列号、严重级别与修复建议；出现 `resolve`/`commonpath`/`is_relative_to`/
`startswith` 等包含性校验时可抑制相应规则。

核心库**仅使用 Python 标准库**，提供 `scan` / `report` 两个 CLI 子命令，支持 `--json`、
`--ext` 与 `--fail-on` CI 门禁（发现高危返回退出码 1）。本项目是启发式静态扫描器，
不是污点分析也不是沙箱；不声称发现新漏洞或新 CVE（路径穿越 CWE-22、zip-slip CWE-409
均为公开已知问题）。真正的控制是运行时路径归一化 + 固定根目录包含校验 + 沙箱。

## 视频演示

B站合辑（本项目片段从 03:17 开始）：https://www.bilibili.com/video/BV1jH1pz4ED7?t=197

该项目的 60 秒独立速报本次未成功投稿，合辑中含本项目完整演示；视频使用本仓库自带的合成/无害样例与真实命令输出。

## License

MIT -- see [LICENSE](LICENSE). Prior art acknowledged: CWE-22 (path traversal),
CWE-409 (zip-slip), and public research on LLM-generated code security.

## 系列：LLM 安全防护工具

本项目是「LLM 安全 7 件套」之一：[llm-markdown-xss-guard](https://github.com/Qin-Z-x/llm-markdown-xss-guard)（模型输出 XSS 净化）、[tool-call-arg-guard](https://github.com/Qin-Z-x/tool-call-arg-guard)（工具调用参数注入校验）、[model-pii-redactor](https://github.com/Qin-Z-x/model-pii-redactor)（模型输出 PII/密钥脱敏）、[rag-poison-guard](https://github.com/Qin-Z-x/rag-poison-guard)（RAG 语料投毒扫描）、[llm-sql-injection-guard](https://github.com/Qin-Z-x/llm-sql-injection-guard)（模型生成 SQL 注入 lint）、[ai-agent-permission-guard](https://github.com/Qin-Z-x/ai-agent-permission-guard)（Agent 工具权限审计）

- GitHub 主页（全部 14 个项目）：https://github.com/Qin-Z-x
- B站演示合集（7 工具 4 分钟）：https://www.bilibili.com/video/BV1jH1pz4ED7

- 7 件套在线索引：https://github.com/Qin-Z-x/llm-security-toolkit （页面：https://qin-z-x.github.io/llm-security-toolkit/）
