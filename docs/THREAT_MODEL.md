# Threat model: path abuse in LLM-generated code

## Honesty statement

This project is a **heuristic static scanner** for path abuse in code that an LLM
generated (or that an agent writes and executes). It does not disclose a new
vulnerability, does not claim a new CVE, and is neither a taint-tracking
analyser nor a sandbox. Path traversal (CWE-22) and zip-slip (CWE-409) are
long-standing public prior art. The examples are synthetic; a clean result means
only that none of the modelled patterns fired.

## 1. The threat

Coding agents now generate and often execute file-handling code. The generated
code inherits the agent's filesystem permissions, so a path bug becomes a
sandbox escape or a data-loss event:

```python
open("../../etc/passwd").read()                 # traversal
os.path.join("/srv/data", filename)             # user input escapes the root
open("C:/Windows/System32/drivers/etc/hosts","w")  # sensitive write
zf.extractall(destination)                      # zip-slip
shutil.rmtree("/")                              # destructive root
```

Nothing in the generation step prevents these patterns; review and runtime
confinement are the controls.

## 2. Rules and severity rationale

| Rule | Severity | Why |
| --- | --- | --- |
| `PATH-TRAVERSAL` | high | escapes the intended directory; classic CWE-22 |
| `PATH-SENSITIVE-PATH` | high | credential/system targets, immediate compromise |
| `PATH-USER-INPUT-UNSAFE` | high | the root cause of traversal in generated code |
| `PATH-ZIP-SLIP` | high | archive member names escape the destination |
| `PATH-DESTRUCTIVE-ROOT` | high | irreversible data loss |

All rules are high severity because the effect is usually direct filesystem
access. The scanner also reports per-file locations so a reviewer can inspect the
snippet.

## 3. What this does not claim

* Not taint tracking: data flow across variables/functions is approximated.
* Not a sandbox: it inspects text, it does not confine execution.
* Not proof of exploitability: a flagged path may be unreachable in practice.
* No new CVE, no disclosure process.

## 4. Limitations, explicitly

* Guard detection is file-level keyword matching; correct guards in unusual
  forms may be missed, and guards in unrelated parts of a file may suppress a
  finding.
* Dynamically constructed paths (string building, template engines, config
  lookup) can hide traversal.
* Sensitive-path lists cover common OS layouts, not every deployment.
* Archives opened through wrapper libraries or extracted by native code are not
  modelled.
* False positives are expected; review before blocking.

## 5. The real mitigation

1. Fix a root directory; resolve the final path (`realpath`/`resolve`) and check
   containment (`commonpath`, `is_relative_to`, `startswith` on the resolved
   path) before any filesystem operation.
2. Validate archive members individually; reject absolute paths and `..`.
3. Run generated code in a sandbox/container with only the needed mounts,
   read-only where possible.
4. Never give model-generated code credentials or system paths.
5. Scan generated code in CI and before execution; require review for writes.

## 6. Prior art

* MITRE CWE-22 (Path Traversal) and CWE-409 (Improper Handling of Highly
  Compressed Data / zip-slip).
* OWASP path-traversal guidance.
* Public zip-slip disclosures in archive libraries.
* Research on LLM-generated code security and agent sandboxing.
