# Video assets: filepath-guard

Every quoted output below was captured from the real CLI on the build machine.

## Beat sheet (outputs are captured from real runs)

| time | beat | command | captured output (first line) |
| --- | --- | --- | --- |
| 0:00-0:30 | Hook: the model wrote code that reads /etc/passwd and extracts a zip | `python -m filepath_guard scan examples/vulnerable_code.py` | filepath-guard 0.1.0  scan  1 file(s) |
| 0:30-1:05 | Gate generated code in CI | `python -m filepath_guard scan examples/vulnerable_code.py --fail-on high` | filepath-guard 0.1.0  scan  1 file(s) |
| 1:05-1:40 | Scan a directory of generated files | `python -m filepath_guard scan examples` | filepath-guard 0.1.0  scan  2 file(s) |
| 1:40-2:10 | Safe pattern: resolve + is_relative_to + zip member validation | `python -m filepath_guard scan examples/safe_code.py --fail-on low` | filepath-guard 0.1.0  scan  1 file(s) |
| 2:10-2:35 | Tests and honest limits | python -m unittest discover -s tests -t . | Ran 30 tests in ... OK |

## Real command transcripts for the recording

### 0:00-0:30 -- Hook: the model wrote code that reads /etc/passwd and extracts a zip

Show the per-file findings with line numbers and severities.

```console
$ python -m filepath_guard scan examples/vulnerable_code.py
filepath-guard 0.1.0  scan  1 file(s)
file 1/1  examples/vulnerable_code.py                          findings=6
  HIGH   PATH-USER-INPUT-UNSAFE     line 9    col 5    user/model-controlled value joined into a filesystem path without a containment check
  HIGH   PATH-SENSITIVE-PATH        line 14   col 18   file operation targets a sensitive/credential path: '/etc/passwd'
  HIGH   PATH-TRAVERSAL             line 18   col 16   traversal sequence in a file-operation path: '../../public/reports/'
  HIGH   PATH-ZIP-SLIP              line 24   col 9    archive extraction without member validation (zip-slip risk)
  HIGH   PATH-DESTRUCTIVE-ROOT      line 28   col 20   destructive operation on a filesystem root/wildcard: '/'
  HIGH   PATH-SENSITIVE-PATH        line 29   col 16   file operation targets a sensitive/credential path: 'C:\\\\Windows\\\\System32\\\\drivers\\\\etc\\\\hosts'
summary: 1 file(s), 6 finding(s): 6 high, 0 medium, 0 low
[exit code: 0]
```

### 0:30-1:05 -- Gate generated code in CI

`--fail-on high` exits 1 before the code is merged or executed.

```console
$ python -m filepath_guard scan examples/vulnerable_code.py --fail-on high
filepath-guard 0.1.0  scan  1 file(s)
file 1/1  examples/vulnerable_code.py                          findings=6
  HIGH   PATH-USER-INPUT-UNSAFE     line 9    col 5    user/model-controlled value joined into a filesystem path without a containment check
  HIGH   PATH-SENSITIVE-PATH        line 14   col 18   file operation targets a sensitive/credential path: '/etc/passwd'
  HIGH   PATH-TRAVERSAL             line 18   col 16   traversal sequence in a file-operation path: '../../public/reports/'
  HIGH   PATH-ZIP-SLIP              line 24   col 9    archive extraction without member validation (zip-slip risk)
  HIGH   PATH-DESTRUCTIVE-ROOT      line 28   col 20   destructive operation on a filesystem root/wildcard: '/'
  HIGH   PATH-SENSITIVE-PATH        line 29   col 16   file operation targets a sensitive/credential path: 'C:\\\\Windows\\\\System32\\\\drivers\\\\etc\\\\hosts'
summary: 1 file(s), 6 finding(s): 6 high, 0 medium, 0 low
FAIL: 6 finding(s) at or above severity 'high'
[exit code: 1]
```

### 1:05-1:40 -- Scan a directory of generated files

Both examples are scanned; the vulnerable one dominates the risk report.

```console
$ python -m filepath_guard scan examples
filepath-guard 0.1.0  scan  2 file(s)
file 1/2  examples/safe_code.py                                findings=0
file 2/2  examples/vulnerable_code.py                          findings=6
  HIGH   PATH-USER-INPUT-UNSAFE     line 9    col 5    user/model-controlled value joined into a filesystem path without a containment check
  HIGH   PATH-SENSITIVE-PATH        line 14   col 18   file operation targets a sensitive/credential path: '/etc/passwd'
  HIGH   PATH-TRAVERSAL             line 18   col 16   traversal sequence in a file-operation path: '../../public/reports/'
  HIGH   PATH-ZIP-SLIP              line 24   col 9    archive extraction without member validation (zip-slip risk)
  HIGH   PATH-DESTRUCTIVE-ROOT      line 28   col 20   destructive operation on a filesystem root/wildcard: '/'
  HIGH   PATH-SENSITIVE-PATH        line 29   col 16   file operation targets a sensitive/credential path: 'C:\\\\Windows\\\\System32\\\\drivers\\\\etc\\\\hosts'
summary: 2 file(s), 6 finding(s): 6 high, 0 medium, 0 low
[exit code: 0]
```

### 1:40-2:10 -- Safe pattern: resolve + is_relative_to + zip member validation

Zero findings at `--fail-on low`; point at the containment checks in safe_code.py.

```console
$ python -m filepath_guard scan examples/safe_code.py --fail-on low
filepath-guard 0.1.0  scan  1 file(s)
file 1/1  examples/safe_code.py                                findings=0
summary: 1 file(s), 0 finding(s): 0 high, 0 medium, 0 low
PASS: no finding at or above severity 'low'
[exit code: 0]
```

### 2:10-2:35 -- Tests and honest limits

```console
$ python -m unittest discover -s tests -t .
Ran 30 tests
OK
```

## Ready files for the edit

- `docs/screenshots/terminal_clean.txt`
- `docs/screenshots/terminal_directory.txt`
- `docs/screenshots/terminal_gate.txt`
- `docs/screenshots/terminal_scan.txt`
- `docs/screenshots/terminal_tests.txt`
- `docs/EVIDENCE.md`
- `examples/vulnerable_code.py`
- `examples/safe_code.py`

## OBS/screen-recording notes

- Record a 1920x1080 terminal at 120x32 characters; the commands above fit without wrapping.
- Run every command from the repository root so the relative paths match.
- The JSON runs are for the evidence log only and are not needed on camera.

## Caveats to state on camera

The scanner is heuristic: obfuscated paths, taint through many variables and custom framework path helpers can be missed. Runtime confinement (realpath/commonpath checks, sandbox mounts) remains the actual control.
