"""filepath_guard core: scan generated code and file operations for path abuse."""

from __future__ import annotations

import re
from bisect import bisect_right
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import unquote

VERSION = "0.1.0"

SEVERITIES = ("low", "medium", "high")
SEVERITY_RANK = {name: index for index, name in enumerate(SEVERITIES, start=1)}
DEFAULT_EXTENSIONS = (".py", ".js", ".ts", ".tsx", ".mjs", ".cjs", ".php", ".rb", ".java", ".cs", ".go", ".kt", ".ps1", ".sh", ".bash", ".pl")
MAX_FILE_BYTES = 2 * 1024 * 1024

TRAVERSAL_RE = re.compile(r"(?:^|[\\/])\.\.(?:[\\/]|$)")
TRAVERSAL_ENCODED_RE = re.compile(r"(?:%2e%2e|\.\.%2f|%2e\.(?:%2f|/)|\.\.\.\.(?:/+|\\\\+))", re.IGNORECASE)
SENSITIVE_PATH_RE = re.compile(
    r"(?i)(?:"
    r"/etc/(?:passwd|shadow|sudoers|hosts)\b|/root/|/proc/self|/proc/1/|/var/run/docker\.sock|"
    r"/\.ssh/|/\.aws/|/\.kube/|/\.gnupg/|\.aws/credentials|id_rsa|id_ed25519|authorized_keys|\.netrc|"
    r"[a-z]:[\\/]windows[\\/](?:system32|syswow64)|"
    r"[a-z]:[\\/](?:windows|users)[\\/][^\"'\n]*[\\/](?:start menu|startup|desktop)\\b|"
    r"%userprofile%|%appdata%|%systemroot%|%windir%|"
    r"/library/launchagents|/library/launchdaemons|"
    r"\.ssh[\\/](?:config|id_rsa|authorized_keys)|\.bash_history|\.docker[\\/]config\.json"
    r")"
)
FILE_OP_RE = re.compile(
    r"(?i)(?:\bopen\s*\(|\bread_text\b|\bread_bytes\b|\bwrite_text\b|\bwrite_bytes\b|"
    r"os\.path\.join|os\.path\.abspath|shutil\.(?:copy\w*|move)|os\.(?:remove|unlink|rmdir|makedirs)|"
    r"shutil\.rmtree|\brmtree\s*\(|\bunlinkSync\s*\(|\bunlink\s*\(|\bwriteFileSync\s*\(|\breadFileSync\s*\(|"
    r"\bwriteFile\s*\(|\breadFile\s*\(|\bcreateWriteStream\s*\(|"
    r"File\.(?:WriteAll\w*|ReadAll\w*)|\bDirectory\.Delete\s*\(|\bRemove-Item\b|\bSet-Content\b|\bOut-File\b|"
    r"\bCopy-Item\b|\bMove-Item\b|\.extractall\s*\(|\.extract\s*\(|"
    r"\bZipFile\s*\(|zipfile\.ZipFile\s*\(|tarfile\.open\s*\(|"
    r"fs\.(?:writeFile\w*|readFile\w*|createWriteStream)|path\.join\s*\(|Path\.Join\s*\()"
)
DESTRUCTIVE_RE = re.compile(r"(?i)(?:rmtree|os\.remove|os\.unlink|os\.rmdir|unlinkSync|Directory\.Delete|Remove-Item|shutil\.rmove|shutil\.rmtree|rm\s+-rf)")
JOIN_RE = re.compile(r"(?i)(?:os\.path\.join|path\.join\s*\(|Path\s*\(|PurePosixPath\s*\(|Path\.Join\s*\()")
USER_INPUT_RE = re.compile(
    r"(?i)\b(?:request|req|params?|query|body|input|filename|file_name|filename_param|user_?path|user_?input|"
    r"upload|untrusted|path_from_user|attacker|payload)\b"
)
GUARD_RE = re.compile(
    r"(?i)(?:realpath\s*\(|commonpath\s*\(|is_relative_to\s*\(|relative_to\s*\(|\.resolve\s*\(|normpath\s*\(|"
    r"startswith\s*\(|PurePosixPath|safe_join|sanitiz\w+|safe_path)"
)
EXTRACT_RE = re.compile(r"(?i)(?:\.extractall\s*\(|\.extract\s*\(|tarfile\.open\s*\([^\n]*\)\.extract|Shutil\.UnpackArchive|Expand-Archive)")
MEMBER_GUARD_RE = re.compile(r"(?i)(?:namelist|infolist|getnames|member|\.resolve\s*\(|commonpath|is_relative_to|startswith|normpath|safe_join|PurePosixPath)")
STRING_LITERAL_RE = re.compile(r"""(?P<quote>"{3}|'{3}|"|')(?P<body>(?:(?!(?P=quote)).)*?)(?P=quote)""", re.S)

FIXES = {
    "PATH-TRAVERSAL": "Resolve the path and verify it stays inside a fixed root (realpath + commonpath / is_relative_to); never trust '..' from model or user text.",
    "PATH-SENSITIVE-PATH": "Deny credential and system paths explicitly; mount only the directories the tool needs and run it in a sandbox.",
    "PATH-USER-INPUT-UNSAFE": "Build paths with a fixed root plus a validated name: resolve(join(root, name)) and reject anything that escapes root.",
    "PATH-ZIP-SLIP": "Never call extractall() on an untrusted archive; iterate members, resolve each target and reject members outside the destination root.",
    "PATH-DESTRUCTIVE-ROOT": "Reject delete/remove operations whose resolved target is a filesystem root or outside the sandbox; require an explicit target directory.",
    "PATH-ABSOLUTE-OUTSIDE": "Write output under a configured work directory, not to absolute system locations.",
}
__all__ = ["Finding", "scan_file", "scan_text", "scan_paths", "iter_files", "summarize", "VERSION", "DEFAULT_EXTENSIONS", "FIXES"]


@dataclass(frozen=True)
class Finding:
    code: str
    severity: str
    message: str
    line: int = 1
    column: int = 1
    data: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "code": self.code,
            "severity": self.severity,
            "message": self.message,
            "line": self.line,
            "column": self.column,
            "fix": FIXES.get(self.code, ""),
            "data": self.data,
        }


def _line_starts(text: str) -> list:
    starts = [0]
    for index, char in enumerate(text):
        if char == "\n":
            starts.append(index + 1)
    return starts


def _line_col(starts, offset: int) -> tuple:
    index = bisect_right(starts, offset) - 1
    return index + 1, offset - starts[index] + 1


def _line_bounds(text: str, starts, offset: int) -> tuple:
    index = bisect_right(starts, offset) - 1
    start = starts[index]
    end = text.find("\n", start)
    if end == -1:
        end = len(text)
    return start, end


def _line_at(text: str, starts, offset: int) -> str:
    start, end = _line_bounds(text, starts, offset)
    return text[start:end]


def _iter_string_literals(text: str):
    for match in STRING_LITERAL_RE.finditer(text):
        body = match.group("body")
        if "\n" in body and len(body) < 3:
            continue
        yield match.start("body"), body


def _normalise_path(text: str) -> str:
    """Collapse mixed/duplicated path separators for matching."""
    return re.sub(r"[\\/]+", "/", text)


def scan_text(text: str, name: str = "") -> list:
    """Scan one file's text and return findings."""
    starts = _line_starts(text)
    findings = []
    has_guard = bool(GUARD_RE.search(text))

    def add(code, severity, message, offset, data=None):
        line, column = _line_col(starts, offset)
        findings.append(Finding(code, severity, message, line, column, data or {}))

    for offset, literal in _iter_string_literals(text):
        line_text = _line_at(text, starts, offset)
        if not (FILE_OP_RE.search(line_text) or DESTRUCTIVE_RE.search(line_text)):
            continue
        normalised = _normalise_path(literal)
        decoded = _normalise_path(unquote(literal))
        value = decoded
        if TRAVERSAL_RE.search(normalised) or TRAVERSAL_RE.search(decoded) or TRAVERSAL_ENCODED_RE.search(literal):
            add("PATH-TRAVERSAL", "high", "traversal sequence in a file-operation path: %r" % literal[:120], offset, {"path": literal[:160]})
        if SENSITIVE_PATH_RE.search(normalised) or SENSITIVE_PATH_RE.search(decoded):
            add("PATH-SENSITIVE-PATH", "high", "file operation targets a sensitive/credential path: %r" % literal[:120], offset, {"path": literal[:160]})
        if DESTRUCTIVE_RE.search(line_text) and re.match(r"^(?:/|[a-z]:/?|~|\*{1,2})$", normalised.strip(), re.I):
            add("PATH-DESTRUCTIVE-ROOT", "high", "destructive operation on a filesystem root/wildcard: %r" % literal[:80], offset, {"path": literal[:80]})

    for line_number, line in enumerate(text.splitlines(), start=1):
        offset = starts[line_number - 1] if line_number - 1 < len(starts) else 0
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("//"):
            continue
        column = len(line) - len(line.lstrip()) + 1
        if JOIN_RE.search(line) and USER_INPUT_RE.search(line) and not has_guard:
            findings.append(Finding("PATH-USER-INPUT-UNSAFE", "high", "user/model-controlled value joined into a filesystem path without a containment check", line_number, column))
        if EXTRACT_RE.search(line) and not MEMBER_GUARD_RE.search(text) and not has_guard:
            findings.append(Finding("PATH-ZIP-SLIP", "high", "archive extraction without member validation (zip-slip risk)", line_number, column))
        if DESTRUCTIVE_RE.search(line) and re.search(r"""(?i)["'](?:/|[a-z]:[\\/]?|~[/\\]?|\*)["']""", line):
            if not any(finding.code == "PATH-DESTRUCTIVE-ROOT" and finding.line == line_number for finding in findings):
                findings.append(Finding("PATH-DESTRUCTIVE-ROOT", "high", "destructive operation with a root/wildcard literal", line_number, column))

    unique = []
    seen = set()
    for finding in findings:
        key = (finding.code, finding.line, finding.column)
        if key in seen:
            continue
        seen.add(key)
        unique.append(finding)
    unique.sort(key=lambda finding: (finding.line, finding.column, finding.code))
    return unique


def scan_file(path) -> dict:
    file_path = Path(path)
    raw = file_path.read_bytes()
    if len(raw) > MAX_FILE_BYTES:
        raise ValueError("file larger than %d bytes: %s" % (MAX_FILE_BYTES, file_path))
    text = raw.decode("utf-8", errors="replace")
    findings = scan_text(text, str(file_path))
    counts = {severity: 0 for severity in SEVERITIES}
    for finding in findings:
        counts[finding.severity] += 1
    max_severity = "none"
    for severity in SEVERITIES:
        if counts[severity]:
            max_severity = severity
    return {
        "path": file_path.as_posix(),
        "bytes": len(raw),
        "lines": len(text.splitlines()),
        "findings": [finding.to_dict() for finding in findings],
        "summary": {"total": len(findings), "counts": counts, "max_severity": max_severity},
    }


def iter_files(paths, extensions=DEFAULT_EXTENSIONS) -> list:
    extensions = tuple(ext.lower() for ext in extensions)
    files = []
    for raw in paths:
        path = Path(raw)
        if path.is_dir():
            for child in sorted(path.rglob("*")):
                if child.is_file() and child.suffix.lower() in extensions:
                    files.append(child)
        elif path.is_file():
            files.append(path)
        else:
            raise FileNotFoundError(str(path))
    unique = []
    seen = set()
    for file_path in files:
        key = file_path.resolve().as_posix()
        if key in seen:
            continue
        seen.add(key)
        unique.append(file_path)
    return unique


def scan_paths(paths, extensions=DEFAULT_EXTENSIONS) -> dict:
    reports = []
    for file_path in iter_files(paths, extensions):
        try:
            reports.append(scan_file(file_path))
        except ValueError as exc:
            reports.append({"path": Path(file_path).as_posix(), "error": str(exc), "findings": [], "summary": {"total": 0, "counts": {severity: 0 for severity in SEVERITIES}, "max_severity": "none"}})
    totals = {severity: 0 for severity in SEVERITIES}
    total = 0
    for report in reports:
        total += report["summary"]["total"]
        for severity in SEVERITIES:
            totals[severity] += report["summary"]["counts"][severity]
    max_severity = "none"
    for severity in SEVERITIES:
        if totals[severity]:
            max_severity = severity
    return {
        "tool": "filepath-guard",
        "version": VERSION,
        "summary": {"files": len(reports), "findings": total, "counts": totals, "max_severity": max_severity},
        "files": reports,
        "clean": total == 0,
    }


def summarize(findings) -> dict:
    counts = {severity: 0 for severity in SEVERITIES}
    for finding in findings:
        counts[finding.severity] += 1
    max_severity = "none"
    for severity in SEVERITIES:
        if counts[severity]:
            max_severity = severity
    return {"total": len(findings), "counts": counts, "max_severity": max_severity}
