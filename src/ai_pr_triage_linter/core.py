from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Any

SEVERITY_ORDER = {"none": 0, "low": 1, "medium": 2, "high": 3}
GENERIC_SECRET_RE = re.compile(
    r"(?i)\b(token|secret|password|passwd|api[_-]?key|authorization|cookie)\b"
    r"\s*[:=]\s*([\"']?)[^\s,;\"']+"
)
SECRET_VALUE_RE = re.compile(
    r"(sk-[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|"
    r"xox[baprs]-[A-Za-z0-9-]{20,}|AKIA[0-9A-Z]{16}|Bearer\s+[A-Za-z0-9._-]{20,})"
)
AI_SLOP_RE = re.compile(
    r"\b(comprehensive|robust|showcases?|seamless|game[- ]changer|delve|landscape|"
    r"pivotal|underscores?|foster|elevate|revolutionize|meticulous)\b",
    re.I,
)
REPRO_WORDS = re.compile(
    r"\b(reproduce|repro|steps?|expected|actual|traceback|stack trace|error|log|command|version)\b",
    re.I,
)
PROMPT_INJECTION_RE = re.compile(
    r"ignore (all )?(previous|prior) instructions|system prompt|developer message", re.I
)


@dataclass(frozen=True)
class Issue:
    severity: str
    code: str
    subject: str
    detail: str
    evidence: str = ""


@dataclass(frozen=True)
class TriageReport:
    summary: dict[str, Any]
    files: list[str]
    items: list[Issue]


def redact(value: object) -> str:
    text = "" if value is None else str(value)
    text = GENERIC_SECRET_RE.sub(lambda match: f"{match.group(1)}=[REDACTED]", text)
    text = SECRET_VALUE_RE.sub("[REDACTED]", text)
    return text[:240] + "..." if len(text) > 243 else text


def _changed_files(diff: str) -> list[str]:
    files: list[str] = []
    for line in diff.splitlines():
        if not line.startswith("diff --git "):
            continue
        parts = line.split()
        if len(parts) >= 4:
            path = parts[3][2:] if parts[3].startswith("b/") else parts[3]
            files.append(path)
    return files


def _added_lines(diff: str) -> list[str]:
    return [
        line[1:]
        for line in diff.splitlines()
        if line.startswith("+") and not line.startswith("+++")
    ]


def _is_test_path(path: str) -> bool:
    lower = path.lower()
    parts = PurePosixPath(lower).parts
    return (
        "test" in parts
        or "tests" in parts
        or lower.endswith(("_test.py", ".test.js", ".spec.js", ".test.ts", ".spec.ts"))
    )


def _is_code_path(path: str) -> bool:
    return path.endswith(
        (".py", ".js", ".ts", ".tsx", ".jsx", ".go", ".rs", ".rb", ".java", ".php")
    )


def _is_sensitive_path(path: str) -> bool:
    lower = path.lower()
    markers = (
        ".github/workflows/",
        "requirements",
        "pyproject.toml",
        "package.json",
        "package-lock.json",
        "pnpm-lock.yaml",
        "yarn.lock",
        "auth",
        "credential",
        "secret",
        "security",
        "dockerfile",
        "docker-compose",
    )
    return any(marker in lower for marker in markers)


def _highest(items: list[Issue]) -> str:
    return max(
        (item.severity for item in items), key=lambda sev: SEVERITY_ORDER[sev], default="none"
    )


def _add(
    items: list[Issue], severity: str, code: str, subject: str, detail: str, evidence: object = ""
) -> None:
    items.append(Issue(severity, code, subject, detail, redact(evidence)))


def analyze_diff(diff: str, *, issue_text: str = "") -> TriageReport:
    files = _changed_files(diff)
    added = _added_lines(diff)
    items: list[Issue] = []

    if not diff.strip():
        _add(items, "medium", "empty_diff", "diff", "no patch content was provided")

    for path in files:
        if _is_sensitive_path(path):
            _add(
                items,
                "medium",
                "security_sensitive_file",
                path,
                "changes a security-sensitive or supply-chain file",
            )

    if any(_is_code_path(path) for path in files) and not any(
        _is_test_path(path) for path in files
    ):
        _add(
            items,
            "medium",
            "no_tests_changed",
            "tests",
            "code changed without a matching test file change",
        )

    issue = issue_text.strip()
    if issue and (len(issue.split()) < 8 or not REPRO_WORDS.search(issue)):
        _add(
            items,
            "medium",
            "missing_reproduction",
            "issue",
            "issue text lacks reproduction details",
            issue,
        )

    for line in added:
        lowered = line.lower()
        if (
            ("curl " in lowered or "wget " in lowered)
            and "|" in lowered
            and (" bash" in lowered or " sh" in lowered)
        ):
            _add(
                items,
                "high",
                "pipe_to_shell",
                "diff",
                "pipes downloaded content into a shell",
                line,
            )
        if SECRET_VALUE_RE.search(line) or GENERIC_SECRET_RE.search(line):
            _add(
                items,
                "high",
                "secret_like_added_line",
                "diff",
                "adds a credential-looking value",
                line,
            )
        if AI_SLOP_RE.search(line):
            _add(
                items,
                "low",
                "ai_slop_language",
                "diff",
                "added text has common generated-writing markers",
                line,
            )
        if PROMPT_INJECTION_RE.search(line):
            _add(
                items,
                "high",
                "prompt_injection_text",
                "diff",
                "added text contains instruction-injection language",
                line,
            )

    if issue and PROMPT_INJECTION_RE.search(issue):
        _add(
            items,
            "high",
            "prompt_injection_text",
            "issue",
            "issue text contains instruction-injection language",
            issue,
        )

    added_count = len(added)
    if added_count > 800 or len(files) > 25:
        _add(
            items,
            "medium",
            "large_blast_radius",
            "diff",
            "large patch may need maintainer staging",
            f"{len(files)} files, {added_count} added lines",
        )

    score = sum({"low": 1, "medium": 3, "high": 6}[item.severity] for item in items)
    summary = {
        "files_changed": len(files),
        "added_lines": added_count,
        "issues": len(items),
        "risk_score": score,
        "highest_severity": _highest(items),
    }
    return TriageReport(summary=summary, files=files, items=items)


def report_to_dict(report: TriageReport) -> dict[str, Any]:
    return {
        "summary": report.summary,
        "files": report.files,
        "items": [item.__dict__ for item in report.items],
    }


def render_markdown(report: TriageReport) -> str:
    lines = ["# AI PR triage report", ""]
    lines.append(f"Highest severity: {report.summary['highest_severity']}")
    lines.append(f"Risk score: {report.summary['risk_score']}")
    lines.append(f"Files changed: {report.summary['files_changed']}")
    lines.append(f"Added lines: {report.summary['added_lines']}")
    if report.files:
        lines.append("")
        lines.append("Files:")
        for path in report.files[:30]:
            lines.append(f"- `{redact(path)}`")
    if not report.items:
        lines.extend(["", "No maintainer-risk signals found."])
        return "\n".join(lines) + "\n"
    lines.append("")
    for item in report.items:
        evidence = f" Evidence: `{redact(item.evidence)}`" if item.evidence else ""
        lines.append(
            f"- {item.severity.upper()} [{item.code}] {item.subject}: {item.detail}.{evidence}"
        )
    return "\n".join(lines) + "\n"
