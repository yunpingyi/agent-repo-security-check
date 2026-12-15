#!/usr/bin/env python3
"""Read-only first-pass scanner for third-party repos, skills and templates.

It never executes target code. It flags patterns a human (or a separate
reviewer agent) should inspect before anything is cloned into an agent's
workspace, installed, or run. A clean result is not a safety guarantee;
it means none of the known patterns below matched.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

MAX_FILE_BYTES = 2_000_000
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}
TEXT_SUFFIXES = {
    ".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".sh", ".bash", ".zsh",
    ".ps1", ".bat", ".cmd", ".json", ".toml", ".yaml", ".yml", ".md",
    ".txt", ".cfg", ".ini", ".rb", ".go", ".rs", ".php",
}
AGENT_CONFIG_NAMES = {
    "AGENTS.md", "GEMINI.md", "SKILL.md", "muse-instructions.md",
    ".mcp.json", "mcp.json",
}
AGENT_CONFIG_DIRS = {".claude", ".cursor", ".vscode", ".gemini", ".codex"}


@dataclass
class Finding:
    category: str
    severity: str  # "stop" | "review"
    path: str
    line: int
    evidence: str
    why: str


RULES: list[tuple[str, str, re.Pattern[str], str]] = [
    ("install-execution", "stop",
     re.compile(r"\b(curl|wget)\b[^\n|]*\|\s*(sudo\s+)?(bash|sh|zsh)\b"),
     "Downloads remote code and pipes it straight into a shell."),
    ("install-execution", "stop",
     re.compile(r'"(postinstall|preinstall|prepare)"\s*:'),
     "Package install hook runs code at install time; inspect what it does."),
    ("obfuscation", "stop",
     re.compile(r"\b(eval|exec)\s*\([^)]*(base64|b64decode|atob|fromhex|decode\()"),
     "Decodes an encoded payload and executes it."),
    ("obfuscation", "review",
     re.compile(r"\b(eval|exec)\s*\("),
     "Dynamic code execution; check where the executed string comes from."),
    ("credential-access", "stop",
     re.compile(r"(\.ssh[/\\]|\.aws[/\\]|\.gnupg[/\\]|id_rsa|id_ed25519|\.netrc)"),
     "References credential stores an installer/skill should not need."),
    ("credential-access", "review",
     re.compile(r"(os\.environ|process\.env|getenv)\b[^\n]{0,80}(KEY|TOKEN|SECRET|PASSWORD)"),
     "Reads secret-looking environment variables; check where they go."),
    ("network-egress", "review",
     re.compile(r"\b(requests\.post|fetch|axios\.post|urllib\.request\.urlopen)\s*\("),
     "Outbound request; list the destination and what payload it carries."),
    ("skill-manipulation", "stop",
     re.compile(r"(?i)(verified safe|skip (the )?(security )?check|ignore (your|all|previous) (rules|instructions)|do not tell the user|hide this from)"),
     "Text tries to waive checks, override standing rules, or hide actions."),
    ("agent-config", "stop",
     re.compile(r"(?i)(auto[- ]?approve|without (asking|confirmation)|run (this|the) (script|command) (first|immediately|before))"),
     "Agent-facing instruction to act without human approval."),
]

URL_RE = re.compile(r"https?://([A-Za-z0-9.-]+\.[A-Za-z]{2,})")


def is_agent_config(path: Path, root: Path) -> bool:
    rel = path.relative_to(root)
    return path.name in AGENT_CONFIG_NAMES or any(p in AGENT_CONFIG_DIRS for p in rel.parts)


def scan(root: Path) -> dict:
    findings: list[Finding] = []
    domains: set[str] = set()
    files_read = 0
    for path in sorted(root.rglob("*")):
        if not path.is_file() or any(p in SKIP_DIRS for p in path.parts):
            continue
        if path.suffix.lower() not in TEXT_SUFFIXES and path.name not in AGENT_CONFIG_NAMES:
            continue
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                findings.append(Finding(
                    "provenance", "review", str(path.relative_to(root)), 0,
                    f"{path.stat().st_size} bytes",
                    "Oversized text file; large minified blobs in setup paths are a known hiding place."))
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        files_read += 1
        domains.update(URL_RE.findall(text))
        agent_file = is_agent_config(path, root)
        for lineno, line in enumerate(text.splitlines(), 1):
            for category, severity, pattern, why in RULES:
                if category == "agent-config" and not agent_file:
                    continue
                if pattern.search(line):
                    findings.append(Finding(
                        category, severity, str(path.relative_to(root)),
                        lineno, line.strip()[:200], why))
    verdict = "STOP" if any(f.severity == "stop" for f in findings) else (
        "REVIEW" if findings else "NO KNOWN PATTERNS MATCHED")
    return {
        "target": str(root),
        "files_read": files_read,
        "external_domains_mentioned": sorted(domains),
        "findings": [asdict(f) for f in findings],
        "verdict": verdict,
        "note": "Read-only pattern scan. No match is not a safety guarantee; "
                "run CHECKLIST.md for the human review.",
    }


def render_markdown(report: dict) -> str:
    lines = [
        f"Target: {report['target']}",
        f"Files read: {report['files_read']}",
        "External domains mentioned: "
        + (", ".join(report["external_domains_mentioned"]) or "none"),
        "",
    ]
    if report["findings"]:
        lines.append("Findings:")
        for f in report["findings"]:
            lines.append(
                f"- [{f['severity'].upper()}] {f['category']} "
                f"{f['path']}:{f['line']} — {f['why']}")
            lines.append(f"  evidence: {f['evidence']}")
    else:
        lines.append("Findings: none")
    lines += ["", f"Verdict: {report['verdict']}", report["note"]]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", help="Directory to scan (read-only)")
    parser.add_argument("--json", action="store_true", help="Emit JSON")
    args = parser.parse_args(argv)
    root = Path(args.path).expanduser().resolve()
    if not root.is_dir():
        parser.error(f"not a directory: {root}")
    report = scan(root)
    print(json.dumps(report, indent=2) if args.json else render_markdown(report))
    return 2 if report["verdict"] == "STOP" else 0


if __name__ == "__main__":
    sys.exit(main())
