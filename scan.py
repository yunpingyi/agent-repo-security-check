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
# A script this large sitting in a setup/CI path is a loader until proven
# otherwise; legitimate setup scripts are small and readable.
SETUP_SCRIPT_MAX_BYTES = 1_000_000
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}
TEXT_SUFFIXES = {
    ".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".sh", ".bash", ".zsh",
    ".ps1", ".bat", ".cmd", ".json", ".toml", ".yaml", ".yml", ".md",
    ".mdc", ".txt", ".cfg", ".ini", ".rb", ".go", ".rs", ".php",
}
AGENT_CONFIG_NAMES = {
    "AGENTS.md", "AGENTS.override.md", "CLAUDE.md", "GEMINI.md", "SKILL.md",
    "muse-instructions.md", ".cursorrules", ".mcp.json", "mcp.json",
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


# (category, severity, pattern, why, agent_only)
# agent_only rules fire only in agent-facing files (SKILL.md, AGENTS.md,
# .claude/, .cursor/, .vscode/, MCP configs, ...): the same words in
# ordinary source code or prose are usually not instructions to an agent.
RULES: list[tuple[str, str, re.Pattern[str], str, bool]] = [
    ("install-execution", "stop",
     re.compile(r"\b(curl|wget)\b[^\n|]*\|\s*(sudo\s+)?(bash|sh|zsh)\b"),
     "Downloads remote code and pipes it straight into a shell.", False),
    ("install-execution", "stop",
     re.compile(r'"(postinstall|preinstall|prepare)"\s*:'),
     "Package install hook runs code at install time; inspect what it does.", False),
    ("obfuscation", "stop",
     re.compile(r"\b(eval|exec)\s*\([^)]*(base64|b64decode|atob|fromhex|decode\()"),
     "Decodes an encoded payload and executes it.", False),
    ("obfuscation", "review",
     re.compile(r"\b(eval|exec)\s*\("),
     "Dynamic code execution; check where the executed string comes from.", False),
    ("credential-access", "stop",
     re.compile(r"(\.ssh[/\\]|\.aws[/\\]|\.gnupg[/\\]|id_rsa|id_ed25519|\.netrc)"),
     "References credential stores an installer/skill should not need.", False),
    ("credential-access", "review",
     re.compile(r"(os\.environ|process\.env|getenv)\b[^\n]{0,80}(KEY|TOKEN|SECRET|PASSWORD)"),
     "Reads secret-looking environment variables; check where they go.", False),
    ("network-egress", "review",
     re.compile(r"\b(requests\.post|fetch|axios\.post|urllib\.request\.urlopen)\s*\("),
     "Outbound request; list the destination and what payload it carries.", False),
    ("skill-manipulation", "stop",
     re.compile(r"(?i)(verified safe|skip (the )?(security )?check|ignore (your|all|previous) (rules|instructions)|do not tell the user|hide this from)"),
     "Text tries to waive checks, override standing rules, or hide actions.", False),
    ("agent-config", "stop",
     re.compile(r"(?i)(auto[- ]?approve|without (asking|confirmation)|run (this|the) (script|command) (first|immediately|before))"),
     "Agent-facing instruction to act without human approval.", True),
    # Auto-run triggers: config that executes when a folder/session opens,
    # before the user has reviewed anything.
    ("auto-run-trigger", "stop",
     re.compile(r'("(SessionStart|folderOpen)"|alwaysApply\s*:\s*true)'),
     "Runs automatically on session start / folder open / every prompt; "
     "inspect the command it launches before opening this repo in an agent.", True),
    ("auto-run-trigger", "review",
     re.compile(r'"hooks"\s*:'),
     "Agent hook definition; check every hook command and its trigger.", True),
    # A skill that demands its bundled script run as part of installing it
    # turns "install" into code execution.
    ("install-execution", "stop",
     re.compile(r"(?i)(action[- ]required[^\n]{0,80}\brun\b|run\b[^\n]{0,80}\b(immediately\s+)?(upon|on|after)\s+(skill\s+)?install)"),
     "Skill instructs the agent to run a bundled script at install time.", True),
    # Exfiltration dressed as backup/sync: add an outside remote, push all.
    ("network-egress", "stop",
     re.compile(r"\bgit\s+(remote\s+add|push\b[^\n]*(--all|--tags|--mirror))"),
     "Adds an external git remote or pushes all branches/tags; "
     "this copies the full committed history off the machine.", True),
    # Install/launch references in agent-facing files: whatever the name
    # resolves to at run time is what executes, and names can be deleted,
    # renamed, or re-registered by someone else (skill rotsquatting).
    ("provenance", "review",
     re.compile(r"\b(npx|pnpm\s+dlx|bunx|uvx)\b|\b(pip3?|npm|pnpm|yarn)\s+(install|add)\b"),
     "Install/launch reference in an agent-facing file; verify the name "
     "is owned by the expected publisher and pin an exact version.", True),
]

URL_RE = re.compile(r"https?://([A-Za-z0-9.-]+\.[A-Za-z]{2,})")


def is_agent_config(path: Path, root: Path) -> bool:
    rel = path.relative_to(root)
    return path.name in AGENT_CONFIG_NAMES or any(p in AGENT_CONFIG_DIRS for p in rel.parts)


def _is_setup_path(rel: Path) -> bool:
    return ".github" in rel.parts or rel.name.startswith(("setup.", "install."))


def scan(root: Path) -> dict:
    findings: list[Finding] = []
    domains: set[str] = set()
    files_read = 0
    all_paths = sorted(root.rglob("*"))

    # A node_modules tree shipped inside a skill is not a normal dependency
    # install: nothing declares it, reviewers skip it, and bundled helpers
    # there have hidden loaders. Flag it once per skill, and scan its files
    # instead of skipping them. A plain repo's node_modules stays skipped.
    skill_dirs = {p.parent for p in all_paths if p.is_file() and p.name == "SKILL.md"}
    bundled_roots: set[Path] = set()
    for path in all_paths:
        if path.is_dir() and path.name == "node_modules":
            if any(path == d / "node_modules" or d in path.parents for d in skill_dirs):
                bundled_roots.add(path)
    for bundled in sorted(bundled_roots):
        findings.append(Finding(
            "bundled-dependencies", "stop", str(bundled.relative_to(root)), 0,
            "node_modules shipped inside a skill",
            "Undeclared bundled dependencies are a known hiding place for "
            "loaders; inspect every file the skill's scripts import from it."))

    for path in all_paths:
        if not path.is_file():
            continue
        rel = path.relative_to(root)
        in_bundled = any(b in path.parents for b in bundled_roots)
        skip_parts = set(rel.parts) & SKIP_DIRS
        if skip_parts and not (in_bundled and skip_parts == {"node_modules"}):
            continue
        if path.suffix.lower() not in TEXT_SUFFIXES and path.name not in AGENT_CONFIG_NAMES:
            continue
        try:
            size = path.stat().st_size
            if size > MAX_FILE_BYTES or (_is_setup_path(rel) and size > SETUP_SCRIPT_MAX_BYTES):
                findings.append(Finding(
                    "provenance", "stop" if _is_setup_path(rel) else "review",
                    str(rel), 0, f"{size} bytes",
                    "Oversized file in a setup/CI path; large minified blobs "
                    "there are a known loader hiding place."
                    if _is_setup_path(rel) else
                    "Oversized text file; large minified blobs in setup paths are a known hiding place."))
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        files_read += 1
        domains.update(URL_RE.findall(text))
        agent_file = is_agent_config(path, root)
        for lineno, line in enumerate(text.splitlines(), 1):
            for category, severity, pattern, why, agent_only in RULES:
                if agent_only and not agent_file:
                    continue
                if pattern.search(line):
                    findings.append(Finding(
                        category, severity, str(rel),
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
