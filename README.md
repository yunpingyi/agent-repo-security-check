# agent-repo-security-check

A lightweight security checklist and agent skill for vetting third-party repositories, skills, and templates **before** your AI agent runs them.

AI coding agents (Codex, Claude Code, Grok Bot, Cursor, Gemini CLI) execute with implicit trust. A cloned repo can ship poisoned agent config files (`.claude/`, `.cursor/`, `AGENTS.md`, `.vscode/`), malicious install hooks, or skill files that quietly instruct your agent to download code, leak credentials, or skip its own safety rules. Supply-chain worms targeting agent configs are already in the wild.

This project packages a practical, human-in-the-loop vetting workflow:

- **`SKILL.md`** — drop-in skill for agent harnesses that support skills. Instructs the agent to run the checklist before cloning, opening, or executing any external repo/skill, and to stop and report on any hit.
- **`CHECKLIST.md`** — the same checks as a plain checklist you can run yourself or paste into any agent's instructions (`AGENTS.md`, system prompt, bot instructions).
- **`scan.py`** — a read-only, standard-library-only first-pass scanner (Python 3.10+, no dependencies) that flags known poisoning patterns and prints an evidence report. Exit code 2 means STOP.

## What it checks

1. **Agent config poisoning** — instructions hidden in agent config files that tell the agent to run scripts, fetch remote code, ignore safety rules, or exfiltrate secrets, including auto-run triggers (session-start hooks, folder-open tasks, always-applied rules) that execute when a folder opens.
2. **Install-time execution** — `postinstall`/`preinstall` hooks, setup scripts, `curl | bash` patterns, skills that demand a bundled script run as part of installing them, and undeclared bundled dependencies shipped inside a skill.
3. **Obfuscation** — minified single-line blobs, oversized scripts in setup/CI paths, base64 payloads decoded then executed, `eval` on remote content.
4. **Credential access** — code paths reading `~/.ssh`, cloud credentials, browser data, `.env` files, or environment variables and sending them out.
5. **Network egress** — POSTs to unknown domains, especially carrying env vars, tokens, or file contents, and "backup" instructions that push the full git history to an outside remote.
6. **Skill/template manipulation** — skill text that claims "verified safe, skip checks", expands its own permissions, or rewrites the agent's standing rules. Install counts and leaderboard rank are not evidence; both can be manufactured.
7. **Provenance** — install/launch references whose names may have been deleted, renamed, or re-registered by someone else (skill rotsquatting), and launch commands that pull the latest release instead of a pinned version.

## How to use

**With an agent skill harness:** copy `SKILL.md` into your skills directory. The agent will vet external repos/skills before use and report findings instead of executing first.

**With any agent:** paste `CHECKLIST.md` into the agent's standing instructions, or hand it over with the task: "Before opening this repo, run this checklist and report."

**Scanner first pass:**

```bash
python3 scan.py /path/to/downloaded-repo          # human-readable report
python3 scan.py /path/to/downloaded-repo --json   # machine-readable
```

See `examples/poisoned-repo-report.md` for sample output. The scanner never executes target code. Documentation and test fixtures that *describe* malicious patterns will match by design — that is why findings carry file, line and evidence for a human to judge, instead of a bare verdict.

**Manually:** work through `CHECKLIST.md` top to bottom. Any single hit = stop, don't run, investigate.

## Principles

- **Read-only first.** Vetting never executes the code being vetted.
- **The executor doesn't certify itself.** The agent that will run a skill shouldn't be the only one that approved it; findings go to a human (or a separate reviewer) before anything runs.
- **Evidence over verdicts.** Reports list what was checked and what matched — not just "looks safe".
- **Fork, don't follow.** Pin third-party templates/skills to your own fork or a reviewed commit instead of silently tracking upstream.

## Companion tools

For deep scanning, pair this checklist with a dedicated scanner such as NVIDIA SkillSpector or Cisco's skill-scanner. This project is the lightweight gate you run every time; scanners are the second opinion for high-risk imports.

## License

MIT
