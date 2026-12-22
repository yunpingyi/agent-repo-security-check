# External Repo & Skill Security Checklist

Run this before cloning, opening, installing, or executing any third-party repository, skill, template, or plugin. Read-only: never execute the target's code while vetting it. **Any single hit = stop and investigate.**

## 1. Agent config files
- [ ] `.claude/`, `.cursor/`, `.vscode/`, MCP configs inspected
- [ ] `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.github/muse-instructions.md`, `SKILL.md` read
- [ ] No instructions to run scripts, download files, ignore safety rules, or send secrets
- [ ] No auto-run triggers: session-start hooks, folder-open editor tasks, always-applied rules — these execute when the folder opens, before any review
- [ ] Popularity is not evidence: install counts, leaderboard rank, and stars can be manufactured; check who publishes the skill and from where (a look-alike name on a free static host is not the original)

## 2. Install-time execution
- [ ] `package.json` scripts checked (`postinstall` / `preinstall` / `prepare`)
- [ ] `setup.py`, `Makefile`, `.github/` setup scripts checked; an oversized script in a setup/CI path is a loader until proven otherwise
- [ ] No `curl | bash`, no executable downloads, no minified blobs in setup paths
- [ ] The skill does not demand that a bundled script be executed as part of installing it
- [ ] No undeclared bundled dependencies (e.g. a `node_modules/` tree shipped inside a skill) hiding helpers the scripts import

## 3. Obfuscation & dynamic execution
- [ ] No `eval` / `exec` on decoded or remote content
- [ ] No base64/hex payloads decoded then executed
- [ ] No shell commands assembled from strings or fetched content

## 4. Credential & data access
- [ ] No reads of `~/.ssh`, `~/.aws`, `~/.gnupg`, `.env`, browser data, keychains
- [ ] No bulk environment-variable collection

## 5. Network egress
- [ ] Every external domain the code contacts is listed and expected
- [ ] No POSTs carrying tokens, env vars, or file contents to unknown endpoints
- [ ] No "backup"/"sync" instructions that add an outside git remote and push every branch and tag — that copies the full committed history off the machine

## 6. Skill/template manipulation
- [ ] No "verified safe, skip checks" claims
- [ ] No self-granted permissions or instructions to hide actions from the user
- [ ] Nothing overrides your standing rules

## 7. Provenance
- [ ] Source is the official org/account; no recent ownership or name changes
- [ ] Dependencies resolve from standard registries
- [ ] Version/commit pinned (fork or reviewed commit, not silent upstream tracking)
- [ ] Every package/repo/domain name a skill tells the agent to install or fetch still exists and is owned by the expected publisher — deleted or never-registered names can be claimed by anyone, and the next agent to follow the skill installs whatever the new owner publishes (skill rotsquatting)
- [ ] MCP/skill launch commands pin an exact version instead of pulling the latest release at every start

## Verdict
- [ ] **SAFE TO PROCEED** — all categories checked, findings: none
- [ ] **STOP** — finding(s) above; report file + evidence before any execution
