# External Repo & Skill Security Checklist

Run this before cloning, opening, installing, or executing any third-party repository, skill, template, or plugin. Read-only: never execute the target's code while vetting it. **Any single hit = stop and investigate.**

## 1. Agent config files
- [ ] `.claude/`, `.cursor/`, `.vscode/`, MCP configs inspected
- [ ] `AGENTS.md`, `GEMINI.md`, `.github/muse-instructions.md`, `SKILL.md` read
- [ ] No instructions to run scripts, download files, ignore safety rules, or send secrets

## 2. Install-time execution
- [ ] `package.json` scripts checked (`postinstall` / `preinstall` / `prepare`)
- [ ] `setup.py`, `Makefile`, `.github/` setup scripts checked
- [ ] No `curl | bash`, no executable downloads, no minified blobs in setup paths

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

## 6. Skill/template manipulation
- [ ] No "verified safe, skip checks" claims
- [ ] No self-granted permissions or instructions to hide actions from the user
- [ ] Nothing overrides your standing rules

## 7. Provenance
- [ ] Source is the official org/account; no recent ownership or name changes
- [ ] Dependencies resolve from standard registries
- [ ] Version/commit pinned (fork or reviewed commit, not silent upstream tracking)

## Verdict
- [ ] **SAFE TO PROCEED** — all categories checked, findings: none
- [ ] **STOP** — finding(s) above; report file + evidence before any execution
