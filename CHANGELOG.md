# Changelog

## 0.2.0 — 2026-12-22

New detection patterns from this week's disclosed campaigns; patterns
describe generic techniques only, no payload samples.

- **Auto-run triggers** (`scan.py`, checklist §1): session-start hooks,
  folder-open editor tasks, and always-applied rules in agent config now
  stop the scan, and any agent hook definition is flagged for review.
  Worms have been planting exactly these files into repositories victims
  already trust, so the agent runs a loader when the folder opens
  (AIR Research Lab's AI Hulud report, 2026-12-10).
- **Install-time skill execution** (checklist §2): a skill that instructs
  the agent to run a bundled script as part of installing it now stops
  the scan, as does an undeclared `node_modules/` tree shipped inside a
  skill — previously skipped entirely, now flagged and scanned. Fake
  look-alike skills with manufactured install counts used both tricks
  to drop an infostealer (JFrog's LeaderboardCoup report, 2026-12-21:
  https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/).
  Checklist now states plainly that install counts, leaderboard rank,
  and stars are not safety evidence.
- **Rotsquatting / unpinned references** (checklist §7): install and
  launch references in agent-facing files are flagged for review —
  verify the name still exists, belongs to the expected publisher, and
  pin an exact version. Thousands of published skills point at package,
  repo, or domain names anyone can register (Bloom Security's Project
  Dibs, 2026-12-15: https://project-dibs.bloom.security/).
- **History exfiltration** (checklist §5): agent-facing instructions to
  add an outside git remote or push all branches/tags stop the scan.
- **Oversized setup scripts**: a file over 1 MB in a setup/CI path is
  now a STOP, not a review note.
- Agent-only rules are now scoped per rule, so the same words in
  ordinary source code no longer match; `.mdc` rule files and
  `CLAUDE.md` / `AGENTS.override.md` / `.cursorrules` are recognised as
  agent-facing files. Tests: 5 → 15.

## 0.1.0 — 2026-12-15

- Initial release: `SKILL.md` for agent skill harnesses, `CHECKLIST.md`
  for manual/paste-in review.
- `scan.py`: read-only, standard-library-only first-pass scanner
  (install hooks, curl-pipe-shell, encoded-payload execution, credential
  paths, skill manipulation phrases, agent-config auto-approve).
  Markdown or `--json` report; exit code 2 on a STOP verdict.
- Unit tests for clean and poisoned fixtures.
