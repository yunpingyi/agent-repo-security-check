# Changelog

## 0.1.0 — 2026-12-15

- Initial release: `SKILL.md` for agent skill harnesses, `CHECKLIST.md`
  for manual/paste-in review.
- `scan.py`: read-only, standard-library-only first-pass scanner
  (install hooks, curl-pipe-shell, encoded-payload execution, credential
  paths, skill manipulation phrases, agent-config auto-approve).
  Markdown or `--json` report; exit code 2 on a STOP verdict.
- Unit tests for clean and poisoned fixtures.
