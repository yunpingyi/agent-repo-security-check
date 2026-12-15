# Contributing

New poisoning patterns are the most valuable contribution.

1. Add the pattern to `RULES` in `scan.py` with a category, severity
   (`stop` = do not run until a human clears it; `review` = inspect),
   and a one-line `why`.
2. Add a fixture test in `tests/test_scan.py` proving it fires, and make
   sure the clean-repo test still passes: `python3 -m unittest discover tests`
3. If the pattern belongs in the human review too, mirror it in
   `CHECKLIST.md` and `SKILL.md`.

False-positive reports are equally welcome — include the file and line
that matched and why it is benign. Never include real credentials,
tokens, or private code in an issue or PR.
