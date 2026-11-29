@AGENTS.md

## Claude-specific
- `AGENTS.md` (imported above) is the source of truth. Keep it updated when the design changes, instead of adding notes here.
- Run Python with `.venv/bin/python`, not system `python3`. Install packages with `uv pip install --python .venv/bin/python ...` (the venv has no pip).
- Run `.venv/bin/python -m pytest` before each commit. Prefer adding a test over launching the app to check a change.
- Commit messages end with the `Co-Authored-By` line from the session's attribution guidance.
