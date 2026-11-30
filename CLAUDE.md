@AGENTS.md

## Claude-specific
- `AGENTS.md` (imported above) is the source of truth. Keep it updated when the design changes, instead of adding notes here.
- Run Python with `.venv/bin/python`, not system `python3`. Install packages with `uv pip install --python .venv/bin/python ...` (the venv has no pip).
- Run `.venv/bin/python -m pytest` before each commit. Prefer adding a test over launching the app to check a change.
- Keep a running list of what's agreed but not built yet, and show it when asked. Don't confuse "still collecting items" with "go".
- New shell modes follow the export/config mode pattern (`Shell.xmode`/`cmode`, routed in `dispatch()`, block shown on entry + `help`, `q`/Ctrl+C to leave).
- Commit messages end with the `Co-Authored-By` line from the session's attribution guidance.
