@AGENTS.md

## Claude-specific
- `AGENTS.md` (imported above) is the source of truth. Keep it updated when the design changes, instead of adding notes here.
- uv project (`pyproject.toml` + `uv.lock`). Run with `uv run ...` (or `.venv/bin/python`), not system `python3`. `uv sync` installs; add deps with `uv add` (only after asking).
- Run `uv run pytest` before each commit. When chaining `pytest | tail && git commit`, use `set -o pipefail` first, or a failing run still commits (happened once). Prefer adding a test over launching the app to check a change.
- Keep a running list of what's agreed but not built yet, and show it when asked. Durable items go in AGENTS.md `## Not done yet`. Don't confuse "still collecting items" with "go".
- When asked for a prompt for another model, give it as one fenced block, ready to paste, with the exact output format, constraints and example inputs → expected outputs (those become the tests later).
- Commit messages end with the `Co-Authored-By` line from the session's attribution guidance.
