import re
import tomllib
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent


def _script_meta():
    src = (REPO / "jujurdongo.py").read_text()
    m = re.search(r"^# /// script\n((?:#.*\n)+?)^# ///$", src, re.M)
    assert m, "PEP 723 block missing"
    return tomllib.loads("".join(l[2:] if l.startswith("# ") else l[1:] for l in m.group(1).splitlines(True)))


def test_script_header_matches_pyproject():
    meta = _script_meta()
    proj = tomllib.loads((REPO / "pyproject.toml").read_text())["project"]
    assert meta["dependencies"] == proj["dependencies"]
    assert meta["requires-python"] == proj["requires-python"]


def test_shebang_runs_through_uv():
    assert (REPO / "jujurdongo.py").read_text().startswith("#!/usr/bin/env -S uv run --script\n")


def test_pyproject_version_matches_script():
    import jujurdongo as j
    assert tomllib.loads((REPO / "pyproject.toml").read_text())["project"]["version"] == j.VERSION
