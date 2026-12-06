import jujurdongo as j
from conftest import row


def seed(root):
    j.save({"a.com": row("a.com")})
    j.CANDS.write_text("x\n")
    j.STATE.write_text("{}")
    j.SHOTS.mkdir(parents=True, exist_ok=True)
    (j.SHOTS / "a.com.png").write_bytes(b"x")
    (j.DATA / ".tmp-1").mkdir()
    (j.DATA / ".history").write_text("ls\n")
    j.CONF.mkdir(exist_ok=True)
    j.CONF_TOML.write_text("")


def test_clear_all(iso):
    seed(iso)
    j.cmd_clear(["-y"])
    assert not any(p.exists() for p in (j.TRACKER, j.CANDS, j.STATE, j.SHOTS, j.LINKS_MD, j.SUBMISSION,
                                        j.DATA / ".tmp-1"))
    assert (j.DATA / ".history").exists() and j.CONF_TOML.exists()


def test_clear_one_target(iso):
    seed(iso)
    j.cmd_clear(["shots", "-y"])
    assert not j.SHOTS.exists() and j.TRACKER.exists() and j.CANDS.exists()


def test_clear_no_keeps_everything(iso, monkeypatch):
    seed(iso)
    monkeypatch.setattr("builtins.input", lambda q: "n")
    j.cmd_clear([])
    assert j.TRACKER.exists() and j.SHOTS.exists()


def test_clear_unknown_target(iso, capsys):
    seed(iso)
    j.cmd_clear(["bogus", "-y"])
    assert j.TRACKER.exists() and "unknown" in capsys.readouterr().out


def test_shell_refuses_while_ct_runs(iso, monkeypatch):
    seed(iso)
    sh = j.Shell(quiet=True)
    monkeypatch.setattr(sh, "ct_running", lambda: True)
    sh.do_clear(["-y"])
    assert j.TRACKER.exists()


def test_clear_asks_twice(iso, monkeypatch):
    seed(iso)
    asked = []
    answers = iter(["y", ""])          # yes, then enter on the second question = no
    monkeypatch.setattr("builtins.input", lambda q: asked.append(q) or next(answers))
    j.cmd_clear([])
    assert j.TRACKER.exists() and len(asked) == 2 and "ARE YOU REALLY SURE? THIS IS NO UNDO" in asked[1]
    monkeypatch.setattr("builtins.input", lambda q: "y")
    j.cmd_clear([])
    assert not j.TRACKER.exists()


import pytest as _pt


@_pt.mark.parametrize("word", ["shots", "ss", "screenshots", "screenshot"])
def test_clear_shots_aliases(word):
    j.SHOTS.mkdir(parents=True)
    (j.SHOTS / "a.com.png").write_bytes(b"x")
    j.cmd_clear([word, "-y"])
    assert not j.SHOTS.exists()
