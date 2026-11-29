import sys

import pytest

import jujurdongo as j


@pytest.fixture
def sh(iso):
    return j.Shell(quiet=True)


def test_quit(sh):
    for q in ("q", "quit", "exit"):
        assert sh.dispatch(q) is False
    assert sh.dispatch("") is True


def test_paste_domains_becomes_add(sh, no_httpx):
    sh.dispatch("https://a.com/x, b.com")
    assert set(j.load()) == {"a.com", "b.com"}


def test_typo_suggests(sh, capsys):
    sh.dispatch("verfy")
    assert "did you mean verify" in capsys.readouterr().out


def test_set_int_bool_list_str(sh):
    sh.dispatch("set min-score 5")
    sh.dispatch("set ss on")
    sh.dispatch("set kw a,b")
    sh.dispatch('set ms "slot gacor"')
    assert (j.S["min_score"], j.S["ss"], j.S["kw"], j.S["ms"]) == (5, True, ["a", "b"], "slot gacor")
    assert j.SRC["min_score"] == "set"
    sh.dispatch("set ms off")
    assert j.S["ms"] == ""


def test_set_rejects(sh, capsys):
    sh.dispatch("set bogus 1")
    sh.dispatch("set min-score x")
    out = capsys.readouterr().out
    assert "unknown setting" in out and "needs a number" in out


def test_kw_re_keeps_backslashes(sh):
    sh.dispatch(r"kw re weak ^wd\d")
    assert ("weak", r"^wd\d") in j.RX
    assert j.score("wd5.net")[0] == 1


def test_config_save_from_shell(sh, iso):
    sh.dispatch("set min-score 7")
    sh.dispatch("config save")
    assert "min_score = 7" in (iso / "config/config.toml").read_text()


def test_every_command_is_reachable(sh):
    t = sh.table()
    for cmd in list(j.COMMANDS) + ["set", "help", "guide", "status"]:
        if cmd not in ("ct", "run"):
            assert cmd in t, cmd
    assert "ct" in t                                         # shell's own ct start/stop


def test_help_mentions_every_shell_command(sh, capsys):
    sh.dispatch("help")
    text = capsys.readouterr().out
    for cmd in ("add", "ct", "pending", "verify", "recheck", "ls", "show", "mark", "md", "set",
                "config", "kw", "deps", "about"):
        assert cmd in text, cmd


def test_help_cmd(sh, capsys):
    sh.dispatch("help kw")
    assert "kw save" in capsys.readouterr().out


def test_deps_box_lists_pytest():
    assert any(n == "pytest" for _, n, *_ in j.deps_check())


@pytest.mark.xfail(reason="BUG: deps check accepts python 3.10, but config uses tomllib (3.11+)", strict=True)
def test_python_minimum_matches_tomllib(monkeypatch):
    monkeypatch.setattr(sys, "version_info", (3, 10, 0))
    py = next(r for r in j.deps_check() if r[1] == "python")
    assert py[0] == "fail"
