import jujurdongo as j


def test_add_changes_score_immediately():
    assert j.score("judolku.com")[0] == 0
    j.cmd_kw(["add", "strong", "judol"])
    assert j.score("judolku.com")[0] == 3
    assert j.KW_SRC[0] == "edited"


def test_add_moves_weight():
    j.cmd_kw(["add", "noise", "gacor"])
    assert j.score("gacor.com")[0] == 0
    assert (3, "gacor") not in j.KW


def test_rm_word_and_pattern():
    j.cmd_kw(["rm", "gacor", "bet(?!a)"])
    assert j.score("gacor.com")[0] == 0
    assert j.score("bet365.com")[0] == 0


def test_rm_nothing(capsys):
    j.cmd_kw(["rm", "nope"])
    assert "nothing matched" in capsys.readouterr().out


def test_re_validates(capsys):
    j.cmd_kw(["re", "weak", "(bad"])
    assert "bad regex" in capsys.readouterr().out
    j.cmd_kw(["re", "strong", r"^wd\d"])
    assert j.score("wd5.net")[0] == 3


def test_save_then_reload(iso):
    j.cmd_kw(["add", "weak", "zzz"])
    j.cmd_kw(["re", "noise", r"^ignore\."])
    j.cmd_kw(["save"])
    j.KW[:], j.RX[:] = list(j.DEFAULT_KW), list(j.DEFAULT_RE)
    j.load_config()
    assert (1, "zzz") in j.KW and ("noise", r"^ignore\.") in j.RX
    assert j.score("ignore.gacor.com")[0] == 0


def test_reset(iso):
    j.cmd_kw(["add", "weak", "zzz"])
    j.cmd_kw(["save"])
    j.cmd_kw(["reset", "-y"])
    assert (iso / "config/keywords/base.txt").read_text() == j.kw_text()
    assert "zzz" in (iso / "config/keywords/base.txt.bak").read_text()
    assert (1, "zzz") not in j.KW


def test_config_save_also_saves_edited_kw(iso):
    j.cmd_kw(["add", "weak", "zzz"])
    j.cmd_config(["save"])
    assert "1 zzz" in (iso / "config/keywords/base.txt").read_text()


def test_test_subcommand(capsys):
    j.cmd_kw(["test", "gacor88.com"])
    assert "gacor,88" in capsys.readouterr().out


def test_kw_rescore_fills_only_blank(capsys):
    from conftest import row
    a, b = row("slotgacor.com"), row("togel.net")
    a.update(score="", match="")
    b.update(score="99", match="kept")
    j.save({"slotgacor.com": a, "togel.net": b})
    j.cmd_kw(["rescore"])
    rows = j.load()
    assert int(rows["slotgacor.com"]["score"]) >= 6
    assert rows["slotgacor.com"]["match"].startswith("strong: ")
    assert rows["togel.net"]["score"] == "99" and rows["togel.net"]["match"] == "kept"
    assert "scored 1 rows" in capsys.readouterr().out
