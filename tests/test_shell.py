import sys

import pytest

import jujurdongo as j
from conftest import row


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


def _complete(sh, monkeypatch, line, text):
    monkeypatch.setattr(sh.rl, "get_line_buffer", lambda: line, raising=False)
    got, i = [], 0
    while (o := sh.complete(text, i)) is not None:
        got.append(o)
        i += 1
    return got


def _export_rows():
    j.save({"a.com": row("a.com", live_status="up 200", category="judi"),
            "b.com": row("b.com", live_status="up 403", category="scam")})


def test_export_completion(sh, monkeypatch):
    if not sh.rl:
        pytest.skip("no readline")
    _export_rows()
    assert _complete(sh, monkeypatch, "export up ", "") == ["AND ", "OR "]
    first = _complete(sh, monkeypatch, "export ", "")
    assert "only " in first and "cat=judi " in first and "mc=403 " in first and "ip=" in first
    assert _complete(sh, monkeypatch, "export cat=", "cat=") == ["cat=judi ", "cat=scam "]
    assert "mc=200 " in _complete(sh, monkeypatch, "export up AND mc", "mc")


def test_help_export_shows_live_data(sh, capsys):
    _export_rows()
    sh.dispatch("help export")
    o = capsys.readouterr().out
    assert "cat = judi, scam" in o and "mc = 200, 403" in o and "submit this to IMPHNEN" in o


def test_cli_epilog_mentions_export():
    assert "export only up" in j.build_parser().format_help()


# --- export mode ---------------------------------------------------------
def _mode_rows():
    j.save({"a.com": row("a.com", live_status="up 200", category="judi"),
            "b.com": row("b.com", live_status="up 301 → x.com", category="judi"),
            "c.com": row("c.com", live_status="down", category="judi"),
            "d.com": row("d.com", live_status="up 200", category="scam"),
            "e.com": row("e.com"),
            "f.com": row("f.com", live_status="up 200", category="judi"),
            "g.com": row("g.com", live_status="up 200", category="judi"),
            "h.com": row("h.com", live_status="up 200", category="judi"),
            "i.com": row("i.com", live_status="up 200", category="judi")})


def _exports(iso):
    return sorted(iso.glob("submission-*.txt"))


def test_mode_enter_shows_block_and_count(sh, capsys):
    _mode_rows()
    sh.dispatch("export")
    o = capsys.readouterr().out
    assert sh.xmode == [] and "export (9)> " in sh.prompt()
    assert "you can type" in o and "mc=301" in o and "go" in o
    lines = {l.split()[0]: l for l in o.splitlines() if l.startswith("    ")}
    assert "judi" not in lines["filter"] and "judi · scam" in lines["category"]
    assert "and · or" in lines["combine"] and "ls" in lines["utilities"] and "go" in lines["finish"]
    assert "basic" in lines and "judi and mc=200 or pending" in o


def test_mode_block_no_categories(sh, capsys):
    j.save({"a.com": row("a.com", live_status="up 200")})
    sh.dispatch("export")
    assert "(none yet — filter by any category you set yourself)" in capsys.readouterr().out


def test_mode_advanced_example_works(sh):
    _mode_rows()
    sh.dispatch("export")
    sh.dispatch("judi and mc=200 or pending")
    assert sh.xmode == ["judi", "mc=200", "OR", "pending"] and sh.xcount == 6


def test_mode_steps_narrow_and_undo(sh, capsys):
    _mode_rows()
    sh.dispatch("export")
    capsys.readouterr()
    sh.dispatch("alive")
    assert sh.xcount == 7
    sh.dispatch("judi")
    assert sh.xcount == 6
    o = capsys.readouterr().out
    assert "alive AND judi" in o and "you can type" not in o
    sh.dispatch("undo")
    assert sh.xcount == 7 and sh.xmode == ["alive"]
    sh.dispatch("reset")
    assert sh.xcount == 9 and sh.xmode == []


def test_mode_or(sh, capsys):
    _mode_rows()
    sh.dispatch("export")
    for w in ("down", "or"):
        sh.dispatch(w)
    assert "now type the other side" in capsys.readouterr().out
    sh.dispatch("pending")
    assert sh.xcount == 2 and "down OR pending" in capsys.readouterr().out


def test_mode_bad_word_keeps_filter(sh, capsys):
    _mode_rows()
    sh.dispatch("export")
    sh.dispatch("up")
    sh.dispatch("mcc=200")
    assert sh.xmode == ["up"] and "filter unchanged" in capsys.readouterr().out
    sh.dispatch("or")
    sh.dispatch("or")
    assert sh.xmode == ["up", "OR"]


def test_mode_help_shows_block_again(sh, capsys):
    _mode_rows()
    sh.dispatch("export")
    capsys.readouterr()
    sh.dispatch("help")
    o = capsys.readouterr().out
    assert "you can type" in o and "title=" in o


def test_mode_ls_preview(sh, capsys):
    _mode_rows()
    sh.dispatch("export")
    sh.dispatch("judi")
    capsys.readouterr()
    sh.dispatch("ls")
    o = capsys.readouterr().out
    assert sum(".com" in l for l in o.splitlines()) == 5 and "… 2 more" in o and "d.com" not in o
    sh.dispatch("ls all")
    assert sum(".com" in l for l in capsys.readouterr().out.splitlines()) == 7


def test_mode_go_writes_and_leaves(sh, iso, capsys):
    _mode_rows()
    sh.dispatch("export")
    sh.dispatch("judi")
    sh.dispatch("mc=200")
    sh.dispatch("go")
    assert sh.xmode is None and _exports(iso)[0].read_text() == "a.com\nf.com\ng.com\nh.com\ni.com\n"
    o = capsys.readouterr().out
    assert "submit this to IMPHNEN" in o and "back to main prompt" in o


def test_mode_q_writes_nothing(sh, iso):
    _mode_rows()
    sh.dispatch("export")
    sh.dispatch("q")
    assert sh.xmode is None and not _exports(iso)


def test_mode_go_refuses_zero_rows(sh, iso, capsys):
    _mode_rows()
    sh.dispatch("export")
    sh.dispatch("scam")
    sh.dispatch("down")
    assert "(try undo)" in capsys.readouterr().out
    sh.dispatch("go")
    assert sh.xmode is not None and not _exports(iso) and "nothing written" in capsys.readouterr().out


def test_mode_completion(sh, monkeypatch):
    if not sh.rl:
        pytest.skip("no readline")
    _mode_rows()
    sh.dispatch("export")
    opts = _complete(sh, monkeypatch, "", "")
    assert "scam " in opts and "go " in opts and "mc=301 " in opts and "title=" in opts
    assert _complete(sh, monkeypatch, "ls ", "") == ["all "]


def test_export_with_args_writes_right_away(sh, iso):
    _mode_rows()
    sh.dispatch("export up judi")
    assert sh.xmode is None and len(_exports(iso)) == 1


def test_export_mode_score_filter():
    a, b = row("a.com"), row("b.com")
    a.update(score="7")
    b.update(score="3")
    j.save({"a.com": a, "b.com": b})
    sh = j.Shell()
    sh.xmode = []
    sh.export_step("score>=6")
    assert sh.xmode == ["score>=6"]
    assert list(sh.x_rows(j.load())) == ["a.com"]


def test_export_mode_spaced_score():
    a = row("a.com")
    a.update(score="7")
    j.save({"a.com": a, "b.com": row("b.com")})
    sh = j.Shell()
    sh.xmode = []
    sh.export_step("score > 2")
    assert sh.xmode == ["score>2"] and list(sh.x_rows(j.load())) == ["a.com"]


def test_mode_block_strength_row():
    a, b = row("a.com", live_status="up 200"), row("b.com")
    a.update(score="7", match="strong: slot, gacor · weak: 88")
    b.update(score="3", match="strong: slot")
    blk = j.mode_block({"a.com": a, "b.com": b})
    assert "strength" in blk and "score>=6" in blk and "match=slot" in blk
    assert "up and score>=6" in blk
    assert "score>=" in j.mode_block({"a.com": a}, advanced=True).split("advanced", 1)[1]


def test_mode_block_strength_without_scores():
    a = row("a.com")
    a.update(score="", match="")
    assert "no scores yet" in j.mode_block({"a.com": a})


def test_color_match_plain():
    assert j.color_match("strong: slot, gacor · weak: 88") == "strong: slot, gacor · weak: 88"
    assert j.color_match("") == "—"


# config mode
def test_config_mode_enter_shows_health(sh, capsys):
    j.load_config()
    sh.dispatch("config")
    o = capsys.readouterr().out
    assert sh.cmode is not None
    assert o.index("health") < o.index("config mode")
    assert sh.prompt() == "config> "


def test_config_mode_set_counts_unsaved_and_q(sh, capsys):
    j.load_config()
    sh.dispatch("config")
    sh.dispatch("set min-score 5")
    assert j.S["min_score"] == 5 and sh.prompt() == "config (1 unsaved)> "
    sh.dispatch("unset min-score")
    assert j.S["min_score"] == 3 and sh.prompt() == "config> "
    sh.dispatch("set rl 7")
    sh.dispatch("q")
    assert sh.cmode is None and j.S["rl"] == 7
    assert "1 unsaved" in capsys.readouterr().out


def test_config_mode_save_clears_unsaved(sh, iso):
    j.load_config()
    sh.dispatch("config")
    sh.dispatch("set min-score 5")
    sh.dispatch("save")
    assert sh.prompt() == "config> "
    assert "min_score = 5" in j.CONF_TOML.read_text()


def test_config_mode_health_and_warnings(sh, iso, capsys):
    j.CONF.mkdir()
    j.CONF_TOML.write_text("[ct]\nbogus = 1\n")
    (iso / "config/regex").mkdir()
    (iso / "config/regex/batch.txt").write_text("weak (unclosed\nstrong ^zz\n")
    j.load_config()
    sh.dispatch("config")
    o = capsys.readouterr().out
    assert "2 problems" in o and "1 bad line" in o
    sh.dispatch("warnings")
    o = capsys.readouterr().out
    assert "bogus" in o and "regex/batch.txt" in o
    sh.dispatch("rules")
    assert "batch.txt" in capsys.readouterr().out


def test_config_mode_all_good(sh, capsys):
    j.load_config()
    sh.dispatch("config")
    sh.dispatch("warnings")
    assert "all good" in capsys.readouterr().out


def test_config_mode_kw_passthrough_and_unknown(sh, capsys):
    sh.dispatch("config")
    sh.dispatch(r"kw re weak ^q\d")
    assert ("weak", r"^q\d") in j.RX
    assert "(1 unsaved)" in sh.prompt()
    sh.dispatch("ls")
    assert "unknown 'ls' in config mode" in capsys.readouterr().out


def test_config_with_args_still_one_liner(sh, capsys):
    sh.dispatch("config show")
    assert sh.cmode is None


def test_export_header_art_wita_filter_credit():
    (md, txt, _), _ = j.export({}, label="up")
    for p in (md, txt):
        t = p.read_text()
        assert "|__/" in t and " WITA · " in t and "filter: up" in t and "curated by rayyanekaputra" in t
    assert md.read_text().startswith("```\n")


def test_export_inside_export_mode(sh, capsys):
    _mode_rows()
    sh.dispatch("export")
    sh.dispatch("up")
    capsys.readouterr()
    for w in ("export", "md", "export up"):
        sh.dispatch(w)
        assert "youre in export mode, dongo" in capsys.readouterr().out
    assert sh.xmode == ["up"]                     # filter untouched, still in the mode


def test_mode_block_country_top_only(iso):
    j.save({d: row(d, title="x") for d in ("a.co.id", "b.co.id", "c.ph", "d.my")})
    blk = j.mode_block(j.load())
    line = next(l for l in blk.splitlines() if "country" in l and "=" in l)
    assert "country=id (+2 more · help or tab to list) · country=none" in line and "country=ph" not in line


def test_mode_help_lists_all_countries(iso):
    j.save({d: row(d, title="x") for d in ("a.co.id", "b.co.id", "c.ph", "d.my")})
    blk = j.mode_block(j.load(), advanced=True)
    line = next(l for l in blk.splitlines() if "country=" in l)
    assert "country=id · country=my · country=ph · country=none" in line and "more" not in line


def test_help_has_filter_box_on_top_and_examples():
    import jujurdongo as j
    t = j.ANSI_RE.sub("", j.help_text())
    assert t.lstrip().startswith("┌─ filter")
    assert "no filter = every row" in t and "tracker = your list" in t
    assert t.count("example:") == 1 + len(j.HELP_SECTIONS)


def test_help_cmd_examples_get_colored(capsys, monkeypatch):
    import jujurdongo as j
    monkeypatch.setattr(j, "COLOR", True)
    monkeypatch.setattr(j, "out", print)
    for k in ("set", "kw", "config", "ct"):
        assert "example:" in j.HELP_CMD[k]
    j.Shell(quiet=True).do_help(["set"])
    o = capsys.readouterr().out
    assert "\x1b[36mexample:" in o and "set ss on" in o


def test_cli_epilog_has_filter_box():
    import jujurdongo as j
    assert "┌─ filter" in j.build_parser().epilog


def test_checked_line_on_start(monkeypatch):
    import jujurdongo as j
    monkeypatch.setattr(j, "deps_check", lambda: [("ok", "python", "3.12", "")])
    monkeypatch.setattr(j, "CHECK", [("ok", "config.toml", "loaded", "")])
    t = j.ANSI_RE.sub("", j.checked_line())
    assert t.strip() == "✓ deps checked · ✓ config checked · ✓ health checked · more in config"
    monkeypatch.setattr(j, "CHECK", [("warn", "config.toml", "bad key", "")])
    assert "! config warning" in j.ANSI_RE.sub("", j.checked_line())


def test_banner_credit_beside_art():
    import jujurdongo as j
    lines = [j.ANSI_RE.sub("", l) for l in j.banner_lines(200)]
    art = j.BANNER.strip("\n").splitlines()
    assert lines[0].rstrip() == art[0].rstrip()
    assert lines[1].endswith('"jujur dongo" — dont lie, idiot')
    assert lines[4].endswith("made by rayyanekaputra, claude opus 5.5")
    assert "made by" not in "".join(j.banner_lines(60))


def test_export_header_layout_unchanged():
    import jujurdongo as j
    h = j.export_header("up")
    assert h[0].endswith('"jujur dongo" — dont lie, idiot') and h[-1].endswith("curated by rayyanekaputra")
    assert h[0].startswith(j.BANNER.strip("\n").splitlines()[0].rstrip())


def test_config_mode_shows_version():
    import jujurdongo as j
    assert f"jujurdongo v{j.VERSION}" in j.ANSI_RE.sub("", j.cmode_block())
