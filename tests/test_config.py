import tomllib

import pytest

import jujurdongo as j


def lvls(name):
    return [lvl for lvl, n, *_ in j.CHECK if n == name]


def write_toml(iso, text):
    (iso / "config").mkdir(exist_ok=True)
    (iso / "config/config.toml").write_text(text)


def test_default_toml_is_valid_and_complete():
    t = tomllib.loads(j.DEFAULT_TOML)
    keys = {(s, k) for s, body in t.items() for k in body}
    assert keys == set(j.TOML_KEYS)
    assert list(t) == ["ct", "httpx", "scoring", "enrich", "output"]          # section order
    for (s, k), sk in j.TOML_KEYS.items():
        assert t[s][k] == j.DEFAULT_S[sk], (s, k)
    assert "you can override this in the script or reset it too" in j.DEFAULT_TOML


def test_missing_config_uses_defaults():
    assert j.load_config()
    assert lvls("config.toml") == ["dflt"]
    assert j.S["min_score"] == 3 and j.SRC["min_score"] == "default"


def test_toml_values_load(iso):
    write_toml(iso, '[ct]\nmin_score = 5\n[httpx]\nproxy = "socks5://x:1"\npath = "~/hx"\n')
    assert j.load_config()
    assert j.S["min_score"] == 5 and j.SRC["min_score"] == "toml"
    assert j.S["proxy"] == "socks5://x:1"
    assert not j.S["httpx"].startswith("~")                         # expanded


def test_bad_keys_warn_and_skip(iso):
    write_toml(iso, '[ct]\nmin_score = "x"\nfoo = 1\n[output]\nsubmission = "nope"\n[nosuch]\na = 1\n')
    assert j.load_config()
    assert lvls("config.toml").count("warn") == 4
    assert j.S["min_score"] == 3 and j.S["submission"] == "up"


def test_parse_error_is_fatal(iso):
    write_toml(iso, "broken = [\n")
    assert j.load_config() is False
    assert "fail" in lvls("config.toml")


def test_bool_is_not_int(iso):
    write_toml(iso, "[ct]\nmin_score = true\n")
    j.load_config()
    assert j.S["min_score"] == 3


def test_save_roundtrip_keeps_comments_and_alignment(iso):
    j.CONF.mkdir()
    j.CONF_TOML.write_text(j.DEFAULT_TOML)
    j.S["min_score"], j.S["log"] = 12, "sectigo"
    j.save_toml()
    txt = j.CONF_TOML.read_text()
    line = next(l for l in txt.splitlines() if l.startswith("min_score"))
    orig = next(l for l in j.DEFAULT_TOML.splitlines() if l.startswith("min_score"))
    assert line.index("#") == orig.index("#")
    assert tomllib.loads(txt)["ct"]["log"] == "sectigo"
    j.S["min_score"], j.S["log"] = 3, "let's encrypt"
    j.S["enrich"] = True                                          # conftest turns it off
    j.save_toml()
    assert j.CONF_TOML.read_text() == j.DEFAULT_TOML


def test_save_adds_missing_keys(iso):
    write_toml(iso, "[ct]\nmin_score = 4\n")
    j.load_config()
    j.save_toml()
    t = tomllib.loads(j.CONF_TOML.read_text())
    assert t["ct"]["min_score"] == 4
    assert {(s, k) for s, b in t.items() for k in b} == set(j.TOML_KEYS)


def test_save_escapes_strings(iso):
    j.S["ms"] = 'say "hi" \\ there'
    j.save_toml()
    assert tomllib.loads(j.CONF_TOML.read_text())["httpx"]["ms"] == 'say "hi" \\ there'


def test_reset_all_backs_up(iso):
    write_toml(iso, "[ct]\nmin_score = 9\n")
    put(iso, "keywords/base.txt", "3 only\n")
    j.load_config()
    j.cmd_config(["reset", "-y"])
    assert j.CONF_TOML.read_text() == j.DEFAULT_TOML
    assert (iso / "config/config.toml.bak").read_text() == "[ct]\nmin_score = 9\n"
    assert (iso / "config/keywords/base.txt.bak").read_text() == "3 only\n"
    assert (iso / "config/keywords/base.txt").read_text() == j.kw_text()
    assert (iso / "config/regex/base.txt").read_text() == j.re_text()
    assert j.S["min_score"] == 3


def test_reset_one_file(iso):
    write_toml(iso, "[ct]\nmin_score = 9\n")
    j.load_config()
    j.cmd_config(["reset", "kw", "-y"])
    assert j.CONF_TOML.read_text() == "[ct]\nmin_score = 9\n"
    assert (iso / "config/keywords/base.txt").exists()
    assert not (iso / "config/regex/base.txt").exists()


def test_reset_asks_and_can_cancel(iso, monkeypatch):
    write_toml(iso, "[ct]\nmin_score = 9\n")
    monkeypatch.setattr("builtins.input", lambda q: "n")
    j.cmd_config(["reset"])
    assert j.CONF_TOML.read_text() == "[ct]\nmin_score = 9\n"
    monkeypatch.setattr("builtins.input", lambda q: "y")
    j.cmd_config(["reset"])
    assert j.CONF_TOML.read_text() == j.DEFAULT_TOML


def test_reset_rejects_unknown_target(iso, capsys):
    j.cmd_config(["reset", "bogus", "-y"])
    assert "usage" in capsys.readouterr().out
    assert not j.CONF_TOML.exists()


def test_scoring_files_replace_defaults(iso):
    write_toml(iso, "")
    put(iso, "keywords/base.txt", "3 zzz\n")
    j.load_config()
    assert j.score("zzz.com")[0] == 3
    assert j.score("gacor.com")[0] == 0                  # defaults replaced, not merged
    assert j.score("rtp-x.com")[0] == 3                  # regex.txt missing -> regex defaults


def test_scoring_bad_lines_warn(iso):
    write_toml(iso, "")
    put(iso, "keywords/base.txt", "3 ok\n2 bad\n")
    put(iso, "regex/base.txt", "weak (unclosed\nstrong ^zz\\d\n")
    j.load_config()
    assert lvls("keywords/base.txt") == ["ok", "warn"]
    assert lvls("regex/base.txt") == ["ok", "warn"]
    assert j.score("zz1-ok.com")[0] == 6


def test_custom_scoring_path_missing_warns(iso):
    write_toml(iso, '[scoring]\nkeywords = "other.txt"\n')
    j.load_config()
    assert lvls("other.txt") == ["warn"]


def test_precedence_flag_over_toml(iso, monkeypatch):
    write_toml(iso, "[ct]\nmin_score = 5\ninterval = 30\n")
    monkeypatch.setattr("sys.argv", ["jujurdongo.py", "config", "show", "--min-score", "7"])
    monkeypatch.setattr(j, "migrate_shots", lambda: None)
    j.main()
    assert j.S["min_score"] == 7 and j.SRC["min_score"] == "flag"
    assert j.S["interval"] == 30 and j.SRC["interval"] == "toml"
    assert j.S["st"] == 20 and j.SRC["st"] == "default"   # --st no longer clobbers toml


def test_broken_toml_exits_except_config(iso, monkeypatch):
    write_toml(iso, "broken = [\n")
    monkeypatch.setattr(j, "migrate_shots", lambda: None)
    monkeypatch.setattr("sys.argv", ["jujurdongo.py", "pending"])
    with pytest.raises(SystemExit):
        j.main()
    monkeypatch.setattr("sys.argv", ["jujurdongo.py", "config", "reset", "-y"])
    j.main()
    assert j.CONF_TOML.read_text() == j.DEFAULT_TOML


def test_config_box_lists_overrides(iso):
    write_toml(iso, "[ct]\nmin_score = 5\n")
    j.load_config()
    box = j.config_box()
    assert "config check" in box and "min_score=5" in box


def put(iso, rel, text):
    f = iso / "config" / rel
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text(text)


def test_scoring_folder_merges_files(iso):
    write_toml(iso, "")
    put(iso, "keywords/base.txt", "3 aaa\n1 bbb\n")
    put(iso, "keywords/chatgpt.txt", "3 ccc\n3 aaa\n")      # dup of base: skipped
    put(iso, "keywords/old.txt.off", "3 ddd\n")              # not *.txt: ignored
    put(iso, "regex/base.txt", "strong ^zz\\d\n")
    j.load_config()
    assert j.KW == [(3, "aaa"), (1, "bbb"), (3, "ccc")]
    assert j.FROM[(3, "ccc")] == "chatgpt.txt" and j.FROM[(3, "aaa")] == "base.txt"
    assert lvls("keywords/chatgpt.txt") == ["ok"]
    assert j.score("ddd.com")[0] == 0


def test_old_single_files_move_into_folders(iso):
    write_toml(iso, '[scoring]\nkeywords = "keywords.txt"\nregex = "regex.txt"\n')
    put(iso, "keywords.txt", "3 zzz\n")
    j.load_config()
    assert (iso / "config/keywords/base.txt").read_text() == "3 zzz\n"
    assert not (iso / "config/keywords.txt").exists()
    assert j.score("zzz.com")[0] == 3


def test_single_file_path_still_works(iso):
    write_toml(iso, '[scoring]\nkeywords = "strict.txt"\n')
    put(iso, "strict.txt", "3 qqq\n")
    j.load_config()
    assert j.KW == [(3, "qqq")]


def test_kw_save_only_writes_base(iso):
    write_toml(iso, "")
    put(iso, "keywords/base.txt", "3 aaa\n")
    put(iso, "keywords/chatgpt.txt", "3 ccc\n")
    j.load_config()
    j.cmd_kw(["add", "weak", "zzz"])
    j.cmd_kw(["save"])
    base = (iso / "config/keywords/base.txt").read_text()
    assert "3 aaa" in base and "1 zzz" in base and "ccc" not in base
    assert (iso / "config/keywords/chatgpt.txt").read_text() == "3 ccc\n"
