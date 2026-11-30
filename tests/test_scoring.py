import pytest

import jujurdongo as j


@pytest.mark.parametrize("domain, score", [
    ("gacor88.com", 4),                       # strong gacor + weak 88
    ("situsgacor.com", 3),
    ("hoki-win4d.net", 3),                    # three weak
    ("rtp-live.xyz", 3),                      # regex strong (?<![a-z])rtp
    ("startup.com", 0),                       # 'rtp' inside a word: no
    ("jp7-togel.id", 6),                      # jp\d + togel
    ("bet365.com", 1),                        # bet(?!a)
    ("betamax.com", 0),
    ("mahjongwin303.site", 5),                # mahjong + win + 303
    ("plain.org", 0),
    # noise zeroes the score
    ("slotted.io", 0),
    ("timeslot-booking.org", 0),
    ("cdn.cloudflare-slot.com", 0),
    ("abcdef0123456789abcd.example.com", 0),  # hex subdomain
    # known false positives (AGENTS.md: noise tuning is TODO): current behaviour, not a goal
    ("hototools.jp", 3),
    ("slot-manager.com", 3),
])
def test_score(domain, score):
    assert j.score(domain)[0] == score


def test_score_lists_hits():
    s, hits = j.score("gacor88.com")
    assert hits == ["gacor", "88"]


def test_title_regex():
    title = j.scoring()[3]
    assert title.search("Situs SLOT Gacor Terpercaya")
    assert not title.search("Welcome to nginx")


def test_default_files_score_like_builtins(iso):
    """keywords.txt / regex.txt written from defaults must parse back to the same sets"""
    kw, bad1 = j.parse_kw(j.kw_text())
    rx, bad2 = j.parse_re(j.re_text())
    assert not bad1 and not bad2
    assert sorted(kw) == sorted(j.DEFAULT_KW)
    assert sorted(rx) == sorted(j.DEFAULT_RE)


def test_cli_extra_keywords(monkeypatch):
    assert j.score("judolku.com")[0] == 0      # not a default keyword
    j.S["kw"] = ["judol"]                      # --kw judol
    assert j.score("judolku.com")[0] == 3


def test_kw_file_is_additive(iso):
    f = iso / "extra.txt"
    f.write_text("1 zzz\nqqq\n0 noisy\n")
    j.S["kw_file"] = str(f)
    assert j.score("zzz.com")[0] == 1
    assert j.score("qqq.com")[0] == 3
    assert j.score("gacor-noisy.com")[0] == 0


@pytest.mark.parametrize("line, ok", [
    ("3 gacor", True), ("1 win", True), ("0 cloudflare", True), ("gacor", True),
    ("2 gacor", False), ("3 a b", False), ("# only a comment", True), ("3 slot  # trailing", True),
])
def test_parse_kw_lines(line, ok):
    items, bad = j.parse_kw(line)
    assert (not bad) == ok


@pytest.mark.parametrize("line, ok", [
    ("strong (?<![a-z])jp\\d", True), ("title slot|gacor", True), ("weak (unclosed", False),
    ("bogus abc", False), ("strong", False), ("   # comment", True),
])
def test_parse_re_lines(line, ok):
    items, bad = j.parse_re(line)
    assert (not bad) == ok


def test_score_parts_and_match_text():
    s, hs, hw = j.score_parts("slotgacor88.com")
    assert s == 3 * len(hs) + len(hw) and "slot" in hs and "gacor" in hs
    assert j.match_text(["slot", "gacor"], ["88"]) == "strong: slot, gacor · weak: 88"
    assert j.match_text([], ["88"]) == "weak: 88"
    assert j.match_text([], []) == ""


def test_new_row_records_score_and_match():
    r = j.new_row("slotgacor.com")
    assert int(r["score"]) >= 6 and r["match"].startswith("strong: ")
    r = j.new_row("example.com")
    assert r["score"] == "0" and r["match"] == ""
