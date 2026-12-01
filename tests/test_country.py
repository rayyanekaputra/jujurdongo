"""country the site serves: votes from config/country rules on the title + a cc tld"""
from pathlib import Path

import pytest

import jujurdongo as j
from conftest import row

REPO = Path(__file__).resolve().parent.parent

# title -> expected country with the shipped rules (base + chatgpt). '' = no match
TITLES = {
    "Situs Slot Gacor Terpercaya Hari Ini Gampang Maxwin 2026": "ID",
    "DAFTAR SLOT DEPOSIT DANA 10RB TANPA POTONGAN": "ID",
    "Togel Online Resmi Pasaran SGP HK Terlengkap": "ID",
    "Kasino Online Malaysia Terbaik — Bonus Percuma RM10": "MY",
    "สล็อตเว็บตรง แตกง่าย ฝากถอน ไม่มีขั้นต่ำ": "TH",
    "Nhà cái uy tín – cá cược bóng đá online": "VN",
    "Online Casino Philippines | GCash Deposit": "PH",
    "Satta Matka Result Live": "IN",
    "Cassino online com PIX – bônus de boas-vindas": "BR",
    "Just a moment...": "",
    "Welcome to nginx!": "",
    "Slot Online Casino Bonus": "",
    "Attention Required! | Cloudflare": "",
    "Login": "",
}


def put(iso, rel, text):
    p = iso / "config" / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)


@pytest.fixture
def shipped(iso):
    """load the real config/country/*.txt from the repo"""
    for f in (REPO / "config/country").glob("*.txt"):
        put(iso, "country/" + f.name, f.read_text())
    j.load_scoring()


@pytest.mark.parametrize("title,want", TITLES.items())
def test_shipped_rules(shipped, title, want):
    assert j.country(row("x.com", title=title)) == want


def test_shipped_files_load_clean(shipped):
    bad = [x for x in j.CHECK if x[1].startswith("country/") and x[0] != "ok"]
    assert not bad
    assert j.CC_SRC[0] == "file"


def test_base_file_matches_defaults():
    assert (REPO / "config/country/base.txt").read_text() == j.cc_text()


@pytest.mark.parametrize("title,want", [(t, w) for t, w in TITLES.items() if w in ("ID", "MY", "TH", "")])
def test_defaults_alone(title, want):
    if title.startswith("Togel"):
        want = ""                                  # base has no togel/pool words
    assert j.country(row("x.com", title=title)) == want


def test_tie_shows_both(iso):
    put(iso, "country/base.txt", "id foo\nmy bar\n")
    j.load_scoring()
    assert j.country(row("x.com", title="foo bar")) == "ID/MY"


def test_one_vote_per_line_however_many_words(iso):
    put(iso, "country/base.txt", "id \\b(?:aa|bb|cc)\\b\nmy dd\nmy ee\n")
    j.load_scoring()
    assert j.country(row("x.com", title="aa bb cc dd ee")) == "MY"


def test_tld_votes():
    assert j.country(row("gacor.co.id")) == "ID"
    assert j.country(row("slot.th")) == "TH"
    assert j.country(row("slot.io")) == ""          # generic-use cc tld
    assert j.country(row("slot.com")) == ""
    assert j.country(row("x.co.id", title="Kasino Malaysia Percuma")) == "MY"   # 2 title votes beat the tld


def test_no_title_no_tld_is_blank():
    assert j.country(row("x.com", title="")) == ""


def test_bad_lines_warned_and_skipped(iso):
    put(iso, "country/base.txt", "id ok\nIDN nope\nmy (\n")
    j.load_scoring()
    assert j.CC == [("id", "ok")]
    warns = [x for x in j.CHECK if x[0] == "warn" and x[1] == "country/base.txt"]
    assert len(warns) == 2


def test_folder_merge_and_missing_falls_back(iso):
    j.load_scoring()
    assert j.CC == j.DEFAULT_CC and j.CC_SRC[0] == "default"
    put(iso, "country/a.txt", "id one\n")
    put(iso, "country/b.txt", "id one\nmy two\n")
    j.load_scoring()
    assert j.CC == [("id", "one"), ("my", "two")]
    assert j.FROM[("my", "two")] == "b.txt"


def test_reset_country(iso):
    put(iso, "country/base.txt", "id only\n")
    j.cmd_config(["reset", "country", "-y"])
    assert (iso / "config/country/base.txt").read_text() == j.cc_text()
    assert (iso / "config/country/base.txt.bak").read_text() == "id only\n"


def test_toml_key():
    assert ("scoring", "country") in j.TOML_KEYS
    assert 'country = "country"' in j.DEFAULT_TOML


# --- country= filter ---------------------------------------------------
@pytest.fixture
def rows():
    return [row("a.com", title="Situs Gacor Terpercaya"), row("b.com", title="Percuma Malaysia"),
            row("c.com", title="Just a moment..."), row("d.co.id", title="Percuma"),
            row("e.com", title="Terpercaya Percuma")]


def names(rs):
    return [r["domain"] for r in rs]


def test_filter_country(rows):
    assert names(j.filter_rows(rows, ["country=id"])) == ["a.com", "d.co.id", "e.com"]
    assert names(j.filter_rows(rows, ["country=MY"])) == ["b.com", "d.co.id", "e.com"]


def test_filter_country_list_and_none(rows):
    assert names(j.filter_rows(rows, ["country=th,my"])) == ["b.com", "d.co.id", "e.com"]
    assert names(j.filter_rows(rows, ["country=none"])) == ["c.com"]


def test_filter_country_quoted_and_combined(rows):
    rows[0]["live status"] = "up 200"
    assert names(j.filter_rows(rows, ["up", "and", 'country="id"'])) == ["a.com"]
    assert names(j.filter_rows(rows, ["country", "=", "id", "or", "country=none"])) == ["a.com", "c.com", "d.co.id", "e.com"]


# --- where you see it --------------------------------------------------
def test_ls_country_column(capsys):
    j.save({"a.com": row("a.com", live_status="up 200", title="Situs Terpercaya"),
            "b.com": row("b.com", live_status="up 200", title="Just a moment...")})
    j.cmd_ls([])
    lines = capsys.readouterr().out.splitlines()
    assert lines[0].split()[3] == "COUNTRY"
    by = {d: ln for ln in lines[1:] for d in ("a.com", "b.com") if f" {d} " in ln}
    assert by["a.com"].split("a.com", 1)[1].split()[0] == "ID"
    assert by["b.com"].split("b.com", 1)[1].split()[0] == "·"


def test_ls_filter_country(capsys):
    j.save({"a.com": row("a.com", live_status="up 200", score="6", title="Situs Terpercaya"),
            "b.com": row("b.com", live_status="up 200", score="6", title="Percuma Malaysia"),
            "c.com": row("c.com", live_status="down", score="6", title="Situs Terpercaya")})
    j.cmd_ls(["up", "and", "score>3", "and", "country=id"])
    o = capsys.readouterr().out
    assert "a.com" in o and "b.com" not in o and "c.com" not in o


def test_show_country_why(capsys):
    j.save({"x.co.id": row("x.co.id", title="Situs Terpercaya Gampang Rp 10rb")})
    j.cmd_show(["x.co.id"])
    ln = next(l for l in capsys.readouterr().out.splitlines() if "│ country" in l)
    assert "ID" in ln and "terpercaya" in ln and "rp" in ln and "tld .id" in ln


def test_show_country_blank(capsys):
    j.save({"x.com": row("x.com")})
    j.cmd_show(["x.com"])
    assert "no title rule" in capsys.readouterr().out


def test_export_has_country_column(iso):
    rows = {"a.com": row("a.com", live_status="up 200", title="Situs Terpercaya")}
    (md, txt, _), _ = j.export(rows, stamp="t")
    assert "| domain | country |" in md.read_text()
    assert "| a.com | ID |" in md.read_text()
    assert "COUNTRY" in txt.read_text() and " ID " in txt.read_text()


def test_mode_block_country_row():
    rows = {"a.com": row("a.com", title="Situs Terpercaya"), "b.com": row("b.com", title="สล็อต")}
    b = j.mode_block(rows)
    ln = next(l for l in b.splitlines() if l.strip().startswith("country"))
    assert "country=id (+1 more · help or tab to list)" in ln and "country=th" not in ln and "country=none" in ln


def test_mode_block_country_hint_without_titles():
    b = j.mode_block({"a.com": row("a.com")})
    assert "no titles yet" in next(l for l in b.splitlines() if l.strip().startswith("country"))


def test_completion_and_help_offer_country(monkeypatch):
    j.save({"a.com": row("a.com", title="Situs Terpercaya")})
    assert "country=id" in j.export_completions(["export"], "")
    assert "country=none" in j.export_choices(j.load().values())
    assert "country=id,my" in j.export_help() and "country = id" in j.export_help()


def test_kw_test_shows_country(capsys):
    j.cmd_kw(["test", "gacor.co.id"])
    assert "country ID (tld only" in capsys.readouterr().out
