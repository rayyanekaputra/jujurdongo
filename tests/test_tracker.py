import csv
import re

import pytest

import jujurdongo as j
from conftest import row


def out_file(iso, stem, ext):
    fs = sorted((iso / "exports").glob(f"{stem}-*{ext}"))
    assert len(fs) == 1, fs
    return fs[0]


def rows(*rs):
    return {r["domain"]: r for r in rs}


def test_save_load_roundtrip(iso):
    rs = rows(row("a.com", title='has "quotes", commas | pipes'), row("b.com"))
    j.save(rs)
    assert j.load() == rs
    assert j.TRACKER.read_text().splitlines()[0] == ",".join(
        f'"{c}"' if " " in c and "," in c else c for c in j.COLS)


def test_load_tolerates_missing_columns(iso):
    j.DATA.mkdir()
    j.TRACKER.write_text("domain,live status\nx.com,down\n")
    r = j.load()["x.com"]
    assert r["live status"] == "down" and r["title"] == "" and list(r) == j.COLS


def test_save_does_not_export(iso):
    j.save(rows(row("a.com", live_status="up 200")))
    assert not list((iso / "exports").glob("links*")) and not list((iso / "exports").glob("submission*"))


def test_export_writes_all_three(iso, capsys):
    j.save(rows(row("a.com", live_status="up 200"), row("b.com", live_status="down")))
    j.cmd_export([])
    out_file(iso, "links", ".md"), out_file(iso, "links", ".txt")
    assert out_file(iso, "submission", ".txt").read_text() == "a.com\n"
    o = capsys.readouterr().out
    assert "submit this to IMPHNEN" in o and "format:" in o and "tip:" in o


def test_filtered_export_has_no_tip(iso, capsys):
    j.save(rows(row("a.com", live_status="up 200")))
    j.cmd_export(["only", "up"])
    o = capsys.readouterr().out
    assert "exported 1 of 1" in o and "tip:" not in o
    assert "filter: only up" in out_file(iso, "links", ".md").read_text()


@pytest.mark.parametrize("mode, want", [
    ("up", ["a.com", "c.com"]), ("all", ["a.com", "b.com", "c.com"]), ("unsubmitted", ["a.com"]),
])
def test_submission_modes(mode, want):
    rs = rows(row("a.com", live_status="up 200"), row("b.com", live_status="down"),
              row("c.com", live_status="up 301 → d.com", submitted="yes 2026-11-29 10:00"))
    assert j.submission_rows(rs, mode) == want


def test_submission_is_hostnames_only(iso):
    j.save(rows(row("m.situs.com", live_status="up 200")))
    j.cmd_export([])
    for line in out_file(iso, "submission", ".txt").read_text().splitlines():
        assert "/" not in line and "?" not in line and j.clean(line) == line


def test_links_md_escapes_pipes(iso):
    j.save(rows(row("a.com", title="x | y")))
    j.cmd_export([])
    assert "x \\| y" in out_file(iso, "links", ".md").read_text()


def test_ordered_unsubmitted_first_newest_first():
    rs = rows(row("old.com", found_at_wib="2026-01-01 00:00"),
              row("new.com", found_at_wib="2026-02-01 00:00"),
              row("sub.com", found_at_wib="2026-03-01 00:00", submitted="yes"))
    assert [r["domain"] for r in j.ordered(rs)] == ["new.com", "old.com", "sub.com"]


def test_stats():
    rs = rows(row("a.com", live_status="up 200"), row("b.com", live_status="down"),
              row("c.com", live_status="filtered"), row("d.com", submitted="yes"))
    s = j.stats(rs)
    assert (s["tracked"], s["up"], s["down"], s["filtered"], s["pending"], s["submitted"]) == (4, 1, 1, 1, 1, 1)


@pytest.mark.parametrize("f, want", [
    ("", 4), ("all", 4), ("up", 1), ("down", 1), ("pending", 2), ("submitted", 1),
    ("unsubmitted", 3), ("b.c", 1),
])
def test_match_filter(f, want):
    rs = [row("a.com", live_status="up 200"), row("b.com", live_status="down"),
          row("c.com"), row("d.com", submitted="yes")]
    assert sum(j.match_filter(r, f) for r in rs) == want


def test_match_filter_new():
    assert j.match_filter(row("x.com"), "new")
    assert not j.match_filter(row("x.com", found_at_wib="2020-01-01 00:00"), "new")


def test_add_dedupes_and_skips_junk(iso, no_httpx, capsys):
    j.cmd_add(["https://a.com/x", "a.com", "junk"])
    j.cmd_add(["a.com"])
    out = capsys.readouterr().out
    assert "not a domain: junk" in out and "already tracked" in out
    assert list(j.load()) == ["a.com"]
    assert j.load()["a.com"]["live status"] == "down"


def test_mark_unmark(iso):
    j.save(rows(row("a.com")))
    j.cmd_mark(["a.com"], True)
    assert j.load()["a.com"]["submitted"].startswith("yes ")
    j.cmd_mark(["a.com"], False)
    assert j.load()["a.com"]["submitted"] == ""


def write_cands(*items):
    j.DATA.mkdir(exist_ok=True)
    with open(j.CANDS, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=j.CAND_COLS)
        w.writeheader()
        for d, s in items:
            w.writerow({"domain": d, "score": s, "keywords": "k", "cert_ts_wib": "2026-11-29 10:00",
                        "entry_index": 0, "found_at_wib": "", "log": "x"})


def test_pending_excludes_tracked_and_low_score(iso):
    write_cands(("a.com", 3), ("b.com", 6), ("low.com", 1), ("tracked.com", 9))
    j.save(rows(row("tracked.com")))
    assert [r["domain"] for r in j.pending()] == ["b.com", "a.com"]


def test_verify_moves_pending_into_tracker(iso, no_httpx):
    write_cands(("a.com", 3))
    j.cmd_verify([])
    r = j.load()["a.com"]
    assert r["discovery method"] == "ct" and r["seed"] == "k" and r["cert date"] == "2026-11-29 10:00"
    assert j.pending() == []


def test_migrate_shots(iso):
    old = j.SHOTS / "screenshot" / "a.com"
    old.mkdir(parents=True)
    (old / "abc.png").write_bytes(b"\x89PNG\r\n\x1a\n" + b"x")
    resp = j.SHOTS / "response" / "a.com"
    resp.mkdir(parents=True)
    (resp / "abc.txt").write_text("HTTP/1.1 200")
    j.save(rows(row("a.com", evidence_link="data/screenshots/screenshot/a.com/abc.png")))
    j.migrate_shots()
    assert (j.SHOTS / "a.com.png").exists() and (j.SHOTS / "a.com.txt").exists()
    assert not (j.SHOTS / "screenshot").exists()
    assert j.load()["a.com"]["evidence link"] == "data/screenshots/a.com.png"


QROWS = [row("a.com", live_status="up 200", category="judi"),
         row("b.com", live_status="up 301 → x.com", category="Judi"),
         row("c.com", live_status="down", category="judi"),
         row("d.com", live_status="up 200", category="scam", title="slot gacor"),
         row("e.com", live_status="pending")]


def q(*args):
    g = j.parse_query(list(args))
    return [r["domain"] for r in QROWS if j.query_matches(r, g)]


@pytest.mark.parametrize("args, want", [
    ((), ["a.com", "b.com", "c.com", "d.com", "e.com"]),
    (("only", "up"), ["a.com", "b.com", "d.com"]),
    (("up",), ["a.com", "b.com", "d.com"]),
    (("only", "judi"), ["a.com", "b.com", "c.com"]),
    (("cat=judi",), ["a.com", "b.com", "c.com"]),
    (("mc=200",), ["a.com", "d.com"]),
    (("mc=200,301",), ["a.com", "b.com", "d.com"]),
    (("only", "up", "AND", "judi"), ["a.com", "b.com"]),
    (("up", "judi"), ["a.com", "b.com"]),
    (("only", "down", "OR", "pending"), ["c.com", "e.com"]),
    (("cat=judi", "and", "mc=200"), ["a.com"]),
    (("judi", "AND", "mc=200", "OR", "pending"), ["a.com", "e.com"]),
    (("title=SLOT",), ["d.com"]),
    (("only", "judi", "AND", "mc=301"), ["b.com"]),
])
def test_query(args, want):
    assert q(*args) == want


@pytest.mark.parametrize("args, msg", [
    (["mcc=200"], 'unknown key "mcc"'), (["AND", "up"], "before it"), (["up", "OR"], "after it"),
    (["up", "AND", "OR", "judi"], "before it"), (["cat="], "needs a value"),
])
def test_query_errors(args, msg):
    with pytest.raises(ValueError, match=msg):
        j.parse_query(args)


def test_export_bad_query_writes_nothing(iso, capsys):
    j.save(rows(row("a.com", live_status="up 200")))
    j.cmd_export(["mcc=200"])
    o = capsys.readouterr().out
    assert "unknown key" in o and "format:" in o and "tip:" in o
    assert not list((iso / "exports").glob("links*"))


def test_export_no_match_keeps_files(iso, capsys):
    j.save(rows(row("a.com", live_status="up 200")))
    j.cmd_export([])
    before = out_file(iso, "submission", ".txt").read_text()
    j.cmd_export(["only", "down"])
    assert "nothing matches" in capsys.readouterr().out
    assert out_file(iso, "submission", ".txt").read_text() == before


def test_md_is_export_alias():
    assert j.COMMANDS["md"][0] is j.cmd_export is j.COMMANDS["export"][0]


def test_stamped_names(iso):
    j.save(rows(row("a.com", live_status="up 200")))
    j.cmd_export([])
    names = sorted(f.name for f in (iso / "exports").iterdir() if f.is_file())
    assert len(names) == 3
    assert re.match(r"^submission-\d{4}-\d{2}-\d{2}_\d{2}-\d{2}\.txt$", names[2])
    assert re.match(r"^links-\d{4}-\d{2}-\d{2}_\d{2}-\d{2}\.md$", names[0])


def test_same_stamp_overwrites(iso):
    rs = rows(row("a.com", live_status="up 200"))
    j.export(rs, stamp="2026-11-30_14-05")
    j.export(rs, stamp="2026-11-30_14-05")
    j.export(rs, stamp="2026-11-30_14-06")
    assert len(list((iso / "exports").glob("submission-*.txt"))) == 2
    assert (iso / "exports" / "submission-2026-11-30_14-05.txt").read_text() == "a.com\n"


def test_clear_tracker_removes_exports(iso):
    j.save(rows(row("a.com", live_status="up 200")))
    j.export(rows(row("a.com", live_status="up 200")), stamp="2026-11-30_14-05")
    j.cmd_clear(["tracker", "-y"])
    assert not list((iso / "exports").glob("links*")) and not list((iso / "exports").glob("submission*")) and not j.TRACKER.exists()


def test_warn_tracker_empty_with_candidates(iso, capsys):
    write_cands(("a.com", 5))
    j.cmd_export([])
    assert "tracker is empty — 1 CT candidates waiting. run verify" in capsys.readouterr().out


def test_warn_nothing_up(iso, capsys):
    j.save(rows(row("a.com"), row("b.com", live_status="down")))
    j.cmd_export([])
    o = capsys.readouterr().out
    assert "submission.txt will be empty: 0 up hosts (1 pending, 1 down)" in o
    assert re.search(r"submission-\S+\.txt is empty — no up hosts in this filter \(1 still pending", o)


def test_warn_all_pending(iso, capsys):
    j.save(rows(row("a.com"), row("b.com", live_status="up 200")))
    j.cmd_export(["pending"])
    o = capsys.readouterr().out
    assert "1 of 1 exported rows are pending" in o and "will be empty" not in o


def test_no_warnings_when_verified(iso, capsys):
    j.save(rows(row("a.com", live_status="up 200")))
    j.cmd_export([])
    o = capsys.readouterr().out
    assert "empty" not in o and "pending" not in o


def test_export_has_score_and_match(iso):
    r = row("slotgacor.com", live_status="up 200")
    r.update(score="6", match="strong: slot, gacor")
    j.export({"slotgacor.com": r})
    md = out_file(iso, "links", ".md").read_text()
    txt = out_file(iso, "links", ".txt").read_text()
    for t in (md, txt):
        assert "SCORE" in t.upper() and "MATCH" in t.upper() and "strong: slot, gacor" in t


def test_score_filter():
    a, b, z = row("a.com"), row("b.com"), row("z.com")
    a.update(score="7", match="strong: slot, gacor · weak: 88")
    b.update(score="3", match="strong: judi")
    rs = [a, b, z]
    pick = lambda q: [r["domain"] for r in rs if j.query_matches(r, j.parse_query(q))]
    assert pick(["score>=6"]) == ["a.com"]
    assert pick(["score>=3"]) == ["a.com", "b.com"]
    assert pick(["score=3"]) == ["b.com"]
    assert pick(["match=gacor"]) == ["a.com"]
    assert pick(["score>=6", "OR", "match=judi"]) == ["a.com", "b.com"]
    with pytest.raises(ValueError):
        j.parse_query(["score>=x"])


@pytest.mark.parametrize("q, want", [
    (["score>2"], ["a.com", "b.com"]), (["score", ">", "3"], ["a.com"]),
    (["score", "=", "3"], ["b.com"]), (["score<=3"], ["b.com", "z.com"]),
    (["score<", "3"], ["z.com"]), (["score", ">=7"], ["a.com"]),
    (["cat", "=", "judi"], ["a.com"]),
])
def test_score_ops(q, want):
    a, b, z = row("a.com"), row("b.com"), row("z.com")
    a.update(score="7", category="judi")
    b.update(score="3")
    pick = [r["domain"] for r in (a, b, z) if j.query_matches(r, j.parse_query(q))]
    assert pick == want


@pytest.mark.parametrize("q", [["foo>2"], ["=3"], ["score>x"], ["cat>judi"], ["score", "="]])
def test_operator_words_never_become_categories(q):
    with pytest.raises(ValueError):
        j.parse_query(q)


def _scored():
    a, b, z = row("slotgacor.com", live_status="up 200"), row("togel.net", live_status="down"), row("old.org")
    a.update(score="7", match="strong: slot, gacor · weak: 88", category="judi")
    b.update(score="3", match="strong: togel")
    z.update(score="", match="")                  # row from before score existed
    j.save({r["domain"]: r for r in (a, b, z)})


@pytest.mark.parametrize("args, want", [
    ([], {"slotgacor.com", "togel.net", "old.org"}),
    (["up"], {"slotgacor.com"}),
    (["score>=6"], {"slotgacor.com"}),
    (["up", "and", "score>=3"], {"slotgacor.com"}),
    (["match=togel"], {"togel.net"}),
    (["judi", "or", "down"], {"slotgacor.com", "togel.net"}),
    (["gacor"], {"slotgacor.com"}),          # plain word still searches the domain
    (["old"], {"old.org"}),
])
def test_ls_filters(capsys, args, want):
    _scored()
    j.cmd_ls(args)
    o = capsys.readouterr().out
    got = {d for d in ("slotgacor.com", "togel.net", "old.org") if d in o}
    assert got == want


def test_ls_bad_query(capsys):
    _scored()
    j.cmd_ls(["foo>2"])
    assert "slotgacor.com" not in capsys.readouterr().out


def test_ls_score_column(capsys):
    _scored()
    j.cmd_ls([])
    lines = capsys.readouterr().out.splitlines()
    by = {d: next(l for l in lines if d in l) for d in ("slotgacor.com", "togel.net", "old.org")}
    assert " 7  slotgacor.com" in by["slotgacor.com"]
    assert " 3  togel.net" in by["togel.net"]
    assert " ·  old.org" in by["old.org"]


def test_recheck_filter(monkeypatch):
    _scored()
    got = []
    monkeypatch.setattr(j, "verify_domains", lambda d, **k: got.extend(d))
    j.cmd_recheck(["down", "and", "score>=3"])
    assert got == ["togel.net"]
    got.clear()
    j.cmd_recheck([])
    assert sorted(got) == ["old.org", "slotgacor.com", "togel.net"]


def test_ls_shows_keywords(capsys):
    _scored()
    j.cmd_ls([])
    lines = capsys.readouterr().out.splitlines()
    by = {d: next(l for l in lines if d in l) for d in ("slotgacor.com", "togel.net", "old.org")}
    assert "slot, gacor, 88" in by["slotgacor.com"] and "strong" not in by["slotgacor.com"]
    assert "togel" in by["togel.net"].split("togel.net", 1)[1]
    assert re.search(r"old\.org +· +—", by["old.org"])


def test_kw_cell_truncates():
    txt, n = j.kw_cell("strong: slot, gacor, maxwin · weak: 88", 12)
    assert txt == "slot, gacor…" and n == 12
    assert j.match_words("") == []


def test_match_words_dedupes():
    assert j.match_words("strong: casino, casino") == [("casino", "strong")]


def test_ls_header(capsys):
    _scored()
    j.cmd_ls([])
    head = capsys.readouterr().out.splitlines()[0].split()
    assert head[:6] == ["STATUS", "SCORE", "DOMAIN", "COUNTRY", "KEYWORDS", "IP"]


def test_ls_infra_column(capsys, monkeypatch):
    from datetime import datetime
    monkeypatch.setattr(j, "today_wib", lambda: datetime(2026, 12, 1).date())
    j.save({"a.com": row("a.com", live_status="up 200", asn="AS132203 TENCENT-NET-AP, CN",
                         registrar="NameSilo, LLC · 2026-11-27"),
            "b.com": row("b.com", live_status="up 200", asn="AS13335 CLOUDFLARENET - Cloudflare, Inc., US",
                         registrar="MarkMonitor Inc. · 2014-05-20"),
            "c.com": row("c.com", live_status="down")})
    j.cmd_ls([])
    lines = capsys.readouterr().out.splitlines()
    assert lines[0].split()[6] == "INFRA"
    by = {d: ln for ln in lines[1:] for d in ("a.com", "b.com", "c.com") if f" {d} " in ln}
    assert "TENCENT · NameSilo · 4d" in by["a.com"]
    assert "CLOUDFLARE · MarkMonitor · 12y" in by["b.com"]
    assert "—  " in by["c.com"].split("c.com", 1)[1]


def test_infra_age_red_under_30_days(monkeypatch):
    from datetime import datetime
    monkeypatch.setattr(j, "today_wib", lambda: datetime(2026, 12, 1).date())
    assert j.infra_parts(row("a.com", registrar="X · 2026-11-20"))[-1] == ("11d", "red")
    assert j.infra_parts(row("a.com", registrar="X · 2026-10-01"))[-1] == ("61d", "dim")
    assert j.infra_parts(row("a.com", registrar="PANDI-7")) == [("PANDI-7", None)]
    assert j.infra_parts(row("a.com")) == []


def test_show_registrar_has_age(capsys, monkeypatch):
    from datetime import datetime
    monkeypatch.setattr(j, "today_wib", lambda: datetime(2026, 12, 1).date())
    j.save({"a.com": row("a.com", registrar="NameSilo, LLC · 2026-11-27"), "b.com": row("b.com", registrar="PANDI-7")})
    j.cmd_show(["a.com", "b.com"])
    out = capsys.readouterr().out
    assert "registrar        NameSilo, LLC · 2026-11-27  (4d old)" in out
    assert "registrar        PANDI-7\n" in out


def test_verify_resumes_stuck_rows(iso, monkeypatch, capsys):
    """a stopped verify leaves rows at 'pending' in the tracker; the next verify picks them up, new ones first"""
    j.save(rows(row("old2.com", found_at_wib="2026-11-29 12:00"), row("old1.com", found_at_wib="2026-11-29 09:00"),
                row("done.com", live_status="up 200")))
    write_cands(("new.com", 3))
    seen = []
    monkeypatch.setattr(j, "verify_domains", lambda doms, quiet=False: seen.extend(doms))
    j.cmd_verify([])
    assert seen == ["new.com", "old1.com", "old2.com"]
    assert "1 new + 2 left from a stopped verify" in capsys.readouterr().out


def test_verify_stuck_only(iso, monkeypatch):
    j.save(rows(row("old.com")))
    seen = []
    monkeypatch.setattr(j, "verify_domains", lambda doms, quiet=False: seen.extend(doms))
    j.cmd_verify([])
    assert seen == ["old.com"]


def test_pending_shows_stuck_count(iso, capsys):
    j.cmd_pending([])
    assert "nothing waiting for verify" in capsys.readouterr().out
    j.save(rows(row("old.com"), row("x.com", live_status="down")))
    j.cmd_pending([])
    o = capsys.readouterr().out
    assert "1 waiting for verify" in o and "0 new from ct" in o and "1 left from a stopped verify" in o
    assert "verify picks up all of them" in o and "no pending" not in o
    write_cands(("new.com", 3))
    j.cmd_pending([])
    o = capsys.readouterr().out
    assert "2 waiting for verify" in o and "1 new from ct" in o and "1 left from a stopped verify" in o


def test_verify_batches_progress(iso, monkeypatch, capsys):
    write_cands(*[(f"d{i}.com", 3) for i in range(450)])

    def fake(doms, quiet=False):
        rs = j.load()
        for k, d in enumerate(doms):
            rs[d]["live status"] = "up 200" if k % 2 else "down"
        j.save(rs)
    monkeypatch.setattr(j, "verify_domains", fake)
    j.cmd_verify([])
    o = capsys.readouterr().out
    assert "verify: 450 new → 3 batches of 200" in o
    assert "[1/3] verifying 200 · 0/450 done" in o and "[3/3] verifying 50 · 400/450 done · ~eta" in o
    assert "[1/3] done · up 100 · down 100" in o
    assert re.search(r"verify: 450 done in \d+s · up 225 · down 225", o)


def test_verify_single_batch_no_prefix(iso, no_httpx, capsys):
    write_cands(("a.com", 3))
    j.cmd_verify([])
    o = capsys.readouterr().out
    assert "verify: 1 new" in o and "[1/" not in o and "verify: 1 done in" in o and "down 1" in o


def test_hms():
    assert (j.hms(5), j.hms(75), j.hms(3700)) == ("5s", "1m15s", "1h01m")


def test_links_txt_verbose_blocks(iso):
    rows = {"a.com": row("a.com", live_status="up 200", title="Slot  Gacor | resmi", asn="AS13335 CLOUDFLARENET",
                         registrar="Namecheap · 2026-11-20", tracking_ids="G-7XK9QW2LMP",
                         evidence_link="data/screenshots/a.com.png", submitted="2026-12-01"),
            "b.com": row("b.com")}
    (_, txt, _), _ = j.export(rows, stamp="t")
    text = txt.read_text()
    assert "\na.com\n  status           up 200\n" in text
    got = {d["domain"]: d for d in j.parse_links(text)}
    assert set(got) == {"a.com", "b.com"}
    a = got["a.com"]
    assert list(a) == ["domain"] + [k for k, _ in j.LINK_KEYS]
    assert a["title"] == "Slot Gacor | resmi" and a["asn"] == "AS13335 CLOUDFLARENET"
    assert a["registrar"] == "Namecheap · 2026-11-20" and a["tracking"] == "G-7XK9QW2LMP"
    assert a["shot"] == "data/screenshots/a.com.png" and a["submitted"] == "yes"
    assert got["b.com"]["asn"] == "" and "  asn              -" in text
    assert a["registrable"] == "a.com" and a["claims"] == "ADS_AUDIT" and a["pick"] == ""


def test_clear_tracker_also_removes_old_root_exports(iso):
    old = iso / "links-2026-11-30_14-05.txt"
    old.write_text("x")
    j.save(rows(row("a.com", live_status="up 200")))
    j.cmd_clear(["tracker", "-y"])
    assert not old.exists()
