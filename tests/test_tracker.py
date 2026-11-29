import csv

import pytest

import jujurdongo as j
from conftest import row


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


def test_save_writes_exports(iso):
    j.save(rows(row("a.com", live_status="up 200"), row("b.com", live_status="down")))
    assert (iso / "links.md").exists() and (iso / "links.txt").exists()
    assert (iso / "submission.txt").read_text() == "a.com\n"


@pytest.mark.parametrize("mode, want", [
    ("up", ["a.com", "c.com"]), ("all", ["a.com", "b.com", "c.com"]), ("unsubmitted", ["a.com"]),
])
def test_submission_modes(mode, want):
    rs = rows(row("a.com", live_status="up 200"), row("b.com", live_status="down"),
              row("c.com", live_status="up 301 → d.com", submitted="yes 2026-11-29 10:00"))
    assert j.submission_rows(rs, mode) == want


def test_submission_is_hostnames_only(iso):
    j.save(rows(row("m.situs.com", live_status="up 200")))
    for line in (iso / "submission.txt").read_text().splitlines():
        assert "/" not in line and "?" not in line and j.clean(line) == line


def test_links_md_escapes_pipes(iso):
    j.save(rows(row("a.com", title="x | y")))
    assert "x \\| y" in (iso / "links.md").read_text()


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
