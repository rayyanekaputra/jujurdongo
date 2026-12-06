import json

import pytest

import jujurdongo as j
import submitdongo as sd
from conftest import row

VPS = "AS12345 SOMEVPS - Some Vps, ID"


@pytest.fixture
def links(iso, monkeypatch):
    shot = j.ROOT / "data/screenshots/a.com.png"
    shot.parent.mkdir(parents=True, exist_ok=True)
    shot.write_bytes(b"\x89PNG\r\n\x1a\n")
    shot.with_suffix(".txt").write_text("HTTP/1.1 200 OK\r\nServer: nginx\r\nSet-Cookie: x=1\r\n\r\n<html>")
    full = dict(live_status="up 200", category="judi", title="SLOT GACOR & TOGEL 100%", ip="5.5.5.5", asn=VPS,
                nameserver="a.ns,b.ns", registrar="X · 2026-11-01", tracking_ids="G-AAAAAAAAAA",
                match="strong: slot, gacor", favicon="-12")
    rows = {d: row(d, **full) for d in ("b.net", "c.org", "www.c.org")}
    rows["a.com"] = row("a.com", evidence_link="data/screenshots/a.com.png", **full)
    rows["news.com"] = row("news.com", live_status="up 200", title="news")
    j.save(rows)
    j.cmd_cluster([])
    (_, txt, _), _ = j.export(j.load(), stamp="t")
    return j.parse_links(txt.read_text())


def test_claims_json(links):
    s, members = sd.cluster_of(links, "a.com")
    assert [m["domain"] for m in members] == ["a.com", "b.net", "c.org"]   # one per registered domain
    when = sd.found_at(s)
    cj = sd.build_claims(s, members, {"team": "rayyan.", "contact": "x@y"}, when)
    assert cj["seed_domain"] == "a.com" and cj["category_claim"] == "judol"
    assert cj["cluster_claim"] == ["b.net", "c.org"]
    assert cj["ai_used"] == ["deepseek-v4.1-flash", "claude-opus-5-5"]
    assert cj["claims"][0] == {"item_code": "EVID_BASIC", "evidence_page": 3}
    assert {"item_code": "KLASTER_3", "evidence_page": 4} in cj["claims"]
    assert {"item_code": "ADS_AUDIT", "evidence_page": 6} in cj["claims"]
    assert cj["found_at"].endswith("+07:00")
    assert json.loads(sd.claims_text(cj)) == cj


def test_tex_has_everything(links):
    s, members = sd.cluster_of(links, "a.com")
    cj = sd.build_claims(s, members, sd.conf(), sd.found_at(s))
    t = sd.build_tex(s, members, cj, sd.conf(), sd.found_at(s), sd.found_at(s))
    assert t.count(r"\newpage") == 7                       # 8 fixed pages
    assert r"\item {}deepseek-v4.1-flash dipakai buat formatting." in t and "jujurdongo yang membaca CT log" in t
    assert r"SLOT GACOR \& TOGEL 100\%" in t                 # escaped
    assert "Server: nginx" in t and "Set-Cookie" not in t  # raw headers, cookies dropped
    assert "Tim rayyan." in t and "[PUT CONTACT EMAIL HERE]" in t
    assert "Tidak diperiksa, tidak diklaim" in t


def test_refuses_non_judol(links):
    with pytest.raises(SystemExit):
        sd.write("news.com", links, sd.conf())


def test_write_without_pdflatex(links, monkeypatch, capsys):
    monkeypatch.setattr(sd.shutil, "which", lambda x: None)
    d = sd.write("a.com", links, sd.conf())
    assert (d / "claims.json").is_file() and (d / "a.com.tex").is_file()
    assert "pdflatex missing" in capsys.readouterr().out


def test_tex_escape():
    assert sd.tex("a_b & 50% ≛ →") == r"a\_b \& 50\% ? $\rightarrow$"


def test_auto_seeds_builds_every_pick(links, monkeypatch, capsys):
    assert sd.auto_seeds(links) == ["a.com"]
    built = []
    monkeypatch.setattr(sd, "load_links", lambda p: links)
    monkeypatch.setattr(sd, "write", lambda s, rows, cf: built.append(s))
    sd.main(["x.txt"])
    assert built == ["a.com"] and "building 1 seeds" in capsys.readouterr().out
    built.clear()
    sd.main(["x.txt", "--list"])
    assert built == []


def test_auto_seeds_skips_dead_clusters(links):
    dead = [dict(r, cluster_live="0") for r in links]
    assert sd.auto_seeds(dead) == []
