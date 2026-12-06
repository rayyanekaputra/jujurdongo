import jujurdongo as j
from conftest import row

CF = "AS13335 CLOUDFLARENET - Cloudflare, Inc., US"
VPS = "AS12345 SOMEVPS - Some Vps, ID"


def track(*rs):
    j.save({r["domain"]: r for r in rs})


def test_hosting_suffix_is_its_own_site():
    assert j.registrable("a.slot.pages.dev") == "slot.pages.dev"
    assert j.registrable("x.github.io") == "x.github.io"
    assert j.registrable("www.toto.co.id") == "toto.co.id"


def test_strong_signals_skip_templates_and_group_ua():
    r = row("a.com", tracking_ids="G-XXXXXXXXXX, UA-123456-7, GTM-ABC12", favicon="-593747078")
    assert j.strong_signals(r) == [("tracker", "UA-123456"), ("tracker", "GTM-ABC12"),
                                   ("favicon", "-593747078")]


def test_chain_and_weak_never_links():
    rows = [row("a.com", live_status="up 200", tracking_ids="G-AAAAAAAAAA", ip="5.5.5.5", asn=VPS),
            row("www.a.com", live_status="up 200", tracking_ids="G-AAAAAAAAAA"),
            row("b.net", live_status="up 200", tracking_ids="G-AAAAAAAAAA, GTM-BBBBB", ip="5.5.5.5", asn=VPS),
            row("c.org", live_status="forbidden 403", favicon="42", tracking_ids="GTM-BBBBB"),
            row("d.xyz", live_status="up 200", favicon="42"),                     # chained via favicon
            row("e.com", live_status="up 200", ip="5.5.5.5", asn=VPS),            # ip only: weak, no link
            row("f.com", live_status="down", tracking_ids="G-AAAAAAAAAA"),        # dead: ignored
            row("g.com", live_status="up 200", tracking_ids="G-CCCCCCCCCC", ip="1.1.1.1", asn=CF),
            row("h.com", live_status="up 200", tracking_ids="G-CCCCCCCCCC", ip="1.1.1.1", asn=CF)]
    gs = j.find_clusters(rows)
    assert [g["regs"] for g in gs] == [["a.com", "b.net", "c.org", "d.xyz"], ["g.com", "h.com"]]
    c1, c2 = gs
    assert c1["id"] == "c1" and c1["links"]["tracker"] == {"G-AAAAAAAAAA": 2, "GTM-BBBBB": 2}
    assert c1["links"]["favicon"] == {"42": 2}
    assert c1["ips"] == {"5.5.5.5": 2} and j.classes(c1) == ["konten", "infra"]
    assert c2["ips"] == {} and j.classes(c2) == ["konten"]   # cdn ip is not infra evidence
    assert j.linked_by(c1) == "tracker ×2 · favicon ×1"


def test_cmd_cluster_writes_ids(iso, capsys):
    track(row("a.com", live_status="up 200", tracking_ids="G-AAAAAAAAAA"),
          row("b.net", live_status="up 200", tracking_ids="G-AAAAAAAAAA"),
          row("z.com", live_status="up 200", cluster_id="c9"))
    j.cmd_cluster([])
    rows = j.load()
    assert rows["a.com"]["cluster id"] == rows["b.net"]["cluster id"] == "c1"
    assert rows["z.com"]["cluster id"] == ""
    o = capsys.readouterr().out
    assert "c1" in o and "1 clusters · 2 registered domains" in o
    j.cmd_cluster(["c1"])
    o = capsys.readouterr().out
    assert "G-AAAAAAAAAA ×2" in o and "b.net" in o


def test_parse_hx_keeps_favicon():
    assert j.parse_hx({"input": "a.com", "status_code": 200, "favicon": "-1"})["favicon"] == "-1"


def test_claims_and_seed_pick(iso, tmp_path):
    shot = j.ROOT / "data/screenshots/a.com.png"
    shot.parent.mkdir(parents=True, exist_ok=True)
    shot.write_bytes(b"\x89PNG\r\n\x1a\n")
    full = dict(live_status="up 200", category="judi", title="SLOT GACOR", ip="5.5.5.5", asn=VPS,
                nameserver="a.ns,b.ns", registrar="X · 2026-11-01", tracking_ids="G-AAAAAAAAAA")
    track(row("a.com", evidence_link="data/screenshots/a.com.png", **full),
          row("b.net", **full), row("c.org", **full),
          row("solo.com", live_status="up 200", category="judi", title="TOGEL"))
    xv = j.export_extras(j.load())
    assert xv["a.com"]["claims"] == ("EVID_BASIC,EVID_KEYWORD,EVID_FINGERPRINT,ADS_AUDIT,"
                                     "KLASTER_SIG1,KLASTER_SIG2,KLASTER_3")
    assert xv["a.com"]["pick"] == "seed" and "pick" not in xv["b.net"]
    assert xv["a.com"]["cluster_classes"] == "konten, infra" and xv["a.com"]["cluster_size"] == "3"
    assert xv["a.com"]["cluster_links"] == "tracker G-AAAAAAAAAA ×3"
    assert xv["solo.com"] == {"claims": "EVID_KEYWORD", "registrable": "solo.com"}


def test_non_judol_cluster_gets_no_seed(iso):
    track(row("a.com", live_status="up 200", tracking_ids="G-AAAAAAAAAA", title="News"),
          row("b.net", live_status="up 200", tracking_ids="G-AAAAAAAAAA", title="News"))
    xv = j.export_extras(j.load())
    assert "KLASTER_SIG1" in xv["a.com"]["claims"] and not any(x.get("pick") for x in xv.values())


def test_cluster_list_with_colors(iso, capsys, monkeypatch):
    monkeypatch.setattr(j, "COLOR", True)   # small clusters used to pass '' as a color -> KeyError
    track(row("a.com", live_status="up 200", tracking_ids="G-AAAAAAAAAA"),
          row("b.net", live_status="up 200", tracking_ids="G-AAAAAAAAAA"))
    j.cmd_cluster([])
    assert "1 clusters" in j.ANSI_RE.sub("", capsys.readouterr().out)
