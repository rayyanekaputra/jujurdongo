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
