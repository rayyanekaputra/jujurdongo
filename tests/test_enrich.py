"""enrich: asn (team cymru), ns (doh). network is always faked"""
import urllib.parse

import pytest

import jujurdongo as j
from conftest import row

CYMRU_OUT = """Bulk mode; whois.cymru.com [2026-12-01 03:00:00 +0000]
AS      | IP               | BGP Prefix          | CC | Registry | Allocated  | AS Name
13335   | 104.21.4.10      | 104.21.0.0/20       | US | arin     | 2014-03-28 | CLOUDFLARENET, US
132203  | 43.153.88.12     | 43.153.0.0/16       | CN | apnic    | 2020-01-01 | TENCENT-NET-AP, CN
NA      | 10.0.0.1         | NA                  |    | other    |            | NA
"""


@pytest.fixture
def cymru(monkeypatch):
    calls = []

    def fake(ips):
        calls.append(list(ips))
        return CYMRU_OUT
    monkeypatch.setattr(j, "cymru_raw", fake)
    return calls


NS = {"a.com": ["ns2.dnsowl.com.", "ns1.dnsowl.com."], "b.com": ["kim.ns.cloudflare.com."]}


@pytest.fixture(autouse=True)
def doh(monkeypatch):
    """fake DoH json api: NS table above, NOERROR with no answer for everything else"""
    asked = []

    def fake(url, accept="application/json"):
        q = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
        name = q["name"][0]
        asked.append(name)
        if name == "boom.com":
            raise OSError("dns down")
        ans = [{"name": name, "type": 5, "data": "cname.x."}] + \
              [{"name": name, "type": 2, "data": d} for d in NS.get(name, [])]
        return {"Status": 0, "Answer": ans} if name in NS else {"Status": 0}
    monkeypatch.setattr(j, "net_json", fake)
    return asked


def track(**rows):
    j.save({d: row(d, **kw) for d, kw in rows.items()})


def test_parse_cymru_skips_header_and_na():
    assert j.parse_cymru(CYMRU_OUT) == {"104.21.4.10": "AS13335 CLOUDFLARENET, US",
                                        "43.153.88.12": "AS132203 TENCENT-NET-AP, CN"}


def test_enrich_fills_asn_in_one_query(cymru, capsys):
    track(**{"a.com": dict(live_status="up 200", ip="104.21.4.10,104.21.5.10"),
             "b.com": dict(live_status="forbidden 403", ip="43.153.88.12"),
             "c.com": dict(live_status="redirected 301 → x.com", ip="104.21.4.10"),
             "dead.com": dict(live_status="down", ip="43.153.88.12"),
             "lan.com": dict(live_status="up 200", ip="10.0.0.1")})
    got = j.enrich(["a.com", "b.com", "c.com", "dead.com", "lan.com"])
    assert cymru == [["10.0.0.1", "104.21.4.10", "43.153.88.12"]]   # first ip, deduped, one batch
    rows = j.load()
    assert rows["a.com"]["asn"] == rows["c.com"]["asn"] == "AS13335 CLOUDFLARENET, US"
    assert rows["b.com"]["asn"] == "AS132203 TENCENT-NET-AP, CN"
    assert rows["dead.com"]["asn"] == "" and "dead.com" not in got     # down rows are skipped
    assert rows["lan.com"]["asn"] == ""
    assert "enrich: 4 rows · asn 3/4" in capsys.readouterr().out


def test_enrich_skips_filled_unless_redo(cymru):
    track(**{"a.com": dict(live_status="up 200", ip="104.21.4.10", asn="AS1 OLD", nameserver="ns.old")})
    assert j.enrich(["a.com"]) is None and cymru == []
    j.enrich(["a.com"], redo=True)
    assert j.load()["a.com"]["asn"] == "AS13335 CLOUDFLARENET, US"


def test_cymru_down_leaves_blank(monkeypatch, capsys):
    def boom(ips):
        raise TimeoutError("timed out")
    monkeypatch.setattr(j, "cymru_raw", boom)
    track(**{"a.com": dict(live_status="up 200", ip="104.21.4.10")})
    j.enrich(["a.com"])
    assert j.load()["a.com"]["asn"] == ""
    assert "cymru unreachable (timed out) · asn left blank" in capsys.readouterr().out


def test_cmd_enrich_filter_and_all(cymru, capsys):
    track(**{"a.com": dict(live_status="up 200", ip="104.21.4.10", asn="AS1 OLD", nameserver="ns.old"),
             "b.com": dict(live_status="up 200", ip="43.153.88.12")})
    j.cmd_enrich(["b.com"])
    assert cymru == [["43.153.88.12"]]
    j.cmd_enrich([])
    assert "nothing to enrich" in capsys.readouterr().out
    j.cmd_enrich(["all", "a.com"])
    assert j.load()["a.com"]["asn"] == "AS13335 CLOUDFLARENET, US"


def test_verify_runs_enrich_when_on(monkeypatch):
    seen = []
    monkeypatch.setattr(j, "enrich", lambda doms, **kw: seen.append(doms))
    monkeypatch.setattr(j, "find_httpx", lambda: (None, "stubbed"))
    monkeypatch.setattr(j, "urllib_check", lambda d: {"live status": "up 200"})
    track(**{"a.com": {}})
    j.verify_domains(["a.com"], quiet=True)
    assert seen == []                       # conftest: enrich off
    j.S["enrich"] = True
    j.verify_domains(["a.com"], quiet=True)
    assert seen == [["a.com"]]


def test_doh_ns_walks_up_and_caches(doh):
    cache = {}
    assert j.doh_ns("m.www.a.com", cache) == "ns1.dnsowl.com,ns2.dnsowl.com"
    assert doh == ["m.www.a.com", "www.a.com", "a.com"]
    assert j.doh_ns("x.a.com", cache) == "ns1.dnsowl.com,ns2.dnsowl.com"
    assert doh[3:] == ["x.a.com"]                       # a.com came from the cache
    assert j.doh_ns("nothing.org") == ""                # never asks the bare tld
    assert "org" not in doh


def test_enrich_fills_ns(cymru, capsys):
    track(**{"www.a.com": dict(live_status="up 200"), "b.com": dict(live_status="not-found 404"),
             "c.net": dict(live_status="up 200")})
    j.enrich(["www.a.com", "b.com", "c.net"])
    rows = j.load()
    assert rows["www.a.com"]["nameserver"] == "ns1.dnsowl.com,ns2.dnsowl.com"
    assert rows["b.com"]["nameserver"] == "kim.ns.cloudflare.com"
    assert rows["c.net"]["nameserver"] == ""
    assert "asn 0/3 · nameserver 2/3" in capsys.readouterr().out


def test_doh_down_gives_up_after_three(cymru, doh, capsys):
    track(**{f"{i}.boom.com": dict(live_status="up 200") for i in range(5)})
    j.enrich([f"{i}.boom.com" for i in range(5)])
    out = capsys.readouterr().out
    assert "doh unreachable (dns down) · ns left blank" in out
    assert len(doh) == 6                                # 3 rows × (sub, then boom.com) then stop
