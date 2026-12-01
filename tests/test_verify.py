import io
import json
import subprocess
from types import SimpleNamespace

import pytest

import jujurdongo as j
from conftest import row

PNG = b"\x89PNG\r\n\x1a\n" + b"\0" * 16


@pytest.fixture
def hx(iso, monkeypatch):
    """fake httpx: set .main / .shots to lists of json dicts, .rc / .raise_ for failures"""
    st = SimpleNamespace(main=[], shots=[], rc=0, raise_=None, calls=[])
    monkeypatch.setattr(j, "find_httpx", lambda: ("/fake/httpx", "v1"))

    class Popen:
        def __init__(self, cmd, **kw):
            st.calls.append(cmd)
            assert kw.get("stdin") is subprocess.DEVNULL      # else httpx hangs
            if st.raise_:
                raise st.raise_
            lines = st.shots if "-ss" in cmd else st.main
            self.stdout = io.StringIO("\n".join(map(json.dumps, lines)) + "\nnot json\n")
            self.stderr = io.StringIO("boom\n")

        def wait(self):
            return st.rc

        def kill(self):
            pass
    monkeypatch.setattr(j.subprocess, "Popen", Popen)
    return st


def track(*doms):
    j.save({d: row(d) for d in doms})


def test_up_with_judi_title(hx):
    track("a.com")
    hx.main = [{"input": "a.com", "status_code": 200, "final_url": "https://a.com/", "host_ip": "1.2.3.4",
                "title": " Slot Gacor ", "cname": ["x.cdn.net"]}]
    j.verify_domains(["a.com"], quiet=True)
    r = j.load()["a.com"]
    assert (r["live status"], r["ip"], r["cname"], r["title"], r["category"]) == \
        ("up 200", "1.2.3.4", "x.cdn.net", "Slot Gacor", "judi")


def test_category_not_overwritten(hx):
    j.save({"a.com": row("a.com", category="fraud")})
    hx.main = [{"input": "a.com", "status_code": 200, "title": "slot"}]
    j.verify_domains(["a.com"], quiet=True)
    assert j.load()["a.com"]["category"] == "fraud"


def test_redirect_other_host(hx):
    track("a.com")
    hx.main = [{"input": "a.com", "chain_status_codes": [301, 200], "final_url": "https://b.com/x"}]
    j.verify_domains(["a.com"], quiet=True)
    assert j.load()["a.com"]["live status"] == "redirected 301 → b.com"


def test_redirect_same_host(hx):
    track("a.com")
    hx.main = [{"input": "a.com", "chain_status_codes": [301, 200], "final_url": "https://www.a.com/home"}]
    j.verify_domains(["a.com"], quiet=True)
    assert j.load()["a.com"]["live status"] == "up 200"


def test_no_result_is_down_or_filtered(hx):
    track("a.com")
    j.verify_domains(["a.com"], quiet=True)
    assert j.load()["a.com"]["live status"] == "down"
    j.S["mc"] = "200"
    j.verify_domains(["a.com"], quiet=True)
    assert j.load()["a.com"]["live status"] == "filtered"


def test_httpx_failure_leaves_status(hx):
    track("a.com")
    hx.rc = 1
    j.verify_domains(["a.com"], quiet=True)
    assert j.load()["a.com"]["live status"] == "pending"


def test_httpx_timeout_leaves_status(hx):
    track("a.com")
    hx.raise_ = subprocess.TimeoutExpired("httpx", 1)
    j.verify_domains(["a.com"], quiet=True)
    assert j.load()["a.com"]["live status"] == "pending"


def test_empty_fields_dont_erase(hx):
    j.save({"a.com": row("a.com", ip="9.9.9.9", title="old")})
    hx.main = [{"input": "a.com", "status_code": 200}]
    j.verify_domains(["a.com"], quiet=True)
    r = j.load()["a.com"]
    assert r["ip"] == "9.9.9.9" and r["title"] == "old" and r["live status"] == "up 200"


def test_httpx_cmd_flags():
    j.S.update(mc="200", ms="slot", proxy="socks5://p:1", httpx_args="-td -H 'X: y'")
    cmd = j.httpx_cmd("hx", "list.txt")
    assert "-ss" not in cmd and "-fr" in cmd
    for a, b in (("-mc", "200"), ("-ms", "slot"), ("-http-proxy", "socks5://p:1"), ("-H", "X: y")):
        assert cmd[cmd.index(a) + 1] == b


def test_screenshot_pass(hx, iso):
    track("a.com", "b.com")
    j.S["ss"] = True
    good, empty = iso / "g.png", iso / "e.png"
    good.write_bytes(PNG)
    empty.write_bytes(b"")
    hx.main = [{"input": "a.com", "status_code": 200, "final_url": "https://a.com/"},
               {"input": "b.com", "status_code": 200, "final_url": "https://b.com/"}]
    hx.shots = [{"input": "https://a.com/", "screenshot_path": str(good)},
                {"input": "https://b.com/", "screenshot_path": str(empty)}]
    j.verify_domains(["a.com", "b.com"], quiet=True)
    ss = next(c for c in hx.calls if "-ss" in c)
    assert "-fr" not in ss and "-esb" in ss and ss[ss.index("-t") + 1] == "5"
    rs = j.load()
    assert rs["a.com"]["evidence link"] == "data/screenshots/a.com.png"
    assert rs["b.com"]["evidence link"] == ""                # 0-byte png dropped
    assert not list(j.DATA.glob(".tmp-*"))                   # temp dir cleaned


def test_screenshot_off_by_default(hx):
    track("a.com")
    hx.main = [{"input": "a.com", "status_code": 200}]
    j.verify_domains(["a.com"], quiet=True)
    assert not any("-ss" in c for c in hx.calls)


def test_valid_png(iso):
    (iso / "a").write_bytes(PNG)
    (iso / "b").write_bytes(b"GIF89a")
    assert j.valid_png(iso / "a") and not j.valid_png(iso / "b") and not j.valid_png(iso / "nope")


def test_find_httpx_rejects_python_httpx(iso, monkeypatch):
    fake = iso / "httpx"
    fake.write_text("#!/bin/sh\necho 'Usage: httpx [OPTIONS] URL'\n")
    fake.chmod(0o755)
    j.S["httpx"] = str(fake)
    path, why = j.find_httpx()
    assert path is None and "not projectdiscovery" in why


def test_find_httpx_accepts_projectdiscovery(iso):
    fake = iso / "httpx"
    fake.write_text("#!/bin/sh\necho 'projectdiscovery.io'\necho 'Current Version: v9.9.9'\n")
    fake.chmod(0o755)
    j.S["httpx"] = str(fake)
    assert j.find_httpx() == (str(fake), "v9.9.9")


def test_verbose_shows_cmd_detail_and_stderr(hx, capsys):
    track("a.com", "b.com")
    j.S["verbose"] = True
    hx.main = [{"input": "a.com", "chain_status_codes": [301, 200], "final_url": "https://a.com/x",
                "host_ip": "1.2.3.4", "title": "Slot"}]
    j.verify_domains(["a.com", "b.com"])
    o = capsys.readouterr().out
    assert "$ /fake/httpx -l" in o and "chain [301, 200]" in o and "https://a.com/x" in o
    assert "boom" in o and "b.com: no httpx result -> down" in o


def test_verbose_off_is_quiet(hx, capsys):
    track("a.com")
    j.S["verbose"] = False
    hx.main = [{"input": "a.com", "status_code": 200}]
    j.verify_domains(["a.com"])
    o = capsys.readouterr().out
    assert "$ " not in o and "boom" not in o


def test_verbose_screenshot_reasons(hx, capsys):
    track("a.com", "b.com")
    j.S.update(ss=True, verbose=True)
    hx.main = [{"input": d, "status_code": 200} for d in ("a.com", "b.com")]
    hx.shots = [{"input": "a.com"}]
    j.verify_domains(["a.com", "b.com"])
    o = capsys.readouterr().out
    assert "a.com: no screenshot_path" in o and "b.com: no result from httpx" in o


@pytest.mark.parametrize("chain,want", [
    ([200], "up 200"), ([301, 200], "up 200"), ([403], "forbidden 403"), ([401], "forbidden 401"),
    ([404], "not-found 404"), ([302, 404], "not-found 404"), ([410], "not-found 410"),
    ([503], "error 503"), ([429], "error 429"), ([302], "redirected 302")])
def test_status_words_follow_final_code(chain, want):
    assert j.parse_hx({"input": "a.com", "chain_status_codes": chain})["live status"] == want


def test_old_statuses_upgrade_on_load():
    j.save({"a.com": row("a.com", live_status="up 403"), "b.com": row("b.com", live_status="up 301 → x.com"),
            "c.com": row("c.com", live_status="up 200"), "d.com": row("d.com", live_status="down"),
            "e.com": row("e.com", live_status="up 503")})
    st = {d: r["live status"] for d, r in j.load().items()}
    assert st == {"a.com": "forbidden 403", "b.com": "redirected 301 → x.com", "c.com": "up 200",
                  "d.com": "down", "e.com": "error 503"}


def test_new_filters_and_summary():
    rows = {d: row(d, live_status=s) for d, s in (("a.com", "up 200"), ("b.com", "forbidden 403"),
                                                  ("c.com", "not-found 404"), ("d.com", "down"))}
    assert [r["domain"] for r in rows.values() if j.match_filter(r, "alive")] == ["a.com", "b.com", "c.com"]
    assert [r["domain"] for r in rows.values() if j.match_filter(r, "forbidden")] == ["b.com"]
    assert [r["domain"] for r in rows.values() if j.match_filter(r, "up")] == ["a.com"]
    assert j.summary(rows) == "4 tracked · 1 up · 1 forbidden · 1 not-found · 1 down · 0 submitted"


def test_tracking_ids_from_extracts(hx):
    track("a.com", "b.com")
    p = {pat: i for i, (pat, _) in enumerate(j.TRACKERS)}
    ga, ua, gtm, fb, ym = [pat for pat, _ in j.TRACKERS]
    hx.main = [{"input": "a.com", "status_code": 200, "extracts": {
        ga: ["G-7HQK2XP9LM", "G-7HQK2XP9LM"], gtm: ["GTM-NB4R8T"],
        fb: ["fbq('init', '1234567890123')"], ym: ["ym(98765432"]}},
               {"input": "b.com", "status_code": 200}]
    j.verify_domains(["a.com", "b.com"], quiet=True)
    rows = j.load()
    assert rows["a.com"]["tracking ids"] == "G-7HQK2XP9LM, GTM-NB4R8T, fb:1234567890123, ym:98765432"
    assert rows["b.com"]["tracking ids"] == ""
    cmd = hx.calls[0]
    assert [cmd[i + 1] for i, a in enumerate(cmd) if a == "-er"] == list(p)


def test_tracking_patterns_match_real_snippets():
    import re
    html = ("gtag('config','G-7HQK2XP9LM'); ga('create','UA-12345678-1'); "
            "(window,document,'script','dataLayer','GTM-NB4R8T'); fbq(\"init\", \"1234567890123\"); "
            "ym(98765432, 'init'); G-STRING G-short")
    ex = {pat: re.findall(pat, html) for pat, _ in j.TRACKERS}
    assert j.tracking_ids(ex) == "G-7HQK2XP9LM, UA-12345678-1, GTM-NB4R8T, fb:1234567890123, ym:98765432"
