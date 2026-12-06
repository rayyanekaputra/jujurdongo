import pytest

import jujurdongo as j
from conftest import row


def _rows():
    a = row("slot.com", live_status="up 200", ip="1.2.3.4", asn="OLD")
    b = row("togel.net", live_status="redirected 301 → togel2.net", ip="5.6.7.8")
    z = row("dead.org", live_status="down")
    j.save({r["domain"]: r for r in (a, b, z)})


@pytest.mark.parametrize("words, want, rest", [
    ([], {"status"}, []),
    (["up", "+ss"], {"status", "ss"}, ["up"]),
    (["-status", "+asn", "+reg", "judi"], {"asn", "reg"}, ["judi"]),
    (["+all"], set(j.CHECKS), []),
    (["+all", "-ss"], set(j.CHECKS) - {"ss"}, []),
    (["score>=-1"], {"status"}, ["score>=-1"]),
])
def test_split_checks(words, want, rest):
    assert j.split_checks(words) == (want, rest)


def test_split_checks_unknown():
    with pytest.raises(ValueError):
        j.split_checks(["+bogus"])


def test_default_follows_ss():
    j.S["ss"] = True
    assert j.default_checks() == {"status", "ss"}


def test_shot_targets():
    _rows()
    assert j.shot_targets(j.load().values()) == {"slot.com": "slot.com", "togel.net": "togel2.net"}


def test_recheck_status_only(monkeypatch):
    _rows()
    got = {}
    monkeypatch.setattr(j, "verify_domains", lambda d, **k: got.update(d=d, **k))
    monkeypatch.setattr(j, "enrich", lambda *a, **k: pytest.fail("no enrich"))
    j.cmd_recheck(["up"])
    assert got == {"d": ["slot.com"], "ss": False, "auto_enrich": None}


def test_recheck_enrich_only_overwrites(monkeypatch):
    _rows()
    monkeypatch.setattr(j, "verify_domains", lambda *a, **k: pytest.fail("no httpx"))
    monkeypatch.setattr(j, "cymru_raw", lambda ips: "AS | IP | BGP Prefix | CC | Registry | Allocated | AS Name\n"
                        "13335 | 1.2.3.4 | 1.2.3.0/24 | US | arin | 2010-01-01 | CLOUDFLARENET - Cloudflare, Inc., US\n")
    j.cmd_recheck(["slot", "-status", "+asn"])
    r = j.load()["slot.com"]
    assert r["asn"].startswith("AS13335")
    assert r["nameserver"] == ""        # ns not picked, never looked up (net_json would fail the test)


def test_recheck_status_plus_asn_skips_auto_enrich(monkeypatch):
    _rows()
    seen = {}
    monkeypatch.setattr(j, "verify_domains", lambda d, **k: seen.update(k))
    monkeypatch.setattr(j, "enrich", lambda d, **k: seen.update(src=k["sources"], redo=k["redo"]))
    j.cmd_recheck(["up", "+asn"])
    assert seen == {"ss": False, "auto_enrich": False, "src": {"asn"}, "redo": True}


def test_recheck_ss_without_status(monkeypatch):
    _rows()
    monkeypatch.setattr(j, "find_httpx", lambda: ("httpx", "v1"))
    monkeypatch.setattr(j, "shoot", lambda hx, t, sp=None: {d: f"data/screenshots/{d}.png" for d in t})
    j.cmd_recheck(["-status", "+ss"])
    rows = j.load()
    assert rows["togel.net"]["evidence link"] == "data/screenshots/togel.net.png"
    assert rows["dead.org"]["evidence link"] == ""


def test_shell_mode(monkeypatch):
    _rows()
    got = {}
    monkeypatch.setattr(j, "recheck", lambda d, c: got.update(d=d, c=c))
    sh = j.Shell(quiet=True)
    sh.dispatch("recheck")
    assert sh.rmode == {"f": [], "checks": {"status"}}
    sh.dispatch("up +ss")
    assert "recheck (1 rows · status ss)" in sh.prompt()
    sh.dispatch("+bogus")
    assert sh.rmode["checks"] == {"status", "ss"}
    sh.dispatch("-status -ss")
    sh.dispatch("go")
    assert not got and sh.rmode is not None      # refuses with no checks
    sh.dispatch("+asn")
    sh.dispatch("go")
    assert got == {"d": ["slot.com"], "c": {"asn"}} and sh.rmode is None


def test_shell_mode_q_and_oneliner(monkeypatch):
    _rows()
    got = []
    monkeypatch.setattr(j, "recheck", lambda d, c: got.append(c))
    sh = j.Shell(quiet=True)
    sh.dispatch("recheck")
    sh.dispatch("q")
    assert sh.rmode is None and not got
    sh.dispatch("recheck up +asn")
    assert got == [{"status", "asn"}] and sh.rmode is None


def _fake_shot(tmp_path, monkeypatch, stop_after):
    """fake run_hx: httpx writes a png per target, reports it, then ctrl+c after stop_after"""
    def run_hx(cmd, timeout, on_json):
        out = j.Path(cmd[cmd.index("-srd") + 1])
        urls = j.Path(cmd[cmd.index("-l") + 1]).read_text().split()
        for i, u in enumerate(urls):
            png = out / "screenshot" / j.urllib.parse.urlsplit(u if "//" in u else "//" + u).hostname / "x.png"
            png.parent.mkdir(parents=True)
            png.write_bytes(b"\x89PNG\r\n\x1a\n...")
            if i == stop_after:
                raise KeyboardInterrupt
            on_json({"input": u, "screenshot_path": str(png)})
        return 0, ""
    monkeypatch.setattr(j, "run_hx", run_hx)


def test_shot_saved_right_away(tmp_path, monkeypatch):
    _rows()
    _fake_shot(tmp_path, monkeypatch, stop_after=1)
    with pytest.raises(KeyboardInterrupt):
        j.shoot("httpx", {"slot.com": "slot.com", "togel.net": "togel2.net"})
    assert j.load()["slot.com"]["evidence link"] == "data/screenshots/slot.com.png"


def test_unreported_shot_rescued_on_stop(tmp_path, monkeypatch):
    _rows()
    _fake_shot(tmp_path, monkeypatch, stop_after=1)     # togel2.net png written, never reported
    with pytest.raises(KeyboardInterrupt):
        j.shoot("httpx", {"slot.com": "slot.com", "togel.net": "https://togel2.net/x"})
    rows = j.load()
    assert rows["togel.net"]["evidence link"] == "data/screenshots/togel.net.png"
    assert (j.SHOTS / "togel.net.png").is_file()


def test_shell_mode_one_by_one_or(monkeypatch):
    _rows()
    got = {}
    monkeypatch.setattr(j, "recheck", lambda d, c: got.update(d=sorted(d), c=c))
    sh = j.Shell(quiet=True)
    for line in ("recheck", "-status", "+ss", "slot.com", "or"):
        sh.dispatch(line)
    assert sh.rmode["f"] == ["slot.com", "or"]
    sh.dispatch("go")
    assert not got                                   # refuses a dangling or
    sh.dispatch("togel.net")
    assert "recheck (2 rows · ss)" in sh.prompt()
    sh.dispatch("go")
    assert got == {"d": ["slot.com", "togel.net"], "c": {"ss"}}


@pytest.mark.parametrize("found, want", [("/usr/bin/google-chrome", True), (None, False)])
def test_shoot_system_chrome(monkeypatch, found, want):
    seen = []
    _rows()
    monkeypatch.setattr(j.shutil, "which", lambda n: found)
    monkeypatch.setattr(j, "run_hx", lambda cmd, t, cb: seen.append(cmd) or (0, ""))
    j.shoot("httpx", {"a.com": "a.com"})
    assert ("-system-chrome" in seen[0]) is want


@pytest.mark.parametrize("sid, full, st, extra", [(5, True, "20", False), (15, False, "25", True)])
def test_shoot_sid_fullpage(monkeypatch, sid, full, st, extra):
    _rows()
    j.S.update(sid=sid, fullpage=full)
    seen = []
    monkeypatch.setattr(j, "run_hx", lambda cmd, t, cb: seen.append(cmd) or (0, ""))
    j.shoot("httpx", {"a.com": "a.com"})
    cmd = seen[0]
    assert cmd[cmd.index("-sid") + 1] == str(sid)
    assert cmd[cmd.index("-st") + 1] == st                  # st stays above the idle wait
    assert ("-no-screenshot-full-page" in cmd) is extra


def test_sid_fullpage_in_toml():
    import tomllib
    t = tomllib.loads(j.DEFAULT_TOML)["httpx"]
    assert t["sid"] == 5 and t["fullpage"] is True
