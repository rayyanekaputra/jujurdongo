"""every test runs against a throwaway ROOT (tmp_path): real data/ and config/ are never touched"""
import pytest

import jujurdongo as j

PATHS = {"DATA": "data", "TRACKER": "data/tracker.csv", "CANDS": "data/candidates.csv",
         "STATE": "data/state.json", "RDAP_BOOT": "data/rdap.json", "SHOTS": "data/screenshots", "EXPORTS": "exports", "LINKS_MD": "exports/links.md",
         "LINKS_TXT": "exports/links.txt", "SUBMISSION": "exports/submission.txt", "CONF": "config",
         "CONF_TOML": "config/config.toml"}


@pytest.fixture(autouse=True)
def iso(tmp_path, monkeypatch):
    monkeypatch.setattr(j, "ROOT", tmp_path)
    for name, rel in PATHS.items():
        monkeypatch.setattr(j, name, tmp_path / rel)
    monkeypatch.setattr(j, "COLOR", False)
    j.S.clear()
    j.S.update({k: (list(v) if isinstance(v, list) else v) for k, v in j.DEFAULT_S.items()})
    j.SRC.clear()
    j.SRC.update({k: "default" for k in j.S})
    j.KW[:], j.RX[:] = list(j.DEFAULT_KW), list(j.DEFAULT_RE)
    j.KW_SRC[0] = j.RX_SRC[0] = j.CC_SRC[0] = "default"
    j.CC[:] = list(j.DEFAULT_CC)
    j._CC.clear()
    j.FROM.clear()
    j._VER[0] += 1
    j._SCORE.clear()
    j._HX.clear()
    j.CHECK.clear()
    j.SHELL_ACTIVE[0] = None
    j.S["enrich"] = False                        # verify tests don't enrich; test_enrich turns it on
    monkeypatch.setattr(j, "cymru_raw", _no_net)  # no network: enrich tests patch these themselves
    monkeypatch.setattr(j, "net_json", _no_net)
    return tmp_path


def _no_net(*a, **kw):
    raise AssertionError("network call in a test: monkeypatch it")


@pytest.fixture
def no_httpx(monkeypatch):
    """verify path without httpx: urllib fallback stubbed to 'down'"""
    monkeypatch.setattr(j, "find_httpx", lambda: (None, "stubbed"))
    monkeypatch.setattr(j, "urllib_check", lambda d: {"live status": "down"})


def row(domain, **kw):
    r = j.new_row(domain)
    for k, v in kw.items():
        k = "found at (WIB)" if k == "found_at_wib" else k.replace("_", " ")
        assert k in j.COLS, k
        r[k] = v
    return r
