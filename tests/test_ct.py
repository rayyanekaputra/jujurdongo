import csv
import datetime as dt
import json

import pytest

import jujurdongo as j

x509 = pytest.importorskip("cryptography.x509")
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402

KEY = ec.generate_private_key(ec.SECP256R1())


def cert(*names):
    subj = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, names[0])])
    now = dt.datetime.now(dt.timezone.utc)
    c = (x509.CertificateBuilder().subject_name(subj).issuer_name(subj).public_key(KEY.public_key())
         .serial_number(1).not_valid_before(now).not_valid_after(now + dt.timedelta(days=1))
         .add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in names]), False)
         .sign(KEY, hashes.SHA256()))
    return c.public_bytes(serialization.Encoding.DER)


def n(v, k):
    return v.to_bytes(k, "big")


def x509_entry(der, ts=1_700_000_000_000):
    return n(ts, 8) + n(0, 2) + n(len(der), 3) + der + n(0, 2) + n(0, 2)


def precert_entry(der, ts=1_700_000_000_000):
    tbs = b"tbs"
    return (n(ts, 8) + n(1, 2) + b"\0" * 32 + n(len(tbs), 3) + tbs + n(0, 2)
            + n(len(der), 3) + der + n(0, 2))


@pytest.mark.parametrize("i, want", [(0, "000"), (7, "007"), (1234, "x001/234"),
                                     (1234567, "x001/x234/567")])
def test_tile_path(i, want):
    assert j.tile_path(i) == want


def test_fetch_tile_partial(monkeypatch):
    urls = []
    monkeypatch.setattr(j, "http_get", lambda u: urls.append(u) or b"")
    assert j.fetch_tile("m/", 0, 1000)[1] == 256
    assert j.fetch_tile("m/", 3, 1000)[1] == 232
    assert urls == ["m/tile/data/000", "m/tile/data/003.p/232"]


def test_parse_tile_both_entry_types():
    a, b = cert("a.com"), cert("b.com")
    got = list(j.parse_tile(x509_entry(a) + precert_entry(b, ts=5)))
    assert got == [(1_700_000_000_000, a), (5, b)]


def test_parse_tile_unknown_type():
    with pytest.raises(ValueError):
        list(j.parse_tile(n(0, 8) + n(9, 2)))


def test_cert_names_cleans_and_merges_cn():
    assert j.cert_names(cert("*.Gacor.com", "www.x.org", "bad name")) == {"gacor.com", "x.org"}
    assert j.cert_names(b"garbage") == set()


def make_ct():
    ct = j.CT(on_hit=lambda *a: None)
    ct.mon, ct.known = "https://log/", set()
    return ct


def read_cands():
    with open(j.CANDS, newline="") as f:
        return list(csv.DictReader(f))


def test_handle_tile_writes_hits_and_state(iso):
    ct = make_ct()
    data = x509_entry(cert("gacor88.com")) + x509_entry(cert("plain.org")) + precert_entry(cert("slot-x.id"))
    ct.handle_tile(0, data, 3)
    rs = read_cands()
    assert [r["domain"] for r in rs] == ["gacor88.com", "slot-x.id"]
    assert rs[0]["score"] == "4" and rs[0]["entry_index"] == "0" and rs[1]["entry_index"] == "2"
    assert json.loads(j.STATE.read_text())["pos"] == 3 and ct.pos == 3
    assert ct.names == 3 and ct.hits == 2


def test_handle_tile_skips_before_pos_and_dedupes(iso):
    ct = make_ct()
    ct.pos = 1
    ct.known = {"slot-y.id"}
    data = x509_entry(cert("gacor1.com")) + x509_entry(cert("gacor2.com")) + x509_entry(cert("slot-y.id"))
    ct.handle_tile(0, data, 3)
    ct.handle_tile(0, x509_entry(cert("gacor2.com")), 1)       # same name again
    assert [r["domain"] for r in read_cands()] == ["gacor2.com"]


def test_min_score_respected(iso):
    ct = make_ct()
    j.S["min_score"] = 4
    ct.handle_tile(0, x509_entry(cert("slot.com")) + x509_entry(cert("gacor88.com")), 2)
    assert [r["domain"] for r in read_cands()] == ["gacor88.com"]


LOGS = [("Let's Encrypt", {"description": "Let's Encrypt 'Sycamore2026h2'", "state": {"usable": {}},
                           "monitoring_url": "https://now/",
                           "temporal_interval": {"start_inclusive": "2000-01-01T00:00:00Z",
                                                 "end_exclusive": "2999-01-01T00:00:00Z"}}),
        ("Let's Encrypt", {"description": "Let's Encrypt old", "state": {"usable": {}},
                           "monitoring_url": "https://old/",
                           "temporal_interval": {"start_inclusive": "2000-01-01T00:00:00Z",
                                                 "end_exclusive": "2001-01-01T00:00:00Z"}}),
        ("Sectigo", {"description": "Tiger", "state": {"retired": {}}, "monitoring_url": "https://s/"})]


def test_pick_log(monkeypatch):
    monkeypatch.setattr(j, "tiled_logs", lambda: iter(LOGS[::-1]))
    assert j.pick_log("let's encrypt")["monitoring_url"] == "https://now/"
    with pytest.raises(RuntimeError):
        j.pick_log("sectigo")                                   # retired only


def test_setup_backfill_then_resume(iso, monkeypatch):
    monkeypatch.setattr(j, "tiled_logs", lambda: iter(LOGS))
    monkeypatch.setattr(j, "tree_size", lambda mon: 10_000)
    ct = j.CT()
    ct.setup()
    assert ct.mon == "https://now/" and ct.pos == (10_000 // 256 - 4) * 256
    j.STATE.parent.mkdir(exist_ok=True)
    j.STATE.write_text(json.dumps({"mon": "https://now/", "pos": 9000}))
    ct = j.CT()
    ct.setup()
    assert ct.pos == 9000
    j.S["from_tip"] = True
    ct = j.CT()
    ct.setup()
    assert ct.pos != 9000
