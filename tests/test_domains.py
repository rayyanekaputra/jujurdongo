import pytest

import jujurdongo as j


@pytest.mark.parametrize("raw, want", [
    ("situs.com", "situs.com"),
    ("https://situs.com/pages/daftar?x=1", "situs.com"),
    ("http://WWW.Situs.COM:8080/", "situs.com"),
    ("www.www.situs.com", "situs.com"),
    ("*.situs.com", "situs.com"),
    ("m.situs.com", "m.situs.com"),
    ("user:pw@situs.com", "situs.com"),
    ("<situs.com>,", "situs.com"),
    ("situs.com.", "situs.com"),
    ("situs.com#frag", "situs.com"),
    ("xn--80ak6aa92e.com", "xn--80ak6aa92e.com"),
    ("localhost", ""),
    ("not a domain", ""),
    ("192.168.1.1", ""),
    ("", ""),
    ("-bad-.com", ""),
])
def test_clean(raw, want):
    assert j.clean(raw) == want


def test_split_domains_dedupes_in_order_and_reports_bad():
    bad = []
    got = j.split_domains("b.com, a.com\nhttps://b.com/x  junk  c.org", bad)
    assert got == ["b.com", "a.com", "c.org"]
    assert bad == ["junk"]


def test_split_domains_empty():
    assert j.split_domains("   ") == []
