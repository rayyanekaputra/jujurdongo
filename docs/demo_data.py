"""fake tracker for the vhs demos. run inside the throwaway copy: python demo_data.py
domains are made up. nothing here touches the network."""
import jujurdongo as j

j.load_config()
CF = "AS13335 CLOUDFLARENET - Cloudflare, Inc., US"
ROWS = [  # domain, status, title, ip, asn, registrar, tracking, favicon
    ("gacor88-maxwin.xyz", "up 200", "GACOR88 Situs Slot Gacor Hari Ini Maxwin", "104.21.7.10", CF, "Gname.com · 2026-11-20", "G-DEMO1111, GTM-DEMO22", "-1180034"),
    ("gacor88-login.site", "up 200", "GACOR88 Login Slot Online Terpercaya", "104.21.7.11", CF, "Gname.com · 2026-11-22", "G-DEMO1111", "-1180034"),
    ("situs-togel4d.id", "up 200", "Togel 4D Bandar Togel Online Resmi Indonesia", "182.23.79.195", "AS4800 LINTASARTA, ID", "PANDI · 2026-10-02", "GTM-DEMO77", "553311"),
    ("rtpslot-live.com", "redirected 302 → gacor88-maxwin.xyz", "", "104.21.7.12", CF, "NameSilo · 2026-11-29", "", ""),
    ("jp7-togel.xyz", "up 200", "JP7 Togel Hongkong Sydney Singapore", "139.255.196.196", "AS23700 Linknet-Fastnet, ID", "Gname.com · 2026-09-14", "", "998877"),
    ("slotmaxwin-88.net", "forbidden 403", "Just a moment...", "172.67.1.5", CF, "", "", ""),
    ("bandarslot-gacor.org", "down", "", "", "", "", "", ""),
    ("cpanel.slotku-gacor.com", "not-found 404", "404 Not Found", "187.124.114.167", "AS47583 HOSTINGER, LT", "", "", ""),
]
rows = {}
for d, st, title, ip, asn, reg, trk, fav in ROWS:
    r = j.new_row(d, method="ct")
    r.update({"live status": st, "title": title, "ip": ip, "asn": asn, "registrar": reg,
              "tracking ids": trk, "favicon": fav, "nameserver": "ns1.dnsowl.com, ns2.dnsowl.com" if asn == CF else "",
              "category": "judi" if title and ("Slot" in title or "Togel" in title) else ""})
    rows[d] = r
j.save(rows)
print(f"{len(rows)} demo rows")
