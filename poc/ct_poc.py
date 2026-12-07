#!/usr/bin/env python3
"""
ct_poc.py - tiny CT (static-ct / tiled log) poller that flags judol-looking domains.

usage:
  python3 ct_poc.py                      # auto-pick a let's encrypt tiled log
  python3 ct_poc.py --list               # show available tiled logs
  python3 ct_poc.py --mon https://.../   # use a specific monitoring_url
  python3 ct_poc.py --backfill 20 --all  # start 20 tiles back, print every domain

needs: pip install cryptography
output: hits appended to ct_hits.csv
"""
import argparse, csv, gzip, json, re, sys, time, urllib.request
from datetime import datetime, timedelta, timezone

from cryptography import x509

LOG_LIST = "https://www.gstatic.com/ct/log_list/v3/all_logs_list.json"
TILE = 256
WIB = timezone(timedelta(hours=7))

# --- scoring -----------------------------------------------------------
STRONG = re.compile(r"gacor|togel|maxwin|slot|toto|judi|casino|kasino|poker|"
                    r"sbobet|scatter|jackpot|pragmatic|zeus|olympus|mahjong|bandar|"
                    r"taruhan|jp\d|rtp", re.I)
WEAK = re.compile(r"88|77|303|4d|win|hoki|bet|spin|bonus|depo|cuan", re.I)
NOISE = re.compile(r"slotted|timeslot|slots?-?booking|cloudflare|amazonaws|"
                   r"azure|google|microsoft", re.I)

def score(domain):
    if NOISE.search(domain):
        return 0, []
    s, hits = 0, []
    for m in STRONG.finditer(domain):
        s += 3; hits.append(m.group(0).lower())
    for m in WEAK.finditer(domain):
        s += 1; hits.append(m.group(0).lower())
    return s, hits

# --- http --------------------------------------------------------------
def get(url, timeout=30):
    req = urllib.request.Request(url, headers={"User-Agent": "ct-poc/0.1",
                                               "Accept-Encoding": "gzip"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        data = r.read()
    if data[:2] == b"\x1f\x8b":
        data = gzip.decompress(data)
    return data

def tiled_logs():
    j = json.loads(get(LOG_LIST))
    for op in j["operators"]:
        for lg in op.get("tiled_logs", []):
            yield op["name"], lg

def pick_log(name_filter):
    # certs issued now expire ~60-90 days out, so pick the shard covering that
    target = datetime.now(timezone.utc) + timedelta(days=75)
    for op, lg in tiled_logs():
        if name_filter.lower() not in (op + lg.get("description", "")).lower():
            continue
        if "usable" not in lg.get("state", {}) and "qualified" not in lg.get("state", {}):
            continue
        ti = lg.get("temporal_interval")
        if ti:
            start = datetime.fromisoformat(ti["start_inclusive"].replace("Z", "+00:00"))
            end = datetime.fromisoformat(ti["end_exclusive"].replace("Z", "+00:00"))
            if not (start <= target < end):
                continue
        return lg
    sys.exit(f"no usable tiled log matching '{name_filter}', try --list")

# --- tiles -------------------------------------------------------------
def tree_size(mon):
    return int(get(mon + "checkpoint").decode().splitlines()[1])

def tile_path(n):
    parts = []
    while True:
        parts.insert(0, f"{n % 1000:03d}")
        n //= 1000
        if n == 0:
            break
    return "/".join(["x" + p for p in parts[:-1]] + [parts[-1]])

def fetch_tile(mon, idx, size):
    width = min(TILE, size - idx * TILE)
    url = f"{mon}tile/data/{tile_path(idx)}"
    if width < TILE:
        url += f".p/{width}"
    return get(url), width

# --- parsing (c2sp static-ct-api TileLeaf) ------------------------------
class R:
    def __init__(self, b): self.b, self.i = b, 0
    def n(self, k):
        v = self.b[self.i:self.i + k]; self.i += k; return v
    def u(self, k): return int.from_bytes(self.n(k), "big")
    def vec(self, lenbytes): return self.n(self.u(lenbytes))
    def done(self): return self.i >= len(self.b)

def parse_tile(data):
    """yields (timestamp_ms, entry_type, cert_der)"""
    r = R(data)
    while not r.done():
        ts = r.u(8)
        etype = r.u(2)
        if etype == 0:            # x509_entry
            der = r.vec(3)
            r.vec(2)              # extensions
            r.vec(2)              # chain fingerprints
        elif etype == 1:          # precert_entry
            r.n(32)               # issuer_key_hash
            r.vec(3)              # tbs_certificate
            r.vec(2)              # extensions
            der = r.vec(3)        # full pre_certificate
            r.vec(2)              # chain fingerprints
        else:
            raise ValueError(f"unknown entry_type {etype}")
        yield ts, etype, der

def names(der):
    try:
        c = x509.load_der_x509_certificate(der)
    except Exception:
        return set()
    out = set()
    try:
        san = c.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        out.update(san.value.get_values_for_type(x509.DNSName))
    except x509.ExtensionNotFound:
        pass
    for a in c.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME):
        out.add(str(a.value))
    return out

def normalize(d):
    d = d.strip().lower().rstrip(".")
    for p in ("*.", "www."):
        if d.startswith(p):
            d = d[len(p):]
    return d

# --- main loop ---------------------------------------------------------
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--mon", help="monitoring_url of a tiled log")
    ap.add_argument("--log", default="let's encrypt", help="name filter for auto-pick")
    ap.add_argument("--list", action="store_true", help="list tiled logs and exit")
    ap.add_argument("--backfill", type=int, default=4, help="tiles to go back at start")
    ap.add_argument("--min-score", type=int, default=3)
    ap.add_argument("--all", action="store_true", help="print every domain (noisy)")
    ap.add_argument("--interval", type=int, default=10, help="poll seconds")
    ap.add_argument("--out", default="ct_hits.csv")
    a = ap.parse_args()
    sys.stdout.reconfigure(line_buffering=True)  # show hits live when piped/tee'd

    if a.list:
        for op, lg in tiled_logs():
            ti = lg.get("temporal_interval", {})
            print(f"{op:20} {lg.get('description',''):40} "
                  f"{list(lg.get('state',{}).keys())} {ti.get('start_inclusive','')[:10]} "
                  f"{lg['monitoring_url']}")
        return

    mon = a.mon or pick_log(a.log)["monitoring_url"]
    if not mon.endswith("/"):
        mon += "/"
    size = tree_size(mon)
    pos = max(0, (size // TILE - a.backfill) * TILE)   # entry index we've processed up to
    print(f"[*] log {mon}\n[*] tree size {size:,}, starting at entry {pos:,}", file=sys.stderr)

    seen = set()
    f = open(a.out, "a", newline="")
    w = csv.writer(f)
    if f.tell() == 0:
        w.writerow(["domain", "score", "keywords", "cert_ts_wib", "entry_index",
                    "found_at_wib", "log"])

    total = 0
    while True:
        try:
            size = tree_size(mon)
            while pos < size:
                idx = pos // TILE
                data, width = fetch_tile(mon, idx, size)
                skip = pos - idx * TILE        # already handled part of a partial tile
                for k, (ts, etype, der) in enumerate(parse_tile(data)):
                    if k < skip:
                        continue
                    for d in map(normalize, names(der)):
                        if d in seen:
                            continue
                        seen.add(d)
                        total += 1
                        s, kw = score(d)
                        if a.all:
                            print(f"    {d}")
                        if s >= a.min_score:
                            cts = datetime.fromtimestamp(ts / 1000, WIB).strftime("%Y-%m-%d %H:%M")
                            now = datetime.now(WIB).strftime("%Y-%m-%d %H:%M:%S")
                            print(f"[+] {s:2} {d:50} {','.join(kw)}")
                            w.writerow([d, s, ",".join(kw), cts, idx * TILE + k, now, mon])
                            f.flush()
                pos = idx * TILE + width
            print(f"[*] at {pos:,}/{size:,}, {total:,} unique names seen", file=sys.stderr)
        except KeyboardInterrupt:
            break
        except Exception as e:
            print(f"[!] {e}", file=sys.stderr)
        try:
            time.sleep(a.interval)
        except KeyboardInterrupt:
            break
    f.close()

if __name__ == "__main__":
    main()
