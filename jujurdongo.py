#!/usr/bin/env python3
"""jujurdongo — "jujur dongo" (bahasa: "don't lie, idiot")

finds judol (online gambling) domains: CT logs -> keyword scoring -> httpx verify -> links.md

  ./jujurdongo.py                 interactive mode
  ./jujurdongo.py <cmd> [...]     run one command, see ./jujurdongo.py -h
"""
import argparse, csv, json, os, re, shlex, shutil, subprocess, sys, tempfile, threading, time
import ssl, urllib.request, urllib.error
from datetime import datetime, timedelta, timezone
from pathlib import Path

VERSION = "0.1"
ROOT = Path(__file__).resolve().parent
DATA = ROOT / "data"
TRACKER = DATA / "tracker.csv"
CANDS = DATA / "candidates.csv"
STATE = DATA / "state.json"
SHOTS = DATA / "screenshots"
LINKS_MD = ROOT / "links.md"
LINKS_TXT = ROOT / "links.txt"
SUBMISSION = ROOT / "submission.txt"
WIB = timezone(timedelta(hours=7))

COLS = ["domain", "category", "discovery method", "seed", "ip", "asn", "nameserver",
        "registrar", "cert date", "tracking ids", "live status", "evidence link",
        "archive link", "found at (WIB)", "submitted", "cluster id", "title", "cname"]

# session settings; CLI flags and `set` both write here
S = {"ss": False, "mc": "", "ms": "", "proxy": "", "rl": 20, "timeout": 10,
     "httpx_args": "", "httpx": "", "submission": "up", "min_score": 3,
     "kw": [], "kw_weak": [], "kw_file": "", "log": "let's encrypt", "mon": "",
     "backfill": 4, "interval": 10, "verify_every": 60, "all": False, "from_tip": False}

csv.field_size_limit(16 * 1024 * 1024)
LOCK = threading.RLock()   # guards tracker + candidates when ct runs in a thread


def now_wib():
    return datetime.now(WIB).strftime("%Y-%m-%d %H:%M")


# --- colors ------------------------------------------------------------
COLOR = sys.stdout.isatty() and not os.environ.get("NO_COLOR")
CODES = {"bold": "1", "dim": "2", "red": "31", "green": "32", "yellow": "33",
         "blue": "34", "magenta": "35", "cyan": "36", "gray": "90"}
ANSI_RE = re.compile(r"\x1b\[[0-9;]*m|[\x01\x02]")


def c(s, *styles):
    if not COLOR or not styles:
        return str(s)
    return f"\x1b[{';'.join(CODES[x] for x in styles)}m{s}\x1b[0m"


def vlen(s):
    return len(ANSI_RE.sub("", s))


def color_status(st):
    if st.startswith("up 2"):
        return c(st, "green")
    if st.startswith("up 3"):
        return c(st, "cyan")
    if st.startswith("up"):
        return c(st, "yellow")
    if st == "down":
        return c(st, "red")
    return c(st, "gray")


def out(*a):
    """print that plays nice with the interactive prompt (see Shell.emit)"""
    msg = " ".join(str(x) for x in a)
    if SHELL_ACTIVE[0]:
        SHELL_ACTIVE[0].emit(msg)
    else:
        print(msg, flush=True)


SHELL_ACTIVE = [None]


def err(msg):
    out(c("[!] ", "red") + str(msg))


# --- domains -----------------------------------------------------------
HOST_RE = re.compile(r"(?=.{1,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+"
                     r"(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})")


def clean(s):
    """url / messy paste -> bare hostname ('' if not a hostname). paths, queries, ports dropped."""
    s = s.strip().strip("'\"<>()[]{},;").lower()
    s = re.sub(r"^[a-z][a-z0-9+.-]*://", "", s)
    s = re.split(r"[/?#\\]", s, maxsplit=1)[0]
    s = s.rsplit("@", 1)[-1].split(":")[0].rstrip(".")
    while s.startswith(("*.", "www.")):
        s = s[2:] if s.startswith("*.") else s[4:]
    return s if HOST_RE.fullmatch(s) else ""


def split_domains(text, bad=None):
    """unique hostnames in order; invalid tokens go to `bad` if given"""
    good = []
    for x in re.split(r"[\s,]+", text.strip()):
        d = clean(x)
        if d:
            good.append(d)
        elif x and bad is not None:
            bad.append(x)
    return list(dict.fromkeys(good))


# --- tracker -----------------------------------------------------------
def atomic_write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    with os.fdopen(fd, "w", newline="") as f:
        f.write(text)
    os.replace(tmp, path)


def load():
    rows = {}
    if TRACKER.exists():
        with open(TRACKER, newline="") as f:
            for r in csv.DictReader(f):
                rows[r["domain"]] = {k: r.get(k) or "" for k in COLS}
    return rows


def save(rows):
    import io
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=COLS)
    w.writeheader()
    for r in rows.values():
        w.writerow(r)
    atomic_write(TRACKER, buf.getvalue())
    export(rows)


def new_row(domain, method="manual", **kw):
    r = {k: "" for k in COLS}
    r.update(domain=domain, **{"discovery method": method, "live status": "pending",
                               "found at (WIB)": now_wib()})
    for k, v in kw.items():
        r[k.replace("_", " ")] = v
    return r


# --- exports: links.md, links.txt, submission.txt ----------------------
VIEW = [("domain", "DOMAIN"), ("category", "CATEGORY"), ("live status", "STATUS"),
        ("title", "TITLE"), ("ip", "IP"), ("found at (WIB)", "FOUND AT (WIB)"),
        ("submitted", "SUBMITTED")]


def ordered(rows):
    """unsubmitted first, newest first within each group"""
    rs = sorted(rows.values(), key=lambda r: r["found at (WIB)"], reverse=True)
    return [r for r in rs if not r["submitted"]] + [r for r in rs if r["submitted"]]


def stats(rows):
    v = list(rows.values())
    st = [r["live status"] for r in v]
    return {"tracked": len(v), "up": sum(s.startswith("up") for s in st),
            "down": st.count("down"), "filtered": st.count("filtered"),
            "pending": st.count("pending"), "submitted": sum(bool(r["submitted"]) for r in v)}


def summary(rows, colored=False):
    s = stats(rows)
    parts = [f"{s['tracked']} tracked", f"{s['up']} up", f"{s['down']} down"]
    if s["filtered"]:
        parts.append(f"{s['filtered']} filtered")
    if s["pending"]:
        parts.append(f"{s['pending']} pending")
    parts.append(f"{s['submitted']} submitted")
    if not colored:
        return " · ".join(parts)
    cols = ["bold", "green", "red", "gray", "yellow", "cyan"]
    return " · ".join(c(p, cols[i] if i < 3 else ("gray" if "filtered" in p else
                                                   "yellow" if "pending" in p else "cyan"))
                      for i, p in enumerate(parts))


def cell(r, k):
    v = r[k]
    return "yes" if k == "submitted" and v else v


def trunc(s, n):
    return s if len(s) <= n else s[:n - 1] + "…"


def submission_rows(rows, mode=None):
    mode = mode or S["submission"]
    rs = rows.values()
    if mode == "up":
        rs = [r for r in rs if r["live status"].startswith("up")]
    elif mode == "unsubmitted":
        rs = [r for r in rs if r["live status"].startswith("up") and not r["submitted"]]
    return sorted({r["domain"] for r in rs})


def export(rows):
    rs = ordered(rows)
    stamp = f"generated {now_wib()} WIB from data/tracker.csv — don't edit by hand, run `jujurdongo.py md`"
    # links.md
    md = [f"# judol links\n", f"_{stamp}_\n", f"**{summary(rows)}**\n",
          "| " + " | ".join(k for k, _ in VIEW) + " |",
          "|" + "---|" * len(VIEW)]
    for r in rs:
        md.append("| " + " | ".join(cell(r, k).replace("|", "\\|") for k, _ in VIEW) + " |")
    atomic_write(LINKS_MD, "\n".join(md) + "\n")
    # links.txt (same table, space aligned)
    lim = {"title": 40, "live status": 32}
    table = [[h for _, h in VIEW]] + [[trunc(cell(r, k), lim.get(k, 999)) for k, _ in VIEW] for r in rs]
    w = [max(len(row[i]) for row in table) for i in range(len(VIEW))]
    txt = [stamp, summary(rows), ""]
    txt += ["  ".join(v.ljust(w[i]) for i, v in enumerate(row)).rstrip() for row in table]
    atomic_write(LINKS_TXT, "\n".join(txt) + "\n")
    # submission.txt (hostnames only)
    subs = submission_rows(rows)
    atomic_write(SUBMISSION, "\n".join(subs) + ("\n" if subs else ""))


# --- httpx verify ------------------------------------------------------
JUDI_TITLE = re.compile(r"slot|gacor|togel|toto|judi|casino|kasino|poker|maxwin|"
                        r"taruhan|sbobet|rtp|jackpot|scatter|bandar|bola", re.I)
_HX = {}


def find_httpx():
    """-> (path, version) for projectdiscovery httpx, or (None, reason)"""
    key = S["httpx"]
    if key in _HX:
        return _HX[key]
    cands = [S["httpx"]] if S["httpx"] else [
        shutil.which("httpx"), str(Path.home() / "go/bin/httpx"),
        str(Path.home() / ".local/share/go/bin/httpx")]
    res, reason = None, "not found on PATH (go install github.com/projectdiscovery/httpx/cmd/httpx@latest)"
    for p in dict.fromkeys(x for x in cands if x):
        if not os.access(p, os.X_OK):
            continue
        try:
            o = subprocess.run([p, "-version"], capture_output=True, text=True, timeout=5)
            txt = ANSI_RE.sub("", o.stdout + o.stderr)
        except Exception as e:
            reason = f"{p}: {e}"
            continue
        if "projectdiscovery" in txt.lower():
            m = re.search(r"Current Version:\s*(\S+)", txt)
            res = (p, m.group(1) if m else "?")
            break
        reason = f"{p} is not projectdiscovery httpx (python httpx?) — ignored"
    _HX[key] = res or (None, reason)
    return _HX[key]


def httpx_cmd(hx, listfile):
    cmd = [hx, "-l", listfile, "-j", "-silent", "-nc", "-sc", "-title", "-location", "-fr",
           "-ip", "-cname", "-td", "-server", "-timeout", str(S["timeout"]), "-rl", str(S["rl"])]
    if S["ss"]:
        SHOTS.mkdir(parents=True, exist_ok=True)
        cmd += ["-ss", "-esb", "-srd", str(SHOTS)]
    if S["mc"]:
        cmd += ["-mc", S["mc"]]
    if S["ms"]:
        cmd += ["-ms", S["ms"]]
    if S["proxy"]:
        cmd += ["-http-proxy", S["proxy"]]
    if S["httpx_args"]:
        cmd += shlex.split(S["httpx_args"])
    return cmd


def parse_hx(d):
    """httpx json line -> tracker fields"""
    chain = d.get("chain_status_codes") or [d.get("status_code", 0)]
    final = clean(d.get("final_url") or d.get("location") or "")
    src = clean(d.get("input", ""))
    st = f"up {chain[0]}"
    if final and final != src:
        st += f" → {final}"
    elif len(chain) > 1:
        st = f"up {chain[-1]}"
    shot = d.get("screenshot_path") or ""
    if shot:
        try:
            shot = str(Path(shot).resolve().relative_to(ROOT))
        except ValueError:
            pass
    return {"live status": st, "ip": d.get("host_ip") or ",".join(d.get("a") or []),
            "cname": ",".join(d.get("cname") or []), "title": (d.get("title") or "").strip(),
            "evidence link": shot}


def urllib_check(d):
    ctx = ssl._create_unverified_context()
    for scheme in ("https", "http"):
        try:
            req = urllib.request.Request(f"{scheme}://{d}", headers={"User-Agent": "Mozilla/5.0"})
            with urllib.request.urlopen(req, timeout=S["timeout"], context=ctx) as r:
                return {"live status": f"up {r.status}"}
        except urllib.error.HTTPError as e:
            if e.code < 500:
                return {"live status": f"up {e.code}"}
        except Exception:
            pass
    return {"live status": "down"}


class Spinner:
    def __init__(self, msg):
        self.msg, self.stop = msg, threading.Event()
        self.on = sys.stderr.isatty() and not SHELL_ACTIVE[0] or (SHELL_ACTIVE[0] and sys.stderr.isatty())

    def __enter__(self):
        if self.on:
            self.t = threading.Thread(target=self._spin, daemon=True)
            self.t.start()
        else:
            out(c(f"  {self.msg}", "dim"))
        return self

    def _spin(self):
        i = 0
        while not self.stop.wait(0.1):
            sys.stderr.write(f"\r  {c('⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏'[i % 10], 'yellow')} {c(self.msg, 'dim')}")
            sys.stderr.flush()
            i += 1

    def __exit__(self, *a):
        self.stop.set()
        if self.on:
            self.t.join()
            sys.stderr.write("\r\x1b[K")
            sys.stderr.flush()


def verify_domains(doms, quiet=False):
    """probe doms, write results into tracker (rows must already exist)"""
    doms = list(dict.fromkeys(doms))
    if not doms:
        return {}
    hx, ver = find_httpx()
    res, failed = {}, False
    with Spinner(f"verifying {len(doms)} domain{'s' * (len(doms) > 1)} via "
                 f"{'httpx' if hx else 'urllib (httpx missing)'}…"):
        if hx:
            with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as f:
                f.write("\n".join(doms) + "\n")
            try:
                p = subprocess.run(httpx_cmd(hx, f.name), capture_output=True, text=True,
                                   stdin=subprocess.DEVNULL,
                                   timeout=60 + len(doms) * (S["timeout"] + 2))
                for line in p.stdout.splitlines():
                    try:
                        d = json.loads(line)
                    except ValueError:
                        continue
                    k = clean(d.get("input", ""))
                    if k in doms and k not in res:
                        res[k] = parse_hx(d)
                if p.returncode and not res:
                    err(f"httpx exit {p.returncode}: {p.stderr.strip()[-200:]}")
                    failed = True
            except subprocess.TimeoutExpired:
                err("httpx timed out — statuses left unchanged")
                failed = True
            finally:
                os.unlink(f.name)
        else:
            for d in doms:
                res[d] = urllib_check(d)
    if failed:
        return res
    miss = "filtered" if (hx and (S["mc"] or S["ms"])) else "down"
    dw = min(max(len(d) for d in doms), 40)
    with LOCK:
        rows = load()
        for d in doms:
            r = rows.get(d)
            if not r:
                continue
            fields = res.get(d, {"live status": miss})
            r.update({k: v for k, v in fields.items() if v or k == "live status"})
            if not r["category"] and JUDI_TITLE.search(r["title"]):
                r["category"] = "judi"
            if not quiet:
                out(result_line(r, dw))
        save(rows)
    return res


def result_line(r, dw=30):
    st = r["live status"]
    dot = c("●", "green" if st.startswith("up 2") else "cyan" if st.startswith("up 3")
            else "yellow" if st.startswith("up") else "gray" if st == "filtered" else "red")
    stc = color_status(trunc(st, 34))
    stc += " " * max(0, 12 - vlen(stc))
    return (f"  {dot} {stc} {trunc(r['domain'], dw).ljust(dw)}  "
            f"{c(trunc(r['title'], 48), 'bold') if r['title'] else ''}  {c(r['ip'], 'dim')}").rstrip()


def cmd_recheck(args):
    rows = load()
    f = args[0] if args else "all"
    doms = [d for d, r in rows.items() if match_filter(r, f)]
    if not doms:
        return out(c("  (nothing to recheck)", "dim"))
    verify_domains(doms)


# --- CT (static-ct / tiled logs, c2sp.org/static-ct-api) ---------------
try:
    from cryptography import x509
    HAVE_CRYPTO = True
except ImportError:
    HAVE_CRYPTO = False

LOG_LIST = "https://www.gstatic.com/ct/log_list/v3/all_logs_list.json"
TILE = 256
CAND_COLS = ["domain", "score", "keywords", "cert_ts_wib", "entry_index", "found_at_wib", "log"]

STRONG_BASE = [r"gacor", r"togel", r"maxwin", r"slot", r"toto", r"judi", r"casino", r"kasino",
               r"poker", r"sbobet", r"scatter", r"jackpot", r"pragmatic", r"zeus", r"olympus",
               r"mahjong", r"bandar", r"taruhan", r"(?<![a-z])jp\d", r"(?<![a-z])rtp"]
WEAK_BASE = [r"(?<!\d)(?:88|77|303)(?!\d)", r"4d", r"win", r"hoki", r"bet(?!a)", r"spin",
             r"bonus", r"depo", r"cuan"]
NOISE = re.compile(r"slotted|timeslot|slots?-?booking|cloudflare|amazonaws|azure|google|"
                   r"microsoft|(?:^|\.)[0-9a-f]{16,}\.", re.I)
_SCORE = {}


def scoring():
    """(strong_re, weak_re) built from defaults + --kw / --kw-weak / --kw-file"""
    key = (tuple(S["kw"]), tuple(S["kw_weak"]), S["kw_file"])
    if key not in _SCORE:
        strong, weak = STRONG_BASE + [re.escape(k) for k in S["kw"]], \
            WEAK_BASE + [re.escape(k) for k in S["kw_weak"]]
        if S["kw_file"]:
            for line in Path(S["kw_file"]).read_text().splitlines():
                parts = line.split("#")[0].split()
                if len(parts) == 2 and parts[0].isdigit():
                    (strong if int(parts[0]) >= 3 else weak).append(re.escape(parts[1]))
                elif len(parts) == 1:
                    strong.append(re.escape(parts[0]))
        _SCORE.clear()
        _SCORE[key] = (re.compile("|".join(strong), re.I), re.compile("|".join(weak), re.I))
    return _SCORE[key]


def score(domain):
    if NOISE.search(domain):
        return 0, []
    strong, weak = scoring()
    hits = [m.group(0).lower() for m in strong.finditer(domain)]
    s = 3 * len(hits)
    w = [m.group(0).lower() for m in weak.finditer(domain)]
    return s + len(w), hits + w


def http_get(url, timeout=30):
    import gzip
    req = urllib.request.Request(url, headers={"User-Agent": f"jujurdongo/{VERSION}",
                                               "Accept-Encoding": "gzip"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        data = r.read()
    return gzip.decompress(data) if data[:2] == b"\x1f\x8b" else data


def tiled_logs():
    j = json.loads(http_get(LOG_LIST))
    for op in j["operators"]:
        for lg in op.get("tiled_logs", []):
            yield op["name"], lg


def pick_log(name_filter):
    """certs issued now expire ~60-90 days out -> shard covering now+75d"""
    target = datetime.now(timezone.utc) + timedelta(days=75)
    for op, lg in tiled_logs():
        if name_filter.lower() not in (op + lg.get("description", "")).lower():
            continue
        if not {"usable", "qualified"} & set(lg.get("state", {})):
            continue
        ti = lg.get("temporal_interval")
        if ti:
            start = datetime.fromisoformat(ti["start_inclusive"].replace("Z", "+00:00"))
            end = datetime.fromisoformat(ti["end_exclusive"].replace("Z", "+00:00"))
            if not (start <= target < end):
                continue
        return lg
    raise RuntimeError(f"no usable tiled log matching '{name_filter}'")


def tree_size(mon):
    return int(http_get(mon + "checkpoint").decode().splitlines()[1])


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
    url = f"{mon}tile/data/{tile_path(idx)}" + (f".p/{width}" if width < TILE else "")
    return http_get(url), width


def parse_tile(data):
    """TileLeaf entries -> (timestamp_ms, cert_der)"""
    i, n = 0, len(data)

    def take(k):
        nonlocal i
        v = data[i:i + k]
        i += k
        return v

    def u(k):
        return int.from_bytes(take(k), "big")

    while i < n:
        ts, etype = u(8), u(2)
        if etype == 0:            # x509_entry: cert, extensions, chain
            der = take(u(3))
            take(u(2)); take(u(2))
        elif etype == 1:          # precert_entry: issuer hash, tbs, ext, pre_certificate, chain
            take(32); take(u(3)); take(u(2))
            der = take(u(3))
            take(u(2))
        else:
            raise ValueError(f"unknown entry_type {etype}")
        yield ts, der


def cert_names(der):
    try:
        cert = x509.load_der_x509_certificate(der)
    except Exception:
        return set()
    names = set()
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        names.update(san.value.get_values_for_type(x509.DNSName))
    except Exception:
        pass
    try:
        names.update(str(a.value) for a in cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME))
    except Exception:
        pass
    return {d for d in (clean(x) for x in names) if d}


def load_state():
    try:
        return json.loads(STATE.read_text())
    except Exception:
        return {}


def known_candidates():
    if not CANDS.exists():
        return {}
    with open(CANDS, newline="") as f:
        return {r["domain"]: r for r in csv.DictReader(f)}


class CT:
    """CT poller; run() blocks, stop() from another thread"""

    def __init__(self, on_hit=None):
        self.ev = threading.Event()
        self.on_hit = on_hit or (lambda d, s, kw: out(
            f"  {c('[ct] +', 'magenta')} {c(str(s).rjust(2), 'red' if s >= 6 else 'yellow', 'bold')}  "
            f"{d.ljust(40)} {c(','.join(kw), 'bold')}"))
        self.mon, self.pos, self.size, self.names, self.hits = "", 0, 0, 0, 0
        self.seen = set()
        self.started = None
        self.last_err = ""

    def stop(self):
        self.ev.set()

    def setup(self):
        if not HAVE_CRYPTO:
            raise RuntimeError("cryptography not installed (pip install cryptography)")
        mon = S["mon"] or pick_log(S["log"])["monitoring_url"]
        self.mon = mon if mon.endswith("/") else mon + "/"
        self.size = tree_size(self.mon)
        st = load_state()
        if st.get("mon") == self.mon and not S["from_tip"]:
            self.pos = st["pos"]
            lag = self.size - self.pos
            out(c(f"  [ct] resuming {self.mon} at {self.pos:,} ({lag:,} behind)", "dim"))
            if lag > 2_000_000:
                out(c("  [ct] that's a big backlog — use --from-tip to skip ahead", "yellow"))
        else:
            self.pos = max(0, (self.size // TILE - S["backfill"]) * TILE)
            out(c(f"  [ct] {self.mon} size {self.size:,}, starting at {self.pos:,}", "dim"))
        self.known = set(known_candidates())

    def save_state(self):
        atomic_write(STATE, json.dumps({"mon": self.mon, "pos": self.pos,
                                        "updated": now_wib()}))

    def handle_tile(self, idx, data, width):
        skip = self.pos - idx * TILE
        new = []
        for k, (ts, der) in enumerate(parse_tile(data)):
            if k < skip:
                continue
            for d in cert_names(der):
                if d in self.seen:
                    continue
                if len(self.seen) > 2_000_000:   # bound memory; candidates.csv dedupes hits
                    self.seen.clear()
                self.seen.add(d)
                self.names += 1
                if S["all"]:
                    out(c(f"    {d}", "dim"))
                s, kw = score(d)
                if s >= S["min_score"] and d not in self.known:
                    self.known.add(d)
                    cts = datetime.fromtimestamp(ts / 1000, WIB).strftime("%Y-%m-%d %H:%M")
                    new.append({"domain": d, "score": s, "keywords": ",".join(kw),
                                "cert_ts_wib": cts, "entry_index": idx * TILE + k,
                                "found_at_wib": now_wib(), "log": self.mon})
                    self.hits += 1
                    self.on_hit(d, s, kw)
        if new:
            with LOCK:
                first = not CANDS.exists()
                CANDS.parent.mkdir(parents=True, exist_ok=True)
                with open(CANDS, "a", newline="") as f:
                    w = csv.DictWriter(f, fieldnames=CAND_COLS)
                    if first:
                        w.writeheader()
                    w.writerows(new)
        self.pos = idx * TILE + width
        self.save_state()

    def run(self, quiet=False):
        self.started = time.time()
        self.setup()
        while not self.ev.is_set():
            try:
                self.size = tree_size(self.mon)
                while self.pos < self.size and not self.ev.is_set():
                    idx = self.pos // TILE
                    data, width = fetch_tile(self.mon, idx, self.size)
                    self.handle_tile(idx, data, width)
                if not quiet:
                    out(c(f"  [ct] at {self.pos:,}/{self.size:,} · {self.names:,} names · "
                          f"{self.hits} hits", "dim"))
                self.last_err = ""
            except Exception as e:
                self.last_err = str(e)
                err(f"[ct] {e}")
            self.ev.wait(S["interval"])


def pending():
    """candidates >= min-score not yet in tracker, best first"""
    rows = load()
    cs = [r for d, r in known_candidates().items()
          if d not in rows and int(r["score"] or 0) >= S["min_score"]]
    return sorted(cs, key=lambda r: -int(r["score"]))


def cmd_pending(args):
    cs = pending()
    if not cs:
        return out(c("  no pending candidates", "dim"))
    n = int(args[0]) if args and args[0].isdigit() else 30
    for r in cs[:n]:
        s = int(r["score"])
        out(f"  {c(str(s).rjust(2), 'red' if s >= 6 else 'yellow', 'bold')}  {r['domain'].ljust(45)} "
            f"{c(r['keywords'], 'bold')}  {c(r['cert_ts_wib'], 'dim')}")
    out(c(f"  {len(cs)} pending" + (f" (showing {n})" if len(cs) > n else ""), "dim"))


def cmd_verify(args, batch=200):
    cs = pending()
    if not cs:
        return out(c("  no pending candidates", "dim"))
    with LOCK:
        rows = load()
        for r in cs:
            rows[r["domain"]] = new_row(r["domain"], "ct", seed=r["keywords"],
                                        cert_date=r["cert_ts_wib"],
                                        **{"found at (WIB)": r["cert_ts_wib"]})
        save(rows)
    doms = [r["domain"] for r in cs]
    for i in range(0, len(doms), batch):
        verify_domains(doms[i:i + batch])


def cmd_ct(args):
    CT().run()


def cmd_run(args):
    """CT in a thread + verify batch every --verify-every seconds"""
    ct = CT()
    t = threading.Thread(target=ct.run, kwargs={"quiet": True}, daemon=True)
    t.start()
    out(c(f"  run: ct + verify every {S['verify_every']}s · Ctrl+C to stop", "dim"))
    try:
        while t.is_alive():
            time.sleep(S["verify_every"])
            if pending():
                cmd_verify([])
            out(c(f"  [run] ct at {ct.pos:,}/{ct.size:,} · {ct.names:,} names · {ct.hits} hits · "
                  f"{summary(load())}", "dim"))
    finally:
        ct.stop()


# --- tracker commands --------------------------------------------------
def cmd_add(args, verify=True):
    bad = []
    doms = split_domains(" ".join(args), bad)
    for b in bad:
        out(c("  ? not a domain: ", "yellow") + b)
    if not doms:
        return err("no valid domains")
    with LOCK:
        rows = load()
        fresh = [d for d in doms if d not in rows]
        for d in doms:
            if d in rows:
                out(c("  = already tracked ", "dim") + d)
        for d in fresh:
            rows[d] = new_row(d)
        save(rows)
    if fresh and verify:
        verify_domains(fresh)


def match_filter(r, f):
    st = r["live status"]
    if f in ("", "all"):
        return True
    if f == "up":
        return st.startswith("up")
    if f in ("down", "filtered", "pending"):
        return st == f
    if f == "new":
        return r["found at (WIB)"].startswith(datetime.now(WIB).strftime("%Y-%m-%d"))
    if f == "unsubmitted":
        return not r["submitted"]
    if f == "submitted":
        return bool(r["submitted"])
    return f in r["domain"]          # anything else = substring search


def cmd_ls(args):
    f = args[0] if args else ""
    rows = [r for r in ordered(load()) if match_filter(r, f)]
    if not rows:
        return out(c("  (nothing)", "dim"))
    tw = shutil.get_terminal_size((120, 20)).columns
    dw = min(max(len(r["domain"]) for r in rows), 45)
    sw = min(max(len(r["live status"]) for r in rows), 28)
    for r in rows:
        mark = c("✓", "green") if r["submitted"] else " "
        title_room = max(0, tw - dw - sw - 36)
        line = (f"  {mark} {color_status(trunc(r['live status'], sw).ljust(sw))}  "
                f"{trunc(r['domain'], dw).ljust(dw)}  {c(r['ip'].ljust(15), 'dim')}  "
                f"{trunc(r['title'], title_room) if title_room > 5 else ''}")
        out(line.rstrip())
    out(c(f"  {len(rows)} shown", "dim"))


def cmd_show(args):
    rows = load()
    for a in args or [""]:
        d = clean(a)
        r = rows.get(d)
        if not r:
            err(f"not tracked: {a}")
            continue
        out(c(f"  ┌─ {d} ", "bold"))
        for k in COLS[1:]:
            v = r[k]
            val = color_status(v) if k == "live status" else (v if v else c("—", "dim"))
            out(f"  │ {c(k.ljust(16), 'dim')} {val}")
        out(c("  └─", "bold"))


def cmd_mark(args, on=True):
    with LOCK:
        rows = load()
        n = 0
        for d in split_domains(" ".join(args)):
            if d not in rows:
                err(f"not tracked: {d}")
                continue
            rows[d]["submitted"] = f"yes {now_wib()}" if on else ""
            n += 1
            out(f"  {c('✓', 'green') if on else c('✗', 'gray')} {d}")
        if n:
            save(rows)


def cmd_md(args):
    if args:
        S["submission"] = args[0]
    rows = load()
    export(rows)
    out(f"  {c('✓', 'green')} links.md, links.txt, submission.txt "
        f"({len(submission_rows(rows))} hostnames, mode {S['submission']})")


# --- cli ---------------------------------------------------------------
COMMANDS = {
    "ct": (cmd_ct, "poll CT logs -> data/candidates.csv (Ctrl+C to stop)"),
    "pending": (cmd_pending, "CT candidates not yet verified [N]"),
    "verify": (cmd_verify, "httpx on all pending candidates"),
    "run": (cmd_run, "ct + verify together in one process"),
    "add": (lambda a: cmd_add(a), "add + verify domains"),
    "ls": (cmd_ls, "list tracked domains [up|down|new|unsubmitted|<text>]"),
    "show": (cmd_show, "every field for one domain"),
    "mark": (lambda a: cmd_mark(a, True), "flag as submitted"),
    "unmark": (lambda a: cmd_mark(a, False), "undo mark"),
    "recheck": (cmd_recheck, "re-verify tracked domains [down|up|all|...]"),
    "md": (cmd_md, "rebuild links.md / links.txt / submission.txt [up|all|unsubmitted]"),
}


def build_parser():
    ap = argparse.ArgumentParser(prog="jujurdongo.py", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", nargs="?", help=", ".join(COMMANDS))
    ap.add_argument("args", nargs="*")
    ap.add_argument("--no-color", action="store_true")
    ap.add_argument("-q", "--quiet", action="store_true", help="interactive: skip banner/guide")
    g = ap.add_argument_group("httpx")
    g.add_argument("--httpx", help="path to projectdiscovery httpx")
    g.add_argument("--ss", action="store_true", help="screenshots (httpx -ss) -> data/screenshots")
    g.add_argument("--mc", help="match status codes, e.g. 200,302")
    g.add_argument("--ms", help="match body string, e.g. 'slot|gacor'")
    g.add_argument("--proxy", help="http/socks proxy for httpx")
    g.add_argument("--rl", type=int, help="requests/sec (default 20)")
    g.add_argument("--timeout", type=int, help="seconds (default 10)")
    g.add_argument("--httpx-args", help="raw extra httpx flags")
    g = ap.add_argument_group("ct")
    g.add_argument("--log", help="log name filter for auto-pick (default: let's encrypt)")
    g.add_argument("--mon", help="monitoring_url of a specific tiled log")
    g.add_argument("--backfill", type=int, help="tiles back on first run (default 4)")
    g.add_argument("--from-tip", action="store_true", help="ignore saved position")
    g.add_argument("--min-score", type=int, help="candidate threshold (default 3)")
    g.add_argument("--kw", type=lambda x: x.split(","), help="extra strong keywords a,b")
    g.add_argument("--kw-weak", type=lambda x: x.split(","), help="extra weak keywords a,b")
    g.add_argument("--kw-file", help="lines: '<weight> <word>' (>=3 strong) or '<word>'")
    g.add_argument("--all", action="store_true", help="print every CT name (noisy)")
    g.add_argument("--interval", type=int, help="CT poll seconds (default 10)")
    g.add_argument("--verify-every", type=int, help="run: verify batch seconds (default 60)")
    ap.add_argument("--submission", choices=["up", "all", "unsubmitted"], help="submission.txt rows")
    return ap


def main():
    global COLOR
    a = build_parser().parse_args()
    if a.no_color:
        COLOR = False
    for k, v in vars(a).items():
        if k in S and v not in (None, False, "", []):
            S[k] = v
    if not a.cmd:
        if "interactive" in globals():
            return interactive(a.quiet)
        sys.exit("interactive mode not built yet")
    if a.cmd not in COMMANDS:
        sys.exit(f"unknown command '{a.cmd}'. commands: {', '.join(COMMANDS)}")
    COMMANDS[a.cmd][0](a.args)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print()
