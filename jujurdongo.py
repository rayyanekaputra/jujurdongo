#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.11"
# dependencies = ["cryptography"]
# ///
"""jujurdongo — "jujur dongo" (bahasa: "dont lie, idiot")

finds judol (online gambling) domains: CT logs -> keyword scoring -> httpx verify -> links.md

  ./jujurdongo.py                 interactive mode
  ./jujurdongo.py <cmd> [...]     run one command, see ./jujurdongo.py -h
"""
import argparse, csv, json, os, re, shlex, shutil, subprocess, sys, tempfile, threading, time
import ssl, urllib.request, urllib.error, urllib.parse
from datetime import datetime, timedelta, timezone
from pathlib import Path

VERSION = "0.1"
ROOT = Path(__file__).resolve().parent
DATA = ROOT / "data"
TRACKER = DATA / "tracker.csv"
CANDS = DATA / "candidates.csv"
STATE = DATA / "state.json"
RDAP_BOOT = DATA / "rdap.json"            # IANA rdap bootstrap cache (tld -> server), refreshed weekly
SHOTS = DATA / "screenshots"
EXPORTS = ROOT / "exports"
LINKS_MD = EXPORTS / "links.md"
LINKS_TXT = EXPORTS / "links.txt"
SUBMISSION = EXPORTS / "submission.txt"
WIB = timezone(timedelta(hours=7))

COLS = ["domain", "category", "discovery method", "seed", "ip", "asn", "nameserver",
        "registrar", "cert date", "tracking ids", "live status", "evidence link",
        "archive link", "found at (WIB)", "submitted", "cluster id", "title", "cname",
        "score", "match", "favicon"]

# session settings; CLI flags and `set` both write here
S = {"ss": False, "st": 20, "sid": 5, "fullpage": True, "mc": "", "ms": "", "proxy": "", "rl": 20, "timeout": 10,
     "httpx_args": "", "httpx": "", "submission": "up", "min_score": 3,
     "kw": [], "kw_weak": [], "kw_file": "", "log": "let's encrypt", "mon": "",
     "backfill": 4, "interval": 10, "verify_every": 60, "all": False, "from_tip": False, "verbose": True,
     "enrich": True, "enrich_timeout": 10, "doh": "https://cloudflare-dns.com/dns-query",
     "rdap_delay": 1}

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


ANSWERED = ("up", "redirected", "forbidden", "not-found", "error")   # server replied (= alive)
ST_COLOR = {"up": "green", "redirected": "cyan", "forbidden": "yellow", "not-found": "gray", "error": "magenta",
            "down": "red"}


def status_word(code):
    """http code -> up | redirected | forbidden | not-found | error"""
    code = int(code or 0)
    return ("up" if 200 <= code < 300 else "redirected" if 300 <= code < 400 else
            "forbidden" if code in (401, 403) else "not-found" if code in (404, 410) else "error")


def upgrade_status(st):
    """old 'up <code>[ → host]' -> new words. other values unchanged"""
    p = st.split()
    if len(p) < 2 or p[0] != "up" or not p[1].isdigit():
        return st
    return f"redirected {' '.join(p[1:])}" if "→" in st else f"{status_word(p[1])} {p[1]}"


def st_word(st):
    return st.split()[0] if st else ""


def color_status(st):
    return c(st, ST_COLOR.get(st_word(st), "gray"))


def out(*a):
    """print that plays nice with the interactive prompt (see Shell.emit)"""
    msg = " ".join(str(x) for x in a)
    if SHELL_ACTIVE[0]:
        SHELL_ACTIVE[0].emit(msg)
    else:
        print(msg, flush=True)


SHELL_ACTIVE = [None]


def vlog(*a):
    """verbose-only detail line; clears a spinner line first"""
    if S.get("verbose"):
        if sys.stderr.isatty():
            sys.stderr.write("\r\x1b[K")
        out(c("    " + " ".join(str(x) for x in a), "dim"))


def err(msg):
    out(c("[!] ", "red") + str(msg))


# --- config ------------------------------------------------------------
# config/config.toml: defaults < toml < CLI flags < `set`. stdlib tomllib reads, save_toml writes.
CONF = ROOT / "config"
CONF_TOML = CONF / "config.toml"
DEFAULT_S = dict(S)
SRC = {k: "default" for k in S}          # where each setting came from
# (section, toml key) -> S key
TOML_KEYS = {("ct", "log"): "log", ("ct", "mon"): "mon", ("ct", "backfill"): "backfill",
             ("ct", "interval"): "interval", ("ct", "verify_every"): "verify_every",
             ("ct", "min_score"): "min_score", ("ct", "all"): "all",
             ("httpx", "path"): "httpx", ("httpx", "ss"): "ss", ("httpx", "st"): "st", ("httpx", "sid"): "sid", ("httpx", "fullpage"): "fullpage",
             ("httpx", "mc"): "mc", ("httpx", "ms"): "ms", ("httpx", "proxy"): "proxy",
             ("httpx", "rl"): "rl", ("httpx", "timeout"): "timeout", ("httpx", "args"): "httpx_args", ("httpx", "verbose"): "verbose",
             ("scoring", "keywords"): "keywords", ("scoring", "regex"): "regex", ("scoring", "country"): "country",
             ("enrich", "auto"): "enrich", ("enrich", "timeout"): "enrich_timeout",
             ("enrich", "doh"): "doh", ("enrich", "rdap_delay"): "rdap_delay",
             ("output", "submission"): "submission"}
S.update(keywords="keywords", regex="regex", country="country")
DEFAULT_S.update(keywords="keywords", regex="regex", country="country")
SRC.update(keywords="default", regex="default", country="default")
CHECK = []                               # (lvl, name, detail, hint) from the last load_config()

DEFAULT_TOML = '''# jujurdongo config
# you can override this in the script or reset it too
#   override: CLI flags (e.g. --min-score 4) or `set <key> <value>` in interactive mode
#   reset:    `config reset` (old file backed up to config/config.toml.bak)
# load order: defaults < this file < CLI flags < `set`

[ct]
log = "let's encrypt"                       # any substring of a log name in Chrome's list
# log = "sectigo"
# log = "tuscolo"
# log = "sycamore"                          # a specific LE family

mon = ""                                    # auto-pick from `log`
# mon = "https://<log-host>/<shard>/"       # pin an exact log's monitoring_url

backfill = 4                                # ~1k certificates on first run
# backfill = 0                              # start at the tip, no history
# backfill = 40                             # ~10k, a deeper first sweep

interval = 10
# interval = 5                              # fresher, more requests
# interval = 30                             # quieter / slow network

verify_every = 60
# verify_every = 30                         # verify hits sooner
# verify_every = 300                        # bigger, rarer batches

min_score = 3                               # 1 strong keyword, or 3 weak
# min_score = 4                             # strong + weak, fewer false positives
# min_score = 6                             # two strong, very strict
# min_score = 1                             # catch-all, lots of noise

all = false
# all = true                                # print every CT name (debug)

[httpx]
path = ""                                   # auto-detect
# path = "~/.local/share/go/bin/httpx"     # pin your binary
# path = "/usr/local/bin/httpx"

ss = false
# ss = true                                 # capture screenshots (headless Chrome runs site JS)

st = 20
# st = 10                                   # faster, more failed captures
# st = 40                                   # slow / Cloudflare-heavy sites

sid = 5
# sid = 1                                   # httpx default, js-heavy pages come out half blank
# sid = 10                                  # seconds to wait after load before the shot

fullpage = true
# fullpage = false                          # first screen only (lazy images below never load)

mc = ""                                     # keep every status
# mc = "200"                                # only live pages
# mc = "200,301,302"                        # live + redirects (redirects are common for judol)

ms = ""                                     # no body filter
# ms = "slot|gacor"                         # only keep pages whose body says so
# ms = "deposit|daftar|login"               # landing pages with signup/deposit forms

proxy = ""
# proxy = "http://127.0.0.1:8080"           # local HTTP proxy (e.g. Burp)
# proxy = "socks5://127.0.0.1:9050"         # Tor
# proxy = "socks5://user:pass@host:1080"

rl = 20
# rl = 5                                    # gentle / avoid getting blocked
# rl = 50                                   # big backlog

timeout = 10
# timeout = 5                               # skip slow hosts fast
# timeout = 20                              # slow hosting

args = ""
# args = "-td"                              # tech detection
# args = "-H 'User-Agent: Mozilla/5.0'"     # custom header
# args = "-retries 2 -random-agent"

verbose = true                              # verify prints httpx command, per-domain detail, stderr
# verbose = false                           # just the result lines

[scoring]
keywords = "keywords"                       # folder in config/: every *.txt in it is loaded + merged
# keywords = "keywords-strict.txt"          # or a single file
# keywords = "/abs/path/shared-kw"          # absolute path also works

regex = "regex"                             # folder, same idea
# regex = "regex-experimental.txt"

country = "country"                         # folder: <cc> <regex> per line, votes on the page title

[enrich]
auto = true                                 # after each verify: asn (cymru), ns (doh), registrar (rdap). free
# auto = false                              # only when you type `enrich`

timeout = 10                                # seconds per lookup
# timeout = 30                              # slow network

doh = "https://cloudflare-dns.com/dns-query"  # nameservers via DNS-over-HTTPS (json api)
# doh = "https://dns.google/resolve"

rdap_delay = 1                              # seconds between lookups on the same rdap server
# rdap_delay = 3                            # if a registry starts refusing

[output]
submission = "up"                           # only live hosts in submission.txt
# submission = "all"                        # every tracked host
# submission = "unsubmitted"                # only ones not marked yet
'''


def conf_path(p):
    p = Path(os.path.expanduser(p))
    return p if p.is_absolute() else CONF / p


def load_config():
    """config.toml -> S. fills CHECK. returns False on a fatal parse error."""
    import tomllib
    CHECK.clear()
    if not CONF_TOML.exists():
        CHECK.append(("dflt", "config.toml", "missing → defaults", "config reset"))
        load_scoring()
        return True
    try:
        t = tomllib.loads(CONF_TOML.read_text())
    except (tomllib.TOMLDecodeError, UnicodeDecodeError) as e:
        CHECK.append(("fail", "config.toml", f"parse error: {e}", "fix it or: config reset toml"))
        return False
    bad, n = [], 0
    for sec, body in t.items():
        if not isinstance(body, dict):
            bad.append(f"stray key '{sec}'")
            continue
        for k, v in body.items():
            sk = TOML_KEYS.get((sec, k))
            if not sk:
                bad.append(f"unknown [{sec}] {k}")
                continue
            want = type(DEFAULT_S[sk])
            if type(v) is not want:
                bad.append(f"[{sec}] {k} should be {want.__name__}")
                continue
            if sk == "submission" and v not in ("up", "all", "unsubmitted"):
                bad.append(f"[{sec}] {k}: up | all | unsubmitted")
                continue
            S[sk], SRC[sk] = (os.path.expanduser(v) if sk == "httpx" else v), "toml"
            n += 1
    CHECK.append(("ok", "config.toml", f"ok ({n} keys)", ""))
    CHECK.extend(("warn", "config.toml", b, "skipped") for b in bad)
    load_scoring()
    return True


def toml_val(v):
    return ("true" if v else "false") if isinstance(v, bool) else \
        str(v) if isinstance(v, int) else json.dumps(v, ensure_ascii=False)


def save_toml():
    """write current S into config.toml, keeping comments and layout"""
    text = CONF_TOML.read_text() if CONF_TOML.exists() else DEFAULT_TOML
    lines, sec, done = text.splitlines(), None, set()
    for i, l in enumerate(lines):
        m = re.match(r"\s*\[(\w+)\]\s*$", l)
        if m:
            sec = m.group(1)
            continue
        m = re.match(r"(\s*)(\w+)(\s*=\s*)(\"(?:[^\"\\]|\\.)*\"|[^#\s]*)(.*)$", l)
        if m and (sec, m.group(2)) in TOML_KEYS:
            sk = TOML_KEYS[(sec, m.group(2))]
            new = toml_val(S[sk])
            tail = m.group(5)
            if tail.strip().startswith("#"):      # keep the comment column
                gap = len(tail) - len(tail.lstrip()) + len(m.group(4)) - len(new)
                tail = " " * max(1, gap) + tail.lstrip()
            lines[i] = m.group(1) + m.group(2) + m.group(3) + new + tail
            done.add((sec, m.group(2)))
    for (s, k), sk in TOML_KEYS.items():       # keys missing from the file: add under their section
        if (s, k) in done:
            continue
        idx = next((i for i, l in enumerate(lines) if l.strip() == f"[{s}]"), None)
        if idx is None:
            lines += ["", f"[{s}]"]
            idx = len(lines) - 1
        lines.insert(idx + 1, f"{k} = {toml_val(S[sk])}")
    CONF.mkdir(exist_ok=True)
    atomic_write(CONF_TOML, "\n".join(lines) + "\n")


def backup(p):
    if p.exists():
        shutil.copy2(p, p.with_name(p.name + ".bak"))


def confirm(q, args):
    if "-y" in args or "--yes" in args or S.get("yes"):
        return True
    try:
        return input(f"  {q} [y/N] ").strip().lower() in ("y", "yes")
    except EOFError:
        return False


def config_box():
    sym = {"ok": c("✓", "green"), "dflt": c("·", "gray"), "warn": c("!", "yellow"), "fail": c("✗", "red")}
    lines, w = [], max([13] + [len(n) for _, n, _, _ in CHECK])
    for lvl, name, detail, hint in CHECK:
        col = {"ok": None, "dflt": "gray", "warn": "yellow", "fail": "red"}[lvl]
        lines.append(f"{sym[lvl]} {name.ljust(w)} {c(detail, col) if col else detail}")
        if hint and lvl in ("warn", "fail"):
            lines.append(" " * (w + 3) + c("→ " + hint, "dim"))
    ov = [f"{k}={toml_val(S[k]).strip(chr(34))}" for k in DEFAULT_S
          if SRC.get(k) != "default" and S[k] != DEFAULT_S[k]]
    lines.append(f"{sym['dflt']} {'overrides'.ljust(w)} {', '.join(ov) if ov else c('none', 'gray')}")
    return box("config check", lines)


def config_problems(quiet=False):
    """non-interactive: print only ! and ✗ lines to stderr"""
    for lvl, name, detail, hint in CHECK:
        if lvl == "fail" or (lvl == "warn" and not quiet):
            print(c("[!] " if lvl == "warn" else "[✗] ", "yellow" if lvl == "warn" else "red")
                  + f"{name}: {detail}", file=sys.stderr)


# config mode (shell): health first, then settings / rules / warnings
def problems():
    return [x for x in CHECK if x[0] in ("warn", "fail")]


def health_box():
    sym = {"ok": c("✓", "green"), "dflt": c("·", "gray"), "warn": c("!", "yellow"), "fail": c("✗", "red")}
    rows, bad = {}, {}
    for lvl, name, detail, _ in CHECK:                  # one line per file, worst level wins
        if lvl in ("warn", "fail"):
            bad[name] = bad.get(name, 0) + 1
        if name not in rows or lvl == "fail":
            rows[name] = (lvl, detail)
    hx = [x for x in deps_check() if x[1] in ("httpx", "cryptography", "python")]
    w = max([13] + [len(n) for n in rows])
    lines = []
    for name, (lvl, detail) in rows.items():
        if name in bad and lvl != "fail":
            lvl, detail = "warn", f"{bad[name]} bad line{'s' * (bad[name] > 1)} → warnings"
        col = {"ok": None, "dflt": "gray", "warn": "yellow", "fail": "red"}[lvl]
        lines.append(f"{sym[lvl]} {name.ljust(w)}  {c(detail, col) if col else detail}")
    for lvl, name, detail, _ in hx:
        lvl = {"opt": "dflt"}.get(lvl, lvl)
        col = {"ok": None, "dflt": "gray", "warn": "yellow", "fail": "red"}[lvl]
        lines.append(f"{sym[lvl]} {name.ljust(w)}  {c(detail, col) if col else detail}")
    n = len(problems()) + sum(1 for x in hx if x[0] == "fail")
    lines.append("─" * max(vlen(l) for l in lines))
    lines.append(c(f"{n} problem{'s' * (n != 1)} · type warnings to see {'them' if n > 1 else 'it'}", "red", "bold")
                 if n else c("all good", "green", "bold"))
    return box("health", lines)


def settings_box(changed=()):
    lines, prev = [], None
    for (sec, _), sk in TOML_KEYS.items():
        src = SRC.get(sk, "default")
        mark = c(" ●", "yellow") if sk in changed else ""
        lines.append(f"{c((sec if sec != prev else '').ljust(8), 'dim')} {sk.ljust(13)} "
                     f"{toml_val(S[sk]).ljust(22)} {c(src, 'yellow' if src in ('set', 'flag') else 'gray')}{mark}")
        prev = sec
    if changed:
        lines.append(c("● = changed this session · save to keep", "dim"))
    return box(f"settings ({CONF_TOML.name})", lines)


def rules_box():
    lines = []
    for key, unit in RULE_UNIT.items():
        ok = [(n, d) for lvl, n, d, _ in CHECK if lvl == "ok" and n.startswith(key + "/")]
        if not ok:
            lines.append(f"{c((key + '/').ljust(10), 'dim')} {c('none → built-in defaults', 'gray')}")
        for i, (n, d) in enumerate(ok):
            nb = sum(1 for lvl, m, _, _ in CHECK if m == n and lvl == "warn")
            cnt = re.search(r"\d+", d).group()
            lines.append(f"{c((key + '/' if i == 0 else '').ljust(10), 'dim')} {n.split('/', 1)[1].ljust(22)} "
                         f"{cnt.rjust(4)} {unit}" + (c(f"  {nb} !", "yellow") if nb else ""))
    lines.append(c("add a batch: drop a .txt into the folder, then check", "dim"))
    return box("rules", lines)


def warnings_box():
    pr = problems()
    if not pr:
        return box("warnings", [c("none · all good", "green")])
    return box("warnings", [f"{c('✗' if lvl == 'fail' else '!', 'red' if lvl == 'fail' else 'yellow')} "
                            f"{name}  {detail}  {c(hint, 'dim')}" for lvl, name, detail, hint in pr])


def cmode_block():
    b, d = (lambda w: c(w, "bold")), (lambda w: c(w, "dim"))
    dot, lab = d(" · "), (lambda w: d(w.ljust(10)))
    return "\n".join([
        "  ── config mode" + d(f" · jujurdongo v{VERSION}") + " ──",
        d("  you can type:"),
        f"    {lab('view')} " + dot.join(b(w) for w in ("health", "settings", "rules", "warnings")),
        f"    {lab('change')} {b('set <key> <value>')}{dot}{b('unset <key>')} {d('(back to what it was on entry)')}",
        f"    {lab('rules')} {b('kw')}{dot}{b('kw test <d…>')}{dot}{b('kw add/rm/re …')}",
        f"    {lab('utilities')} {b('check')} {d('(reload files from disk)')}{dot}{b('save')}{dot}"
        f"{b('reset [toml|kw|re|country]')}{dot}{b('help')}",
        f"    {lab('finish')} {b('q')} {d('(unsaved changes stay for this session)')}"])


def cmd_config(args):
    sub = args[0] if args and not args[0].startswith("-") else "show"
    rest = [a for a in args[1:] if not a.startswith("-")]
    if sub == "show":
        lines = [f"{c(sk.ljust(13), 'dim')} {toml_val(S[sk]).ljust(22)} {c(SRC.get(sk, 'default'), 'gray')}"
                 for sk in TOML_KEYS.values()]
        out(box(f"config ({CONF_TOML.relative_to(ROOT)})", lines))
    elif sub == "check":
        load_config()
        out(config_box())
    elif sub == "save":
        save_toml()
        out(f"  {c('✓', 'green')} saved {CONF_TOML.relative_to(ROOT)}")
        if KW_SRC[0] == "edited" or RX_SRC[0] == "edited":
            cmd_kw(["save"])
    elif sub == "reset":
        what = rest or ["toml", "kw", "re", "country"]
        if any(w not in ("toml", "kw", "re", "country") for w in what):
            return err("usage: config reset [toml|kw|re|country …] [-y]")
        files = {"toml": (CONF_TOML, lambda: DEFAULT_TOML), "kw": (base_file("keywords"), kw_text),
                 "re": (base_file("regex"), re_text), "country": (base_file("country"), cc_text)}
        names = ", ".join(files[w][0].name for w in what)
        if not confirm(f"reset {names} to defaults? (backup → *.bak)", args):
            return out(c("  cancelled", "dim"))
        if "toml" in what:
            for k in TOML_KEYS.values():
                S[k], SRC[k] = DEFAULT_S[k], "default"
            files["kw"] = (base_file("keywords"), kw_text)   # paths may have changed back
            files["re"] = (base_file("regex"), re_text)
            files["country"] = (base_file("country"), cc_text)
        for w in what:
            p, make = files[w]
            backup(p)
            p.parent.mkdir(parents=True, exist_ok=True)
            atomic_write(p, make())
            out(f"  {c('✓', 'green')} reset {p.relative_to(ROOT) if p.is_relative_to(ROOT) else p}")
        load_config()
    else:
        err("usage: config [show | check | save | reset [toml|kw|re|country] [-y]]")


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
                rows[r["domain"]]["live status"] = upgrade_status(rows[r["domain"]]["live status"])
    return rows


def save(rows):
    import io
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=COLS)
    w.writeheader()
    for r in rows.values():
        w.writerow(r)
    atomic_write(TRACKER, buf.getvalue())


def new_row(domain, method="manual", **kw):
    r = {k: "" for k in COLS}
    r.update(domain=domain, **{"discovery method": method, "live status": "pending",
                               "found at (WIB)": now_wib()})
    sc, strong, weak = score_parts(domain)
    r.update(score=str(sc), match=match_text(strong, weak))
    for k, v in kw.items():
        r[k.replace("_", " ")] = v
    return r


# --- exports: links.md, links.txt, submission.txt ----------------------
VIEW = [("domain", "DOMAIN"), ("country", "COUNTRY"), ("category", "CATEGORY"), ("live status", "STATUS"),
        ("score", "SCORE"), ("match", "MATCH"), ("title", "TITLE"),
        ("ip", "IP"), ("found at (WIB)", "FOUND AT (WIB)"),
        ("submitted", "SUBMITTED")]


def ordered(rows):
    """unsubmitted first, newest first within each group"""
    rs = sorted(rows.values(), key=lambda r: r["found at (WIB)"], reverse=True)
    return [r for r in rs if not r["submitted"]] + [r for r in rs if r["submitted"]]


def stats(rows):
    v = list(rows.values())
    st = [r["live status"] for r in v]
    w = [st_word(x) for x in st]
    return {"tracked": len(v), "up": w.count("up"), "redirected": w.count("redirected"),
            "forbidden": w.count("forbidden"), "not-found": w.count("not-found"), "error": w.count("error"),
            "down": st.count("down"), "filtered": st.count("filtered"),
            "pending": st.count("pending"), "submitted": sum(bool(r["submitted"]) for r in v)}


def summary(rows, colored=False):
    s = stats(rows)
    keys = ["up", "redirected", "forbidden", "not-found", "error", "down", "filtered", "pending"]
    parts = [(f"{s['tracked']} tracked", "bold")] + [
        (f"{s[k]} {k}", {**ST_COLOR, "filtered": "gray", "pending": "yellow"}[k]) for k in keys
        if s[k] or k in ("up", "down")] + [(f"{s['submitted']} submitted", "cyan")]
    return " · ".join(c(p, col) if colored else p for p, col in parts)


def cell(r, k):
    if k == "country":
        return country(r)
    if k in VIRTUAL:
        return _XV.get(r["domain"], {}).get(k, "")
    v = r[k]
    return "yes" if k == "submitted" and v else v


# verbose links.txt: key -> tracker column (or "country", computed). every key is always written, "-" = blank
LINK_KEYS = [("status", "live status"), ("country", "country"), ("category", "category"), ("score", "score"),
             ("match", "match"), ("title", "title"), ("ip", "ip"), ("cname", "cname"), ("asn", "asn"),
             ("nameserver", "nameserver"), ("registrar", "registrar"), ("tracking", "tracking ids"), ("favicon", "favicon"),
             ("cert_date", "cert date"), ("cluster", "cluster id"), ("discovery", "discovery method"),
             ("seed", "seed"), ("found_wib", "found at (WIB)"), ("submitted", "submitted"),
             ("shot", "evidence link"), ("archive", "archive link"),
             ("registrable", "registrable"), ("pick", "pick"), ("claims", "claims"),
             ("cluster_size", "cluster_size"), ("cluster_live", "cluster_live"), ("cluster_classes", "cluster_classes"),
             ("cluster_links", "cluster_links"), ("cluster_ips", "cluster_ips"), ("cluster_ns", "cluster_ns")]
# computed at export time from the whole tracker (clusters + claims), not tracker columns
VIRTUAL = {"registrable", "pick", "claims", "cluster_size", "cluster_live", "cluster_classes", "cluster_links",
           "cluster_ips", "cluster_ns"}
_XV = {}


def claimable(r, g=None):
    """item codes this row can honestly back with what we have (see hackathon/submission.md). g = its cluster"""
    up = st_word(r["live status"]) == "up"
    items = []
    if up and r["title"] and r["evidence link"] and (ROOT / r["evidence link"]).is_file():
        items.append("EVID_BASIC")
    if up and r["ip"] and r["asn"] and r["archive link"]:
        items.append("EVID_ACTIVE")
    if up and r["category"] == "judi" and r["title"]:
        items.append("EVID_KEYWORD")
    if up and r["asn"] and r["nameserver"] and r["registrar"]:
        items.append("EVID_FINGERPRINT")
    if up and r["tracking ids"]:
        items.append("ADS_AUDIT")
    if up and g:
        live = {registrable(x["domain"]) for x in g["rows"] if st_word(x["live status"]) == "up"}
        items.append("KLASTER_SIG1")
        if len(classes(g)) >= 2:
            items.append("KLASTER_SIG2")
            if len(g["regs"]) >= 3:
                items.append("KLASTER_3")
        if len(live) >= 10:
            items.append("KLASTER_10")
    return items


def export_extras(allrows):
    """domain -> virtual link fields. pick=seed marks the one row per cluster with the most claims"""
    xv = {}
    for g in find_clusters(allrows.values()):
        live = len({registrable(x["domain"]) for x in g["rows"] if st_word(x["live status"]) == "up"})
        fmt = lambda d: " · ".join(f"{v} ×{n}" for v, n in d.items())
        info = {"cluster_size": str(len(g["regs"])), "cluster_live": str(live),
                "cluster_classes": ", ".join(classes(g)),
                "cluster_links": " · ".join(f"{k} {fmt(v)}" for k, v in g["links"].items()),
                "cluster_ips": fmt(g["ips"]), "cluster_ns": fmt(dict(list(g["ns"].items())[:3]))}
        best = None
        for r in g["rows"]:
            cl = claimable(r, g)
            xv[r["domain"]] = {**info, "claims": ",".join(cl)}
            key = (len(cl), r["domain"] == registrable(r["domain"]), -len(r["domain"]))
            if cl and r["category"] == "judi" and (best is None or key > best[0]):   # never seed non-judol (-2)
                best = (key, r["domain"])
        if best:
            xv[best[1]]["pick"] = "seed"
    for d, r in allrows.items():
        x = xv.setdefault(d, {"claims": ",".join(claimable(r))})
        x["registrable"] = registrable(d)
    return xv


def links_block(r):
    """one domain in links.txt: the domain on its own line, then `  key  value` lines"""
    w = max(len(k) for k, _ in LINK_KEYS)
    return [r["domain"]] + [f"  {k.ljust(w)}  {' '.join(cell(r, col).split()) or '-'}" for k, col in LINK_KEYS]


def parse_links(text):
    """verbose links.txt -> [{"domain": d, key: value}] ('-' -> ''). header lines (no key block) are skipped"""
    out, keys = [], {k for k, _ in LINK_KEYS}
    for block in text.split("\n\n"):
        lines = [l for l in block.splitlines() if l.strip()]
        if len(lines) < 2 or lines[0].startswith(" ") or not all(l.startswith("  ") for l in lines[1:]):
            continue
        d = {"domain": lines[0].strip()}
        for l in lines[1:]:
            k, _, v = l.strip().partition(" ")
            if k not in keys:
                break
            v = v.strip()
            d[k] = "" if v == "-" else v
        else:
            out.append(d)
    return out


def trunc(s, n):
    return s if len(s) <= n else s[:n - 1] + "…"


def submission_rows(rows, mode=None):
    mode = mode or S["submission"]
    rs = rows.values()
    if mode == "up":
        rs = [r for r in rs if st_word(r["live status"]) == "up"]
    elif mode == "unsubmitted":
        rs = [r for r in rs if st_word(r["live status"]) == "up" and not r["submitted"]]
    return sorted({r["domain"] for r in rs})


def stamped(path, stamp):
    """links.md -> links-2026-11-30_14-05.md"""
    return path.with_name(f"{path.stem}-{stamp}{path.suffix}")


def export_paths(stamp=None):
    stamp = stamp or datetime.now(WIB).strftime("%Y-%m-%d_%H-%M")
    return stamped(LINKS_MD, stamp), stamped(LINKS_TXT, stamp), stamped(SUBMISSION, stamp)


def exported_files():
    """every stamped (and old unstamped) export file"""
    dirs = (EXPORTS, ROOT)  # ROOT: exports from before exports/ existed
    return [f for d in dirs for base in (LINKS_MD, LINKS_TXT, SUBMISSION)
            for f in d.glob(f"{base.stem}*{base.suffix}") if f.is_file()]


WITA = timezone(timedelta(hours=8))


def export_header(label=""):
    """top of links.md / links.txt: ascii art with description + date/filter/credit in a right column"""
    now = datetime.now(WITA)
    right = ['"jujur dongo" — dont lie, idiot',
             "finds judol (online gambling) domains",
             "CT logs → keyword scoring → httpx verify",
             "",
             f"{now:%Y-%m-%d · %H:%M} WITA · {now:%A}",
             f"filter: {label or 'none (all rows)'}",
             "curated by rayyanekaputra"]
    return beside_art(right)


def beside_art(right, gap=8, art_col=lambda a: a, start=0):
    """ascii art with a right column of text next to it; start = art line the column begins on"""
    art = BANNER.strip("\n").splitlines()
    right = [""] * start + list(right)
    art += [""] * (len(right) - len(art))
    right += [""] * (len(art) - len(right))
    w = max(map(len, art)) + gap
    return [(art_col(a.ljust(w)) + r).rstrip() for a, r in zip(art, right)]


CREDIT = ['"jujur dongo" — dont lie, idiot',
          "finds judol (online gambling) domains",
          "anti-judol hackathon, IMPHNEN",
          "made by rayyanekaputra, claude opus 5.5"]


def banner_lines(width=None):
    """start screen: art in yellow bold + dim credit column, art only when the terminal is too narrow"""
    width = width or shutil.get_terminal_size((100, 20)).columns
    art = lambda a: c(a, "yellow", "bold")
    if max(map(len, BANNER.splitlines())) + 8 + max(map(len, CREDIT)) > width:
        return [art(a) for a in BANNER.strip("\n").splitlines()]
    col = [c(x, "dim") for x in CREDIT[:-1]] + [
        c("made by ", "dim") + c("rayyanekaputra", "bold") + c(", ", "dim") + c("claude opus 5.5", "bold")]
    return beside_art(col, art_col=art, start=1)


def export(rows, label="", stamp=None):
    """write stamped links.md / links.txt / submission.txt from the given (already filtered) rows.
    returns (paths, submission hostnames)"""
    md_p, txt_p, sub_p = paths = export_paths(stamp)
    rs = ordered(rows)
    _XV.clear()
    _XV.update(export_extras({**load(), **rows}))
    head = export_header(label)
    # links.md
    md = ["```", *head, "```\n", f"**{summary(rows)}**\n",
          "| " + " | ".join(k for k, _ in VIEW) + " |",
          "|" + "---|" * len(VIEW)]
    for r in rs:
        md.append("| " + " | ".join(cell(r, k).replace("|", "\\|") for k, _ in VIEW) + " |")
    atomic_write(md_p, "\n".join(md) + "\n")
    # links.txt (verbose: one block per domain, `key  value` per field)
    txt = [*head, "", summary(rows), ""]
    for r in rs:
        txt += links_block(r) + [""]
    atomic_write(txt_p, "\n".join(txt))
    # submission.txt (hostnames only)
    subs = submission_rows(rows)
    atomic_write(sub_p, "\n".join(subs) + ("\n" if subs else ""))
    return paths, subs


# --- export query: `only up AND judi`, `cat=judi OR mc=200` -----------
KEYWORDS = ("all", "up", "alive", "redirected", "forbidden", "not-found", "error", "down", "filtered", "pending",
            "new", "submitted", "unsubmitted")
KEY_ALIAS = {"mc": "mc", "code": "mc", "cat": "category", "status": "live status",
             "found": "found at (WIB)", "found_at": "found at (WIB)"}
EXPORT_FORMAT = "export [only <word>] [key=value] [AND|OR …]"
EXPORT_TIP = "export only up · export only judi · export cat=judi AND mc=200 · help export"


def query_keys():
    return ["mc", "cat", "country"] + [k.replace(" ", "_") for k in COLS if k != "category"]


def key_col(k):
    k = k.lower()
    if k in KEY_ALIAS:
        return KEY_ALIAS[k]
    if k == "country":
        return "country"
    col = k.replace("_", " ")
    if col in COLS:
        return col
    raise ValueError(f'unknown key "{k}", try: {" ".join(query_keys())}')


OPS = (">=", "<=", "=", ">", "<")
OPS_RE = re.compile(r"\s*(>=|<=|=|>|<)\s*")


def join_ops(words):
    """['score', '>', '2'] -> ['score>2'] (spaces around operators are dropped)"""
    return OPS_RE.sub(r"\1", " ".join(words)).split()


def parse_query(args):
    """-> list of OR-groups, each a list of AND terms. raises ValueError on bad input"""
    groups, cur, need = [], [], False
    for t in join_ops(args):
        u = t.upper()
        if t.lower() == "only":
            continue
        if u in ("AND", "OR"):
            if not cur or need:
                raise ValueError(f'"{u}" needs something before it, e.g. export only up {u} judi')
            if u == "OR":
                groups.append(cur)
                cur = []
            need = True
            continue
        m = re.match(r"(.*?)(>=|<=|=|>|<)(.*)", t)
        if m:
            k, op, v = m.groups()
            if not k:
                raise ValueError(f'"{t}" needs a key before {op}, e.g. score{op}3')
            col = key_col(k)
            if col == "score":
                if not v.isdigit():
                    raise ValueError(f'"{t}" needs a number, e.g. score{op}6')
                cur.append(("score" + op, v))
            elif op != "=":
                raise ValueError(f'"{op}" only works with score, e.g. score{op}6 · use {k}=… here')
            elif not v:
                raise ValueError(f'"{t}" needs a value, e.g. {k}=judi')
            else:
                cur.append((col, v))
        else:
            cur.append((None, t))
        need = False
    if need:
        raise ValueError(f'"{args[-1].upper()}" needs something after it, e.g. export only up AND judi')
    if cur:
        groups.append(cur)
    return groups


def term_matches(r, term, loose=False):
    """loose (ls/recheck): a bare unknown word also matches part of the domain"""
    col, v = term
    if col is None:
        if v.lower() in KEYWORDS:
            return match_filter(r, v.lower())
        return r["category"].lower() == v.lower() or loose and v.lower() in r["domain"]
    if col == "mc":
        p = r["live status"].split()
        return len(p) > 1 and p[0] in ANSWERED and p[1] in v.split(",")
    if col == "category":
        return r["category"].lower() == v.lower()
    if col == "country":
        got = country(r).lower().split("/") if country(r) else ["none"]
        return any(x in got for x in v.lower().strip("\"'").split(","))
    if col.startswith("score") and col[5:] in OPS:
        s, n = int(r["score"] or 0), int(v)
        return {">=": s >= n, "<=": s <= n, "=": s == n, ">": s > n, "<": s < n}[col[5:]]
    return v.lower() in r[col].lower()


def query_matches(r, groups, loose=False):
    return not groups or any(all(term_matches(r, t, loose) for t in g) for g in groups)


def filter_rows(rows, args):
    """ls/recheck: same query as export, bare words also search the domain. None on a bad query"""
    try:
        q = parse_query(args)
    except ValueError as e:
        err(e)
        return None
    return [r for r in rows if query_matches(r, q, loose=True)]


def cats_codes(rows):
    """categories + up status codes that actually exist in these rows"""
    cats = sorted({r["category"].lower() for r in rows if r["category"]})
    codes = sorted({r["live status"].split()[1] for r in rows
                    if st_word(r["live status"]) in ANSWERED and len(r["live status"].split()) > 1})
    return cats, codes


def countries(rows):
    """country codes present in these rows, most rows first (ties split: ID/MY counts for both)"""
    n = {}
    for r in rows:
        for x in country(r).lower().split("/") if country(r) else []:
            n[x] = n.get(x, 0) + 1
    return sorted(n, key=lambda x: (-n[x], x))


def export_choices(rows):
    """filter words worth offering in export mode (block + tab completion)"""
    cats, codes = cats_codes(rows)
    return [*KEYWORDS[1:], *cats, *(f"mc={x}" for x in codes),
            *(f"country={x}" for x in countries(rows)), "country=none"]


MODE_WORDS = ["ls", "undo", "reset", "or", "go", "q", "help"]


def mode_block(allrows, advanced=False):
    rs = list(allrows.values())
    cats, codes = cats_codes(rs)
    ccs = countries(rs)
    b = lambda w: c(w, "bold")
    d = lambda w: c(w, "dim")
    dot = d(" · ")
    lab = lambda w: d(w.ljust(10))
    filt = [*KEYWORDS[1:], *(f"mc={x}" for x in codes)]
    lines = [f"  ── export mode · {len(rs)} rows · {status_counts(rs)['up']} up ──",
             d("  you can type:"),
             f"    {lab('filter')} " + dot.join(b(w) for w in filt),
             f"    {lab('category')} " + (dot.join(b(w) for w in cats) + "      " +
                                         d("(or filter by any category you set yourself)") if cats
                                         else d("(none yet — filter by any category you set yourself)")),
             f"    {lab('country')} " + ((dot.join(b(f"country={x}") for x in ccs) if advanced else
                                         b(f"country={ccs[0]}") + (d(f" (+{len(ccs) - 1} more · help or tab to list)")
                                                                   if len(ccs) > 1 else "")) + dot + b("country=none") + "   "
                                        + d("(who the site serves, from its title + tld · id,my = either)") if ccs else
                                        d("(no titles yet — run verify · country=id, country=none)")),
             f"    {lab('strength')} " + (c("score>=6", "red", "bold") + dot + c("score>=3", "yellow") + dot
                                         + b("score=N") + dot + b(f"match={top_keyword(rs)}") + "   "
                                         + d("(score = strong +3, weak +1 · match = which keyword hit)")
                                         if any(r["score"] for r in rs) else
                                         d("(no scores yet — rows added before this feature are blank · kw rescore)")),
             f"    {lab('combine')} {b('and')}{dot}{b('or')}         "
             + d("(filters stack as AND by default · or = rows matching either side)"),
             f"    {lab('utilities')} {b('ls')} {d('(preview 5 rows)')}{dot}{b('undo')}{dot}{b('reset')}{dot}{b('help')}",
             f"    {lab('finish')} {b('go')} {d('(write files)')}{dot}{b('q')} {d('(leave, nothing written)')}"]
    if advanced:
        lines.append(f"    {lab('advanced')} " + dot.join(b(k + "=") for k in query_keys()) + dot + b("score>=")
                     + d("   (cat= exact, mc= codes like 200,301, score > >= < <= =, others = contains)"))
    lines += [d("  examples:"),
              f"    {lab('basic')} {b('up')}  {d('→')}  {b('go')}" + " " * 32 + d("every live site"),
              f"    {lab('advanced')} {b('judi and mc=200 or pending')}  {d('→')}  {b('go')}        "
              + d("live judi sites with 200, plus anything not verified yet"),
              f"    {lab('strength')} {b('up and')} {c('score>=6', 'red', 'bold')}  {d('→')}  {b('go')}"
              + " " * 19 + d("live sites with strong keyword hits")]
    return "\n".join(lines)


def rmode_block(checks):
    b = lambda w: c(w, "bold")
    d = lambda w: c(w, "dim")
    dot = d(" · ")
    lab = lambda w: d(w.ljust(10))
    lines = ["  ── recheck mode · overwrites what the tracker has ──", d("  you can type:"),
             f"    {lab('filter')} {b('up')}{dot}{b('down')}{dot}{b('alive')}{dot}{b('judi')}{dot}"
             f"{c('score>=6', 'red', 'bold')}{dot}{b('country=id')} …  {d('(same as ls/export · empty = all rows)')}"]
    for i, (k, desc) in enumerate(CHECKS.items()):
        on = c("[on] ", "green", "bold") if k in checks else d("[off]")
        lines.append(f"    {lab('checks' if i == 0 else '')} {b(('+' + k).ljust(8))} {on} {d(desc)}")
    lines += [f"    {lab('')} {b('+all'.ljust(8))}       {d('every check · -name turns one off')}",
              f"    {lab('utilities')} {b('ls')} {d('(preview 5 rows)')}{dot}{b('reset')}{dot}{b('help')}",
              f"    {lab('finish')} {b('go')} {d('(run)')}{dot}{b('q')} {d('(leave, nothing checked)')}",
              d("  examples:"),
              f"    {lab('evidence')} {b('up and')} {c('score>=6', 'red', 'bold')} {b('+ss')}  {d('→')}  {b('go')}",
              f"    {lab('safe')} {b('judi -status +asn +reg')}  {d('→')}  {b('go')}   {d('(never touches the targets)')}"]
    return "\n".join(lines)


def mode_label(tokens):
    lab, prev = [], None
    for t in tokens:
        if t != "OR" and prev not in (None, "OR"):
            lab.append("AND")
        lab.append(t)
        prev = t
    return " ".join(lab) or "(no filter)"


def export_help():
    rows = load().values()
    cats, codes = cats_codes(rows)
    return f"""{EXPORT_FORMAT}
  only up                    only judi
  only up OR pending         cat=judi AND mc=200
  score>=6  score > 2         match=gacor
  country=id  country=id,my  country=none   (who the site serves: title + tld)
  words: {' '.join(KEYWORDS[1:])} · or a category
  keys:  {' '.join(query_keys())}
  AND before OR · no operator = AND · md = export
  type just `export` for export mode (step by step)
  in your tracker: cat = {', '.join(cats) or '—'} · mc = {', '.join(codes) or '—'} · country = {', '.join(countries(rows)) or '—'}
  writes: links.md (markdown table) · links.txt (one block per domain, every field)
          submission.txt (← submit this to IMPHNEN, hostnames only, one per line)"""


def export_completions(words, text):
    """tab options for export/md. words = tokens before the one being typed"""
    prev = words[-1] if len(words) > 1 else ""
    if prev and prev.lower() not in ("export", "md", "only", "and", "or") and not text:
        return ["AND", "OR"]
    allrows = load().values()
    cats, codes = cats_codes(allrows)
    opts = ["only", *KEYWORDS[1:], *cats, *(f"cat={x}" for x in cats), *(f"mc={x}" for x in codes),
            *(f"country={x}" for x in countries(allrows)), "country=none",
            "score>=", *(f"{k}=" for k in query_keys() if k not in ("mc", "cat"))]
    if prev and prev.lower() not in ("export", "md", "and", "or", "only"):
        opts += ["AND", "OR"]
    return opts


def status_counts(rows):
    st = [r["live status"] for r in rows]
    return {"up": sum(st_word(x) == "up" for x in st), "pending": st.count("pending"),
            "down": st.count("down"), "filtered": st.count("filtered")}


def pre_warnings(allrows):
    """before exporting: tracker empty / nothing verified yet"""
    w = []
    if not allrows:
        n = len(pending())
        w.append(f"tracker is empty — {n} CT candidates waiting. run verify first, then export" if n
                 else "tracker is empty — add domains or run ct + verify first")
        return w
    k = status_counts(allrows.values())
    if not k["up"]:
        w.append(f"submission.txt will be empty: 0 up hosts ({k['pending']} pending, {k['down']} down). "
                 "run verify (or recheck)")
    return w


def post_warnings(rows, paths, subs):
    """after exporting: name each empty file and why"""
    w, k = [], status_counts(rows.values())
    if not subs:
        why = f"no up hosts in this filter ({k['pending']} still pending → run verify)" if k["pending"] \
            else f"no hosts match submission mode '{S['submission']}'"
        w.append(f"{paths[2].name} is empty — {why}")
    if rows and k["pending"] == len(rows):
        w.append(f"{len(rows)} of {len(rows)} exported rows are pending (never verified) → run verify")
    return w


def print_export_result(rows, total, label, paths, subs):
    out(f"  {c('✓', 'green')} exported {len(rows)} of {total} rows" + (f" ({label})" if label else ""))
    rel = [str(p.relative_to(ROOT)) if p.is_relative_to(ROOT) else p.name for p in paths]
    w = max(map(len, rel))
    whats = ["markdown table", "domain blocks",
             f"{c('← submit this to IMPHNEN', 'yellow')} · hostnames only, one per line "
             f"({len(subs)}, mode {S['submission']})"]
    for p, what in zip(rel, whats):
        out(f"    {p.ljust(w)}  {what}")
    for x in post_warnings(rows, paths, subs):
        err(x)


def cmd_export(args):
    try:
        q = parse_query(args)
    except ValueError as e:
        err(e)
        out(c(f"  format: {EXPORT_FORMAT}", "dim"))
        return out(c(f"  tip: {EXPORT_TIP}", "dim"))
    allrows = load()
    for x in pre_warnings(allrows):
        err(x)
    rows = {d: r for d, r in allrows.items() if query_matches(r, q)}
    label = " ".join(args)
    if not rows:
        return out(c(f"  (nothing matches{': ' + label if label else ''}, nothing written)", "dim"))
    paths, subs = export(rows, label)
    print_export_result(rows, len(allrows), label, paths, subs)
    if not args:
        out(c(f"  format: {EXPORT_FORMAT}", "dim"))
        out(c(f"  tip: {EXPORT_TIP}", "dim"))


# --- httpx verify ------------------------------------------------------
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


# tracking ids pulled from the page body by httpx -er (go RE2 syntax). label: matched text -> id
TRACKERS = [(r"\bG-[A-Z0-9]{10}\b", ""), (r"\bUA-\d{4,10}-\d{1,4}\b", ""),
            (r"\bGTM-[A-Z0-9]{5,8}\b", ""),
            (r"fbq\(\s*['\"]init['\"]\s*,\s*['\"]?\d{10,20}", "fb:"), (r"\bym\(\s*\d{5,10}", "ym:")]


def tracking_ids(extracts):
    """httpx 'extracts' {pattern: [matches]} -> 'G-ABC, GTM-XYZ, fb:123' (deduped, in order)"""
    ids = []
    for pat, label in TRACKERS:
        for m in (extracts or {}).get(pat) or []:
            num = re.findall(r"\d{5,}", m)
            v = (label + num[-1] if num else "") if label else m
            if v and v not in ids:
                ids.append(v)
    return ", ".join(ids)


def httpx_cmd(hx, listfile):
    # no -ss here: httpx -ss with -fr writes 0-byte pngs; screenshots run in shoot()
    cmd = [hx, "-l", listfile, "-j", "-silent", "-nc", "-sc", "-title", "-location", "-fr",
           "-ip", "-cname", "-td", "-server", "-favicon", "-timeout", str(S["timeout"]), "-rl", str(S["rl"])]
    for pat, _ in TRACKERS:
        cmd += ["-er", pat]
    if S["mc"]:
        cmd += ["-mc", S["mc"]]
    if S["ms"]:
        cmd += ["-ms", S["ms"]]
    if S["proxy"]:
        cmd += ["-http-proxy", S["proxy"]]
    if S["httpx_args"]:
        cmd += shlex.split(S["httpx_args"])
    return cmd


def run_hx(cmd, timeout, on_json):
    """run httpx, call on_json(dict) per -j line as it arrives -> (returncode, stderr).
    raises subprocess.TimeoutExpired like subprocess.run"""
    vlog("$ " + shlex.join(cmd))
    t0, killed, errs = time.time(), [], []
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                         stdin=subprocess.DEVNULL, text=True)
    te = threading.Thread(target=lambda: errs.extend(p.stderr), daemon=True)
    te.start()
    timer = threading.Timer(timeout, lambda: (killed.append(1), p.kill()))
    timer.start()
    try:
        for line in p.stdout:
            try:
                d = json.loads(line)
            except ValueError:
                continue
            on_json(d)
        rc = p.wait()
    finally:
        timer.cancel()
    te.join(2)
    if killed:
        raise subprocess.TimeoutExpired(cmd, timeout)
    tail = [ln.rstrip() for ln in errs if ln.strip()][-20:]
    vlog(f"httpx exit {rc} in {time.time() - t0:.1f}s" + (" · stderr:" if tail else ""))
    for ln in tail:
        vlog("  " + ln)
    return rc, "".join(errs)


def parse_hx(d):
    """httpx json line -> tracker fields"""
    chain = d.get("chain_status_codes") or [d.get("status_code", 0)]
    final = clean(d.get("final_url") or d.get("location") or "")
    src = clean(d.get("input", ""))
    if final and final != src:
        st = f"redirected {chain[0]} → {final}"
    else:
        st = f"{status_word(chain[-1])} {chain[-1]}"
    return {"_url": d.get("final_url") or d.get("url") or "","live status": st, "ip": d.get("host_ip") or ",".join(d.get("a") or []),
            "cname": ",".join(d.get("cname") or []), "title": (d.get("title") or "").strip(),
            "tracking ids": tracking_ids(d.get("extracts")), "favicon": str(d.get("favicon") or "")}


def valid_png(p):
    try:
        with open(p, "rb") as f:
            return f.read(8) == b"\x89PNG\r\n\x1a\n"
    except OSError:
        return False


def place_shot(dom, png):
    """move httpx's <srd>/screenshot/<host>/<sha>.png (+ response .txt) to SHOTS/<dom>.png/.txt"""
    png = Path(png)
    if not valid_png(png):
        return ""
    SHOTS.mkdir(parents=True, exist_ok=True)
    os.replace(png, SHOTS / f"{dom}.png")
    txt = png.parent.parent.parent / "response" / png.parent.name / (png.stem + ".txt")
    if txt.is_file():
        os.replace(txt, SHOTS / f"{dom}.txt")
    return str((SHOTS / f"{dom}.png").relative_to(ROOT))


def save_shot(dom, ev):
    """write one evidence link right away, so a stopped pass keeps what it got"""
    with LOCK:
        rows = load()
        if dom in rows:
            rows[dom]["evidence link"] = ev
            save(rows)


def rescue_shots(out_dir, back, seen, got):
    """after a stop/timeout: keep valid pngs httpx wrote but never reported (dir name = host)"""
    hosts = {}
    for u, d in back.items():
        h = urllib.parse.urlsplit(u if "//" in u else "//" + u).hostname
        if h and d not in seen:
            hosts.setdefault(h, d)
    for png in sorted(out_dir.glob("screenshot/*/*.png")):
        d = hosts.get(png.parent.name)
        if d and d not in got:
            ev = place_shot(d, png)
            if ev:
                got[d] = ev
                save_shot(d, ev)
                vlog(f"✓ {d}: rescued after stop")


def system_chrome():
    """installed chrome/chromium for httpx -system-chrome, '' if none"""
    for n in ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser"):
        if shutil.which(n):
            return shutil.which(n)
    return ""


def shoot(hx, targets, sp=None):
    """targets {domain: url} -> {domain: evidence path}; separate pass without -fr.
    -t 5: at the default 50 threads headless chrome yields ~0 pngs"""
    tmp = Path(tempfile.mkdtemp(prefix=".tmp-", dir=DATA))
    lst = tmp / "list.txt"
    lst.write_text("\n".join(targets.values()) + "\n")
    back = {}
    for d, u in targets.items():
        back.setdefault(u, d)
    cmd = [hx, "-l", str(lst), "-j", "-silent", "-nc", "-ss", "-esb", "-srd", str(tmp / "out"), "-t", "5",
           "-st", str(max(S["st"], S["sid"] + 10)), "-sid", str(S["sid"]),
           "-timeout", str(S["timeout"]), "-rl", str(S["rl"])]
    if not S["fullpage"]:
        cmd += ["-no-screenshot-full-page"]
    if system_chrome():
        cmd += ["-system-chrome"]          # else rod downloads its own chromium first (looks stuck at 0/N)
    if S["proxy"]:
        cmd += ["-http-proxy", S["proxy"]]
    got, seen = {}, set()

    def on_json(j):
        d = back.get(j.get("input", ""))
        if not d or d in seen:
            return
        seen.add(d)
        sp_ = j.get("screenshot_path")
        ev = place_shot(d, sp_) if sp_ else ""
        if ev:
            got[d] = ev
            save_shot(d, ev)
        why = "ok" if ev else "no screenshot_path" if not sp_ else "not a valid png (0-byte/missing)"
        if sp:
            sp.msg = f"screenshotting {len(seen)}/{len(targets)} · {d} {'✓' if ev else '✗'}"
        vlog(f"{'✓' if ev else '✗'} {d}: {why}")
    try:
        run_hx(cmd, 60 + len(targets) * (max(S["st"], S["sid"] + 10) + S["timeout"] + 2), on_json)
    except subprocess.TimeoutExpired:
        err("httpx screenshot pass timed out")
    finally:
        rescue_shots(tmp / "out", back, seen, got)
        shutil.rmtree(tmp, ignore_errors=True)
    for d in targets:
        if d not in seen:
            vlog(f"✗ {d}: no result from httpx")
    return got


def migrate_shots():
    """old layout data/screenshots/{screenshot,response}/<host>/<sha>.* -> flat <host>.png/.txt"""
    old = SHOTS / "screenshot"
    if not old.is_dir():
        return
    with LOCK:
        rows = load()
        for png in old.glob("*/*.png"):
            ev = place_shot(png.parent.name, png)
            r = rows.get(png.parent.name)
            if r:
                r["evidence link"] = ev
        for r in rows.values():
            if "data/screenshots/screenshot/" in r["evidence link"]:
                r["evidence link"] = ""
        save(rows)
    shutil.rmtree(old, ignore_errors=True)
    shutil.rmtree(SHOTS / "response", ignore_errors=True)


def urllib_check(d):
    ctx = ssl._create_unverified_context()
    for scheme in ("https", "http"):
        try:
            req = urllib.request.Request(f"{scheme}://{d}", headers={"User-Agent": "Mozilla/5.0"})
            with urllib.request.urlopen(req, timeout=S["timeout"], context=ctx) as r:
                return {"live status": f"{status_word(r.status)} {r.status}"}
        except urllib.error.HTTPError as e:
            return {"live status": f"{status_word(e.code)} {e.code}"}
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
            sys.stderr.write(f"\r  {c('⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏'[i % 10], 'yellow')} {c(self.msg, 'dim')}\x1b[K")
            sys.stderr.flush()
            i += 1

    def __exit__(self, *a):
        self.stop.set()
        if self.on:
            self.t.join()
            sys.stderr.write("\r\x1b[K")
            sys.stderr.flush()


def verify_domains(doms, quiet=False, ss=None, auto_enrich=None):
    """probe doms, write results into tracker (rows must already exist).
    ss / auto_enrich: None = follow S["ss"] / S["enrich"]"""
    ss = S["ss"] if ss is None else ss
    auto_enrich = S["enrich"] if auto_enrich is None else auto_enrich
    doms = list(dict.fromkeys(doms))
    if not doms:
        return {}
    hx, ver = find_httpx()
    res, failed = {}, False
    n = len(doms)
    with Spinner(f"verifying {n} domain{'s' * (n > 1)} via "
                 f"{'httpx' if hx else 'urllib (httpx missing)'}…") as sp:
        if hx:
            with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as f:
                f.write("\n".join(doms) + "\n")

            def on_json(d):
                k = clean(d.get("input", ""))
                if k in doms and k not in res:
                    res[k] = parse_hx(d)
                    st = res[k]["live status"]
                    sp.msg = f"verifying {len(res)}/{n} · {k} {st}"
                    vlog(f"{k}: {st} · chain {d.get('chain_status_codes') or d.get('status_code')}"
                         f" · {d.get('final_url') or d.get('url', '')} · ip {d.get('host_ip', '')}"
                         f" · cname {','.join(d.get('cname') or []) or '-'}"
                         f" · {','.join(d.get('tech') or []) or d.get('webserver', '')}"
                         f" · title {(d.get('title') or '').strip()!r}"
                         + (f" · tracking {res[k]['tracking ids']}" if res[k]["tracking ids"] else ""))
            try:
                rc, stderr = run_hx(httpx_cmd(hx, f.name), 60 + n * (S["timeout"] + 2), on_json)
                if rc and not res:
                    err(f"httpx exit {rc}: {stderr.strip()[-200:]}")
                    failed = True
            except subprocess.TimeoutExpired:
                err("httpx timed out — statuses left unchanged")
                failed = True
            finally:
                os.unlink(f.name)
        else:
            for i, d in enumerate(doms, 1):
                sp.msg = f"checking {i}/{n} · {d} (urllib)"
                res[d] = urllib_check(d)
                vlog(f"{d}: {res[d]['live status']} (urllib)")
    if hx and ss and not failed:
        targets = {d: v["_url"] or d for d, v in res.items()
                   if st_word(v["live status"]) in ("up", "redirected")}
        if targets:
            with Spinner(f"screenshotting {len(targets)} (0/{len(targets)} done)…") as sp:
                for d, ev in shoot(hx, targets, sp).items():
                    res[d]["evidence link"] = ev
    for v in res.values():
        v.pop("_url", None)
    if failed:
        return res
    miss = "filtered" if (hx and (S["mc"] or S["ms"])) else "down"
    for d in doms:
        if d not in res:
            vlog(f"{d}: no httpx result -> {miss}")
    dw = min(max(len(d) for d in doms), 40)
    with LOCK:
        rows = load()
        for d in doms:
            r = rows.get(d)
            if not r:
                continue
            fields = res.get(d, {"live status": miss})
            r.update({k: v for k, v in fields.items() if v or k == "live status"})
            if not r["category"] and scoring()[3].search(r["title"]):
                r["category"] = "judi"
            if not quiet:
                out(result_line(r, dw))
        save(rows)
    if auto_enrich:
        enrich(doms, quiet=quiet)
    return res


def result_line(r, dw=30):
    st = r["live status"]
    dot = c("●", ST_COLOR.get(st_word(st), "gray"))
    stc = color_status(trunc(st, 34))
    stc += " " * max(0, 12 - vlen(stc))
    return (f"  {dot} {stc} {trunc(r['domain'], dw).ljust(dw)}  "
            f"{c(trunc(r['title'], 48), 'bold') if r['title'] else ''}  {c(r['ip'], 'dim')}").rstrip()


CHECKS = {"status": "httpx again: status title ip tracking favicon",
          "ss": "screenshots (runs site js in headless chrome)",
          "asn": "team cymru", "ns": "nameserver via doh", "reg": "registrar via rdap"}
CHECK_SRC = {"asn": "asn", "ns": "nameserver", "reg": "registrar"}


def default_checks():
    return {"status"} | ({"ss"} if S["ss"] else set())


def split_checks(words, checks=None):
    """pull +check / -check tokens out of words -> (checks, rest). raises ValueError on an unknown check"""
    checks = set(default_checks() if checks is None else checks)
    rest = []
    for w in words:
        if len(w) > 1 and w[0] in "+-" and w[1:].isalpha():
            name = w[1:].lower()
            if name not in CHECKS and name != "all":
                raise ValueError(f"unknown check '{name}' (checks: {' '.join(CHECKS)} all)")
            names = set(CHECKS) if name == "all" else {name}
            checks = checks | names if w[0] == "+" else checks - names
        else:
            rest.append(w)
    return checks, rest


def shot_targets(rows):
    """{domain: url} for up/redirected rows, from the tracker (no httpx pass): redirected -> final host"""
    t = {}
    for r in rows:
        st = r["live status"]
        if st_word(st) == "up":
            t[r["domain"]] = r["domain"]
        elif st_word(st) == "redirected":
            t[r["domain"]] = st.split("→")[-1].strip() or r["domain"]
    return t


def recheck(doms, checks):
    """run the chosen checks on doms. status = httpx pass (+ss inside it), asn/ns/reg = enrich redo"""
    doms = list(dict.fromkeys(doms))
    srcs = {CHECK_SRC[k] for k in checks if k in CHECK_SRC}
    if "status" in checks:
        verify_domains(doms, ss="ss" in checks, auto_enrich=False if srcs else None)
    elif "ss" in checks:
        hx, _ = find_httpx()
        with LOCK:
            rows = load()
        targets = shot_targets(rows[d] for d in doms if d in rows)
        if not hx:
            err("screenshots need projectdiscovery httpx · skipped")
        elif not targets:
            out(c("  (no up/redirected rows to screenshot · run status first)", "dim"))
        else:
            with Spinner(f"screenshotting {len(targets)} (0/{len(targets)} done)…") as sp:
                got = shoot(hx, targets, sp)
            with LOCK:
                rows = load()
                for d, ev in got.items():
                    if d in rows:
                        rows[d]["evidence link"] = ev
                save(rows)
            out(c(f"  screenshots: {len(got)}/{len(targets)}", "dim"))
    if srcs and enrich(doms, redo=True, sources=srcs) is None:
        out(c("  (nothing to look up · asn/ns/reg need answered rows)", "dim"))


def cmd_recheck(args):
    try:
        checks, args = split_checks(args)
    except ValueError as e:
        return err(e)
    if not checks:
        return err("no checks on · e.g. recheck up +status")
    rs = filter_rows(load().values(), args)
    if rs is None:
        return
    doms = [r["domain"] for r in rs]
    if not doms:
        return out(c("  (nothing to recheck)", "dim"))
    recheck(doms, checks)


# --- enrich: free sources only (team cymru whois, DoH, RDAP) ------------
CYMRU = ("whois.cymru.com", 43)
RDAP_IANA = "https://data.iana.org/rdap/dns.json"
ENRICH_COLS = ("asn", "nameserver", "registrar")
# second-level suffixes where the registrable domain has 3 labels (no public-suffix dep)
SLD = set("""co.id ac.id or.id web.id my.id biz.id sch.id go.id net.id ponpes.id desa.id
com.br com.au net.au co.uk org.uk com.ph com.my com.sg co.in co.th com.vn com.cn com.tw com.hk
co.za com.mx com.ar com.tr com.pk com.bd com.ng co.jp co.kr co.nz com.kh com.mm
pages.dev workers.dev netlify.app vercel.app github.io web.app firebaseapp.com blogspot.com herokuapp.com
onrender.com glitch.me wixsite.com weebly.com nip.io sslip.io on.aws aws.dev""".split())   # last 2 lines: hosting suffixes (public suffix list private part), each subdomain = its own site


def first_ip(v):
    return (v or "").split(",")[0].strip()


def cymru_raw(ips):
    """team cymru bulk whois: one tcp connection for all ips -> raw text"""
    import socket
    q = "begin\nverbose\n" + "\n".join(ips) + "\nend\n"
    buf = b""
    with socket.create_connection(CYMRU, timeout=S["enrich_timeout"]) as sk:
        sk.sendall(q.encode())
        while chunk := sk.recv(65536):
            buf += chunk
    return buf.decode("utf-8", "replace")


def parse_cymru(text):
    """'13335 | 1.1.1.1 | 1.1.1.0/24 | US | arin | 2010-07-14 | CLOUDFLARENET, US' -> {ip: 'AS13335 CLOUDFLARENET, US'}"""
    res = {}
    for ln in text.splitlines():
        p = [x.strip() for x in ln.split("|")]
        if len(p) >= 7 and p[0].isdigit():
            res[p[1]] = f"AS{p[0]} {p[6]}"
    return res


def enrich_asn(todo, got, redo):
    want = {r["domain"]: first_ip(r["ip"]) for r in todo if (redo or not r["asn"]) and first_ip(r["ip"])}
    if not want:
        return
    ips = sorted(set(want.values()))
    try:
        asn = parse_cymru(cymru_raw(ips))
    except OSError as e:
        return err(f"enrich: cymru unreachable ({e or type(e).__name__}) · asn left blank")
    vlog(f"[enrich] cymru: {len(ips)} ip{'s' * (len(ips) > 1)}, 1 query")
    for d, ip in want.items():
        if ip in asn:
            got[d]["asn"] = asn[ip]
            vlog(f"[enrich] {d}  {asn[ip]}")
        else:
            vlog(f"[enrich] {d}  no asn for {ip}")


def net_json(url, accept="application/json"):
    req = urllib.request.Request(url, headers={"User-Agent": f"jujurdongo/{VERSION}", "Accept": accept})
    with urllib.request.urlopen(req, timeout=S["enrich_timeout"]) as r:
        return json.loads(r.read())


def doh_ns(domain, cache=None):
    """NS via DoH json. subdomains usually have none, so walk up to the registrable part"""
    cache = {} if cache is None else cache
    parts = domain.split(".")
    for i in range(len(parts) - 1):
        name = ".".join(parts[i:])
        if name not in cache:
            q = urllib.parse.urlencode({"name": name, "type": "NS"})
            d = net_json(f"{S['doh']}?{q}", "application/dns-json")
            cache[name] = ",".join(sorted({a["data"].rstrip(".").lower() for a in d.get("Answer") or []
                                           if a.get("type") == 2}))
        if cache[name]:
            return cache[name]
    return ""


def enrich_ns(todo, got, redo, sp):
    cache, fails = {}, 0
    want = [r for r in todo if redo or not r["nameserver"]]
    for i, r in enumerate(want, 1):
        d = r["domain"]
        sp.msg = f"nameserver {i}/{len(want)} · {d}"
        try:
            ns = doh_ns(d, cache)
        except (OSError, ValueError) as e:
            fails += 1
            vlog(f"[enrich] {d}  ns lookup failed ({e})")
            if fails >= 3 and not any("nameserver" in g for g in got.values()):
                return err(f"enrich: doh unreachable ({e}) · ns left blank")
            continue
        if ns:
            got[d]["nameserver"] = ns
        sp.msg = f"nameserver {i}/{len(want)} · {d} → {ns.split(',')[0] if ns else '-'}"
        vlog(f"[enrich] {d}  ns {ns or '-'}")


def registrable(domain):
    p = domain.split(".")
    return ".".join(p[-3:] if len(p) > 2 and ".".join(p[-2:]) in SLD else p[-2:])


def rdap_servers():
    """tld -> rdap base url, from IANA's bootstrap file (cached in data/rdap.json for 7 days)"""
    fresh = RDAP_BOOT.exists() and time.time() - RDAP_BOOT.stat().st_mtime < 7 * 86400
    if not fresh:
        try:
            boot = net_json(RDAP_IANA)
            DATA.mkdir(parents=True, exist_ok=True)
            atomic_write(RDAP_BOOT, json.dumps(boot))
            vlog(f"[enrich] rdap bootstrap refreshed ({len(boot.get('services', []))} services)")
        except (OSError, ValueError) as e:
            if not RDAP_BOOT.exists():
                raise
            vlog(f"[enrich] rdap bootstrap refresh failed ({e}), using the old copy")
    boot = json.loads(RDAP_BOOT.read_text())
    return {tld.lower(): urls[0].rstrip("/") + "/" for tlds, urls in boot.get("services", [])
            for tld in tlds if urls}


def parse_rdap(d):
    """rdap domain json -> 'Registrar · 2026-11-27'"""
    name = ""
    for e in d.get("entities") or []:
        if "registrar" in (e.get("roles") or []):
            for f in (e.get("vcardArray") or [None, []])[1]:
                if f and f[0] == "fn":
                    name = str(f[3]).strip()
            name = name or str(e.get("handle") or "")
            break
    reg = next((ev.get("eventDate", "")[:10] for ev in d.get("events") or []
                if ev.get("eventAction") == "registration"), "")
    return " · ".join(x for x in (name, reg) if x)


def enrich_rdap(todo, got, redo, sp):
    want = [r for r in todo if redo or not r["registrar"]]
    if not want:
        return
    try:
        servers = rdap_servers()
    except (OSError, ValueError) as e:
        return err(f"enrich: rdap bootstrap unreachable ({e}) · registrar left blank")
    cache, last, fails = {}, {}, 0
    for i, r in enumerate(want, 1):
        d = r["domain"]
        reg = registrable(d)
        base = servers.get(reg.rsplit(".", 1)[-1])
        if not base:
            vlog(f"[enrich] {d}  no rdap server for .{reg.rsplit('.', 1)[-1]} · registrar blank")
            continue
        if reg not in cache:
            host = urllib.parse.urlsplit(base).hostname or base
            sp.msg = f"registrar {i}/{len(want)} · {host} · {reg}"
            wait = last.get(base, 0) + S["rdap_delay"] - time.time()
            if wait > 0:
                time.sleep(wait)
            try:
                cache[reg] = parse_rdap(net_json(base + "domain/" + reg, "application/rdap+json"))
            except urllib.error.HTTPError as e:
                cache[reg] = ""
                vlog(f"[enrich] {d}  rdap {base} → {e.code}")
            except (OSError, ValueError) as e:
                cache[reg], fails = "", fails + 1
                vlog(f"[enrich] {d}  rdap failed ({e})")
                if fails >= 3 and not any("registrar" in g for g in got.values()):
                    return err(f"enrich: rdap unreachable ({e}) · registrar left blank")
            finally:
                last[base] = time.time()
            if cache[reg]:
                sp.msg = f"registrar {i}/{len(want)} · {host} · {reg} → {cache[reg]}"
                vlog(f"[enrich] {d}  {base} → {cache[reg]}")
        if cache[reg]:
            got[d]["registrar"] = cache[reg]


def enrich(doms, redo=False, quiet=False, sources=None):
    """fill blank enrich columns for answered rows -> {domain: fields}. None if nothing to do.
    sources = subset of ENRICH_COLS to run (None = all)"""
    cols = tuple(k for k in ENRICH_COLS if sources is None or k in sources)
    with LOCK:
        rows = load()
    todo = [rows[d] for d in dict.fromkeys(doms) if d in rows
            and st_word(rows[d]["live status"]) in ANSWERED
            and (redo or any(not rows[d][k] for k in cols))]
    if not todo:
        return None
    got = {r["domain"]: {} for r in todo}
    t0, n = time.time(), len(todo)
    out(c(f"  enrich: {n} row{'s' * (n > 1)} need lookups", "dim"))
    for key, name, fn in (("asn", "asn", lambda sp: enrich_asn(todo, got, redo)),
                          ("nameserver", "nameserver", lambda sp: enrich_ns(todo, got, redo, sp)),
                          ("registrar", "registrar", lambda sp: enrich_rdap(todo, got, redo, sp))):
        want = sum(1 for r in todo if redo or not r[key])
        if not want or key not in cols:
            continue
        t = time.time()
        msg = f"{name} · cymru bulk · {want} ip{'s' * (want > 1)}…" if key == "asn" else f"{name} 0/{want}"
        with Spinner(msg) as sp:
            fn(sp)
        filled = sum(1 for r in todo if r[key] and not redo or key in got[r["domain"]])
        out(c(f"    {name.ljust(10)} {filled}/{n} · {hms(time.time() - t)}", "dim"))
    with LOCK:
        rows = load()
        for d, f in got.items():
            if d in rows:
                rows[d].update(f)
        save(rows)
        done = [rows[d] for d in got if d in rows]
    n = len(done)
    out(c(f"  enrich: {n} row{'s' * (n > 1)} · " +
          " · ".join(f"{k.split()[0]} {sum(bool(r[k]) for r in done)}/{n}"
                     for k in ENRICH_COLS + ("tracking ids",)) + f" · {hms(time.time() - t0)}", "dim"))
    return got


def cmd_enrich(args):
    redo = bool(args) and args[0] == "all"
    rs = filter_rows(load().values(), args[1:] if redo else args)
    if rs is None:
        return
    if enrich([r["domain"] for r in rs], redo=redo) is None:
        out(c("  (nothing to enrich · enrich all to redo filled rows)", "dim"))


# --- CT (static-ct / tiled logs, c2sp.org/static-ct-api) ---------------
try:
    from cryptography import x509
    HAVE_CRYPTO = True
except ImportError:
    HAVE_CRYPTO = False

LOG_LIST = "https://www.gstatic.com/ct/log_list/v3/all_logs_list.json"
TILE = 256
CAND_COLS = ["domain", "score", "keywords", "cert_ts_wib", "entry_index", "found_at_wib", "log"]

# defaults for config/keywords/ (weight 3 strong, 1 weak, 0 noise) and config/regex/
DEFAULT_KW = [(3, w) for w in ("gacor togel maxwin slot toto judi casino kasino poker sbobet scatter "
                               "jackpot pragmatic zeus olympus mahjong bandar taruhan").split()] + \
    [(1, w) for w in "4d win hoki spin bonus depo cuan".split()] + \
    [(0, w) for w in "slotted timeslot cloudflare amazonaws azure google microsoft".split()]
DEFAULT_RE = [("strong", r"(?<![a-z])jp\d"), ("strong", r"(?<![a-z])rtp"),
              ("weak", r"(?<!\d)(?:88|77|303)(?!\d)"), ("weak", r"bet(?!a)"),
              ("noise", r"slots?-?booking"), ("noise", r"(?:^|\.)[0-9a-f]{16,}\."),
              ("title", r"slot|gacor|togel|toto|judi|casino|kasino|poker|maxwin|"
                        r"taruhan|sbobet|rtp|jackpot|scatter|bandar|bola")]
KINDS = ("strong", "weak", "noise", "title")
# country the site serves (not where its hosted): one vote per matching line on the title
DEFAULT_CC = [("id", r"\b(?:terpercaya|gampang|gratis|uang|banget|link alternatif|tanpa potongan|anti rungkad)\b"),
              ("id", r"\b(?:rp|idr|rupiah|\d+rb)\b"), ("id", r"\b(?:dana|ovo|gopay|qris|linkaja|pulsa)\b"),
              ("id", r"\b(?:indonesia|indo)\b"),
              ("my", r"\b(?:percuma|wang|boleh|sahaja|kedai)\b"), ("my", r"\b(?:rm\d*|myr|ringgit)\b"),
              ("my", r"\b(?:touch.?n.?go|tng|duitnow)\b"), ("my", r"\bmalaysia\b"),
              ("th", r"[\u0E00-\u0E7F]"),
              ("vn", r"[ăđơưạảấầẩẫậắằẳẵặẹẻẽếềểễệỉịọỏốồổỗộớờởỡợụủứừửữựỳỵỷỹ]"),
              ("kh", r"[\u1780-\u17FF]"), ("mm", r"[\u1000-\u109F]"), ("cn", r"[\u4e00-\u9fff]"),
              ("in", r"[\u0900-\u097F]"), ("in", r"\b(?:satta|matka|upi|paytm)\b|₹"),
              ("ph", r"\b(?:gcash|philippines|pinoy)\b|₱"), ("br", r"\b(?:pix|cassino|bônus)\b|r\$")]
# cc tlds that are really used as generic ones: no vote
GENERIC_TLD = set("io co me tv cc ws to ai gg fm am ly so sh im la ac vc pw st gl bz nu ms tk ml ga cf gq".split())
CC = list(DEFAULT_CC)
CC_SRC = ["default"]
_CC = {}
RESET_NAME = {"keywords": "kw", "regex": "re", "country": "country"}
RULE_UNIT = {"keywords": "words", "regex": "patterns", "country": "rules"}
KW, RX = list(DEFAULT_KW), list(DEFAULT_RE)    # active sets; kw command edits these
KW_SRC, RX_SRC = ["default"], ["default"]
_SCORE = {}
_VER = [0]                                     # bump to invalidate _SCORE


def kw_text(kw=None):
    kw = DEFAULT_KW if kw is None else kw
    head = ["# <weight> <word>   3 = strong (+3) · 1 = weak (+1) · 0 = noise (score → 0)",
            "# plain words, matched as substrings, case-insensitive",
            "# you can override this in the script or reset it too",
            "#   override: `kw add/rm ...` then `kw save` in interactive mode, or --kw / --kw-weak",
            "#   reset:    `config reset kw` (old file backed up to base.txt.bak)"]
    body = []
    for wt in (3, 1, 0):
        grp = [f"{wt} {w}" for x, w in kw if x == wt]
        if grp:
            body += [""] + grp
    return "\n".join(head + body) + "\n"


def re_text(rx=None):
    rx = DEFAULT_RE if rx is None else rx
    head = ["# <kind> <pattern>   kind: strong | weak | noise | title",
            "# raw Python regex, case-insensitive. title = page title → category \"judi\"",
            "# you can override this in the script or reset it too",
            "#   override: `kw re <kind> <pattern>` then `kw save` in interactive mode",
            "#   reset:    `config reset re` (old file backed up to base.txt.bak)"]
    body = []
    for k in KINDS:
        grp = [f"{k.ljust(6)} {p}" for x, p in rx if x == k]
        if grp:
            body += [""] + grp
    return "\n".join(head + body) + "\n"


def cc_text(cc=None):
    cc = DEFAULT_CC if cc is None else cc
    head = ["# <cc> <pattern>   cc: 2-letter country code (id, my, th…) · pattern: raw Python regex",
            "# matched case-insensitively against the page title. each matching line = 1 vote,",
            "# most votes wins, a tie shows both (ID/MY). a country-code tld (.id, co.id, .th) adds 1 vote.",
            "# every *.txt in this folder is loaded and merged. this one is the editable base.",
            "#   reset: `config reset country` (old file backed up to base.txt.bak)"]
    body, prev = [], None
    for k, p in cc:
        if k != prev:
            body.append("")
        body.append(f"{k} {p}")
        prev = k
    return "\n".join(head + body) + "\n"


def cc_rules():
    """[(cc, compiled)] for the current CC, cached on _VER"""
    if _CC.get("ver") != _VER[0]:
        _CC.clear()
        _CC.update(ver=_VER[0], rules=[(k, re.compile(p, re.I)) for k, p in CC])
    return _CC["rules"]


def country_votes(r):
    """-> {cc: [why…]} from the title rules + a country-code tld"""
    votes = {}
    t = r.get("title") or ""
    for k, rx in cc_rules():
        m = rx.search(t) if t else None
        if m:
            votes.setdefault(k, []).append(m.group(0).lower())
    tld = r["domain"].rstrip(".").rsplit(".", 1)[-1].lower()
    if len(tld) == 2 and tld.isalpha() and tld not in GENERIC_TLD:
        votes.setdefault(tld, []).append("." + tld)
    return votes


def country(r):
    """'ID', 'ID/MY' on a tie, '' when nothing voted"""
    v = country_votes(r)
    if not v:
        return ""
    top = max(len(x) for x in v.values())
    return "/".join(sorted(k.upper() for k, x in v.items() if len(x) == top))


FROM = {}                                      # (kind/weight, word/pattern) -> file it came from


def scoring_path(key):
    """config path for 'keywords'/'regex'. moves an old config/<key>.txt into config/<key>/base.txt once."""
    p = conf_path(S[key])
    legacy, folder = CONF / f"{key}.txt", CONF / key
    if p in (legacy, folder):
        if legacy.is_file() and not folder.exists():
            folder.mkdir(parents=True)
            legacy.rename(folder / "base.txt")
        if folder.exists() or not legacy.exists():
            return folder
    return p


def base_file(key):
    """where kw save / config reset write: <folder>/base.txt, or the file itself"""
    p = scoring_path(key)
    return p if p.is_file() or p.suffix == ".txt" else p / "base.txt"


def rule_label(f):
    return str(f.relative_to(CONF)) if f.is_relative_to(CONF) else str(f)


def load_scoring():
    """config/keywords/*.txt + config/regex/*.txt -> KW, RX (merged, deduped, sorted by name).
    a single file also works. nothing there -> built-in defaults."""
    FROM.clear()
    for key, parse, dflt, dst, src in (("keywords", parse_kw, DEFAULT_KW, KW, KW_SRC),
                                       ("regex", parse_re, DEFAULT_RE, RX, RX_SRC),
                                       ("country", parse_cc, DEFAULT_CC, CC, CC_SRC)):
        path = scoring_path(key)
        files = sorted(path.glob("*.txt")) if path.is_dir() else [path] if path.is_file() else []
        if not files:
            dst[:] = dflt
            src[0] = "default"
            std = path == CONF / key
            CHECK.append(("dflt" if std else "warn", rule_label(path) + ("/" if std else ""),
                          "missing → defaults", f"config reset {RESET_NAME[key]}"))
            continue
        merged = []
        for f in files:
            items, bad = parse(f.read_text())
            new = [x for x in items if x not in merged]
            merged += new
            for x in new:
                FROM[x] = f.name
            label = rule_label(f)
            CHECK.append(("ok", label, f"ok ({len(items)} {RULE_UNIT[key]})", ""))
            CHECK.extend(("warn", label, b, "skipped") for b in bad)
        dst[:], src[0] = merged, "file"
    _VER[0] += 1


def parse_kw(text):
    items, bad = [], []
    for n, line in enumerate(text.splitlines(), 1):
        parts = line.split("#")[0].split()
        if not parts:
            continue
        if len(parts) == 2 and parts[0] in ("0", "1", "3"):
            items.append((int(parts[0]), parts[1].lower()))
        elif len(parts) == 1:
            items.append((3, parts[0].lower()))
        else:
            bad.append(f"line {n}: want '<0|1|3> <word>'")
    return items, bad


def parse_cc(text):
    """country rules: '<cc> <regex>' per line -> [(cc, pattern)]"""
    items, bad = [], []
    for n, line in enumerate(text.splitlines(), 1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) != 2 or not re.fullmatch(r"[a-z]{2}", parts[0]):
            bad.append(f"line {n}: want '<cc> <pattern>' (cc = 2 lowercase letters)")
            continue
        try:
            re.compile(parts[1].strip())
        except re.error as e:
            bad.append(f"line {n}: bad regex ({e})")
            continue
        items.append((parts[0], parts[1].strip()))
    return items, bad


def parse_re(text):
    items, bad = [], []
    for n, line in enumerate(text.splitlines(), 1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) != 2 or parts[0] not in KINDS:
            bad.append(f"line {n}: want '<{'|'.join(KINDS)}> <pattern>'")
            continue
        try:
            re.compile(parts[1].strip())
        except re.error as e:
            bad.append(f"line {n}: bad regex ({e})")
            continue
        items.append((parts[0], parts[1].strip()))
    return items, bad


def _alt(pats):
    return re.compile("|".join(f"(?:{p})" for p in pats), re.I) if pats else re.compile(r"(?!)")


def scoring():
    """(strong_re, weak_re, noise_re, title_re) from KW + RX + --kw / --kw-weak / --kw-file"""
    key = (_VER[0], tuple(S["kw"]), tuple(S["kw_weak"]), S["kw_file"])
    if key not in _SCORE:
        g = {k: [] for k in KINDS}
        for wt, w in KW:
            g[{3: "strong", 1: "weak", 0: "noise"}[wt]].append(re.escape(w))
        for k, p in RX:
            g[k].append(p)
        g["strong"] += [re.escape(k) for k in S["kw"]]
        g["weak"] += [re.escape(k) for k in S["kw_weak"]]
        if S["kw_file"]:
            for wt, w in parse_kw(Path(S["kw_file"]).read_text())[0]:
                g["strong" if wt >= 3 else "weak" if wt else "noise"].append(re.escape(w))
        _SCORE.clear()
        _SCORE[key] = tuple(_alt(g[k]) for k in KINDS)
    return _SCORE[key]


def score_parts(domain):
    """-> (score, strong hits, weak hits). a noise match zeroes everything"""
    strong, weak, noise, _ = scoring()
    if noise.search(domain):
        return 0, [], []
    hs = [m.group(0).lower() for m in strong.finditer(domain)]
    hw = [m.group(0).lower() for m in weak.finditer(domain)]
    return 3 * len(hs) + len(hw), hs, hw


def score(domain):
    s, hs, hw = score_parts(domain)
    return s, hs + hw


def match_text(strong, weak):
    """'strong: slot, gacor · weak: 88' (empty if nothing hit)"""
    return " · ".join(f"{k}: {', '.join(v)}" for k, v in (("strong", strong), ("weak", weak)) if v)


def cmd_kw(args):
    sub, rest = (args[0], args[1:]) if args else ("show", [])
    wmap = {"strong": 3, "weak": 1, "noise": 0}
    if sub == "show":
        name = {3: "strong", 1: "weak", 0: "noise"}
        import textwrap
        tw = max(30, shutil.get_terminal_size((100, 20)).columns - 16)
        lines = []
        for wt in (3, 1, 0):
            wrapped = textwrap.wrap(", ".join(w for x, w in KW if x == wt), tw) or [c("—", "gray")]
            lines += [f"{c((name[wt] if i == 0 else '').ljust(6), 'dim')} {l}" for i, l in enumerate(wrapped)]
        lines += [f"{c(('re ' + k).ljust(6), 'dim')} {p}" for k, p in RX]
        lines.append(c(f"keywords: {KW_SRC[0]} · regex: {RX_SRC[0]}"
                       + (" · unsaved changes" if KW_SRC[0] == "edited" or RX_SRC[0] == "edited" else ""), "gray"))
        out(box("keywords + regex", lines))
    elif sub == "add" and len(rest) >= 2 and rest[0] in wmap:
        words = [w.lower() for x in rest[1:] for w in x.split(",") if w]
        KW[:] = [(wt, w) for wt, w in KW if w not in words] + [(wmap[rest[0]], w) for w in words]
        KW_SRC[0], _VER[0] = "edited", _VER[0] + 1
        out(f"  {c('✓', 'green')} {rest[0]} += {', '.join(words)}  {c('(kw save to keep)', 'dim')}")
    elif sub == "rm" and rest:
        words = {w.lower() for x in rest for w in x.split(",") if w}
        nk, nr = len(KW), len(RX)
        KW[:] = [(wt, w) for wt, w in KW if w not in words]
        RX[:] = [(k, p) for k, p in RX if p not in words]
        if (nk, nr) == (len(KW), len(RX)):
            return err("nothing matched")
        KW_SRC[0] = "edited" if nk != len(KW) else KW_SRC[0]
        RX_SRC[0] = "edited" if nr != len(RX) else RX_SRC[0]
        _VER[0] += 1
        out(f"  {c('✓', 'green')} removed {nk - len(KW) + nr - len(RX)}  {c('(kw save to keep)', 'dim')}")
    elif sub == "re" and len(rest) >= 2 and rest[0] in KINDS:
        pat = " ".join(rest[1:])
        try:
            re.compile(pat)
        except re.error as e:
            return err(f"bad regex: {e}")
        RX.append((rest[0], pat))
        RX_SRC[0], _VER[0] = "edited", _VER[0] + 1
        out(f"  {c('✓', 'green')} re {rest[0]} += {pat}  {c('(kw save to keep)', 'dim')}")
    elif sub == "test" and rest:
        for d in split_domains(" ".join(rest)) or rest:
            sc, hits = score(d)
            col = "green" if sc >= S["min_score"] else "gray"
            tracked = load().get(clean(d))
            cc = country(tracked or new_row(clean(d)))
            out(f"  {c(str(sc).rjust(2), col)}  {d.ljust(40)} {c(','.join(hits) or '—', 'bold')}"
                + c(f"  country {cc or '·'}" + ("" if tracked else " (tld only, not tracked)"), "dim"))
    elif sub == "save":
        kb, rb = base_file("keywords"), base_file("regex")
        own = lambda x, b: FROM.get(x, b.name) == b.name      # entries from other files stay there
        kb.parent.mkdir(parents=True, exist_ok=True)
        rb.parent.mkdir(parents=True, exist_ok=True)
        atomic_write(kb, kw_text([x for x in KW if own(x, kb)]))
        atomic_write(rb, re_text([x for x in RX if own(x, rb)]))
        KW_SRC[0] = RX_SRC[0] = "file"
        out(f"  {c('✓', 'green')} saved {rule_label(kb)} + {rule_label(rb)} in config/")
    elif sub == "reset":
        cmd_config(["reset", "kw", "re"] + rest)
    elif sub == "rescore":
        with LOCK:
            rows = load()
            blank = [r for r in rows.values() if not r["score"]]
            for r in blank:
                sc, hs, hw = score_parts(r["domain"])
                r.update(score=str(sc), match=match_text(hs, hw))
            if blank:
                save(rows)
        out(f"  {c('✓', 'green')} scored {len(blank)} rows without a score"
            + c(f"  ({len(rows) - len(blank)} already had one, left as is)", "dim"))
    else:
        err("usage: kw [show | add <strong|weak|noise> w… | rm w… | re <kind> <pattern> | test <d…> | save | reset | rescore]")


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
            raise RuntimeError("cryptography not installed (uv sync)")
        mon = S["mon"] or pick_log(S["log"])["monitoring_url"]
        self.mon = mon if mon.endswith("/") else mon + "/"
        self.size = tree_size(self.mon)
        st = load_state()
        if st.get("mon") == self.mon and not S["from_tip"]:
            self.pos = st["pos"]
            lag = self.size - self.pos
            out(c(f"  [ct] resuming {self.mon} at {self.pos:,} ({lag:,} behind)", "dim"))
            if lag > 2_000_000:
                out(c("  [ct] thats a big backlog — use --from-tip to skip ahead", "yellow"))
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
        try:
            self.setup()
        except Exception as e:
            self.last_err = str(e)
            if threading.current_thread() is threading.main_thread():
                raise RuntimeError(f"ct setup failed: {e}")
            return err(f"[ct] setup failed: {e}")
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


def stuck(rows=None):
    """tracker rows still at 'pending' (a verify that was stopped midway), oldest first"""
    rows = load() if rows is None else rows
    return sorted((d for d, r in rows.items() if r["live status"] == "pending"),
                  key=lambda d: rows[d]["found at (WIB)"])


def cmd_pending(args):
    cs, left = pending(), len(stuck())
    if not cs and not left:
        return out(c("  nothing waiting for verify", "dim"))
    n = int(args[0]) if args and args[0].isdigit() else 30
    for r in cs[:n]:
        s = int(r["score"])
        out(f"  {c(str(s).rjust(2), 'red' if s >= 6 else 'yellow', 'bold')}  {r['domain'].ljust(45)} "
            f"{c(r['keywords'], 'bold')}  {c(r['cert_ts_wib'], 'dim')}")
    out(c(f"  {len(cs) + left} waiting for verify" + (f" (showing {n})" if len(cs) > n else ""), "dim"))
    out(c(f"    {len(cs)} new from ct", "dim"))
    out(c(f"    {left} left from a stopped verify", "dim"))
    if not cs:
        out(c("  verify picks up all of them", "dim"))


def cmd_verify(args, batch=200):
    cs = pending()
    with LOCK:
        rows = load()
        old = stuck(rows)                 # left over from a stopped verify
        for r in cs:
            rows[r["domain"]] = new_row(r["domain"], "ct", seed=r["keywords"],
                                        cert_date=r["cert_ts_wib"],
                                        **{"found at (WIB)": r["cert_ts_wib"]})
        if cs:
            save(rows)
    doms = list(dict.fromkeys([r["domain"] for r in cs] + old))   # new first
    if not doms:
        return out(c("  nothing waiting for verify", "dim"))
    nb = -(-len(doms) // batch)
    what = f"{len(cs)} new + {len(old)} left from a stopped verify" if old else f"{len(cs)} new"
    out(c(f"  verify: {what}" + (f" → {nb} batches of {batch}" if nb > 1 else ""), "dim"))
    t0, total = time.time(), {}
    for b, i in enumerate(range(0, len(doms), batch), 1):
        chunk = doms[i:i + batch]
        if nb > 1:
            eta = f" · ~eta {hms((time.time() - t0) / (b - 1) * (nb - b + 1))}" if b > 1 else ""
            out(c(f"  [{b}/{nb}] verifying {len(chunk)} · {i}/{len(doms)} done{eta}", "dim"))
        verify_domains(chunk)
        rows, cnt = load(), {}
        for d in chunk:
            w = st_word(rows[d]["live status"]) if d in rows else "down"
            cnt[w] = cnt.get(w, 0) + 1
            total[w] = total.get(w, 0) + 1
        if nb > 1:
            out(c(f"  [{b}/{nb}] done · {counts(cnt)}", "dim"))
    out(c(f"  verify: {len(doms)} done in {hms(time.time() - t0)} · {counts(total)}", "dim"))


def hms(sec):
    sec = int(sec)
    return f"{sec // 3600}h{sec % 3600 // 60:02d}m" if sec >= 3600 else \
        f"{sec // 60}m{sec % 60:02d}s" if sec >= 60 else f"{sec}s"


def counts(cnt):
    order = ["up", "redirected", "forbidden", "not-found", "error", "down", "filtered", "pending"]
    return " · ".join(f"{k} {cnt[k]}" for k in sorted(cnt, key=lambda k: (k not in order, order.index(k) if k in order else 0, k)))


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
            if pending() or stuck():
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
    if f == "alive":
        return st_word(st) in ANSWERED
    if f in ANSWERED:
        return st_word(st) == f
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
    rows = filter_rows(ordered(load()), args)
    if rows is None:
        return
    if not rows:
        return out(c("  (nothing)", "dim"))
    print_rows(rows)
    out(c(f"  {len(rows)} shown", "dim"))


def top_keyword(rows, fallback="gacor"):
    """most common keyword in the tracker's match column, for the export mode hint"""
    from collections import Counter
    n = Counter(w.strip() for r in rows for part in r["match"].split(" · ")
                for w in part.partition(": ")[2].split(",") if w.strip())
    return n.most_common(1)[0][0] if n else fallback


def color_match(v):
    """'strong: slot, gacor · weak: 88' with strong red, weak yellow, words bold"""
    if not v:
        return c("—", "dim")
    col = {"strong": "red", "weak": "yellow"}
    return c(" · ", "dim").join(c(k + ":", col.get(k, "dim")) + " " + c(w, "bold")
                                for k, _, w in (p.partition(": ") for p in v.split(" · ")))


def score_color(n):
    return ("red", "bold") if n >= 6 else ("yellow",) if n >= 3 else ("dim",)


def color_score(v, w=2):
    """score cell for ls: red ≥6, yellow ≥3, · when the row has none"""
    if not v:
        return c("·".rjust(w), "gray")
    return c(v.rjust(w), *score_color(int(v)))


def match_words(v):
    """'strong: slot, gacor · weak: 88' -> [('slot', 'strong'), ('gacor', 'strong'), ('88', 'weak')]"""
    out = [(w.strip(), k) for p in v.split(" · ") if p for k, _, ws in [p.partition(": ")]
           for w in ws.split(",") if w.strip()]
    return list(dict.fromkeys(out))          # a word hit twice is listed once


def kw_cell(v, w):
    """keywords only, strong red · weak yellow, cut to w columns. -> (colored, visible length)"""
    words, n, parts = match_words(v), 0, []
    if not words:
        return c("—", "gray"), 1
    for i, (word, k) in enumerate(words):
        add = len(word) + (2 if i else 0)
        if n + add > w:
            parts.append(c("…", "dim"))
            n += 1
            break
        parts.append((c(", ", "dim") if i else "") + c(word, "red" if k == "strong" else "yellow"))
        n += add
    return "".join(parts), n


def today_wib():
    return datetime.now(WIB).date()


def infra_parts(r):
    """-> [(text, color)]: short asn name · registrar · domain age (red under 30 days)"""
    parts = []
    a = r["asn"].split()
    if len(a) > 1:
        name = a[1].split("-")[0]
        parts.append(((name[:-3] if name.endswith("NET") and len(name) > 6 else name)[:12], None))
    reg = r["registrar"].partition(" · ")[0]
    if reg:
        parts.append((reg.split()[0].rstrip(",.")[:12], None))
    age = domain_age(r["registrar"])
    return parts + [age] if age else parts


def domain_age(registrar):
    """'NameSilo · 2026-11-27' -> ('4d', 'red') from the rdap creation date (red under 30 days), or None"""
    try:
        made = datetime.strptime(registrar.partition(" · ")[2].strip(), "%Y-%m-%d").date()
    except ValueError:
        return None
    days = (today_wib() - made).days
    return (f"{days // 365}y" if days >= 365 else f"{max(days, 0)}d", "red" if days < 30 else "dim")


def infra_cell(r, w):
    parts = infra_parts(r)
    if not parts:
        return c("—", "gray"), 1
    txt = " · ".join(t for t, _ in parts)
    if len(txt) > w:
        return trunc(txt, w), min(len(txt), w)
    return c(" · ", "dim").join(c(t, k) if k else t for t, k in parts), len(txt)


def country_cell(r):
    """7 cols: 'ID', 'ID/MY', gray '·' when nothing voted"""
    v = country(r)
    return (c(v, "bold") + " " * (7 - len(v))) if v else c("·".ljust(7), "gray")


def country_why(r):
    """'ID  (title: terpercaya, gacor · tld .id)' for show"""
    v = country(r)
    if not v:
        return c("—", "dim") + c("  (no title rule or country tld matched)", "dim")
    parts = []
    for k, why in sorted(country_votes(r).items()):
        tld = [x for x in why if x.startswith(".") and x == "." + k and x not in (r.get("title") or "").lower()]
        words = list(dict.fromkeys(x for x in why if x not in tld))
        parts.append(f"{k}: " + ", ".join(words + [f"tld {x}" for x in tld]))
    return c(v, "bold") + c(f"  ({' · '.join(parts)})", "dim")


def print_rows(rows):
    tw = shutil.get_terminal_size((120, 20)).columns
    dw = min(max(6, *(len(r["domain"]) for r in rows)), 45)
    sw = min(max(6, *(len(r["live status"]) for r in rows)), 28)
    kw = min(max(8, *(len(", ".join(x for x, _ in match_words(r["match"])) or "—") for r in rows)), 24)
    iw = min(max(5, *(len(" · ".join(t for t, _ in infra_parts(r)) or "—") for r in rows)), 32)
    title_room = max(0, tw - dw - sw - kw - iw - 56)
    out(c(f"    {'STATUS'.ljust(sw)}  SCORE  {'DOMAIN'.ljust(dw)}  COUNTRY  {'KEYWORDS'.ljust(kw)}  {'IP'.ljust(15)}  "
          f"{'INFRA'.ljust(iw)}  {'TITLE' if title_room > 5 else ''}".rstrip(), "dim"))
    for r in rows:
        mark = c("✓", "green") if r["submitted"] else " "
        kc, kn = kw_cell(r["match"], kw)
        ic, inn = infra_cell(r, iw)
        line = (f"  {mark} {color_status(trunc(r['live status'], sw).ljust(sw))}  {color_score(r['score'], 5)}  "
                f"{trunc(r['domain'], dw).ljust(dw)}  {country_cell(r)}  {kc}{' ' * (kw - kn)}  {c(r['ip'].ljust(15), 'dim')}  {ic}{' ' * (iw - inn)}  "
                f"{trunc(r['title'], title_room) if title_room > 5 else ''}")
        out(line.rstrip())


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
            val = (color_status(v) if k == "live status" else color_score(v, 1) if k == "score" and v
                   else color_match(v) if k == "match" else v if v else c("—", "dim"))
            if k == "registrar" and v:
                age = domain_age(v)
                val += f"  {c(f'({age[0]} old)', age[1])}" if age else ""
            out(f"  │ {c(k.ljust(16), 'dim')} {val}")
        out(f"  │ {c('country'.ljust(16), 'dim')} {country_why(r)}")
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


# --- deps / about ------------------------------------------------------
BANNER = r"""
     _           _                   _
    (_) _   _   (_) _   _  _ __   __| |  ___   _ __    __ _   ___
    | || | | |  | || | | || '__| / _` | / _ \ | '_ \  / _` | / _ \
    | || |_| |  | || |_| || |   | (_| || (_) || | | || (_| || (_) |
   _/ | \__,_| _/ | \__,_||_|    \__,_| \___/ |_| |_| \__, | \___/
  |__/        |__/                                    |___/"""


def _run(cmd):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=3, stdin=subprocess.DEVNULL)
        return (p.stdout + p.stderr).strip()
    except Exception:
        return ""


def deps_check():
    """-> [(level, name, detail, hint)]  level: ok | warn | fail | opt"""
    res = []
    v = sys.version_info
    res.append(("ok" if v >= (3, 11) else "fail", "python", sys.version.split()[0],
                "" if v >= (3, 11) else "needs python >= 3.11 (tomllib)"))
    if sys.prefix != sys.base_prefix:
        res.append(("ok", "venv", f"{Path(sys.prefix).name} (active)", ""))
    elif (ROOT / ".venv").exists():
        res.append(("warn", "venv", ".venv found, not active", "uv run jujurdongo.py"))
    else:
        res.append(("warn", "venv", "none (system python)", "uv sync"))
    if HAVE_CRYPTO:
        import cryptography
        res.append(("ok", "cryptography", cryptography.__version__, ""))
    else:
        res.append(("fail", "cryptography", "missing → ct disabled", "uv sync"))
    gv = _run(["go", "version"]) if shutil.which("go") else ""
    m = re.search(r"go(\d[\w.]*)", gv)
    res.append(("ok", "go", "go" + m.group(1), "") if m else
               ("warn", "go", "missing (only needed to install httpx)", "https://go.dev/dl"))
    hx, info = find_httpx()
    if hx:
        res.append(("ok", "httpx", f"projectdiscovery {info} · {hx.replace(str(Path.home()), '~')}", ""))
    else:
        res.append(("fail", "httpx", "unavailable → verify uses urllib", info))
    try:
        import pytest
        res.append(("ok", "pytest", f"{pytest.__version__} (dev)", ""))
    except ImportError:
        res.append(("opt", "pytest", "optional (dev): tests only", "uv sync (dev group is on by default)"))
    return res


def box(title, lines):
    tw = shutil.get_terminal_size((100, 20)).columns - 4
    w = min(max([vlen(l) for l in lines] + [len(title) + 4]) + 2, tw)
    top = f"  ┌─ {c(title, 'bold')} " + "─" * max(0, w - len(title) - 3) + "┐"
    body = []
    for l in lines:
        if vlen(l) > w - 1:
            l = trunc(ANSI_RE.sub("", l), w - 1)
        body.append(f"  │ {l}{' ' * (w - 1 - vlen(l))}│")
    return "\n".join([top] + body + ["  └" + "─" * w + "┘"])


def checked_line():
    """start screen: one line instead of the deps + config check boxes, details in config mode"""
    dl = [x[0] for x in deps_check()]
    cl = [x[0] for x in CHECK]
    def mark(lvls, name):
        lv = "fail" if "fail" in lvls else "warn" if "warn" in lvls else "ok"
        sym, col = {"ok": ("✓", "green"), "warn": ("!", "yellow"), "fail": ("✗", "red")}[lv]
        return c(sym, col) + " " + (f"{name} checked" if lv == "ok" else c(f"{name} {'problem' if lv == 'fail' else 'warning'}", col))
    health = dl + [x[0] for x in problems()]
    return ("  " + c(" · ", "dim").join([mark(dl, "deps"), mark(cl, "config"), mark(health, "health")])
            + c(" · more in ", "dim") + c("config", "bold"))


def deps_box():
    sym = {"ok": c("✓", "green"), "warn": c("⚠", "yellow"), "fail": c("✗", "red"), "opt": c("·", "gray")}
    lines = []
    for lvl, name, detail, hint in deps_check():
        col = {"warn": "yellow", "fail": "red", "opt": "gray"}.get(lvl)
        lines.append(f"{sym[lvl]} {name.ljust(13)} {c(detail, col) if col else detail}")
        if hint and lvl not in ("ok", "opt"):
            lines.append(" " * 16 + c("→ " + hint, "dim"))
    return box("dependency check", lines)


CLEAR = {"tracker": lambda: [TRACKER, *exported_files()], "cands": lambda: [CANDS],
         "state": lambda: [STATE], "shots": lambda: [SHOTS, *DATA.glob(".tmp-*")]}


CLEAR_ALIAS = {"ss": "shots", "screenshots": "shots", "screenshot": "shots"}


def cmd_clear(args):
    what = [CLEAR_ALIAS.get(a, a) for a in args if not a.startswith("-")] or ["all"]
    bad = [w for w in what if w != "all" and w not in CLEAR]
    if bad:
        return err(f"clear: unknown '{bad[0]}'. one of: all, {', '.join(CLEAR)}")
    keys = list(CLEAR) if "all" in what else what
    paths = [p for k in keys for p in CLEAR[k]() if p.exists()]
    if not paths:
        return out(c("  nothing to clear", "dim"))
    for p in paths:
        fs = [f for f in p.rglob("*") if f.is_file()] if p.is_dir() else [p]
        size = sum(f.stat().st_size for f in fs)
        out(f"  {c('✗', 'red')} {p.relative_to(ROOT)}  {c(f'{len(fs)} file(s), {size / 1024:.0f} KB', 'dim')}")
    if not confirm("delete these? no undo", args) or \
            not confirm(c("ARE YOU REALLY SURE? THIS IS NO UNDO", "red", "bold"), args):
        return out(c("  cancelled", "dim"))
    with LOCK:
        for p in paths:
            shutil.rmtree(p, ignore_errors=True) if p.is_dir() else p.unlink(missing_ok=True)
    out(f"  {c('✓', 'green')} cleared {', '.join(keys)}")


def cmd_deps(args):
    out(deps_box())


def cmd_about(args):
    hx, info = find_httpx()
    st = load_state()
    k = lambda s: c(s.ljust(9), "dim")
    out(f"""  {c('jujurdongo', 'yellow', 'bold')}  v{VERSION}
  "jujur dongo" — bahasa for "dont lie, idiot"

  finds online gambling (judol) domains for the anti-judol hackathon (IMPHNEN)
  CT logs → keyword scoring → httpx verify → enrich → cluster → links.md

  {k('stack')}python, cryptography, readline · httpx (projectdiscovery)
  {k('ct log')}{st.get('mon') or 'auto-pick on first ct start (' + S['log'] + ')'}
  {k('httpx')}{(info + ' at ' + hx.replace(str(Path.home()), '~')) if hx else c(info, 'red')}
  {k('data')}./data/  ·  links.md · links.txt · submission.txt""")


# --- interactive -------------------------------------------------------
GUIDE = [("ct start / stop", "watch CT logs in the background"),
         ("pending", "CT candidates waiting for verify"),
         ("<domain> [...]", "paste domains to add + verify (urls ok)"),
         ("verify", "run httpx on pending"),
         ("recheck [+ss +asn]", "redo checks on tracked rows · just recheck = recheck mode"),
         ("enrich [filter]", "fill asn · nameserver · registrar (no target contact)"),
         ("cluster [c1]", "group operators by shared tracker id / favicon (after enrich)"),
         ("ls [up|score>=6]", "list tracked domains (same filter as export)"),
         ("show <domain>", "all fields for one domain"),
         ("summary [kind]", "colored overview · status kw infra country ct domain ip"),
         ("export", "export mode: filter step by step, go = write files (submission for IMPHNEN)"),
         ("mark <domain>", "flag as submitted"),
         ("set ss on", "httpx options: ss, mc, ms, proxy, min-score, kw"),
         ("config save/reset", "persist settings to config/config.toml"),
         ("help · about · q", "")]

def ex_line(*cmds, indent=4):
    """example: line, cyan label, bold green commands, dim dots"""
    return " " * indent + c("example:", "cyan") + "  " + c("   ·   ", "dim").join(c(x, "green", "bold") for x in cmds)


HELP_SECTIONS = [
    ("find", [("ct start · stop · status", "watch CT logs for new judol-looking domains"),
              ("pending", "CT hits waiting for verify"),
              ("<domain> …", "add domains yourself (urls ok, commas ok)")],
     ["ct start", "situs-gacor.com m.situs.com"]),
    ("check", [("verify", "httpx on everything pending"),
               ("recheck <filter> [+ss +asn …]", "redo checks on tracked rows (just recheck = recheck mode)"),
               ("enrich <filter>", "fill asn · nameserver · registrar"),
               ("cluster [c1]", "group operators by shared tracker id / favicon")],
     ["verify", "recheck up +ss", "enrich up", "cluster"]),
    ("look", [("ls <filter>", "list rows"),
              ("show <domain>", "every field for one domain"),
              ("summary [kind] <filter>", "colored overview · kinds: status kw infra country ct domain ip")],
     ["ls up and score>=6", "show situs-gacor.com", "summary kw"]),
    ("submit", [("export", "export mode: build a filter step by step, then go"),
                ("mark · unmark <domain>", "flag as submitted to IMPHNEN")],
     ["export → up → judi → go", "mark situs-gacor.com"]),
    ("tune", [("set", "session settings (ss, mc, proxy, min-score, verbose …)"),
              ("config", "config mode: health, settings, save, reset"),
              ("kw", "keywords + regex: add rm test save rescore")],
     ["set ss on", "kw test slot88.com", "config save"]),
]


def filter_box():
    rows = [("up  down  pending  alive  forbidden  redirected", "by status"),
            ("judi  · cat=judi", "by category"),
            ("score>=6  match=gacor  country=id  mc=200", "by field"),
            ("gacor", "part of domain"),
            ("up and score>=3 or pending", "combine (and first)")]
    lines = [c("a filter picks which tracker rows a command works on.", "dim"),
             c("type words after the command, no filter = every row.", "dim"),
             c("same words work in ", "dim") + c("ls · recheck · enrich · summary · export", "bold"), ""]
    lines += [f"{c(w.ljust(48), 'bold')} {c(d, 'dim')}" for w, d in rows]
    lines.append(ex_line("ls up and country=id", "recheck down", indent=0))
    return box("filter", lines)


def help_text():
    parts = [filter_box(), ""]
    for name, cmds, ex in HELP_SECTIONS:
        parts.append("  " + c(name, "bold"))
        parts += [f"    {cmd.ljust(26)} {c(d, 'dim')}" for cmd, d in cmds]
        parts += [ex_line(*ex), ""]
    parts.append("  " + c("more:", "bold") + "  help <cmd>  " + c("(help set · help kw · help export …)", "dim")
                 + "  ·  clear  deps  about  q")
    parts += ["", "  " + c("tracker", "bold") + c(" = your list of found domains (data/tracker.csv). every domain you add or", "dim"),
              c("            verify lands there with its status, score, ip, title… ls shows it.", "dim")]
    return "\n".join(parts)


HELP_CMD = {
    "cluster": "cluster [c1]\n  groups live rows into operators: registered domains that share a tracking id or favicon hash\n  (chained). shared ip / ns pair is shown as weak support, it never links on its own.\n  writes the cluster id column, ids renumber by size every run. run it after enrich, alone\n  (not while another process is saving the tracker).\n  example: cluster · cluster c1",
    "add": "add <domain> [...]\n  cleans urls (scheme, path, query, port, www.) and verifies with httpx.\n  example: add https://situs.com/pages/daftar?x=1 m.situs.com",
    "ct": "ct start | stop | status\n  start   poller in the background\n  stop    stop it\n  status  log, position, lag, names seen, hits\n  polls the let's encrypt tiled CT log; hits go to data/candidates.csv.\n  position is saved in data/state.json so restarts resume.\n  example: ct start · ct status",
    "pending": "pending [N]\n  CT candidates with score >= min-score that arent in the tracker yet.",
    "verify": "verify\n  adds pending candidates to the tracker and probes them:\n  httpx -j -sc -title -location -fr -ip -cname -td -server -er <tracking ids>\n  [+ ss/mc/ms/proxy settings]",
    "recheck": "recheck [filter] [+check -check]\n  redo checks on tracked rows, overwrites what the tracker has. filter as in ls\n"
               "  checks: +status (httpx, default on) +ss (screenshots) +asn +ns +reg +all · -name turns one off\n"
               "  just recheck in the shell = recheck mode (pick filter + checks, then go)\n"
               "  example: recheck down · recheck up +ss · recheck judi -status +asn +reg",
    "enrich": "enrich [all] [filter]\n  fills asn, nameserver, registrar for rows that answered\n  (team cymru whois, DoH, RDAP; all free, no key).\n  runs after every verify unless set enrich off / [enrich] auto = false.\n  only blank fields are filled; enrich all redoes them. filter as in ls",
    "ls": "ls [filter]\n  up (2xx) | redirected | forbidden | not-found | error | alive (any answer) | down | filtered | pending | new (found today) | unsubmitted | submitted | <text>\n  same filters as export: ls up and score>=6 · ls match=gacor · ls judi or pending\n  a plain word that isnt a filter matches a category or part of the domain",
    "show": "show <domain>\n  every tracker column for one domain",
    "summary": "summary [kind] [filter]\n  plain summary = overview. kinds: status · kw · infra · country · ct · domain · ip\n  filter as in ls: summary up · summary kw judi · summary all <filter> forces a filter",
    "mark": "mark <domain> [...]\n  sets submitted = yes + timestamp. undo with unmark",
    "unmark": "unmark <domain> [...]",
    "export": "",
    "md": "",
    "set": "set <key> <value>   change for this session (config save to keep)\n  ss on|off         screenshots → data/screenshots/<domain>.png\n  st N              screenshot timeout, seconds\n  mc 200,302        only keep these status codes (mc off = clear)\n  ms \"slot|gacor\"   only keep bodies matching this\n  proxy <url>       route httpx through a proxy\n  rl N · timeout N  requests/sec · seconds per request\n  min-score N       CT hit threshold\n  kw a,b            extra strong keywords (kw-weak for weak)\n  verbose on|off    httpx command + per-domain detail\n  enrich on|off     enrich after every verify\n  submission up|all|unsubmitted · httpx-args \"...\"\n  set alone shows everything · value off clears a setting\n  example: set ss on · set mc 200 · set min-score 6",
    "config": "config [show | check | save | reset [toml|kw|re|country] [-y]]\n  no args in the shell = config mode: health, settings, rules, warnings in one place.\n  show    settings + where each came from (default/toml/flag/set)\n  check   re-run the config check\n  save    write current settings to config/config.toml (keeps comments)\n  reset   restore defaults, backup → config/*.bak\n  config/config.toml: defaults < toml < CLI flags < set.\n  example: config · config save · config reset kw",
    "kw": "kw [show | add <strong|weak|noise> w… | rm w… | re <kind> <pattern> | test <d…> | save | reset | rescore]\n  edits are in memory until kw save. a file in config/ replaces the defaults.\n  old candidates keep their scores; use kw test to try patterns.\n  kw rescore fills score + match for tracker rows that have none (others are left as is).\n  show                    keywords + regex\n  add strong a,b          add words (weak | noise too)\n  rm a b                  remove words / patterns\n  re weak <regex>         add a regex (strong | weak | noise | title)\n  test <domain…>          score + which patterns hit\n  save · reset            write / restore config/keywords/base.txt + regex/base.txt\n  example: kw test slot88.com · kw add strong gacor · kw save",
    "clear": "clear [all|tracker|cands|state|shots|ss] [-y]\n  deletes local data, no undo. config/ and history are kept.\n  tracker = tracker.csv + every exported links-*/submission-* file · cands = candidates.csv\n  state = CT position · shots = data/screenshots + leftover .tmp dirs",
    "deps": "deps\n  re-run the dependency check (python, venv, cryptography, go, httpx)",
    "about": "about\n  version, stack, CT log in use, httpx path",
}

SETTABLE = {"ss": "bool", "st": "int", "sid": "int", "fullpage": "bool", "mc": "str", "ms": "str", "proxy": "str", "rl": "int", "timeout": "int",
            "min-score": "int", "kw": "list", "kw-weak": "list", "submission": "str",
            "httpx-args": "str", "interval": "int", "all": "bool", "verbose": "bool", "enrich": "bool"}


class Shell:
    def __init__(self, quiet=False):
        self.quiet, self.ct, self.ct_thread, self.reading = quiet, None, None, False
        self.xmode, self.xcount = None, 0          # export mode: filter tokens, matching rows
        self.cmode = None                          # config mode: snapshot of S on entry
        self.rmode = None                          # recheck mode: {"f": filter words, "checks": set}
        self.wlock = threading.Lock()
        try:
            import readline
            self.rl = readline
        except ImportError:
            self.rl = None

    # prompt + async output
    def prompt(self):
        if self.cmode is not None:
            n = len(self.c_changed())
            tail = f" ({n} unsaved)" if n else ""
            return (f"\001\x1b[1;35m\002config\001\x1b[0m\002{tail}> " if COLOR else f"config{tail}> ")
        if self.rmode is not None:
            tail = f" ({self.r_count()} rows · {' '.join(k for k in CHECKS if k in self.rmode['checks']) or 'no checks'})"
            return (f"\001\x1b[1;32m\002recheck\001\x1b[0m\002{tail}> " if COLOR else f"recheck{tail}> ")
        if self.xmode is not None:
            return (f"\001\x1b[1;36m\002export\001\x1b[0m\002 ({self.xcount})> " if COLOR
                    else f"export ({self.xcount})> ")
        y = "\001\x1b[1;33m\002jujurdongo\001\x1b[0m\002" if COLOR else "jujurdongo"
        if self.ct_running():
            y += (" [ct \001\x1b[32m\002●\001\x1b[0m\002]" if COLOR else " [ct ●]")
        return y + "> "

    def emit(self, msg):
        with self.wlock:
            if self.reading and sys.stdout.isatty():
                buf = self.rl.get_line_buffer() if self.rl else ""
                sys.stdout.write("\r\x1b[K" + msg + "\n" + ANSI_RE.sub("", self.prompt())
                                 .replace("[ct ●]", "[ct " + c("●", "green") + "]")
                                 .replace("jujurdongo", c("jujurdongo", "yellow", "bold"), 1) + buf)
                sys.stdout.flush()
            else:
                print(msg, flush=True)

    def ct_running(self):
        return bool(self.ct_thread and self.ct_thread.is_alive())

    # screens
    def header(self):
        print("\n" + "\n".join(banner_lines()))
        print("  " + c("workflow:", "dim") + " " + c(" → ", "dim").join(
            c(w, "yellow", "bold") + c(f" ({t})", "dim") for w, t in (
                ("find", "sycamore CT logs"), ("score", "keywords"), ("verify", (lambda h: f"httpx {h[1]}" if h[0] else "urllib")(find_httpx())),
                ("enrich", "cymru/DoH/RDAP"), ("cluster", "tracker/favicon"), ("track", "tracker.csv"), ("export", "links.md"))))
        print()
        print(checked_line())
        print()
        self.status_line()
        print()
        self.guide()

    def status_line(self):
        ct = c("running", "green") if self.ct_running() else (
            c("unavailable", "red") if not HAVE_CRYPTO else c("stopped", "dim"))
        print(f"  {summary(load(), colored=True)} · ct: {ct}")

    def guide(self):
        print("  " + c("quick guide", "bold"))
        for a, b in GUIDE:
            print(f"    {c(a.ljust(20), 'yellow')} {c(b, 'dim')}")
        print()

    # commands
    def do_ct(self, args):
        sub = args[0] if args else "status"
        if sub == "start":
            if self.ct_running():
                return out(c("  ct already running", "dim"))
            if not HAVE_CRYPTO:
                return err("cryptography missing — uv sync")
            self.ct = CT()
            self.ct_thread = threading.Thread(target=self.ct.run, kwargs={"quiet": True}, daemon=True)
            self.ct_thread.start()
        elif sub == "stop":
            if not self.ct_running():
                return out(c("  ct not running", "dim"))
            self.ct.stop()
            self.ct_thread.join(timeout=35)
            out(f"  {c('■', 'red')} ct stopped at {self.ct.pos:,} · {self.ct.hits} hits this session")
        elif sub == "status":
            if not self.ct:
                st = load_state()
                return out(c(f"  ct stopped · last position {st.get('pos', 0):,} on {st.get('mon', '—')}"
                             if st else "  ct never started", "dim"))
            ct = self.ct
            up = int(time.time() - ct.started) if ct.started else 0
            lag = max(0, ct.size - ct.pos)
            out(box("ct status", [
                f"{c('state'.ljust(11), 'dim')} {c('running', 'green') if self.ct_running() else c('stopped', 'red')}",
                f"{c('log'.ljust(11), 'dim')} {ct.mon}",
                f"{c('position'.ljust(11), 'dim')} {ct.pos:,} / {ct.size:,}",
                f"{c('lag'.ljust(11), 'dim')} {c(f'{lag:,}', 'green' if lag < 5000 else 'yellow')} entries",
                f"{c('names seen'.ljust(11), 'dim')} {ct.names:,}",
                f"{c('hits'.ljust(11), 'dim')} {ct.hits}",
                f"{c('uptime'.ljust(11), 'dim')} {up // 3600}h{up % 3600 // 60:02d}m{up % 60:02d}s"]
                + ([f"{c('last error'.ljust(11), 'dim')} {c(ct.last_err, 'red')}"] if ct.last_err else [])))
        else:
            err("usage: ct start | stop | status")

    def do_set(self, args):
        if not args:
            lines = []
            for k in SETTABLE:
                v = S[k.replace("-", "_")]
                v = ",".join(v) if isinstance(v, list) else ("on" if v is True else "off" if v is False else v)
                lines.append(f"{c(k.ljust(12), 'dim')} {v if v not in ('', None) else c('—', 'dim')}")
            return out(box("settings (this session)", lines))
        key = args[0]
        if key not in SETTABLE:
            return err(f"unknown setting '{key}'. one of: {', '.join(SETTABLE)}")
        val = " ".join(args[1:]).strip().strip("\"'")
        kind, sk = SETTABLE[key], key.replace("-", "_")
        try:
            if kind == "bool":
                S[sk] = val.lower() in ("on", "1", "yes", "true")
            elif kind == "int":
                S[sk] = int(val)
            elif kind == "list":
                S[sk] = [] if val in ("off", "") else S[sk] + [x for x in val.split(",") if x]
            else:
                S[sk] = "" if val == "off" else val
                if sk == "submission" and S[sk] not in ("up", "all", "unsubmitted"):
                    S[sk] = "up"
                    return err("submission: up | all | unsubmitted")
        except ValueError:
            return err(f"{key} needs a number")
        SRC[sk] = "set"
        v = S[sk]
        out(f"  {c('✓', 'green')} {key} = {','.join(v) if isinstance(v, list) else v}")

    # config mode
    def do_config(self, args):
        if args:
            return cmd_config(args)
        self.cmode = dict(S)
        out(deps_box())
        out(config_box())
        out(health_box())
        out(cmode_block())

    def c_changed(self):
        ch = [k for k in TOML_KEYS.values() if S[k] != self.cmode.get(k)]
        return ch + [f"{w} edits" for w, src in (("kw", KW_SRC), ("re", RX_SRC)) if src[0] == "edited"]

    def config_step(self, line):
        words = line.split()
        if not words:
            return True
        cmd, args = words[0].lower(), words[1:]
        if cmd in ("q", "back", "quit", "exit"):
            n = len(self.c_changed())
            self.cmode = None
            out(c("  left config mode" + (f" · {n} unsaved change(s) still active this session" if n else ""), "dim"))
        elif cmd == "help":
            out(cmode_block())
        elif cmd == "health":
            out(health_box())
        elif cmd in ("settings", "show"):
            out(settings_box([k for k in self.c_changed() if k in S]))
        elif cmd == "rules":
            out(rules_box())
        elif cmd in ("warnings", "warn"):
            out(warnings_box())
        elif cmd == "check":
            if self.c_changed() and not confirm("reload from disk? unsaved changes are dropped", args):
                return out(c("  cancelled", "dim"))
            for k in TOML_KEYS.values():
                if SRC.get(k) != "flag":                 # CLI flags still win
                    S[k], SRC[k] = DEFAULT_S[k], "default"
            load_config()
            self.cmode = dict(S)
            out(health_box())
        elif cmd == "set":
            self.do_set(args)
            if args:
                out(health_box())
        elif cmd == "unset" and args:
            sk = args[0].replace("-", "_")
            if sk not in self.cmode:
                return err(f"unknown setting '{args[0]}'")
            S[sk] = self.cmode[sk]
            out(f"  {c('✓', 'green')} {args[0]} = {toml_val(S[sk])}  {c('(as on entry)', 'dim')}")
        elif cmd == "save":
            cmd_config(["save"])
            self.cmode = dict(S)
            out(health_box())
        elif cmd == "reset":
            cmd_config(["reset"] + args)
            self.cmode = dict(S)
            out(health_box())
        elif cmd == "kw":
            cmd_kw(line.split()[1:])
        else:
            err(f"unknown '{cmd}' in config mode (help · q to leave)")
        return True

    # export mode
    def do_export(self, args):
        if args:
            return cmd_export(args)
        allrows = load()
        self.xmode, self.xcount = [], len(allrows)
        out(mode_block(allrows))
        for x in pre_warnings(allrows):
            err(x)

    def x_rows(self, allrows, tokens=None):
        t = list(self.xmode if tokens is None else tokens)
        while t and t[-1] == "OR":
            t.pop()
        q = parse_query(t)
        return {d: r for d, r in allrows.items() if query_matches(r, q)}

    def x_report(self, allrows, mark="✓"):
        rows = self.x_rows(allrows)
        self.xcount = len(rows)
        lab = mode_label(self.xmode)
        if self.xmode and self.xmode[-1] == "OR":
            return out(f"  {c(mark, 'green')} {lab} …   {c('now type the other side', 'dim')}")
        n = f"→ {len(rows)} rows" + (" (try undo)" if not rows else "")
        out(f"  {c(mark, 'green')} {lab.ljust(32)} {c(n, 'red' if not rows else 'bold')}")

    def export_step(self, line):
        words = line.split()
        if not words:
            return True
        cmd, allrows = words[0].lower(), load()
        if cmd in ("q", "back", "quit", "exit"):
            self.xmode = None
            out(c("  left export mode, nothing written", "dim"))
        elif cmd in ("export", "md"):
            out(c("  youre in export mode, dongo", "yellow", "bold") + c(" · go = write · q = leave", "dim"))
        elif cmd == "help":
            out(mode_block(allrows, advanced=True))
        elif cmd == "ls":
            rows = ordered(self.x_rows(allrows))
            if len(words) > 1 and words[1] != "all":
                rows = [r for r in rows if words[1] in r["domain"]]
            out(c(f"  {mode_label(self.xmode)} → {len(rows)} rows", "dim"))
            if not rows:
                return True
            lim = None if words[1:2] == ["all"] else 5
            print_rows(rows[:lim])
            if lim and len(rows) > lim:
                out(c(f"  … {len(rows) - lim} more (ls all to see every row)", "dim"))
        elif cmd == "undo":
            if not self.xmode:
                return out(c("  nothing to undo", "dim")) or True
            self.xmode.pop()
            self.x_report(allrows, "↶")
        elif cmd == "reset":
            self.xmode = []
            self.x_report(allrows, "↶")
        elif cmd == "go":
            if self.xmode and self.xmode[-1] == "OR":
                return err("finish the 'or' first (type a word) or undo") or True
            rows = self.x_rows(allrows)
            if not rows:
                return err("0 rows match — undo or reset first, nothing written") or True
            label = mode_label(self.xmode)
            paths, subs = export(rows, label if self.xmode else "")
            print_export_result(rows, len(allrows), label if self.xmode else "", paths, subs)
            self.xmode = None
            out(c("  (back to main prompt)", "dim"))
        else:
            new = list(self.xmode)
            for w in join_ops(words):
                if w.lower() == "and" or w.lower() == "only":
                    continue
                new.append("OR" if w.lower() == "or" else w)
            try:
                if new and new[0] == "OR" or any(a == b == "OR" for a, b in zip(new, new[1:])):
                    raise ValueError("'or' goes between two filters, e.g. up, or, pending")
                self.x_rows(allrows, new)
            except ValueError as e:
                err(e)
                return out(c("  filter unchanged · type help to see what you can type", "dim")) or True
            self.xmode = new
            self.x_report(allrows)
        return True

    # recheck mode
    def do_recheck(self, args):
        if args:
            return cmd_recheck(args)
        self.rmode = {"f": [], "checks": default_checks()}
        out(rmode_block(self.rmode["checks"]))

    def r_rows(self, words=None):
        w = list(self.rmode["f"] if words is None else words)
        while w and w[-1].lower() == "or":          # dangling or: wait for the other side
            w.pop()
        return filter_rows(load().values(), w) or []

    def r_count(self):
        return len(self.r_rows())

    def r_report(self, mark="✓"):
        n = self.r_count()
        on = " ".join(k for k in CHECKS if k in self.rmode["checks"]) or "no checks"
        lab = " ".join(self.rmode["f"]) or "(all rows)"
        out(f"  {c(mark, 'green')} {lab.ljust(32)} {c(f'→ {n} rows', 'red' if not n else 'bold')}"
            f"  {c('· ' + on, 'dim')}")

    def recheck_step(self, line):
        words = line.split()
        if not words:
            return True
        cmd = words[0].lower()
        if cmd in ("q", "back", "quit", "exit"):
            self.rmode = None
            out(c("  left recheck mode, nothing checked", "dim"))
        elif cmd == "recheck":
            out(c("  youre in recheck mode, dongo", "yellow", "bold") + c(" · go = run · q = leave", "dim"))
        elif cmd == "help":
            out(rmode_block(self.rmode["checks"]))
        elif cmd == "ls":
            rows = ordered({r["domain"]: r for r in self.r_rows()})
            out(c(f"  {' '.join(self.rmode['f']) or '(all rows)'} → {len(rows)} rows", "dim"))
            lim = None if words[1:2] == ["all"] else 5
            if rows:
                print_rows(rows[:lim])
            if lim and len(rows) > lim:
                out(c(f"  … {len(rows) - lim} more (ls all to see every row)", "dim"))
        elif cmd == "reset":
            self.rmode = {"f": [], "checks": default_checks()}
            self.r_report("↶")
        elif cmd == "go":
            rows = self.r_rows()
            if self.rmode["f"] and self.rmode["f"][-1].lower() == "or":
                return err("finish the 'or' first (type a word) or reset") or True
            if not self.rmode["checks"]:
                return err("no checks on · +status +ss +asn +ns +reg") or True
            if not rows:
                return err("0 rows match · reset first, nothing checked") or True
            checks = self.rmode["checks"]
            self.rmode = None
            recheck([r["domain"] for r in rows], checks)
            out(c("  (back to main prompt)", "dim"))
        else:
            try:
                checks, rest = split_checks(words, self.rmode["checks"])
            except ValueError as e:
                return err(e) or True
            rest = [w for w in join_ops(rest) if w.lower() not in ("and", "only")]
            new = self.rmode["f"] + rest
            if rest and filter_rows([], new[:-1] if new[-1].lower() == "or" else new) is None:
                return out(c("  filter unchanged · type help to see what you can type", "dim")) or True
            self.rmode = {"f": new, "checks": checks}
            self.r_report()
        return True

    def do_clear(self, args):
        if self.ct_running():
            return err("ct is running — ct stop first, or it writes state/candidates right back")
        cmd_clear(args)

    def do_help(self, args):
        if args and args[0] in ("export", "md"):
            head, _, rest = export_help().partition("\n")
            return out(f"  {c(head, 'yellow', 'bold')}\n{c(rest, 'dim')}")
        if args and args[0] in HELP_CMD:
            head, _, rest = HELP_CMD[args[0]].partition("\n")
            body = [ex_line(*l.split("example:", 1)[1].strip().split(" · "), indent=2) if l.strip().startswith("example:")
                    else c(l, "dim") for l in rest.split("\n")] if rest else []
            return out("\n".join([f"  {c(head, 'yellow', 'bold')}"] + body))
        out(help_text())

    def table(self):
        t = {k: v[0] for k, v in COMMANDS.items() if k not in ("ct", "run")}
        t.update(recheck=self.do_recheck, ct=self.do_ct, set=self.do_set, config=self.do_config, export=self.do_export, md=self.do_export, clear=self.do_clear, help=self.do_help,
                 guide=lambda a: self.guide(), deps=cmd_deps, about=cmd_about,
                 status=lambda a: self.status_line())
        return t

    def complete(self, text, state):
        line = self.rl.get_line_buffer().lstrip()
        words = line.split()
        if self.cmode is not None:
            opts = (["health", "settings", "rules", "warnings", "set", "unset", "kw", "check", "save", "reset",
                     "help", "q"] if len(words) < 2 and not line.endswith(" ") else
                    list(SETTABLE) if words[0] in ("set", "unset") else ["toml", "kw", "re", "-y"]
                    if words[0] == "reset" else ["show", "add", "rm", "re", "test"] if words[0] == "kw" else [])
        elif self.rmode is not None:
            opts = (export_choices(load().values()) + ["ls", "reset", "go", "q", "help"]
                    + [f"{p}{k}" for k in [*CHECKS, "all"] for p in "+-"])
        elif self.xmode is not None:
            opts = export_choices(load().values()) + MODE_WORDS + [f"{k}=" for k in query_keys()]
            if words[:1] == ["ls"] and (len(words) > 1 or line.endswith(" ")):
                opts = ["all"]
        elif len(words) <= 1 and not line.endswith(" "):
            opts = list(self.table()) + ["q"]
        elif words[0] in ("help",):
            opts = list(HELP_CMD)
        elif words[0] == "ct":
            opts = ["start", "stop", "status"]
        elif words[0] == "config":
            opts = ["show", "check", "save", "reset"] if len(words) < 2 or (len(words) == 2 and not line.endswith(" ")) \
                else ["toml", "kw", "re", "-y"]
        elif words[0] == "kw":
            opts = ["show", "add", "rm", "re", "test", "save", "reset", "rescore"] if len(words) < 2 or \
                (len(words) == 2 and not line.endswith(" ")) else (
                ["strong", "weak", "noise"] if words[1] == "add" else list(KINDS) if words[1] == "re" else [])
        elif words[0] == "set" and (len(words) == 1 or (len(words) == 2 and not line.endswith(" "))):
            opts = list(SETTABLE)
        elif words[0] == "clear":
            opts = ["all", *CLEAR, *CLEAR_ALIAS, "-y"]
        elif words[0] == "summary":
            opts = (list(SUMMARIES) + ["all"] if len(words) < 2 or (len(words) == 2 and not line.endswith(" "))
                    else []) + list(KEYWORDS[1:])
        elif words[0] in ("ls", "recheck", "enrich"):
            opts = list(KEYWORDS[1:]) + ([f"{p}{k}" for k in [*CHECKS, "all"] for p in "+-"]
                                         if words[0] == "recheck" else [])
        elif words[0] in ("export", "md"):
            opts = export_completions(words if line.endswith(" ") else words[:-1], text)
        elif words[0] in ("show", "mark", "unmark"):
            opts = list(load())
        else:
            opts = []
        m = [o if o.endswith("=") else o + " " for o in opts if o.startswith(text)]
        return m[state] if state < len(m) else None

    def setup_readline(self):
        if not self.rl:
            return
        self.hist = DATA / ".history"
        try:
            self.rl.read_history_file(self.hist)
        except Exception:
            pass
        self.rl.set_history_length(1000)
        self.rl.set_completer(self.complete)
        self.rl.set_completer_delims(" \t")
        self.rl.parse_and_bind("tab: complete")

    def dispatch(self, line):
        import difflib
        if self.rmode is not None:
            return self.recheck_step(line)
        if self.xmode is not None:
            return self.export_step(line)
        if self.cmode is not None:
            return self.config_step(line)
        raw = line.split()[:1] == ["kw"]          # keep regex backslashes intact
        words = line.split() if raw or line.count('"') % 2 else shlex.split(line)
        if not words:
            return True
        cmd, args = words[0].lower(), words[1:]
        if cmd in ("q", "quit", "exit"):
            return False
        t = self.table()
        if cmd in t:
            t[cmd](args)
        elif split_domains(line):
            cmd_add(words)
        else:
            near = difflib.get_close_matches(cmd, list(t), n=1)
            err(f"unknown '{cmd}'" + (f" — did you mean {c(near[0], 'yellow')}?" if near else " (help for commands)"))
        return True

    def loop(self):
        SHELL_ACTIVE[0] = self
        DATA.mkdir(parents=True, exist_ok=True)
        self.setup_readline()
        if not self.quiet:
            self.header()
        else:
            bad = [f"{n}: {d}" for lvl, n, d, _ in deps_check() if lvl == "fail"]
            if bad:
                err("; ".join(bad))
            config_problems(True)
        try:
            while True:
                self.reading = True
                try:
                    line = input(self.prompt())
                except KeyboardInterrupt:
                    print()
                    if self.rmode is not None:
                        self.recheck_step("q")
                    if self.xmode is not None:
                        self.xmode = None
                        out(c("  left export mode, nothing written", "dim"))
                    if self.cmode is not None:
                        self.config_step("q")
                    continue
                except EOFError:
                    print()
                    break
                finally:
                    self.reading = False
                try:
                    if not self.dispatch(line.strip()):
                        break
                except KeyboardInterrupt:
                    print()
                    err("interrupted")
                except Exception as e:
                    err(f"{type(e).__name__}: {e}")
        finally:
            if self.ct_running():
                self.ct.stop()
                out(c("  stopping ct…", "dim"))
                self.ct_thread.join(timeout=35)
            if self.rl:
                try:
                    self.rl.write_history_file(self.hist)
                except Exception:
                    pass
            SHELL_ACTIVE[0] = None
            print(c("  bye. jujur dongo.", "yellow"))


# --- summary -----------------------------------------------------------
ST_ORDER = ["up", "redirected", "forbidden", "not-found", "error", "down", "filtered", "pending"]
ST_COL = {**ST_COLOR, "filtered": "gray", "pending": "yellow"}


def st_counts(rows):
    from collections import Counter
    n = Counter(st_word(r["live status"]) or "pending" for r in rows)
    return {k: n[k] for k in ST_ORDER + sorted(set(n) - set(ST_ORDER)) if n[k]}


def stacked_bar(cnt, w=20):
    """one bar, each status gets blocks in its color (at least 1 if present)"""
    tot = sum(cnt.values()) or 1
    cells = {k: max(1, round(v * w / tot)) for k, v in cnt.items()}
    while sum(cells.values()) > w:
        k = max(cells, key=cells.get)
        cells[k] -= 1
    return "".join(c("█" * v, ST_COL.get(k, "gray")) for k, v in cells.items()) + c("░" * (w - sum(cells.values())), "gray")


def bar(v, tot, w=20, col="green"):
    k = round(v * w / tot) if tot else 0
    return c("█" * k, col) + c("░" * (w - k), "gray")


def joined(parts):
    """[(text, color...)] -> 'a · b' with dim dots"""
    return c(" · ", "dim").join(c(t, *cols) for t, *cols in parts)


def sline(label, body):
    out(f"  {c(label.ljust(10), 'bold')} {body}")


def sum_overview(rows):
    days = sorted(r["found at (WIB)"][:10] for r in rows if r["found at (WIB)"])
    sline("tracker", c(str(len(rows)), "bold") + " rows" +
          (c(f" · {days[0]} → {days[-1]}", "dim") if days else ""))
    cnt = st_counts(rows)
    sline("status", stacked_bar(cnt) + " " + joined([(f"{k} {v}", ST_COL.get(k, "gray")) for k, v in cnt.items()]))
    from collections import Counter
    cats = Counter(r["category"] for r in rows)
    sline("category", joined([(f"{k} {v}", "bold") for k, v in cats.most_common() if k] +
                             ([(f"(blank) {cats['']}", "dim")] if cats[""] else [])))
    sc = [int(r["score"]) for r in rows if r["score"]]
    hi, mid = sum(x >= 6 for x in sc), sum(3 <= x < 6 for x in sc)
    sline("score", joined([(f"≥6 {hi}", "red", "bold"), (f"3-5 {mid}", "yellow")] +
                          ([(f"<3 {len(sc) - hi - mid}", "dim")] if len(sc) - hi - mid else []) +
                          ([(f"none {len(rows) - len(sc)}", "dim")] if len(rows) - len(sc) else [])))
    cc = Counter(country(r) for r in rows)
    named = [(k, v) for k, v in cc.most_common() if k]
    rest = sum(v for _, v in named[8:])
    sline("country", joined([(f"{k.lower() if '/' not in k else k} {v}", "bold") for k, v in named[:8]] +
                            ([(f"+{len(named) - 8} more {rest}", "dim")] if rest else []) +
                            ([(f"none {cc['']}", "dim")] if cc[""] else [])))
    ready = sum(st_word(r["live status"]) == "up" and not r["submitted"] for r in rows)
    sline("submit", joined([(f"{ready} ready", "green"), (f"{sum(bool(r['submitted']) for r in rows)} submitted", "dim")]))
    sline("more", c(" | ", "dim").join(c(f"summary {k}", "bold") if i == 0 else c(k, "bold")
                                       for i, k in enumerate(SUMMARIES)))


def sum_status(rows):
    cnt, tot = st_counts(rows), len(rows)
    for k, v in cnt.items():
        out(f"  {c(k.ljust(11), ST_COL.get(k, 'gray'))} {str(v).rjust(6)}  "
            f"{bar(v, tot, col=ST_COL.get(k, 'gray'))}  {c(f'{v * 100 // tot}%'.rjust(4), 'dim')}")
    out(c(f"  {tot} rows", "dim"))


def sum_kw(rows, top=20):
    """per keyword: how many rows it pulled in and how many are up (low up% = noise candidate)"""
    hits, up, kind = {}, {}, {}
    for r in rows:
        u = st_word(r["live status"]) == "up"
        for w, k in match_words(r["match"]):
            hits[w] = hits.get(w, 0) + 1
            up[w] = up.get(w, 0) + u
            kind.setdefault(w, k)
    if not hits:
        return out(c("  no keyword matches · kw rescore fills them", "dim"))
    ww = min(max(7, *(len(w) for w in hits)), 24)
    out(c(f"  {'KEYWORD'.ljust(ww)}   HITS    UP   UP%", "dim"))
    for w in sorted(hits, key=lambda w: (-hits[w], w))[:top]:
        pct = up[w] * 100 // hits[w]
        out(f"  {c(trunc(w, ww).ljust(ww), 'red' if kind[w] == 'strong' else 'yellow')}  {str(hits[w]).rjust(5)}  "
            f"{str(up[w]).rjust(4)}  {c(f'{pct}%'.rjust(4), 'green' if pct >= 20 else 'dim' if pct < 5 else '')}")
    more = len(hits) - top
    out(c(f"  {len(hits)} keywords" + (f" (top {top} shown)" if more > 0 else "") +
          " · strong red, weak yellow · low up% = maybe noise", "dim"))


def asn_name(asn):
    """'AS13335 CLOUDFLARENET, US' -> 'CLOUDFLARENET'"""
    p = asn.split(maxsplit=1)
    return p[1].split(",")[0].split(" - ")[0].strip() if len(p) > 1 else ""


def top_parts(cnt, n=5, col=None):
    return [(f"{k} {v}",) + ((col,) if col else ()) for k, v in cnt.most_common(n)]


def sum_infra(rows):
    from collections import Counter
    asn = Counter(asn_name(r["asn"]) for r in rows if r["asn"])
    reg = Counter(r["registrar"].partition(" · ")[0] for r in rows if r["registrar"].partition(" · ")[0])
    if not asn and not reg and not any(r["tracking ids"] for r in rows):
        return out(c("  nothing enriched yet · run enrich", "dim"))
    sline("asn", joined(top_parts(asn)) or c("—", "dim"))
    sline("registrar", joined(top_parts(reg)) or c("—", "dim"))
    age = Counter()
    for r in rows:
        try:
            days = (today_wib() - datetime.strptime(r["registrar"].partition(" · ")[2].strip(), "%Y-%m-%d").date()).days
        except ValueError:
            days = None
        age["unknown" if days is None else "<7d" if days < 7 else "<30d" if days < 30 else "older"] += 1
    sline("age", joined([(f"{k} {age[k]}", *(("red", "bold") if k == "<7d" else ("red",) if k == "<30d" else ("dim",)
                                            if k == "unknown" else ())) for k in ("<7d", "<30d", "older", "unknown")
                         if age[k]]))
    ids = Counter(t.strip() for r in rows for t in r["tracking ids"].split(",") if t.strip())
    shared = [(f"{k} ×{v}", "bold") for k, v in ids.most_common() if v > 1][:6]
    sline("tracking", joined(shared) + (c(f" · {len(ids)} ids, {len(shared)} shared", "dim") if shared else "")
          if shared else c(f"{len(ids)} ids, none shared" if ids else "—", "dim"))


def sum_country(rows):
    from collections import Counter
    cc = Counter(country(r) for r in rows)
    tot = len(rows)
    for k, v in cc.most_common():
        name = k.lower() if k and "/" not in k else k or "none"
        out(f"  {c(name.ljust(7), 'bold' if k else 'dim')} {str(v).rjust(6)}  {bar(v, tot, col='cyan' if k else 'gray')}"
            f"  {c(f'{v * 100 // tot}%'.rjust(4), 'dim')}")
    titles = Counter(r["title"].strip() for r in rows if not country(r) and r["title"].strip())
    if titles:
        out(c("  none, top titles (tune config/country/):", "dim"))
        for t, v in titles.most_common(5):
            out(f"    {c(f'×{v}'.rjust(5), 'yellow')}  {trunc(t, 70)}")


SPARK = "▁▂▃▄▅▆▇█"


def sum_ct(rows):
    """candidates.csv over time (ignores the filter: candidates arent tracker rows)"""
    from collections import Counter
    cs = list(known_candidates().values())
    if not cs:
        return out(c("  no ct candidates yet · ct start", "dim"))
    ok = [r for r in cs if int(r["score"] or 0) >= S["min_score"]]
    tracked = {x["domain"] for x in rows}
    sline("candidates", c(str(len(cs)), "bold") + c(" · ", "dim") + c(f"≥min_score {len(ok)}", "yellow") +
          c(f" · in tracker {sum(r['domain'] in tracked for r in ok)}", "dim"))
    when = [r["found_at_wib"] or r["cert_ts_wib"] for r in cs]
    days = Counter(w[:10] for w in when if w)
    top = max(days.values(), default=1)
    for d in sorted(days)[-7:]:
        out(f"  {c(d[5:].ljust(10), 'dim')} {bar(days[d], top, col='magenta')} {days[d]}")
    now = datetime.now(WIB).replace(tzinfo=None)
    hours = Counter()
    for w in when:
        try:
            age = (now - datetime.strptime(w[:13], "%Y-%m-%d %H")).total_seconds() // 3600
        except ValueError:
            continue
        if 0 <= age < 24:
            hours[int(age)] += 1
    if hours:
        hi = max(hours.values())
        spark = "".join(SPARK[hours[h] * 7 // hi] if hours[h] else " " for h in range(23, -1, -1))
        sline("last 24h", c(spark, "magenta") + c(f" · {sum(hours.values())} · peak {hi}/h", "dim"))


def family(domain):
    """'slotgacor88.xyz', 'slotgacor-vip.com' -> 'slotgacor' (letters before the first digit or dash)"""
    m = re.match(r"[a-z]+", registrable(domain).split(".")[0])
    return m.group(0) if m else ""


def sum_domain(rows):
    from collections import Counter
    doms = [r["domain"] for r in rows]
    regs = {d: registrable(d) for d in doms}
    tld = Counter("." + regs[d].split(".", 1)[1] for d in doms if "." in regs[d])
    sline("tld", joined(top_parts(tld, 6, "bold")))
    subs = [d[:-len(regs[d]) - 1] for d in doms if d != regs[d]]
    sline("depth", joined([(f"bare {len(doms) - len(subs)}",), (f"sub {len(subs)}", "dim")]))
    if subs:
        sw = Counter(x.split(".")[0] for x in subs)
        sline("sub word", joined([(f"{k} {v}", "red" if score(k) else "") for k, v in sw.most_common(6)]))
    names = [regs[d].split(".")[0] for d in doms]
    ln = Counter("≤12" if len(n) <= 12 else "13-20" if len(n) <= 20 else ">20" for n in names)
    sline("length", joined([(f"{k} {ln[k]}",) for k in ("≤12", "13-20", ">20") if ln[k]]))
    dig = [n for n in dict.fromkeys(names) if re.search(r"\d", n)]
    sline("digits", c(f"with digits {sum(bool(re.search(r'[0-9]', n)) for n in names)}", "yellow") +
          (c(f" ({', '.join(dig[:3])}…)", "dim") if dig else ""))
    fam = Counter(family(d) for d in dict.fromkeys(regs.values()))
    fams = [(f"{k}* ×{v}", "bold") for k, v in fam.most_common() if k and v > 1][:6]
    sline("families", joined(fams) if fams else c("none (no shared name prefixes)", "dim"))


CDN_ASN = ("CLOUDFLARE", "AKAMAI", "FASTLY", "INCAPSULA", "SUCURI", "CDN77", "BUNNY", "EDGECAST", "STACKPATH",
           "GOOGLE", "AMAZON")


def is_cdn(asn):
    return any(x in asn_name(asn).upper() for x in CDN_ASN)


# --- clusters: operators across registered domains ----------------------
# linked only by strong signals (tracker id, favicon hash = class "konten"), chained (union-find).
# ip / ns pair are weak (class "infra"): shown as support, never link on their own.
TEMPLATE_ID = re.compile(r"X{5,}|^G-0+$|^GTM-0+$")
FAV_IGNORE = {"", "0"}


def strong_signals(r):
    """row -> [(kind, value)] that may link it to other rows"""
    sig = []
    for t in (x.strip() for x in r["tracking ids"].split(",")):
        if t and not TEMPLATE_ID.search(t):
            sig.append(("tracker", re.sub(r"^(UA-\d+)-\d+$", r"\1", t)))   # UA: account part only
    if r.get("favicon", "") not in FAV_IGNORE:
        sig.append(("favicon", r["favicon"]))
    return sig


def find_clusters(rows):
    """answered rows -> [{"id", "rows", "regs", "links": {kind: {value: n regs}}, "ips", "ns"}],
    biggest first (c1, c2 …). a cluster needs >= 2 registered domains"""
    rs = [r for r in rows if st_word(r["live status"]) in ANSWERED]
    parent = {}

    def find(x):
        while parent.setdefault(x, x) != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x
    owner = {}
    for r in rs:
        reg = registrable(r["domain"])
        find(reg)
        for s in strong_signals(r):
            if s in owner:
                parent[find(reg)] = find(owner[s])
            else:
                owner[s] = reg
    groups = {}
    for r in rs:
        groups.setdefault(find(registrable(r["domain"])), []).append(r)
    out_ = []
    for members in groups.values():
        regs = sorted({registrable(r["domain"]) for r in members})
        if len(regs) < 2:
            continue

        def shared(pairs):   # {value: n regs} for values seen on >= 2 registered domains
            by = {}
            for reg, v in pairs:
                by.setdefault(v, set()).add(reg)
            return {v: len(s) for v, s in sorted(by.items(), key=lambda kv: (-len(kv[1]), kv[0])) if len(s) > 1}
        links = {}
        for kind in ("tracker", "favicon"):
            got = shared((registrable(r["domain"]), v) for r in members for k, v in strong_signals(r) if k == kind)
            if got:
                links[kind] = got
        ips = shared((registrable(r["domain"]), first_ip(r["ip"])) for r in members
                     if first_ip(r["ip"]) and r["asn"] and not is_cdn(r["asn"]))
        ns = shared((registrable(r["domain"]), r["nameserver"]) for r in members if r["nameserver"])
        out_.append({"rows": sorted(members, key=lambda r: r["domain"]), "regs": regs,
                     "links": links, "ips": ips, "ns": ns})
    out_.sort(key=lambda g: (-len(g["regs"]), g["regs"][0]))
    for i, g in enumerate(out_, 1):
        g["id"] = f"c{i}"
    return out_


def classes(g):
    """signal classes of a cluster: konten (tracker/favicon) always, infra when ip or ns pair is shared"""
    return ["konten"] + (["infra"] if g["ips"] or g["ns"] else [])


def linked_by(g):
    return " · ".join(f"{k} ×{len(v)}" for k, v in g["links"].items())


def also_shares(g):
    parts = [f"ip {ip} ×{n}" for ip, n in list(g["ips"].items())[:1]] + (
        [f"ns pair ×{max(g['ns'].values())}"] if g["ns"] else [])
    return " · ".join(parts)


def cmd_cluster(args):
    """cluster = recompute + write `cluster id` + list · cluster <id> = members of one cluster"""
    with LOCK:
        rows = load()
        gs = find_clusters(rows.values())
        ids = {r["domain"]: g["id"] for g in gs for r in g["rows"]}
        for d, r in rows.items():
            r["cluster id"] = ids.get(d, "")
        save(rows)
    if args:
        g = next((g for g in gs if g["id"] == args[0].lower()), None)
        if not g:
            return err(f"no cluster {args[0]} · run cluster to list them")
        out(f"  {c(g['id'], 'bold')} · {len(g['regs'])} registered domains · classes {', '.join(classes(g))}")
        for kind, vals in g["links"].items():
            out(f"  {kind.ljust(8)} " + c(" · ".join(f"{v} ×{n}" for v, n in vals.items()), "bold"))
        if g["ips"]:
            out(f"  {'ip'.ljust(8)} " + " · ".join(f"{v} ×{n}" for v, n in g["ips"].items()))
        if g["ns"]:
            out(f"  {'ns'.ljust(8)} " + " · ".join(f"{v} ×{n}" for v, n in list(g["ns"].items())[:3]))
        return print_rows(g["rows"])
    if not gs:
        return out(c("  no clusters · need tracking ids or favicons shared by 2+ registered domains", "dim"))
    out(c(f"  {'ID'.ljust(5)} {'DOMAINS':>7} {'LIVE':>5}  {'LINKED BY'.ljust(26)} ALSO SHARES (weak)", "dim"))
    for g in gs:
        live = len({registrable(r["domain"]) for r in g["rows"] if st_word(r["live status"]) == "up"})
        n = len(g["regs"])
        out(f"  {c(g['id'].ljust(5), 'bold')} {c(f'{n:>7}', *(['red'] if n >= 10 else ['yellow'] if n >= 3 else []))}"
            f" {live:>5}  {linked_by(g).ljust(26)} {c(also_shares(g), 'dim')}")
    out(c(f"  {len(gs)} clusters · {sum(len(g['regs']) for g in gs)} registered domains"
          f" · cluster c1 = members · ids renumber by size each run", "dim"))


def sum_ip(rows, top=15):
    """rows per first ip. a non-cdn ip shared by several rows = likely one operator"""
    by = {}
    for r in rows:
        ip = first_ip(r["ip"])
        if ip:
            by.setdefault(ip, []).append(r)
    if not by:
        return out(c("  no ips yet · verify first", "dim"))
    cdn = {ip: is_cdn(rs[0]["asn"]) for ip, rs in by.items()}
    order = sorted(by, key=lambda ip: (cdn[ip], -len(by[ip]), ip))[:top]
    out(c(f"  {'IP'.ljust(15)}  ROWS   UP  {'ASN'.ljust(22)}  DOMAINS", "dim"))
    for ip in order:
        rs = by[ip]
        up = sum(st_word(r["live status"]) == "up" for r in rs)
        col = ("dim",) if cdn[ip] else ("red", "bold") if len(rs) > 1 else ()
        names = ", ".join(r["domain"] for r in rs[:2]) + (f", +{len(rs) - 2}" if len(rs) > 2 else "")
        out(f"  {c(ip.ljust(15), *col)}  {str(len(rs)).rjust(4)}  {str(up).rjust(3)}  "
            f"{c(trunc(asn_name(rs[0]['asn']) or '—', 22).ljust(22), 'dim' if cdn[ip] else '')}  {trunc(names, 50)}")
    shared = sum(len(rs) > 1 and not cdn[ip] for ip, rs in by.items())
    out(c("  ---", "dim"))
    out("  " + joined([(f"unique ips {len(by)}",), (f"shared non-cdn {shared}", "red") if shared else ("shared non-cdn 0", "dim"),
                (f"behind cdn {sum(len(rs) for ip, rs in by.items() if cdn[ip])} rows", "dim"),
                (f"no ip {len(rows) - sum(map(len, by.values()))}", "dim")]))


SUMMARIES = {"status": sum_status, "kw": sum_kw, "infra": sum_infra, "country": sum_country, "ct": sum_ct,
             "domain": sum_domain, "ip": sum_ip}


def cmd_summary(args):
    kind = args[0] if args and args[0] in SUMMARIES else None
    rest = args[1:] if kind or args[:1] == ["all"] else args
    rows = filter_rows(ordered(load()), rest)
    if rows is None:
        return
    if not rows and kind != "ct":
        return out(c("  (nothing)", "dim"))
    (SUMMARIES[kind] if kind else sum_overview)(rows)


def interactive(quiet=False):
    Shell(quiet).loop()


# --- cli ---------------------------------------------------------------
COMMANDS = {
    "ct": (cmd_ct, "poll CT logs -> data/candidates.csv (Ctrl+C to stop)"),
    "pending": (cmd_pending, "CT candidates not yet verified [N]"),
    "verify": (cmd_verify, "httpx on all pending candidates"),
    "run": (cmd_run, "ct + verify together in one process"),
    "add": (lambda a: cmd_add(a), "add + verify domains"),
    "ls": (cmd_ls, "list tracked domains [up|down|new|score>=6|<text>] (same filters as export)"),
    "show": (cmd_show, "every field for one domain"),
    "cluster": (cmd_cluster, "group operators by shared tracker id / favicon [c1 = members]"),
    "summary": (cmd_summary, "colored overview [kind] [filter] · kinds: status kw infra country ct domain ip"),
    "mark": (lambda a: cmd_mark(a, True), "flag as submitted"),
    "unmark": (lambda a: cmd_mark(a, False), "undo mark"),
    "recheck": (cmd_recheck, "redo checks on tracked rows, overwrites [filter] [+status +ss +asn +ns +reg +all -name]"),
    "enrich": (cmd_enrich, "fill asn + ns + registrar for answered rows [filter] (enrich all = redo filled)"),
    "export": (cmd_export, "write links.md / links.txt / submission.txt [only up | cat=judi AND mc=200]"),
    "md": (cmd_export, "alias of export"),
    "clear": (cmd_clear, "delete local data [all|tracker|cands|state|shots (= ss, screenshots)] [-y]"),
    "deps": (cmd_deps, "dependency check"),
    "config": (cmd_config, "config/config.toml [show|check|save|reset]"),
    "kw": (cmd_kw, "keywords + regex [show|add|rm|re|test|save|reset|rescore]"),
    "about": (cmd_about, "about jujurdongo"),
}


def build_parser():
    ap = argparse.ArgumentParser(prog="jujurdongo.py", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter,
                                 epilog=ANSI_RE.sub("", filter_box()) + "\n\n"
                                        "export (submission.txt is what you submit to IMPHNEN):\n"
                                        "  ./jujurdongo.py export only up\n"
                                        "  ./jujurdongo.py export only judi\n"
                                        "  ./jujurdongo.py export cat=judi AND mc=200\n"
                                        "  ./jujurdongo.py export only up OR pending\n"
                                        "  ./jujurdongo.py export up AND score>3 AND country=id")
    ap.add_argument("cmd", nargs="?", help=", ".join(COMMANDS))
    ap.add_argument("args", nargs="*")
    ap.add_argument("--no-color", action="store_true")
    ap.add_argument("-v", "--verbose", action="store_true", help="verify: httpx command, per-domain detail, stderr")
    ap.add_argument("-q", "--quiet", action="store_true", help="interactive: skip banner/guide")
    g = ap.add_argument_group("httpx")
    g.add_argument("--httpx", help="path to projectdiscovery httpx")
    g.add_argument("--ss", action="store_true", help="screenshots -> data/screenshots/<domain>.png/.txt")
    g.add_argument("--st", type=int, help="screenshot timeout, seconds (default 20)")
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
    g = ap.add_argument_group("recheck (checks, default status [+ss with --ss])")
    g.add_argument("--asn", action="store_true", help="recheck: redo asn (team cymru)")
    g.add_argument("--ns", action="store_true", help="recheck: redo nameserver (doh)")
    g.add_argument("--reg", action="store_true", help="recheck: redo registrar (rdap)")
    g.add_argument("--no-status", action="store_true", help="recheck: skip the httpx pass (no target contact unless --ss)")
    ap.add_argument("--submission", choices=["up", "all", "unsubmitted"], help="submission.txt rows")
    ap.add_argument("-y", "--yes", action="store_true", help="config/kw reset: dont ask")
    return ap


def main():
    global COLOR
    a = build_parser().parse_args()
    if a.no_color:
        COLOR = False
    ok = load_config()
    for k, v in vars(a).items():
        if k in S and v not in (None, False, "", []):
            S[k], SRC[k] = v, "flag"
    S["yes"] = a.yes
    if not ok and a.cmd != "config":
        config_problems()
        sys.exit(c("[✗] ", "red") + "config.toml is broken. fix it or: ./jujurdongo.py config reset")
    if a.cmd and a.cmd != "config":
        config_problems(a.quiet)
    migrate_shots()
    if not a.cmd:
        return interactive(a.quiet)
    if a.cmd not in COMMANDS:
        sys.exit(f"unknown command '{a.cmd}'. commands: {', '.join(COMMANDS)}")
    if a.cmd == "recheck":
        a.args += [f"+{k}" for k in ("asn", "ns", "reg") if getattr(a, k)] + ["-status"] * a.no_status
    COMMANDS[a.cmd][0](a.args)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print()
    except RuntimeError as e:
        sys.exit(c("[!] ", "red") + str(e))
