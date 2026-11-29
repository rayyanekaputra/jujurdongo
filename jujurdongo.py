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
    if fresh and verify and "verify_domains" in globals():
        verify_domains(fresh)
    elif fresh:
        for d in fresh:
            out(f"  {c('+', 'green')} {d}")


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
    "add": (lambda a: cmd_add(a), "add + verify domains"),
    "ls": (cmd_ls, "list tracked domains [up|down|new|unsubmitted|<text>]"),
    "show": (cmd_show, "every field for one domain"),
    "mark": (lambda a: cmd_mark(a, True), "flag as submitted"),
    "unmark": (lambda a: cmd_mark(a, False), "undo mark"),
    "md": (cmd_md, "rebuild links.md / links.txt / submission.txt [up|all|unsubmitted]"),
}


def build_parser():
    ap = argparse.ArgumentParser(prog="jujurdongo.py", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", nargs="?", help=", ".join(COMMANDS))
    ap.add_argument("args", nargs="*")
    ap.add_argument("--no-color", action="store_true")
    ap.add_argument("-q", "--quiet", action="store_true", help="interactive: skip banner/guide")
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
