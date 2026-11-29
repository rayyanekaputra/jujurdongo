#!/usr/bin/env python3
"""Tiny judol notetaker -> judol.md

  ./judol.py                                  interactive mode (just paste)
  ./judol.py add situs1.com situs2.net ...   add domains (status auto-checked)
  ./judol.py recheck                          re-check every domain in the table
"""
import sys, re, urllib.request, ssl
from datetime import datetime
from pathlib import Path

MD = Path(__file__).with_name("judol.md")
HEADER = "| domain | site name | status | last checked |\n|---|---|---|---|\n"


def clean(d):
    d = re.sub(r"^https?://", "", d.strip().lower()).split("/")[0]
    return d.removeprefix("www.")


def site_name(d):
    return d.split(".")[0]


def check(d):
    ctx = ssl._create_unverified_context()
    for scheme in ("https", "http"):
        try:
            req = urllib.request.Request(f"{scheme}://{d}", headers={"User-Agent": "Mozilla/5.0"})
            urllib.request.urlopen(req, timeout=8, context=ctx)
            return "up"
        except urllib.error.HTTPError as e:
            if e.code < 500:
                return "up"  # server answered (403 etc.)
        except Exception:
            pass
    return "down"


def load():
    rows = {}
    if MD.exists():
        for line in MD.read_text().splitlines()[2:]:
            cells = [c.strip() for c in line.strip("|").split("|")]
            if len(cells) == 4:
                rows[cells[0]] = cells
    return rows


def save(rows):
    body = "".join(f"| {' | '.join(r)} |\n" for r in rows.values())
    MD.write_text(HEADER + body)


def upsert(rows, d):
    now = datetime.now().strftime("%Y-%m-%d %H:%M")
    s = check(d)
    rows[d] = [d, site_name(d), s, now]
    print(f"{s:4}  {d}")


def interactive(rows):
    print("paste domains (space/newline separated). 'recheck' = recheck all, Ctrl+D / 'q' = quit")
    while True:
        try:
            line = input("judol> ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            break
        if line in ("q", "quit", "exit"):
            break
        if line == "recheck":
            for d in list(rows):
                upsert(rows, d)
        else:
            for d in line.replace(",", " ").split():
                if (d := clean(d)):
                    upsert(rows, d)
        save(rows)  # save after every line so nothing is lost


def main():
    rows = load()
    if len(sys.argv) < 2:
        return interactive(rows)
    cmd, args = sys.argv[1], sys.argv[2:]
    if cmd == "add":
        for d in args:
            upsert(rows, clean(d))
    elif cmd == "recheck":
        for d in list(rows):
            upsert(rows, d)
    else:
        sys.exit(__doc__)
    save(rows)


if __name__ == "__main__":
    main()
