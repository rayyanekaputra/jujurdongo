#!/usr/bin/env python3
"""submitdongo: formats a jujurdongo verbose links-*.txt into the official hackathon 303 files.

  ./hackathon/submitdongo.py exports/links-<stamp>.txt                 build every seed (pick=seed rows with live domains + claims)
  ./hackathon/submitdongo.py exports/links-<stamp>.txt --list          only list the seeds and what they claim
  ./hackathon/submitdongo.py exports/links-<stamp>.txt <seed> [seed…]  build just these seeds

just a formatter: no network, no httpx, no decisions. claims, clusters and the seed pick come
from jujurdongo's export. layout follows officials/contoh-submission.pdf (8 pages, bahasa).
needs pdflatex (texlive) for the pdf.
"""
import json
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
import unicodedata
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))  # repo root
import jujurdongo as jd  # noqa: E402

WIB = timezone(timedelta(hours=7))
BULAN = "Januari Februari Maret April Mei Juni Juli Agustus September Oktober November Desember".split()

AI_USED = ["deepseek-v4.1-flash", "claude-opus-5-5"]
DEEPSEEK_TODO = "deepseek-v4.1-flash dipakai buat formatting."
CLAUDE_LINE = "claude-opus-5-5 dipakai untuk membuat scraper bernama jujurdongo yang membaca CT log lewat sycamore."
TOOLS_USED = ["jujurdongo", "httpx (projectdiscovery)", "static-ct logs (sycamore)", "team cymru whois",
              "cloudflare doh", "rdap"]
MAX_CLUSTER = 20     # domains in cluster_claim + the cluster table (keeps page 2 and 4 on one page)

# item -> (points, dossier page, dasar klaim). pages are fixed by the layout below
ITEMS = {
    "EVID_BASIC": (1, 3, "Domain aktif + screenshot + ringkasan"),
    "EVID_ACTIVE": (1, 3, "Header HTTP, IP, ASN, permalink arsip"),
    "EVID_KEYWORD": (1, 3, "Kata kunci judi pada judul halaman"),
    "EVID_FINGERPRINT": (1, 3, "ASN, nameserver, registrar"),
    "KLASTER_SIG1": (1, 4, "Sinyal klaster: {links}"),
    "KLASTER_SIG2": (2, 4, "Sinyal dari {ncls} kelas: {cls}"),
    "KLASTER_3": (3, 4, "{size} domain, {ncls} kelas sinyal"),
    "KLASTER_10": (3, 4, "{live} domain aktif terverifikasi"),
    "ADS_AUDIT": (3, 6, "Pelacak: {tracking}"),
}
SECTION_PAGE = {"Blok klaim terstruktur": 2, "Bukti situs aktif": 3, "Klaster operator": 4,
                "Instrumen pembayaran": 5, "Jaringan iklan dan pelacak": 6, "Pemeriksaan lebih dalam": 7,
                "Laporan dan tindakan": 8}
TRACKER_NAME = [(r"^G-", "Google Analytics 4"), (r"^UA-", "Universal Analytics"), (r"^GTM-", "Google Tag Manager"),
                (r"^fb:", "Meta Pixel"), (r"^ym:", "Yandex Metrica")]


def conf():
    c = {"team": "rayyan.", "members": 1, "contact": "[PUT CONTACT EMAIL HERE]"}
    if (jd.ROOT / "config/submit.toml").is_file():
        c.update(tomllib.loads((jd.ROOT / "config/submit.toml").read_text()))
    return c


def load_links(path):
    rows = jd.parse_links(Path(path).read_text())
    if rows and "claims" not in rows[0]:
        sys.exit("✗ old links file (no claims). re-export with the current jujurdongo: ./jujurdongo.py export alive")
    return rows


def cluster_of(rows, seed):
    """seed row + the other rows of its cluster, one per registered domain (seed first)"""
    s = next((r for r in rows if r["domain"] == seed), None)
    if not s:
        sys.exit(f"✗ {seed} is not in this links file")
    if not s["cluster"]:
        return s, [s]
    seen, members = {s["registrable"]}, [s]
    for r in sorted(rows, key=lambda r: (r["status"][:2] != "up", r["domain"] != r["registrable"], r["domain"])):
        if r["cluster"] == s["cluster"] and r["registrable"] not in seen:
            seen.add(r["registrable"])
            members.append(r)
    return s, members


def wib_text(dt, short=False):
    m = BULAN[dt.month - 1]
    return f"{dt.day} {m[:3] if short else m} {dt.year} {dt:%H:%M} WIB" if short else \
        f"{dt.day} {m} {dt.year}, {dt:%H:%M} WIB"


def found_at(s):
    """when we last saw it live with proof: the screenshot time (found_at must be <= 24h before submit)"""
    p = jd.ROOT / s["shot"] if s["shot"] else None
    if p and p.is_file():
        return datetime.fromtimestamp(p.stat().st_mtime, WIB).replace(second=0, microsecond=0)
    return datetime.now(WIB).replace(second=0, microsecond=0)


def claim_list(s):
    return [x for x in s["claims"].split(",") if x in ITEMS]


def build_claims(s, members, cf, when):
    others = [m["domain"] for m in members[1:]][:MAX_CLUSTER - 1]
    return {"team": cf["team"], "seed_domain": s["registrable"] if s["domain"].startswith("www.") else s["domain"],
            "category_claim": "judol", "found_at": when.isoformat(),
            "claims": [{"item_code": x, "evidence_page": ITEMS[x][1]} for x in claim_list(s)],
            "cluster_claim": others, "tools_used": TOOLS_USED, "ai_used": AI_USED, "contact": cf["contact"]}


def claims_text(cj):
    """json like the example: one item per line inside claims, cluster_claim packed 3 per line"""
    head = {k: v for k, v in cj.items() if k not in ("claims", "cluster_claim", "tools_used", "ai_used", "contact")}
    lines = ["{"] + [f"  {json.dumps(k)}: {json.dumps(v)}," for k, v in head.items()]
    lines.append('  "claims": [')
    lines += [f"    {json.dumps(c)}" + ("," if i < len(cj["claims"]) - 1 else "") for i, c in enumerate(cj["claims"])]
    lines.append("  ],")
    cc = cj["cluster_claim"]
    lines.append('  "cluster_claim": [')
    for i in range(0, len(cc), 3):
        lines.append("    " + ", ".join(json.dumps(d) for d in cc[i:i + 3]) + ("," if i + 3 < len(cc) else ""))
    lines.append("  ],")
    tu = cj["tools_used"]
    lines.append('  "tools_used": [')
    for i in range(0, len(tu), 3):
        lines.append("    " + ", ".join(json.dumps(t) for t in tu[i:i + 3]) + ("," if i + 3 < len(tu) else ""))
    lines.append("  ],")
    for k in ("ai_used", "contact"):
        lines.append(f"  {json.dumps(k)}: {json.dumps(cj[k], ensure_ascii=False)}" + ("," if k != "contact" else ""))
    lines.append("}")
    text = "\n".join(lines) + "\n"
    assert json.loads(text) == cj
    return text


# --- latex ----------------------------------------------------------------
TEX_ESC = {"&": r"\&", "%": r"\%", "$": r"\$", "#": r"\#", "_": r"\_", "{": r"\{", "}": r"\}",
           "~": r"\textasciitilde{}", "^": r"\textasciicircum{}", "\\": r"\textbackslash{}", "·": r"$\cdot$",
           "→": r"$\rightarrow$", "×": r"$\times$", "–": "--", "—": "---"}


def tex(s):
    out = []
    for ch in str(s):
        if ch in TEX_ESC:
            out.append(TEX_ESC[ch])
        elif ord(ch) < 128 or ch in "äöüéèáíóúñçÄÖÜÉ":
            out.append(ch)
        else:
            a = unicodedata.normalize("NFKD", ch).encode("ascii", "ignore").decode()
            out.append(tex(a) if a else "?")
    return "".join(out)


def kv(rows):
    """2-col key/value table like the example"""
    body = "\n".join(rf"\textbf{{{tex(k)}}} & {v} \\" for k, v in rows)
    return "\n\n\\begin{tabularx}{\\linewidth}{@{}p{0.27\\linewidth}X@{}}\n" + body + "\n\\end{tabularx}\n"


def shot_box(n, s, what, when):
    p = jd.ROOT / s["shot"] if s["shot"] else None
    url = f"https://{s['domain']}/"
    if p and p.is_file():
        img = rf"\includegraphics[width=0.82\linewidth,height=0.30\textheight,keepaspectratio]{{{p.as_posix()}}}"
    else:
        img = r"\fcolorbox{gray}{gray!15}{\parbox[c][3cm][c]{0.8\linewidth}{\centering [ SCREENSHOT TIDAK TERSEDIA ]}}"
    return (rf"\begin{{center}}{img}\\[2pt]"
            rf"{{\small Screenshot {n:02d} | {tex(what)}}}\\"
            rf"{{\footnotesize URL: \texttt{{{tex(url)}}} | diambil {tex(wib_text(when, True))} | "
            rf"headless chrome via httpx, tanpa bar URL}}\end{{center}}" + "\n")


def raw_headers(s, limit=12):
    """status line + headers from the raw response jujurdongo saved next to the screenshot"""
    p = jd.ROOT / s["shot"] if s["shot"] else None
    t = p.with_suffix(".txt") if p else None
    if not t or not t.is_file():
        return []
    lines = []
    for ln in t.read_text(errors="replace").splitlines():
        if not ln.strip():
            if lines:
                break
            continue
        if re.match(r"(?i)(set-cookie|cookie|authorization)\s*:", ln):
            continue
        lines.append(ln.rstrip()[:95])
    return lines[:limit]


def kw_words(s):
    return [w.strip() for part in s["match"].split("·") for w in part.split(":", 1)[-1].split(",") if w.strip()]


def member_classes(m, s):
    cls = []
    if m["tracking"] or m["favicon"]:
        cls.append("konten")
    ips = s["cluster_ips"]
    if (m["ip"] and m["ip"].split(",")[0] in ips) or (m["nameserver"] and m["nameserver"] in s["cluster_ns"]):
        cls.append("infra")
    return ", ".join(cls) or "-"


def page(title, body):
    return rf"\section{{{title}}}" + "\n" + body + "\n\\newpage\n"


def build_tex(s, members, cj, cf, when, now):
    cl = claim_list(s)
    fill = {"links": s["cluster_links"].split(" ×")[0] if s["cluster_links"] else "-",
            "ncls": len(s["cluster_classes"].split(", ")) if s["cluster_classes"] else 0,
            "cls": s["cluster_classes"], "size": s["cluster_size"] or "1", "live": s["cluster_live"] or "0",
            "tracking": s["tracking"]}
    total = sum(ITEMS[x][0] for x in cl)
    seed = cj["seed_domain"]
    cluster_txt = (f"{s['cluster']} ({s['cluster_size']} domain terdaftar, {s['cluster_live']} aktif)"
                   if s["cluster"] else "tidak ada")
    title = s["title"] or "(tanpa judul)"
    words = kw_words(s)
    asn_short = re.sub(r"^(AS\d+)\s+", r"\1 (", s["asn"]) + ")" if s["asn"] else "-"
    T = []
    # page 1: cover
    claim_rows = "\n".join(rf"\texttt{{{tex(x)}}} & {tex(ITEMS[x][2].format(**fill))} & {ITEMS[x][0]} & Hal. {ITEMS[x][1]} \\"
                           for x in cl)
    summary = (f"Situs {seed} adalah situs judi daring dengan judul halaman \"{title}\". "
               f"Domain aktif saat diperiksa ({s['status']}) melalui httpx, dengan IP {s['ip'] or '-'} "
               f"({s['asn'] or 'ASN tidak diketahui'}). Domain ditemukan dari Certificate Transparency log "
               f"(sertifikat {s['cert_date'] or '-'}) dan dicocokkan dengan kata kunci judi ({', '.join(words) or '-'}). ")
    if s["cluster"]:
        summary += (f"Melalui ID pelacak yang sama, situs ini terhubung ke {int(s['cluster_size']) - 1} domain "
                    f"terdaftar lain yang diyakini dioperasikan entitas yang sama.")
    T.append(rf"""\begin{{center}}{{\large\bfseries HACKATHON 303 | BERANTAS WEB ILEGAL DI INDO}}\\
IMPHNEN | didukung AMD dan Netra Runtime\\[10pt]
{{\Huge\bfseries Dossier Temuan}}\\[4pt]{{\Large\texttt{{{tex(seed)}}}}}\end{{center}}
""" + kv([("Tim", tex(f"{cf['team']} ({cf['members']} anggota)")), ("Seed domain", rf"\texttt{{{tex(seed)}}}"),
          ("Kategori", "Judi daring"), ("Waktu temuan", tex(wib_text(when))), ("Waktu submit", tex(wib_text(now))),
          ("Klaster", tex(cluster_txt)), ("Klasifikasi data", "Publik (tidak ada data pribadi)")]) +
             rf"""\subsection*{{Ringkasan}}{tex(summary)}
\subsection*{{Klaim item dan poin}}
\begin{{tabularx}}{{\linewidth}}{{@{{}}lXrr@{{}}}}
\textbf{{item\_code}} & \textbf{{Dasar klaim}} & \textbf{{Poin}} & \textbf{{Bukti}} \\ \hline
{claim_rows}
\hline & \textbf{{Total klaim}} & \textbf{{{total}}} & \\
& \textbf{{Setelah cap 20 poin/klaster}} & \textbf{{{min(total, 20)}}} & \\
\end{{tabularx}}
\subsection*{{Pernyataan integritas}}
\begin{{itemize}}\setlength\itemsep{{0pt}}
\item Seluruh bukti diambil otomatis (httpx) dari situs apa adanya. Tidak ada temuan yang dipotong atau disembunyikan.
\item Screenshot tidak diedit. Tim tidak login, tidak mendaftar, tidak deposit, dan tidak mengunduh APK.
\item Tidak ada data pribadi di dossier ini.
\item {{}}{tex(DEEPSEEK_TODO)}
\item {{}}{tex(CLAUDE_LINE)}
\end{{itemize}}
\newpage
""")
    # page 2: claims.json
    T.append(page("Blok klaim terstruktur (claims.json)",
                  "Blok berikut disalin persis dari claims.json yang dikirim bersama dossier.\n"
                  "{\\footnotesize\\begin{verbatim}\n" + claims_text(cj) + "\\end{verbatim}}\n" +
                  (rf"{{\footnotesize Klaim klaster dibatasi {MAX_CLUSTER - 1} domain karena keterbatasan ruang "
                   rf"dokumen. Anggota klaster lengkap ({tex(s['cluster_size'])} domain) memakai sinyal yang sama.}}"
                   if s["cluster"] and int(s["cluster_size"]) > MAX_CLUSTER else "")))
    # page 3: live + judol elements
    hdr = raw_headers(s)
    p3 = ("Data berikut adalah hasil pengambilan tim (httpx) pada waktu yang tercatat.\n" +
          ("{\\footnotesize\\begin{verbatim}\n$ httpx (respons mentah, header)\n" + "\n".join(hdr) +
           "\n\\end{verbatim}}\n" if hdr else "") +
          kv([("Status", tex(s["status"])), ("IP publik", tex(s["ip"] or "-")), ("ASN", tex(asn_short)),
              ("Nameserver", tex(s["nameserver"] or "-")), ("Registrar", tex(s["registrar"] or "-")),
              ("CNAME", tex(s["cname"] or "-")), ("Permalink arsip", tex(s["archive"] or "belum ada"))]) +
          shot_box(1, s, "halaman utama", when) +
          "\\section{Elemen judi daring yang terverifikasi}\n" +
          kv([("Judul halaman", tex(f"\"{title}\"")), ("Kata kunci", tex(", ".join(words) or "-")),
              ("Kategori", "judi (judul halaman cocok dengan kata kunci judi)"),
              ("Sumber", "judul diambil dari respons HTTP mentah, bukan dari screenshot")]))
    T.append(page("Bukti situs aktif saat diperiksa", p3))
    # page 4: cluster
    if s["cluster"]:
        rows = "\n".join(rf"\texttt{{{tex(m['domain'])}}} & {tex(m['favicon'] or '-')} & "
                         rf"{{\scriptsize\raggedright\ttfamily {tex(m['tracking'] or '-')}}} & {tex(member_classes(m, s))} \\"
                         for m in members[:MAX_CLUSTER])
        p4 = (f"Pengelompokan memakai kelas sinyal: {tex(s['cluster_classes'])}. Domain hanya dihubungkan oleh "
              "sinyal kuat (ID pelacak, hash favicon). Tidak ada klaster yang dibentuk dari sinyal lemah saja.\n\n"
              "{\\small\\begin{tabularx}{\\linewidth}{@{}lp{1.6cm}Xp{2.3cm}@{}}\n"
              "\\textbf{Domain} & \\textbf{Favicon mmh3} & \\textbf{Tracker ID} & \\textbf{Kelas sinyal} \\\\ \\hline\n"
              + rows + "\n\\end{tabularx}}\n\n" +
              kv([("Sinyal penghubung", tex(s["cluster_links"].replace(" · ", ", ") or "-")),
                  ("SAN sertifikat", "tidak diperiksa, tidak diklaim"),
                  ("NS pair", tex(s["cluster_ns"].split(" · ")[0].replace(",", ", ") if s["cluster_ns"] else "tidak ada yang dipakai bersama")),
                  ("IP bersama (non-CDN)", tex(s["cluster_ips"] or "tidak ada"))]) +
              "{\\footnotesize Peringatan metodologis: NS pair dan IP dipakai sebagai sinyal kelas lemah, bukan "
              "bukti tunggal. Klaster ini berdiri karena ID pelacak/favicon yang sama.}\n")
    else:
        p4 = "Tidak ada klaster yang diklaim untuk seed ini.\n"
    T.append(page("Klaster operator", p4))
    # page 5: payment
    T.append(page("Instrumen pembayaran (halaman deposit publik)",
                  "Tidak diperiksa, tidak diklaim. Halaman deposit umumnya memerlukan akun, dan tim tidak "
                  "mendaftar, login, atau deposit pada situs target.\n"))
    # page 6: ads, redirect, legal
    trk = [t.strip() for t in s["tracking"].split(",") if t.strip()]
    named = [(next((n for p, n in TRACKER_NAME if re.match(p, t)), "Pelacak"), tex(t)) for t in trk]
    redir = s["status"].startswith("redirected")
    T.append(page("Jaringan iklan dan pelacak",
                  (kv(named) if named else "Tidak ada ID pelacak yang terdeteksi.\n") +
                  "{\\footnotesize ID diekstrak dari isi halaman oleh httpx (-er). Isi halaman tidak disimpan.}\n"
                  "\\section{Rantai pengalihan}\n" +
                  (tex(s["status"]) if redir else
                   "Tidak ada pengalihan ke host lain yang terdeteksi (httpx mengikuti redirect). Tidak diklaim.") +
                  "\n\\section{Klaim legal yang tercantum}\nTidak diperiksa, tidak diklaim.\n"))
    # page 7: deep
    T.append(page("Pemeriksaan lebih dalam",
                  "Tidak dilakukan, tidak diklaim. Mengakses berkas seperti .env, .git, log, atau backup database "
                  "tanpa izin adalah akses tidak sah, sehingga tim tidak melakukannya.\n"))
    # page 8: actions, effect, closing
    T.append(rf"""\section{{Laporan dan tindakan yang sudah dijalankan}}
Belum ada laporan abuse yang dikirim untuk seed ini. Tidak diklaim.
\section{{Status efek pada saat submit}}
{kv([("DNS", "Aktif, situs merespons saat diperiksa. Belum NXDOMAIN."), ("Blokir", "Belum diperiksa dari jaringan Indonesia. Tidak diklaim.")])}
\section{{Catatan penutup}}
Pekerjaan yang sengaja tidak dilakukan dan tidak diklaim: halaman deposit, pemeriksaan APK, dan akses ke berkas
server. Artefak mentah (respons HTTP, screenshot resolusi penuh) tersedia bila panitia memerlukan.

\textbf{{Pernyataan penutup.}} Kami menyatakan seluruh bukti dalam dossier ini diambil langsung dari situs dan
dilampirkan lengkap, tanpa ada temuan yang dipotong atau diubah.

\vspace{{6pt}}{tex(cf['team'])} | {tex(cf['contact'])} | {tex(wib_text(now).split(',')[0])}
""")
    return PREAMBLE.replace("@HEAD@", tex(seed)).replace("@TEAM@", tex(cf["team"])) + "".join(T) + "\\end{document}\n"


PREAMBLE = r"""\documentclass[10pt,a4paper]{article}
\usepackage[T1]{fontenc}
\usepackage[utf8]{inputenc}
\usepackage{lmodern}
\usepackage[margin=2cm,headheight=14pt]{geometry}
\usepackage{fancyhdr,tabularx,graphicx,xcolor}
\setlength\parindent{0pt}\setlength\parskip{4pt}
\pagestyle{fancy}\fancyhf{}
\lhead{@HEAD@}\rhead{Tim @TEAM@}
\lfoot{\small Hackathon 303 | IMPHNEN | IMPHNEN 2026}\rfoot{\small Halaman \thepage{} / 8}
\renewcommand{\headrulewidth}{0.4pt}
\begin{document}
"""


def check_pages(pdf):
    """every section must sit on its fixed page, or evidence_page lies"""
    if not shutil.which("pdftotext"):
        return []
    bad = []
    for title, n in SECTION_PAGE.items():
        txt = subprocess.run(["pdftotext", "-f", str(n), "-l", str(n), str(pdf), "-"],
                             capture_output=True, text=True).stdout
        if title not in " ".join(txt.split()):
            bad.append(f"{title} not on page {n}")
    return bad


def write(seed, rows, cf, now=None):
    s, members = cluster_of(rows, seed)
    if s["category"] != "judi":
        sys.exit(f"✗ {seed} is not category judi. submitting it risks -2")
    now = now or datetime.now(WIB).replace(second=0, microsecond=0)
    when = found_at(s)
    cj = build_claims(s, members, cf, when)
    d = jd.ROOT / "submissions" / cj["seed_domain"]
    d.mkdir(parents=True, exist_ok=True)
    (d / "claims.json").write_text(claims_text(cj))
    texsrc = build_tex(s, members, cj, cf, when, now)
    (d / f"{cj['seed_domain']}.tex").write_text(texsrc)
    if not shutil.which("pdflatex"):
        print(f"! pdflatex missing: wrote {d}/claims.json + .tex only (sudo apt install texlive-latex-recommended "
              "texlive-fonts-recommended lmodern)")
        return d
    with tempfile.TemporaryDirectory() as tmp:
        r = subprocess.run(["pdflatex", "-interaction=nonstopmode", "-halt-on-error", "-output-directory", tmp,
                            str(d / f"{cj['seed_domain']}.tex")], capture_output=True, text=True,
                           stdin=subprocess.DEVNULL)
        pdf = Path(tmp) / f"{cj['seed_domain']}.pdf"
        if r.returncode or not pdf.is_file():
            tail = "\n".join(r.stdout.splitlines()[-15:])
            sys.exit(f"✗ pdflatex failed for {seed}:\n{tail}")
        bad = check_pages(pdf)
        if bad:
            sys.exit(f"✗ layout broke, evidence_page would be wrong: {'; '.join(bad)}")
        shutil.move(str(pdf), d / f"{cj['seed_domain']}.pdf")
    print(f"✓ {d}/claims.json + {cj['seed_domain']}.pdf · {len(cj['claims'])} items · "
          f"{sum(ITEMS[x['item_code']][0] for x in cj['claims'])} pts (cap 20) · "
          f"found_at {when:%Y-%m-%d %H:%M}")
    return d


def list_seeds(rows):
    seeds = [r for r in rows if r["pick"] == "seed"]
    if not seeds:
        return print("no seeds in this file. run ./jujurdongo.py cluster, then export alive")
    print(f"  {'SEED'.ljust(34)} {'CLUSTER':>7} {'LIVE':>5} {'PTS':>4}  SHOT  CLAIMS")
    for r in sorted(seeds, key=lambda r: -int(r["cluster_size"] or 0)):
        pts = sum(ITEMS[x][0] for x in claim_list(r))
        shot = "✓" if r["shot"] and (jd.ROOT / r["shot"]).is_file() else "·"
        print(f"  {r['domain'][:34].ljust(34)} {r['cluster_size']:>7} {r['cluster_live']:>5} {pts:>4}  {shot:^4}  "
              f"{r['claims'].replace(',', ' ')}")
    print("  no shot = no EVID_BASIC: ./jujurdongo.py recheck <seed> --ss · then export again")


def auto_seeds(rows):
    """pick=seed rows worth submitting: cluster has live domains and the seed claims something."""
    return [r["domain"] for r in sorted(rows, key=lambda r: -int(r["cluster_size"] or 0))
            if r["pick"] == "seed" and int(r["cluster_live"] or 0) > 0 and claim_list(r)]


def main(argv):
    if not argv or argv[0] in ("-h", "--help"):
        return print(__doc__)
    rows = load_links(argv[0])
    if argv[1:] == ["--list"]:
        return list_seeds(rows)
    seeds = argv[1:]
    if not seeds:
        list_seeds(rows)
        seeds = auto_seeds(rows)
        if not seeds:
            return
        print(f"building {len(seeds)} seeds: {' '.join(seeds)}")
    cf = conf()
    for seed in seeds:
        write(seed.lower().strip(), rows, cf)


if __name__ == "__main__":
    main(sys.argv[1:])
