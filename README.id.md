# jujurdongo

[english](README.md) · [detail teknis](technicals.id.md)

tool kecil buat hackathon anti-judol imphnen. nyari domain judol dari certificate transparency log, ngecek masih hidup atau nggak pakai httpx, terus nyimpen semuanya di tracker yang siap buat disubmit.

```
ct log → skor keyword → httpx → enrich → cluster → tracker → links.md / links.txt → submitdongo
```

## setup

butuh python 3.11+ dan [httpx dari projectdiscovery](https://github.com/projectdiscovery/httpx).

```
uv venv && uv pip install -r requirements.txt
go install github.com/projectdiscovery/httpx/cmd/httpx@latest
```

## cara pakai

```
./jujurdongo.py          # mode interaktif, ketik help
./jujurdongo.py run      # pantau ct log + verify tiap 60 detik
./jujurdongo.py add situs.com
```

belum ada file yang ditulis sampe kamu export. di mode interaktif ketik `export`: masuk export mode, tambahin filter satu kata satu kata (`up`, `judi`, `mc=200`, `or`…), `ls` buat ngintip, `go` buat nulis. kalo udah tau maunya apa, sekali jalan:

```
./jujurdongo.py export only up
./jujurdongo.py export cat=judi AND mc=200
```

nama filenya ada timestamp wib: `submission-2026-11-30_14-05.txt` itu yang disubmit ke imphnen (hostname doang). `links-….md` tabel yang enak dibaca, `links-….txt` satu blok per domain isi semua field (asn, registrar, tracking id, screenshot…). export cuma baca tracker, jadi export ulang nggak verify ulang: jalanin `enrich` dulu buat ngisi yang kosong, `recheck` cuma kalo tracking id atau screenshot belum ada (`recheck <q> -status +ss` = screenshot doang, atau `recheck` doang di shell buat recheck mode). verify dulu, kalo nggak hasilnya kosong (nanti dikasih tau). setting ada di folder `config/`. ketik `config` di shell buat masuk config mode (health, settings, rules, warnings). keywords sama regex itu folder: tiap batch baru taruh aja `.txt` baru di `config/keywords/` atau `config/regex/`.

habis verify, baris yang hidup otomatis diisi asn, nameserver, registrar + tanggal dibuat, sama tracking id (ga/gtm/fb pixel). semua dari sumber gratis (team cymru, dns-over-https, rdap), nggak pakai api key. `enrich` buat ngisi yang kosong manual, `show <domain>` buat lihat, dan bisa difilter: `ls asn=tencent`.

`cluster` ngelompokin situs yang hidup jadi operator: domain beda yang tracking id atau favicon-nya sama. ip / nameserver yang sama cuma pendukung, nggak pernah nyambungin sendiri (aturan hackathon). jalanin habis enrich, `cluster c1` buat lihat satu. terus `export alive`, `./hackathon/submitdongo.py links-….txt` bikin semua seed (`--list` cuma nampilin, atau sebut seed-nya kalau mau sebagian) ke `submissions/<seed>/claims.json` + pdf dossier (bahasa, butuh texlive).

`summary` nampilin ringkasan tracker yang berwarna. `summary kw`, `infra`, `country`, `ct`, `domain`, `ip` sama `status` lebih detail, dan semuanya bisa difilter kayak `ls` (`summary ip judi`).

`ls` sama tabel export juga ada kolom country: situsnya ditujukan ke negara mana (bukan hostingnya di mana), ditebak dari judul halaman sama tld negara (`.id`, `.th`…). bisa difilter: `ls up and score>3 and country=id`. aturannya di `config/country/`, satu `<cc> <regex>` per baris, sama konsepnya: taruh `.txt` baru aja.

## aturan

jangan daftar, deposit, login, atau download apk di situs target. jangan buka situsnya manual juga, semua lewat httpx.
