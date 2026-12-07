# jujurdongo

![jujurdongo overview](docs/overview.gif)

[english](README.md) · [detail teknis](technicals.id.md)

tool kecil buat hackathon anti-judol imphnen. nyari domain judol dari certificate transparency log, ngecek masih hidup atau nggak pakai httpx, terus nyimpen semuanya di tracker yang siap buat disubmit.

```
ct log → skor keyword → httpx → enrich → cluster → tracker → links.md / links.txt → submitdongo
```

## setup

butuh [uv](https://docs.astral.sh/uv/) (python 3.11+) dan [httpx dari projectdiscovery](https://github.com/projectdiscovery/httpx).

```
git clone <repo ini> && cd jujurdongo
uv sync
go install github.com/projectdiscovery/httpx/cmd/httpx@latest
```

harus httpx dari **projectdiscovery** (yang go). `pip install httpx` itu http client python yang namanya sama, jujurdongo ngecek dan nolak. nggak punya go? ambil binary dari release github mereka. tanpa httpx dia pakai cek urllib seadanya.

cuma satu file, jadi bisa juga download `jujurdongo.py` doang terus `./jujurdongo.py`: uv yang install `cryptography` sendiri. nggak ada uv? `pip install cryptography` terus `python3 jujurdongo.py`. dia bikin `data/` sama `config/` di sebelahnya.

## cara pakai

perintahnya sama aja: ketik di shell, atau taruh setelah `./jujurdongo.py`. belum ada file yang ditulis sampe kamu export.

### mode interaktif

```
./jujurdongo.py          # banner, quick guide, prompt. ketik help
jujurdongo> ct start     # pantau ct log di background
jujurdongo> verify       # httpx ke hasil ct
jujurdongo> ls up
jujurdongo> export       # export mode
jujurdongo> q
```

`export` doang buka export mode: tambahin filter satu kata satu kata (`up`, `judi`, `mc=200`, `or`…), `ls` buat ngintip, `go` buat nulis. `config` sama `recheck` juga punya mode sendiri. tab buat autocomplete, `help <cmd>` buat penjelasan.

### mode inline

satu perintah, terus balik ke shell kamu. enak buat script sama cron.

![usage](docs/usage.gif)

```
./jujurdongo.py run      # pantau ct log + verify tiap 60 detik
./jujurdongo.py add situs.com
./jujurdongo.py ls up
./jujurdongo.py export only up
./jujurdongo.py export cat=judi AND mc=200
```

![export](docs/export.gif)

filenya masuk `exports/` dengan timestamp wib: `submission-2026-11-30_14-05.txt` itu yang disubmit ke imphnen (hostname doang). `links-….md` tabel yang enak dibaca, `links-….txt` satu blok per domain isi semua field (asn, registrar, tracking id, screenshot…). export cuma baca tracker, jadi export ulang nggak verify ulang: jalanin `enrich` dulu buat ngisi yang kosong, `recheck` cuma kalo tracking id atau screenshot belum ada (`recheck <q> -status +ss` = screenshot doang, atau `recheck` doang di shell buat recheck mode). verify dulu, kalo nggak hasilnya kosong (nanti dikasih tau). setting ada di folder `config/`. ketik `config` di shell buat masuk config mode (health, settings, rules, warnings). keywords sama regex itu folder: tiap batch baru taruh aja `.txt` baru di `config/keywords/` atau `config/regex/`.

habis verify, baris yang hidup otomatis diisi asn, nameserver, registrar + tanggal dibuat, sama tracking id (ga/gtm/fb pixel). semua dari sumber gratis (team cymru, dns-over-https, rdap), nggak pakai api key. `enrich` buat ngisi yang kosong manual, `show <domain>` buat lihat, dan bisa difilter: `ls asn=tencent`.

`cluster` ngelompokin situs yang hidup jadi operator: domain beda yang tracking id atau favicon-nya sama. ip / nameserver yang sama cuma pendukung, nggak pernah nyambungin sendiri (aturan hackathon). jalanin habis enrich, `cluster c1` buat lihat satu. terus `export alive`, `./hackathon/submitdongo.py exports/links-….txt` bikin semua seed (`--list` cuma nampilin, atau sebut seed-nya kalau mau sebagian) ke `submissions/<seed>/claims.json` + pdf dossier (bahasa, butuh texlive).

`summary` nampilin ringkasan tracker yang berwarna. `summary kw`, `infra`, `country`, `ct`, `domain`, `ip` sama `status` lebih detail, dan semuanya bisa difilter kayak `ls` (`summary ip judi`).

`ls` sama tabel export juga ada kolom country: situsnya ditujukan ke negara mana (bukan hostingnya di mana), ditebak dari judul halaman sama tld negara (`.id`, `.th`…). bisa difilter: `ls up and score>3 and country=id`. aturannya di `config/country/`, satu `<cc> <regex>` per baris, sama konsepnya: taruh `.txt` baru aja.

## aturan

jangan daftar, deposit, login, atau download apk di situs target. jangan buka situsnya manual juga, semua lewat httpx.

## keamanan

pass httpx biasa nggak pernah jalanin javascript. screenshot (`ss`, default mati) beda: halaman target dirender di chrome headless, jadi **javascript situsnya jalan di mesin kamu** (di dalam browser). situs judol itu nggak jelas. pakai `ss` buat set yang udah difilter aja, update chrome, dan kalo peduli jalanin di vm, firejail, atau lewat `--proxy`.

enrich ngirim ip target ke team cymru, domain target ke provider dns-over-https dan registry rdap. nggak pernah ke situs targetnya.

## hackathon

dibikin buat hackathon 303 (imphnen, anti-judol, des 2026), solo sebagai tim `rayyan.`, dapet peringkat #136. semua yang cuma dibutuhin hackathon itu ada di `hackathon/`: `submitdongo.py` ngubah export jadi `claims.json` + pdf dossier resmi, `submission.md` ringkasan aturannya, `officials/` dokumen dari panitia. toolnya sendiri nggak butuh semua itu. `poc/` isinya script sebelum hackathon.

## lisensi

mit, lihat [LICENSE](LICENSE). file di `hackathon/officials/` itu dokumen panitia, nggak termasuk.
