# technicals

bagian nerd-nya. versi singkatnya ada di [README.id.md](README.id.md). versi english: [technicals.md](technicals.md).

## cara kerjanya

1. **ct:** baca sertifikat baru dari static-ct tiled log (c2sp.org/static-ct-api). crt.sh sering down, censys/merklemap bayar, jadi langsung aja ke log-nya. penjelasan lengkapnya ada di [detail ct](#detail-ct). defaultnya dia milih shard let's encrypt yang nyakup sekarang + 75 hari dari log list-nya chrome, soalnya di situ sertifikat baru masuk.
2. **scoring:** tiap hostname di sertifikat dikasih skor dari keyword dan regex yang kena. yang skornya ≥ `min_score` masuk ke `data/candidates.csv`.
3. **verify:** kandidat pending dicek pakai httpx dari projectdiscovery. dapetnya status code, redirect ke mana, ip, cname, judul halaman, sama tracking id (ga/gtm/fb pixel).
4. **enrich:** baris yang jawab diisi asn (team cymru), nameserver (dns-over-https) dan registrar + tanggal dibuat (rdap). gratis semua, nggak pakai key. lihat [detail enrich](#detail-enrich).
5. **cluster:** `cluster` (manual, habis enrich) ngelompokin baris yang hidup jadi operator dari tracking id / favicon yang sama, ip/ns cuma pendukung. lihat [detail cluster](#detail-cluster).
6. **tracker:** hasilnya masuk `data/tracker.csv`, ini sumber kebenarannya. `links.md`, `links.txt` dan `submission.txt` cuma ditulis pas kamu jalanin `export`. `export` doang di shell buka export mode (satu kata filter per baris, jumlah baris live, `ls` / `undo` / `reset` / `or` / `go` / `q`); `export <filter>` langsung nulis (`only up`, `cat=judi AND mc=200`, AND duluan sebelum OR). nama file dikasih stempel `links-YYYY-MM-DD_HH-MM.md` dst. (wib); `submission-….txt` itu yang disubmit ke imphnen.

semuanya satu file, `jujurdongo.py`. dependency runtime cuma stdlib, `cryptography`, sama binary httpx.

## command

```
./jujurdongo.py                      shell interaktif (banner, cek deps + config, prompt)
./jujurdongo.py run                  ct + verify batch barengan
./jujurdongo.py ct                   cuma mantau ct log
./jujurdongo.py pending [n]          kandidat yang nunggu verify
./jujurdongo.py verify               httpx ke semua yang pending
./jujurdongo.py add <domain...>      tambah + verify manual (url juga boleh, nanti dibersihin)
./jujurdongo.py recheck [filter] [+cek -cek]   ulang cek, nimpa isi tracker. cek: +status (default) +ss +asn +ns +reg +all
                                              misal recheck up +ss · recheck judi -status +asn (cli: --asn --ns --reg --no-status)
                                              `recheck` doang di shell = recheck mode (filter + cek, terus go)
./jujurdongo.py enrich [all] [filter] isi asn, nameserver, registrar (jalan otomatis habis verify juga)
./jujurdongo.py cluster [c1]         kelompokin operator dari tracking id / favicon yang sama, nulis cluster id · c1 = anggotanya
./jujurdongo.py ls [filter]          filter sama kayak export (up, score>=6, match=gacor, judi or pending…) atau <teks>; skor, country, keyword yang kena, dan infra (asn · registrar · umur domain) ikut tampil
./jujurdongo.py show <domain>        semua kolom buat satu domain
./jujurdongo.py summary [kind] [f]   ringkasan berwarna. kind: status (bar), kw (hits/up% per keyword, buat nyari noise), infra (asn, registrar, umur, tracking id yang dipake bareng), country (+ judul teratas yang nggak ada country-nya), ct (kandidat per hari, 24 jam terakhir), domain (tld, sub, keluarga nama), ip (baris per ip, ip non-cdn yang dipake bareng di atas). filter sama kayak ls; summary all <f> maksa jadi filter
./jujurdongo.py mark / unmark <d...> tandain udah disubmit
./jujurdongo.py export [filter]      tulis links-*.md/.txt + submission-*.txt yang distempel (md = alias)
./jujurdongo.py config [...]         show | check | save | reset [toml|kw|re|country] [-y]
./jujurdongo.py kw [...]             show | add | rm | re | test | save | reset
./jujurdongo.py deps | about
./jujurdongo.py clear [all|tracker|cands|state|shots|ss] [-y]   hapus data lokal (config/ aman)
```

di shell kamu juga bisa langsung paste domain, pakai `ct start` / `ct stop` / `ct status` buat jalanin ct di background, dan `set <key> <value>` buat setting sesi. tab completion jalan.

## file

| path | isinya |
|---|---|
| `config/config.toml` | setting |
| `config/keywords/*.txt` | keyword biasa plus bobotnya. satu file per batch, semua digabung |
| `config/regex/*.txt` | pola regex, sama konsepnya |
| `config/country/*.txt` | aturan negara `<cc> <regex>` buat judul halaman, sama konsepnya |
| `data/tracker.csv` | tracker, sumber kebenaran |
| `data/candidates.csv` | hit dari ct, cuma ditambahin (append only) |
| `data/state.json` | log ct mana dan berhenti di mana, biar bisa lanjut pas restart |
| `data/rdap.json` | cache bootstrap rdap iana (tld → server rdap), refresh seminggu sekali |
| `data/screenshots/` | `<domain>.png` + `<domain>.txt` (raw http response) |
| `links.md` / `links.txt` | digenerate, jangan diedit. md = tabel enak dibaca, txt = satu blok per domain isi semua field (baris `key  value`, `-` = kosong) |
| `submission.txt` | hostname doang, satu per baris |
| `hackathon/submitdongo.py` | ngeformat `links-*.txt` jadi `claims.json` + pdf dossier, lihat [submitdongo](#submitdongo) |
| `submissions/` | hasil submitdongo (di-gitignore) |
| `config/submit.toml` | tim + kontak buat submitdongo (di-gitignore) |

`data/` dan file yang digenerate itu di-gitignore. `config/` di-commit.

## config

`config/config.toml` punya lima bagian: `[ct]`, `[httpx]`, `[scoring]`, `[enrich]`, `[output]`. tiap field ada contoh alternatifnya (dikomen) di file-nya langsung.

yang belakangan menang: default bawaan, terus `config.toml`, terus flag cli, terus `set` di shell. `config` nunjukin tiap nilai asalnya dari mana.

- `config save` nulis setting sekarang balik ke file, komen dan rata-kanannya tetap aman.
- `config reset` nanya dulu, nyalin file lama ke `config/*.bak`, baru nulis default. `-y` buat skip pertanyaannya. bisa reset satu file aja pakai `config reset toml`, `kw` atau `re`.
- cek config jalan tiap start. di shell muncul kotak di bawah cek deps. command lain cuma print warning dan error. key atau baris yang salah di-skip pakai warning. file toml yang nggak bisa diparse bikin script berhenti, kecuali buat `config` sendiri biar kamu masih bisa reset.

## scoring

- strong kena: +3, weak kena: +1, noise kena: skornya jadi 0.
- baris `keywords.txt` formatnya `<bobot> <kata>`: 3 strong, 1 weak, 0 noise. katanya substring biasa, nggak peduli huruf besar kecil.
- baris `regex.txt` formatnya `<jenis> <pola>`, jenisnya `strong`, `weak`, `noise` atau `title`. pola title dicocokin ke judul halaman, kalau kena kategorinya jadi `judi`.
- kalau file-nya ada, dia **ngeganti** default bawaan, bukan nambahin. jadi hapus satu baris beneran ngilangin pola itu. kalau file-nya nggak ada, balik ke default.
- `kw add/rm/re` ngedit di memori dan langsung kepakai, bahkan pas ct lagi jalan di background. `kw save` nulis ke disk. `kw test <domain>` nunjukin skor dan pola mana aja yang kena.
- `--kw`, `--kw-weak` dan `--kw-file` nambahin ekstra buat satu kali jalan.
- ganti pola nggak bikin kandidat lama diskor ulang.
- false positive yang udah ketahuan: `hototools.jp` (toto), `slot-manager.com`, subdomain dev `.rtp.`, `*.chatgpt.site` (sloth).

## country

situsnya **ditujukan** ke negara mana, bukan hostingnya di mana atau siapa yang jalanin. situs judol di server kamboja yang judulnya "situs gacor terpercaya" ya buat orang indonesia.

- aturannya di `config/country/*.txt` (`[scoring] country`), digabung kayak keywords/regex. `base.txt` yang buat diedit (`config reset country`), `chatgpt.txt` list gede hasil generate (udah dibersihin: nggak ada kata inggris umum, nggak ada kata yang dipakai id sama my barengan).
- tiap baris `<cc> <regex>`, dicocokin ke judul halaman, nggak peduli huruf besar kecil. satu **baris** yang kena = satu vote, mau berapa kata pun yang kena di baris itu. jadi negara yang listnya lebih panjang nggak otomatis menang.
- tld negara nambah satu vote (`co.id` dihitung `.id`). tld yang dipakai kayak tld umum (`.io .co .me .tv .cc .ai .gg …`) nggak dihitung.
- vote terbanyak menang. kalau seri tampil dua-duanya (`ID/MY`), dan `country=id` maupun `country=my` sama-sama kena. nggak ada vote = `·`.
- dihitung tiap kali ditampilin (`country()`), nggak disimpan di tracker. jadi ngedit aturan langsung ngaruh ke semua baris, dan baris langsung dapet country begitu verify udah ngambil judulnya.
- filter: `country=id`, `country=id,my` (salah satu), `country=none`. tampil di `ls`, tabel export, `show <domain>` (plus kata apa aja yang nge-vote) dan `kw test`.

## detail ct

- satu tile isinya 256 entry. tile yang belum penuh diambil sebagai `.p/<width>`. ngambilnya berurutan satu-satu, dan pas tes live itu masih kekejar, sekitar 70 hit/menit.
- `backfill` (default 4 tile) cuma dipakai pas pertama banget jalan. setelah itu lanjut dari `data/state.json`. `--from-tip` loncat ke ujung log.
- nama yang udah pernah dilihat cuma disimpan di memori, maksimal 2 juta. dedupe antar restart diurus `candidates.csv`.
- kandidat dihitung pending kalau ada di `candidates.csv`, skornya minimal `min_score`, dan belum masuk tracker.
- `verify` masukin semuanya ke tracker sebagai `pending` dulu, baru httpx jalan per 200. kalau distop di tengah, sisanya tetep `pending` di tracker: `verify` (atau `run`) berikutnya ikut ngambil itu, setelah yang baru. `pending` nampilin satu total, dipecah jadi new from ct + left from a stopped verify. outputnya: header (`verify: 312 new + 5788 left from a stopped verify → 31 batches of 200`), `[i/N]` per batch plus eta mulai batch 2, hitungan status per batch, terus baris total plus waktunya.

di bawah ini walkthrough lengkap gimana jujurdongo ngubah certificate transparency log jadi daftar domain: ct log itu apa, sycamore itu apa, cara query pakai curl, dan persisnya gimana tile binary-nya diparse. semua contoh di bawah output asli dari `mon.sycamore.ct.letsencrypt.org/2027h1/`, diambil 2026-11-29.

kodenya di `jujurdongo.py`: `pick_log`, `tree_size`, `tile_path`, `fetch_tile`, `parse_tile`, `cert_names`, `CT.handle_tile`, `CT.run`.

### gambaran besarnya

```
 ┌─────────────────────────────┐
 │ CA: let's encrypt, google,  │   situs judol minta sertifikat https gratis
 │ sectigo, …                  │
 └──────────────┬──────────────┘
                │ POST sertifikatnya (wajib masuk log, kalau nggak ditolak browser)
                ▼
 ┌──────────────────────────────────────────────┐
 │ log.sycamore.ct.letsencrypt.org/2027h1/      │   sisi tulis (submission_url)
 │ nomor entry berikutnya, tanda terima (sct)   │   cuma CA yang ngobrol ke sini
 └──────────────┬───────────────────────────────┘
                │ entry-nya ditambahin
                ▼
 ┌──────────────────────────────────────────────┐
 │ log-nya sendiri: checkpoint + tile           │   satu dataset, ~1,5 miliar entry
 └──────────────┬───────────────────────────────┘
                │ disajikan sebagai file statis biasa
                ▼
 ┌──────────────────────────────────────────────┐
 │ mon.sycamore.ct.letsencrypt.org/2027h1/      │   sisi baca (monitoring_url)
 │ checkpoint · tile/data/… · issuer/…          │   semua orang baca di sini, termasuk kita
 └──────────────┬───────────────────────────────┘
                │
                │        ┌───────────────────────────────────────────────┐
                │        │ www.gstatic.com/ct/log_list/v3/               │
                │        │ all_logs_list.json (daftar log punya chrome)  │
                │        └──────────────────────┬────────────────────────┘
                │                               │ dibaca sekali pas ct start: pick_log()
                │                               │ let's encrypt + usable + nyakup now+75d
                │                               │ → ambil monitoring_url-nya
                │                               │ (di-skip kalau `mon` diisi di config)
                ▼                               ▼
 ┌────────────────────────────────────────────────────────────────────────────┐
 │ jujurdongo ct                                                              │
 │                                                                            │
 │  1. GET checkpoint ────────────► size (baris 2)                            │
 │  2. pos dari data/state.json (atau size − backfill tile)                   │
 │  3. selama pos < size:                                                     │
 │       GET tile/data/<tile_path(pos//256)>[.p/<width>]                      │
 │       parse_tile ─► (timestamp, cert der) × 256                            │
 │       cert_names ─► hostname dari san + cn                                 │
 │       seen set ───► skip nama yang udah dilihat sesi ini                   │
 │       score ──────► keyword + regex                                        │
 │       ≥ min_score dan baru ─► tambah ke data/candidates.csv                │
 │       simpan pos ─► data/state.json                                        │
 │  4. tidur `interval`, balik ke 1                                           │
 └────────────────────────────────────┬───────────────────────────────────────┘
                                      ▼
                      pending → verify (httpx) → data/tracker.csv
```

### 1. kenapa ct log itu ada

tiap sertifikat tls yang dipercaya browser wajib dipublish ke **certificate transparency log** yang publik dan cuma bisa ditambahin (rfc 6962). chrome dan safari nolak sertifikat kalau nggak bawa bukti bertanda tangan (namanya "sct") bahwa sertifikat itu udah masuk log. tujuannya biar siapa aja bisa nemu sertifikat yang diterbitin sembarangan.

buat kita, efek sampingnya yang penting: **tiap situs https baru muncul di feed publik dalam hitungan menit, sebelum ada yang nge-link ke situ.** situs judol yang dapet sertifikat let's encrypt gratis jam 20:31 udah ada di log jam 20:31. tiap sertifikat nyebutin hostname apa aja yang dia cover, dan nama-nama itu kandidat kita.

### gimana situs judol dapet sertifikat ssl dari let's encrypt

operator judol butuh https: tanpa itu chrome nampilin "not secure", dan banyak in-app browser sama jaringan iklan nggak mau buka halamannya. let's encrypt pilihan paling gampang: gratis, full otomatis, nggak ada cek identitas, dan udah nempel di hampir semua panel hosting (cpanel, plesk, aapanel) dan tool (certbot, acme.sh, caddy). let's encrypt cuma ngebuktiin kamu **nguasain domainnya**, bukan siapa kamu. makanya domain judol yang baru didaftar bisa punya sertifikat valid beberapa menit kemudian.

alurnya acme (rfc 8555), jalan otomatis, biasanya dipicu sama panel hosting:

```
 operator judol                 let's encrypt (ca)                ct log
 ──────────────                 ──────────────────                ──────
 daftar slot-gacor88.xyz
 arahin dns ke server
        │
        │ 1. "minta sertifikat buat slot-gacor88.xyz, www.slot-gacor88.xyz"
        │    (acme order, dari certbot / panel)
        ├──────────────────────────────►│
        │                               │
        │ 2. challenge: buktiin kamu    │
        │    yang pegang domainnya      │
        │◄──────────────────────────────┤
        │   http-01: taruh token di
        │     http://slot-gacor88.xyz/.well-known/acme-challenge/<token>
        │   atau dns-01: pasang TXT record di _acme-challenge.slot-gacor88.xyz
        │   (dns-01 satu-satunya cara dapet wildcard *.slot-gacor88.xyz)
        │                               │
        │ 3. "udah siap"                │
        ├──────────────────────────────►│ 4. ngecek token / TXT record-nya
        │                               │
        │                               │ 5. bikin PRECERTIFICATE
        │                               │    (nama sama, ditandain "poison" biar
        │                               │     nggak bisa dipakai jadi sertifikat asli)
        │                               ├──────────────────────────────►│ sycamore atau willow
        │                               ├──────────────────────────────►│ + log dari operator lain
        │                               │◄──────────────────────────────┤ 6. SCT (tanda terima)
        │                               │
        │                               │ 7. tanda tangan sertifikat FINAL
        │                               │    dengan SCT ditanam di dalamnya
        │ 8. sertifikat final, ~90 hari │
        │◄──────────────────────────────┤ (sering sertifikat final-nya juga dilog)
        │                               │
 dipasang, situsnya jadi https
 auto-renew tiap ~60 hari → sertifikat baru, masuk log lagi
```

artinya buat kita:

- **step 5 itu tempat kita nangkep mereka.** precert-nya masuk log *sebelum* operatornya sendiri pegang sertifikatnya. beberapa detik kemudian udah ada di tile publik, jadi kita bisa lihat domainnya sebelum situsnya beres live.
- semua nama di sertifikat itu publik: `www.`, `m.`, `api.`, `admin.`, nama brand lain. operator sering naruh beberapa brand di satu sertifikat, dan itu pivot gratis.
- wildcard (`*.slot-gacor88.xyz`) muncul sebagai nama `*.`. `clean()` buang `*.`-nya biar domain dasarnya yang diskor.
- renewal nge-log nama yang sama tiap ~60 hari. `seen` set dan `candidates.csv` yang dedupe.
- situs di belakang cloudflare biasanya dapet sertifikat edge dari google trust services atau let's encrypt lewat cloudflare. itu bisa masuk ke log lain, salah satu celah coverage di bagian 10.

### 2. sycamore itu apa

let's encrypt punya ct log sendiri dan dikasih nama pohon:

| nama | apa | di daftar chrome sebagai |
|---|---|---|
| **sycamore** | log production | `usable` / `qualified` |
| **willow** | log production, yang kedua | `usable` / `qualified` |
| **twig** | log tes, nggak dipercaya browser | `log_type: "test"` |

tiap log dipecah jadi **shard** berdasarkan *tanggal kedaluwarsa* sertifikat, setengah tahun per shard (`2026h2`, `2027h1`, ...). sertifikat masuk ke shard yang `temporal_interval`-nya nyakup `notAfter` sertifikat itu. jadi tiap shard ada ujungnya: begitu semua sertifikatnya expired, shard-nya dibekuin dan lama-lama ditandain `rejected`.

entry asli dari log list chrome (dipotong):

```
letsencrypt_sycamore2026h1  rejected   2025-12-18 → 2026-06-18
letsencrypt_sycamore2026h2  usable     2026-06-18 → 2026-12-17
letsencrypt_sycamore2027h1  usable     2026-12-17 → 2027-06-18   ← yang kita baca sekarang
letsencrypt_sycamore2028h1  qualified  2027-12-16 → 2028-06-14
```

jadi `mon.sycamore.ct.letsencrypt.org/2027h1/` artinya: log sycamore punya let's encrypt, shard buat sertifikat yang expired di paruh pertama 2027.

ini log **static-ct** (spec: c2sp.org/static-ct-api, disebut juga log "tiled" atau "sunlight"). log rfc 6962 yang lama punya api json (`get-entries?start=&end=`) yang lambat dan mahal dijalanin. log static-ct nyajiin file biasa, jadi murah di-host, bisa di-cache, dan cepet dibaca.

#### dua url per log

```
submission_url  https://log.sycamore.ct.letsencrypt.org/2027h1/   ← CA ngirim sertifikat baru ke sini
monitoring_url  https://mon.sycamore.ct.letsencrypt.org/2027h1/   ← yang lain baca dari sini
```

kita cuma nyentuh `mon.`, sisi bacanya. dia nggak punya halaman index, makanya kalau dibuka di browser kosong. kamu harus minta path file yang persis.

### 3. gimana jujurdongo milih log (`pick_log`)

1. download daftar semua ct log yang dikenal chrome:
   `https://www.gstatic.com/ct/log_list/v3/all_logs_list.json`
2. lihat `operators[].tiled_logs[]`. cuma log static-ct yang ada di key itu.
3. ambil log yang nama operator + deskripsinya ngandung `log` dari config (default `let's encrypt`).
4. ambil yang `state`-nya `usable` atau `qualified`. ini ngebuang `rejected`, `retired`, dan log tes yang nggak punya state.
5. ambil shard yang `temporal_interval`-nya nyakup **sekarang + 75 hari**. sertifikat yang terbit hari ini expired kira-kira 90 hari lagi, jadi now + 75 jatuh di shard tempat sertifikat hari ini masuk.
6. ambil yang pertama cocok. hari ini itu sycamore 2027h1. isi `mon` di `config.toml` kalau mau ngunci ke satu log tertentu.

### 4. tiga file yang bisa diminta

| path | isinya | format |
|---|---|---|
| `checkpoint` | log-nya ada berapa entry, bertanda tangan | teks |
| `tile/data/<path>` | 256 entry log (sertifikat) | binary |
| `issuer/<sha256 hex>` | sertifikat intermediate, berdasarkan fingerprint | der |

ada juga hash tile `tile/<level>/<path>`, dipakai buat verifikasi merkle proof. jujurdongo nggak verifikasi proof dan nggak ngambil itu.

#### 4.1 checkpoint

```fish
curl -s https://mon.sycamore.ct.letsencrypt.org/2027h1/checkpoint
```
```
log.sycamore.ct.letsencrypt.org/2027h1          ← origin: ini log yang mana
1534823502                                      ← tree size: total entry sejauh ini
s1bXA7Aq9DPTcV66/cY7FY18gMh6GIEGmQYbY7PEWWo=    ← merkle root hash (base64)
                                                ← baris kosong
— log.sycamore.ct.letsencrypt.org/2027h1 26f7l5…  ← tanda tangan (format signed-note)
— …
```

entry dinomorin `0 … size-1`. `tree_size()` cuma baca baris 2. jalanin dua kali selang beberapa detik, angkanya naik: sejauh ini sekitar 1,5 miliar entry, dan tiap detik ada yang baru.

#### 4.2 penomoran tile

entry dikelompokin jadi **tile isi 256**:

```
tile 0 = entry 0–255,  tile 1 = 256–511, …
nomor tile  = entry // 256
entry awal  = nomor tile × 256
```

posisi yang kesimpen di `data/state.json` itu 1.533.592.832. berarti tile 1.533.592.832 // 256 = **5.990.597**.

#### 4.3 encoding path tile (`tile_path`)

nomor tile diubah jadi path url dengan dipecah per 3 digit. tiap grup **kecuali yang terakhir** dikasih awalan `x`. biar satu folder isinya ≤ 1000.

```
5         → 005
1234      → x001/234
1234567   → x001/x234/567
5990597   → x005/x990/597
```

jadi url lengkapnya:

```
https://mon.sycamore.ct.letsencrypt.org/2027h1/tile/data/x005/x990/597
```

#### 4.4 tile parsial (`fetch_tile`)

tile paling baru biasanya masih keisi. kalau tree size-nya 1.534.825.764:

```
1534825764 // 256 = 5995413 tile penuh  → tile 0 … 5995412 udah lengkap
1534825764 %  256 = 36                  → tile 5995413 baru isi 36 entry
```

tile parsial dikasih akhiran `.p/<width>`:

```
…/tile/data/x005/x995/413.p/36
```

`fetch_tile` ngitung `width = min(256, size − idx×256)` dan nambahin `.p/<width>` kalau di bawah 256. tile parsial umurnya pendek. begitu tile-nya penuh, cuma path penuh yang jalan, jadi width-nya selalu dihitung dari checkpoint yang fresh. server bisa aja ngirim gzip, dan `http_get` nge-unzip kalau dua byte pertamanya `1f 8b`.

### parser-nya, dari awal sampai akhir

gimana satu tile dari sycamore jadi baris di `candidates.csv`:

```
 mon.sycamore.ct.letsencrypt.org/2027h1/
        │
        │  GET checkpoint
        ▼
 ┌───────────────────────────────────────┐
 │ log.sycamore.ct.letsencrypt.org/2027h1│
 │ 1534825764        ◄── tree_size()     │   size = 1.534.825.764 entry
 │ s1bXA7Aq9D…=                          │
 └───────────────────────────────────────┘
        │
        │  pos = 1534825472 (dari state.json)
        │  idx = pos // 256 = 5995412          tile_path(5995412) = "x005/x995/412"
        │  width = min(256, size − idx×256) = 256 → tile penuh, tanpa .p/
        │
        │  GET tile/data/x005/x995/412   (fetch_tile, gunzip kalau 1f 8b)
        ▼
 ┌───────────────────────────────────────────────────────────────────────────┐
 │ ~370 KB byte mentah: 256 entry nempel berurutan                           │
 │                                                                           │
 │ [entry 0][entry 1][entry 2] … [entry 255]                                 │
 └───────────────────────────────────────────────────────────────────────────┘
        │
        │  parse_tile(): jalanin kursor i di sepanjang byte
        ▼
 ┌─ satu entry ───────────────────────────────────────────────────────────────┐
 │                                                                            │
 │  u(8) timestamp     00 00 01 a2 27 80 9c e4  → 2026-11-29 20:31:09 WIB    │
 │  u(2) entry_type    00 00                    → 0 atau 1                   │
 │                                                                            │
 │  type 0 (cert final)              type 1 (precert)                         │
 │  ───────────────────              ─────────────────                        │
 │  u(3) len → take: der   ◄─ ambil  take(32)   issuer key hash  skip         │
 │  u(2) len → take: ext     skip    u(3) len → tbs              skip         │
 │  u(2) len → take: chain   skip    u(2) len → ext              skip         │
 │                                   u(3) len → pre_cert der     ◄─ ambil     │
 │                                   u(2) len → chain            skip         │
 │                                                                            │
 │  type lain → ValueError (kita bakal kehilangan posisi di aliran byte)      │
 │                                                                            │
 │  yield (timestamp, der)  → kursor sekarang di entry berikutnya             │
 └────────────────────────────────────────────────────────────────────────────┘
        │
        │  × 256
        ▼
 ┌─ handle_tile(), per (timestamp, der) ──────────────────────────────────────┐
 │                                                                            │
 │  k < pos − idx×256 ?  ──ya──► skip (udah dibaca sebelum restart)           │
 │        │ nggak                                                             │
 │        ▼                                                                   │
 │  cert_names(der)                                                           │
 │    x509.load_der_x509_certificate ──gagal──► set kosong, skip              │
 │    SAN DNSNames + subject CN                                               │
 │    clean(): huruf kecil, buang *. dan www., buang sampah                   │
 │        │                                                                   │
 │        ▼  misal {"baksana.lol"}                                            │
 │  nama ada di seen?  ──ya──► skip   (seen di memori, dikosongin lewat 2jt)  │
 │        │ nggak → masukin ke seen                                           │
 │        ▼                                                                   │
 │  score(nama)  strong +3 · weak +1 · noise → 0                              │
 │        │                                                                   │
 │        ▼                                                                   │
 │  score ≥ min_score  dan  belum ada di candidates.csv ?                     │
 │        │ ya                                                                │
 │        ▼                                                                   │
 │  baris: domain, score, keywords, cert_ts_wib, entry_index = idx×256 + k,   │
 │         found_at_wib, log                                                  │
 └────────────────────────────────────────────────────────────────────────────┘
        │
        │  habis satu tile:
        ▼
 tambah baris baru → data/candidates.csv      (di bawah LOCK)
 pos = idx×256 + width → data/state.json      (crash paling cuma hilang satu tile)
        │
        ▼
 tile berikutnya, sampai pos == size → tidur `interval` → GET checkpoint lagi
```

### 5. isi data tile (`parse_tile`)

data tile itu **entry yang nempel berurutan**, nggak ada header, nggak ada pemisah. kamu cuma bisa nemu entry 2 kalau udah parse entry 1 sampai habis. semuanya big-endian dan pakai prefix panjang (tls presentation language: `<1..2^24-1>` artinya panjang 3 byte, terus isi sebanyak itu).

48 byte pertama asli dari tile x005/x995/412:

```
00 00 01 a2 27 80 9c e4  00 00  00 03 d5  30 82 03 d1 30 82 03 57 a0 03 02 01 02 …
└──── timestamp ────────┘ └type┘ └ len ──┘ └── sertifikat (der) mulai di sini ──────
```

| byte | field | nilai |
|---|---|---|
| 8 | `timestamp` (ms sejak epoch) | `0x01a227809ce4` = 1795959069924 = 2026-11-29 20:31:09.924 WIB |
| 2 | `entry_type` | `0` = x509_entry (sertifikat final) |
| 3 | panjang sertifikat | `0x0003d5` = 981 byte |
| 981 | sertifikatnya, der | mulai `30 82 …`, sebuah asn.1 sequence |

#### dua jenis entry

**`entry_type 0` — x509_entry**: sertifikat final biasa.

```
uint64   timestamp
uint16   entry_type = 0
opaque   certificate<1..2^24-1>          ← len 3 byte + der        → ini yang diambil
opaque   extensions<0..2^16-1>           ← len 2 byte + isi        → skip
opaque   chain_fingerprints<0..2^16-1>   ← len 2 byte + n×32 byte  → skip
```

**`entry_type 1` — precert_entry**: *precertificate*. ca nge-log ini tepat *sebelum* nerbitin sertifikat aslinya, biar sct-nya bisa ditanam di sertifikat final. hostname-nya sama kayak sertifikat final.

```
uint64   timestamp
uint16   entry_type = 1
opaque   issuer_key_hash[32]             ← pasti 32 byte           → skip
opaque   tbs_certificate<1..2^24-1>      ← len 3 byte              → skip
opaque   extensions<0..2^16-1>           ← len 2 byte              → skip
opaque   pre_certificate<1..2^24-1>      ← len 3 byte + der        → ini yang diambil
opaque   chain_fingerprints<0..2^16-1>   ← len 2 byte              → skip
```

kita ambil `pre_certificate`, bukan `tbs_certificate`, karena dia sertifikat x.509 utuh yang bisa diparse. tbs itu bagian dalam yang belum ditandatangani dan extension poison-nya udah dibuang, `cryptography` nggak bisa langsung load itu.

`chain_fingerprints` itu hash sha-256 dari intermediate-nya. kalau butuh, ambil dari `issuer/<hex>`. kita nggak perlu, hostname-nya ada di sertifikat leaf.

parser-nya sekitar 20 baris:

```python
while i < n:
    ts, etype = u(8), u(2)
    if etype == 0:
        der = take(u(3)); take(u(2)); take(u(2))
    elif etype == 1:
        take(32); take(u(3)); take(u(2)); der = take(u(3)); take(u(2))
    else:
        raise ValueError(f"unknown entry_type {etype}")
    yield ts, der
```

`u(k)` baca int big-endian k byte, `take(k)` baca k byte mentah. field panjang yang dibaca pakai `u()` langsung dipakai `take()` buat ngambil atau ngelewatin byte sebanyak itu. type yang nggak dikenal bikin error, soalnya kita bakal kehilangan posisi di aliran byte dan semua entry setelahnya jadi sampah.

satu tile penuh sekitar 370 KB buat 256 entry (~1,4 KB per sertifikat).

### 6. sertifikat → hostname (`cert_names`)

tiap blob der di-load pakai `cryptography.x509.load_der_x509_certificate`, terus dua tempat dibaca:

- **subjectAltName (san)**, entry `DNSName`-nya. di sinilah sertifikat modern naruh hostname-nya, bisa sampai 100.
- **subject common name (cn)**, field jadul. biasanya sama kayak san pertama.

tiap nama lewat `clean()`: jadi huruf kecil, `*.` dan `www.` dibuang, sampah ditolak. sertifikat yang gagal diparse balikin set kosong dan di-skip, nggak pernah bikin crash.

enam entry pertama dari tile asli tadi:

```
proud-smoke-a7b8.workers.dev
baksana.lol
app.demo.staging.home.git.phpmyadmin.wordpress.1xbet-x-bet.ru
dev.iplockr.com
sc88technology.ph
broken-sea-4bc5.irsaonlineir.workers.dev, irsaonlineir.workers.dev
```

### 7. nama → kandidat (`CT.handle_tile`)

buat tiap entry di tile:

1. **skip entry yang udah dibaca.** kalau kita lanjut dari 1.533.592.832 di tengah tile, `pos − idx×256` entry pertama di tile itu udah dibaca sebelumnya.
2. **dedupe di memori.** `seen` set nyimpen hostname sesi ini, maksimal 2 juta terus dikosongin. nama yang sama muncul berkali-kali: precert + sertifikat final, renewal, sertifikat multi-san.
3. **skor** tiap nama baru pakai keyword + regex (`score()`). strong +3, weak +1, noise → 0.
4. kalau skor ≥ `min_score` dan namanya belum ada di `candidates.csv`, tambah baris berisi `domain, score, keywords, cert_ts_wib, entry_index, found_at_wib, log`. `entry_index = idx×256 + k` itu posisi persisnya, jadi nanti bisa ambil ulang sertifikat yang itu aja.
5. set `pos = idx×256 + width` dan tulis `state.json`. state disimpan habis **tiap** tile, jadi kalau crash paling cuma hilang satu tile.

### 8. loop-nya (`CT.run`)

```
setup:
  mon  = mon dari config  atau  pick_log(log)
  size = checkpoint
  pos  = pos dari state.json, kalau mon-nya sama dan --from-tip nggak dipakai
       = selain itu (size // 256 − backfill) × 256           # backfill=4 → ~1rb sertifikat ke belakang

terus-terusan:
  size = checkpoint
  selama pos < size:
      idx = pos // 256
      ambil tile idx (parsial kalau perlu) → handle_tile → pos maju
  tidur interval detik (default 10)
```

log-nya nambah beberapa ratus sertifikat per detik. satu pembaca berurutan masih kekejar: sekitar 70 hit/menit di min-score 3 pas tes live. kalau `ct status` nunjukin lag-nya makin gede, baru deh fetch paralel ada gunanya.

### 9. coba sendiri pakai curl

semua ini nembak server log let's encrypt dan daftar statis google, bukan situs target, jadi aturan no-browsing aman.

```fish
set M https://mon.sycamore.ct.letsencrypt.org/2027h1/

# size
curl -s {$M}checkpoint | sed -n 2p

# tile penuh paling baru yang mana, dan path-nya
set SIZE (curl -s {$M}checkpoint | sed -n 2p)
set IDX (math "floor($SIZE / 256) - 1")
.venv/bin/python -c "import jujurdongo as j; print(j.tile_path($IDX))"

# byte mentah tile itu (kelihatan hostname yang bisa dibaca di dalam der-nya)
curl -s --compressed {$M}tile/data/x005/x995/412 | xxd | head -40
curl -s --compressed {$M}tile/data/x005/x995/412 | strings -n 8 | grep -E '\.[a-z]{2,}$' | head

# decode full, pakai parser jujurdongo sendiri
.venv/bin/python -c "
import jujurdongo as j
data = j.http_get('$M' + 'tile/data/x005/x995/412')
for ts, der in j.parse_tile(data):
    print(ts, *sorted(j.cert_names(der)))
" | head -20

# log list chrome: semua shard let's encrypt, state dan rentang tanggalnya
curl -s https://www.gstatic.com/ct/log_list/v3/all_logs_list.json \
  | jq -r '.operators[].tiled_logs[]? | [.description, .monitoring_url, (.state // {} | keys[0] // "test"), .temporal_interval.start_inclusive, .temporal_interval.end_exclusive] | @tsv' \
  | grep -i "let's encrypt"
```

`strings` itu cuma akal-akalan cepat. dia nemu hostname karena der nyimpen nama sebagai ascii biasa, tapi kamu juga bakal dapet nama issuer, url, dan noise. pakai `parse_tile` buat yang serius.

### 10. jebakan dan batasan

- **coverage.** kita baca satu shard dari satu log. ca cuma butuh sct dari beberapa log, jadi sertifikat let's encrypt tertentu bisa aja masuk willow dan nggak masuk sycamore, dan sertifikat dari ca lain (google trust services, sectigo, zerossl) masuk ke log ca itu. belum diukur seberapa banyak yang kelewat. baca willow bareng sycamore itu langkah berikutnya yang paling jelas ("multiple ct logs" di todo).
- **pilihan shard bisa meleset.** now + 75 hari pas buat sertifikat ~90 hari. sertifikat umur pendek (let's encrypt nyediain yang 6 hari dan lagi memperpendek default-nya) expired lebih cepat, jadi deket batas shard mereka masuk shard *sebelumnya* dan nggak kelihatan sama kita. kunci `mon` kalau kamu ngerasa ada yang bolong.
- **pergantian shard.** pas shard yang kepilih ganti (pertengahan desember buat 2027h1 → 2027h2), `mon` berubah, state yang kesimpen nggak cocok lagi, dan kita mulai ulang dari ujung dengan backfill. itu memang disengaja.
- **nggak bisa search history.** entry cuma bisa diakses lewat nomor. "semua domain `gacor` yang pernah ada" artinya baca seluruh log (1,5 miliar entry, ~2 TB). pakai crt.sh buat lookup, tile buat feed live.
- **precert + sertifikat final.** nama yang sama biasanya muncul dua kali. `seen` set dan `candidates.csv` yang ngurus.
- **nggak ngecek proof.** kita percaya aja sama byte dari server dan nggak verifikasi tanda tangan checkpoint atau merkle inclusion. buat nyari kandidat itu cukup, tapi ini bukan audit.
- **timestamp ≠ waktu terbit.** timestamp 8 byte itu waktu *log* nerima entry-nya. biasanya beberapa detik setelah terbit, dan itu yang dipakai `cert date` / `found at`.

## detail httpx

- harus httpx punya projectdiscovery, dicek pakai `-version`. cli `httpx` dari python ditolak. kalau httpx nggak ada, fallback ke cek urllib sederhana.
- selalu jalan dengan `stdin=DEVNULL`, kalau nggak httpx nge-hang nungguin stdin.
- output-nya di-stream (`Popen`), jadi spinner nunjukin `n/N` dan domain terakhir yang selesai. `-v` / `set verbose on` (default nyala, `[httpx] verbose` di config) nge-print command httpx, detail per domain, stderr, dan kenapa screenshot di-skip.
- status ngikutin kode terakhir: `up <code>` (2xx), `redirected <code> → <host>` (ujungnya di host lain), `forbidden 401/403`, `not-found 404/410`, `error <code>` (4xx/5xx lainnya), `down` (nggak jawab), `filtered` (nggak ada hasil pas `mc`/`ms` diisi), `pending`. filter `alive` = apa aja yang jawab.
- kalau httpx gagal atau timeout, status dibiarin kayak sebelumnya.
- screenshot (`ss`) opt-in dan jalan sebagai pass httpx kedua ke url final domain yang hidup. pass itu jalan tanpa `-fr`, soalnya kalau pakai, semua png jadi 0 byte. dia pakai `-esb` dan `-t 5`, karena di default 50 thread chrome hampir nggak ngehasilin apa-apa. cuma png asli yang disimpan. tiap png langsung disimpan ke tracker begitu jadi, dan kalo di-ctrl+c png yang udah ketulis tetep disimpan. screenshot baru mulai setelah pass status selesai, jadi buat bukti pakai `recheck <q> -status +ss`.
- **keamanan:** pass biasa nggak pernah jalanin js halaman. pass screenshot render di headless chrome, jadi js situsnya jalan di situ, tapi tetap di dalam browser, dan apk juga nggak bisa jalan di linux. kalau mau lebih terisolasi, pakai firejail atau vm, `-system-chrome`, atau `proxy`.

## detail enrich

tiap habis verify (dan pakai `enrich [all] [filter]`), baris yang jawab diisi kolom kosongnya. semua sumbernya gratis, nggak butuh key:

- **asn** (`cymru`): bulk whois team cymru (`whois.cymru.com:43`). satu koneksi tcp buat satu batch (`begin / verbose / ip / end`), ip pertama tiap baris. hasilnya `AS13335 CLOUDFLARENET - Cloudflare, Inc., US`. kalau di belakang cloudflare ya cuma itu yang keluar, makanya ns sama tracking id penting.
- **nameserver** (`doh_ns`): dns-over-https json (`[enrich] doh`, default cloudflare, `https://dns.google/resolve` juga bisa). subdomain biasanya nggak punya record ns, jadi dia naik (`a.b.situs.com` → `b.situs.com` → `situs.com`), tld doang nggak pernah ditanya. di-cache per run.
- **registrar** (`enrich_rdap`): rdap itu pengganti whois versi json, dijalanin registry-nya langsung. file bootstrap iana (di-cache di `data/rdap.json`, refresh seminggu sekali) ngasih tau server mana buat tiap tld. yang dicari domain registrable-nya (2 label, atau 3 buat suffix kayak `co.id`, lihat `SLD`), disimpan `NameSilo, LLC · 2026-11-27` (registrar + tanggal dibuat: domain umur seminggu itu tanda judol yang kuat). jeda `rdap_delay` detik antar panggilan ke server yang sama. 404 atau tld tanpa server dibiarin kosong.
- **tracking id**: nggak ada request tambahan. pass httpx biasa jalan pakai `-er` buat ga4 (`G-…`), ua (`UA-…`), gtm (`GTM-…`), fb pixel (`fb:<id>`) dan yandex metrica (`ym:<id>`), hasilnya balik di `extracts` httpx. body halaman nggak disimpan.

cuma kolom kosong yang diisi, jadi lookup yang nggak nemu apa-apa dicoba lagi di `enrich` manual berikutnya. `enrich all` ngulang semuanya. sumber yang gagal nge-print satu baris `!` dan kolomnya dibiarin kosong; yang lain tetap jalan. `set enrich off` / `[enrich] auto = false` matiin enrich otomatis habis verify.

progress: header (`enrich: 1204 rows need lookups`), spinner per sumber (`nameserver 412/1204 · domain → ns`, `registrar 88/1204 · server rdap · domain → hasil`, jadi rdap yang lambat keliatan lagi nunggu jeda, bukan nge-hang), satu baris `keisi/N · waktu` per sumber pas kelar, terus ringkasan plus total waktunya.

kolom-kolom ini bisa dipakai di semua filter kayak kolom lain: `ls asn=tencent`, `ls tracking_ids=G-7HQK2XP9LM`, `export nameserver=dnsowl and up`.

privasi: ip target dikirim ke team cymru, domain target ke provider doh dan server rdap registry. nggak ada data soal kamu, dan nggak ada yang nyentuh situs targetnya.

## detail cluster

`cluster` ngelompokin baris yang hidup jadi operator, sesuai cara hackathon ngitung poin (lihat `hackathon/submission.md`):

- unitnya **domain terdaftar** (`registrable()`): `a.situs.com` sama `b.situs.com` itu satu. suffix hosting kayak `pages.dev`, `github.io`, `workers.dev` dianggap public suffix, jadi tiap `x.pages.dev` itu situs sendiri
- dua domain nyambung kalo punya **sinyal kuat** yang sama: tracking id (`G-…`, `GTM-…`, `UA-` bagian akunnya, `fb:`, `ym:`) atau hash favicon (httpx `-favicon`, mmh3). sambungannya berantai (union-find): a sama b punya ga id yang sama, b sama c favicon-nya sama → satu cluster. id template kayak `G-XXXXXXXXXX` dilewatin
- ip non-cdn sama ns pair yang sama itu **lemah** (kelas `infra`): cuma pendukung, nggak pernah nyambungin sendiri
- cuma baris yang jawab yang dihitung. 2+ domain terdaftar = cluster. id `c1, c2…` urut ukuran, **diurut ulang tiap jalan**
- kelas: tracker sama favicon dua-duanya `konten` (kayak contoh resmi), jadi kelas kedua dari `infra`

```
  ID    DOMAINS  LIVE  LINKED BY                  ALSO SHARES (weak)
  c1         72    65  tracker ×4                 ip 151.246.1.105 ×11 · ns pair ×11
```

`cluster c1` nampilin nilai yang sama dan baris anggotanya. export terus nambahin `registrable`, `claims` (item code yang jujur bisa diklaim), info cluster, sama `pick seed` (per cluster baris judi yang klaimnya paling banyak) ke `links-*.txt`, yang dibaca `hackathon/submitdongo.py`.

baris yang di-verify sebelum ada favicon belum punya: `recheck` buat ngisi. jangan jalanin `cluster` pas proses lain (enrich yang lagi jalan) lagi nyimpen tracker.

## submitdongo

`hackathon/submitdongo.py` cuma ngeformat: nggak ada network, nggak ada keputusan.

```
./hackathon/submitdongo.py links-<stamp>.txt                 bikin semua seed
./hackathon/submitdongo.py links-<stamp>.txt --list          cuma nampilin seed dan klaimnya
./hackathon/submitdongo.py links-<stamp>.txt <seed> [seed…]  nulis submissions/<seed>/claims.json + .pdf
```

pdf-nya ngikutin layout contoh resmi, 8 halaman, bahasa indonesia, dibikin pakai pdflatex (texlive). halamannya tetap jadi `evidence_page` udah pasti (evid → 3, klaster → 4, ads → 6), dan dia nolak pdf kalo ada section yang geser. tim + kontak dari `config/submit.toml` (di-gitignore).

## kolom tracker

`domain, category, discovery method, seed, ip, asn, nameserver, registrar, cert date, tracking ids, live status, evidence link, archive link, found at (WIB), submitted, cluster id, title, cname, score, match, favicon`

`asn`, `nameserver` dan `registrar` diisi enrich, `tracking ids` sama `favicon` dari pass httpx, `cluster id` dari `cluster`. `archive link` masih kosong.

`score` dan `match` diisi pas barisnya dibikin (`verify` atau `add`): skor dari pattern yang lagi dipakai, plus apa aja yang kena, misal `strong: slot, gacor · weak: 88`. muncul di `show` dan di links.md/txt. baris lama yang belum punya skor bisa diisi pakai `kw rescore` (yang udah ada skornya nggak diubah). filter pakai `export score>=6` (bisa juga `> < <= =`, boleh pakai spasi: `score > 2`), atau `match=gacor`.

## tes

```
uv pip install --python .venv/bin/python -r requirements-dev.txt
.venv/bin/python -m pytest
```

sekitar 0,5 detik, nggak butuh network, httpx, atau chrome (cymru/doh/rdap juga dipalsuin). tiap tes jalan di folder temp sendiri, httpx-nya palsu, dan tile ct dibikin dari sertifikat self-signed di dalam tes.

## todo

1. cluster: san sertifikat buat kelas sinyal ketiga, reverse ip / ga lookup, alias filter `cluster=`, id yang stabil
2. archive link dan bukti urlscan
3. tuning noise lagi, banyak ct log, fetch tile paralel
4. submitdongo: nomor tiket, link arsip / urlscan diisi manual
