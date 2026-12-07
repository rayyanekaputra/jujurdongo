# technicals

the nerdy bits. for the short version see [README.md](README.md). bahasa version: [technicals.id.md](technicals.id.md).

## how it works

1. **ct:** reads new certificates from a static-ct tiled log (c2sp.org/static-ct-api). crt.sh keeps going down and censys/merklemap cost money, so this goes straight to the logs. the full breakdown is under [ct details](#ct-details). by default it picks the let's encrypt shard that covers now + 75 days from chrome's log list, since thats where fresh certs land.
2. **scoring:** every hostname in a cert gets a score from keyword and regex matches. anything at or above `min_score` goes into `data/candidates.csv`.
3. **verify:** pending candidates go through projectdiscovery httpx. you get the status code, the redirect target, ip, cname, page title and tracking ids (ga/gtm/fb pixel).
4. **enrich:** rows that answered get asn (team cymru), nameservers (dns-over-https) and registrar + creation date (rdap). all free, no keys. see [enrich details](#enrich-details).
5. **cluster:** `cluster` (by hand, after enrich) groups live rows into operators by shared tracking id / favicon, shared ip/ns only as support. see [cluster details](#cluster-details).
6. **tracker:** results go into `data/tracker.csv`, which is the source of truth. `links.md`, `links.txt` and `submission.txt` are only written when you run `export`. plain `export` in the shell opens export mode (one filter word per line, live row count, `ls` / `undo` / `reset` / `or` / `go` / `q`); `export <filter>` writes right away (`only up`, `cat=judi AND mc=200`, AND before OR). files are stamped `links-YYYY-MM-DD_HH-MM.md` etc. (wib); `submission-….txt` is what goes to imphnen.

its all one file, `jujurdongo.py`. runtime deps are just the stdlib, `cryptography` and the httpx binary.

## commands

```
./jujurdongo.py                      interactive shell (banner, deps + config check, prompt)
./jujurdongo.py run                  ct + verify batches together
./jujurdongo.py ct                   only watch ct logs
./jujurdongo.py pending [n]          candidates waiting for verify
./jujurdongo.py verify               httpx on all pending
./jujurdongo.py add <domain...>      add + verify by hand (urls are fine, they get cleaned)
./jujurdongo.py recheck [filter] [+check -check]   redo checks, overwrites. checks: +status (default) +ss +asn +ns +reg +all
                                                  e.g. recheck up +ss · recheck judi -status +asn (cli: --asn --ns --reg --no-status)
                                                  plain `recheck` in the shell = recheck mode (filter + checks, then go)
./jujurdongo.py enrich [all] [filter] fill asn, nameserver, registrar (runs after verify too)
./jujurdongo.py cluster [c1]         group operators by shared tracking id / favicon, write cluster id · c1 = members
./jujurdongo.py ls [filter]          same filters as export (up, score>=6, match=gacor, judi or pending…) or <text>; shows the score, country, which keywords hit, and infra (asn · registrar · domain age)
./jujurdongo.py show <domain>        every column for one domain
./jujurdongo.py summary [kind] [f]   colored overview. kinds: status (bars), kw (hits/up% per keyword, spot noise), infra (asn, registrar, age, shared tracking ids), country (+ top titles with no country), ct (candidates per day, last 24h), domain (tld, subs, name families), ip (rows per ip, shared non-cdn ips first). same filters as ls; summary all <f> forces a filter
./jujurdongo.py mark / unmark <d...> flag as submitted
./jujurdongo.py export [filter]      write stamped links-*.md/.txt + submission-*.txt (md = alias)
./jujurdongo.py config [...]         show | check | save | reset [toml|kw|re|country] [-y]
./jujurdongo.py kw [...]             show | add | rm | re | test | save | reset
./jujurdongo.py deps | about
./jujurdongo.py clear [all|tracker|cands|state|shots|ss] [-y]   delete local data (config/ kept)
```

in the shell you can also paste domains straight in, use `ct start` / `ct stop` / `ct status` to run ct in the background, and use `set <key> <value>` for session settings. tab completion works.

## files

| path | what |
|---|---|
| `config/config.toml` | settings |
| `config/keywords/*.txt` | plain keywords with weights. one file per batch, all merged |
| `config/regex/*.txt` | regex patterns, same idea |
| `config/country/*.txt` | country rules `<cc> <regex>` on the page title, same idea |
| `data/tracker.csv` | the tracker, source of truth |
| `data/candidates.csv` | ct hits, append only |
| `data/state.json` | which ct log and where it stopped, so restarts resume |
| `data/rdap.json` | iana rdap bootstrap cache (tld → rdap server), refreshed weekly |
| `data/screenshots/` | `<domain>.png` + `<domain>.txt` (raw http response) |
| `links.md` / `links.txt` | generated, dont edit. md = readable table, txt = one block per domain with every field (`key  value` lines, `-` = blank) |
| `submission.txt` | hostnames only, one per line |
| `hackathon/submitdongo.py` | formats a `links-*.txt` into `claims.json` + dossier pdf, see [submitdongo](#submitdongo) |
| `submissions/` | submitdongo output (gitignored) |
| `config/submit.toml` | team + contact for submitdongo (gitignored) |

`data/` and the generated files are gitignored. `config/` is committed.

## config

`config/config.toml` has five sections: `[ct]`, `[httpx]`, `[scoring]`, `[enrich]`, `[output]`. every field has commented alternatives in the file itself.

later ones win: built-in defaults, then `config.toml`, then cli flags, then `set` in the shell. `config` shows where each value came from.

- `config save` writes the current settings back and keeps the comments and alignment.
- `config reset` asks first, copies the old files to `config/*.bak`, then writes the defaults. `-y` skips the question. you can reset one file with `config reset toml`, `kw` or `re`.
- a config check runs on every start. the shell shows a box under the deps check. other commands only print warnings and errors. bad keys or lines get skipped with a warning. a toml file that doesnt parse stops the script, except for `config` itself so you can still reset.

## scoring

- strong match: +3, weak match: +1, noise match: score becomes 0.
- `keywords.txt` lines are `<weight> <word>`: 3 is strong, 1 is weak, 0 is noise. words are plain substrings, case insensitive.
- `regex.txt` lines are `<kind> <pattern>`, where the kind is `strong`, `weak`, `noise` or `title`. title patterns match the page title, and a match sets the category to `judi`.
- if a file exists it replaces the built-in defaults instead of adding to them, so deleting a line really removes that pattern. a missing file falls back to the defaults.
- `kw add/rm/re` edit in memory and take effect straight away, even with ct running in the background. `kw save` writes them to disk. `kw test <domain>` shows the score and which patterns hit.
- `--kw`, `--kw-weak` and `--kw-file` add extras for one run.
- changing patterns doesnt rescore old candidates.
- known false positives: `hototools.jp` (toto), `slot-manager.com`, `.rtp.` dev subdomains, `*.chatgpt.site` (sloth).

## country

who a site is **aimed at**, not where its hosted or who runs it. a judol site on a cambodian server with "situs gacor terpercaya" in the title is for indonesians.

- rules live in `config/country/*.txt` (`[scoring] country`), merged like keywords/regex. `base.txt` is the editable one (`config reset country`), `chatgpt.txt` is the big generated list (cleaned: no generic english words, nothing shared between id and my).
- each line is `<cc> <regex>`, matched case-insensitively on the page title. a matching **line** is one vote, no matter how many words in it hit, so a country with a longer list doesnt win just by being longer.
- a country-code tld adds one vote (`co.id` counts as `.id`). tlds used as generic ones (`.io .co .me .tv .cc .ai .gg …`) dont.
- most votes wins. a tie shows both (`ID/MY`) and `country=id` and `country=my` both match it. no votes = `·`.
- computed every time its shown (`country()`), not stored in the tracker. so editing a rule changes every row straight away, and a row gets its country as soon as verify has fetched a title.
- filter: `country=id`, `country=id,my` (either), `country=none`. shown in `ls`, the export tables, `show <domain>` (with which words voted) and `kw test`.

## ct details

- tiles hold 256 entries. a partial tile is fetched as `.p/<width>`. fetching is sequential, which kept up at about 70 hits/min in a live test.
- `backfill` (default 4 tiles) is only used on the very first run. after that it resumes from `data/state.json`. `--from-tip` jumps to the end of the log.
- names it has already seen are kept in memory only, capped at 2m. `candidates.csv` handles dedupe across restarts.
- a candidate counts as pending if its in `candidates.csv`, scores at least `min_score`, and isnt in the tracker yet.
- `verify` puts all of them in the tracker as `pending` first, then runs httpx in batches of 200. stop it midway and the rest stay `pending` in the tracker: the next `verify` (or `run`) picks those up too, after the new ones. `pending` shows one total split into new from ct + left from a stopped verify. output: a header (`verify: 312 new + 5788 left from a stopped verify → 31 batches of 200`), `[i/N]` per batch with an eta from batch 2 on, a status count per batch, and a total line with the time.

the full walkthrough of how jujurdongo turns a certificate transparency log into a list of domains: what a ct log is,
what sycamore is, how to query one with curl, and exactly how the binary tiles get parsed. every example
below is real output from `mon.sycamore.ct.letsencrypt.org/2027h1/`, taken on 2026-11-29.

code lives in `jujurdongo.py`: `pick_log`, `tree_size`, `tile_path`, `fetch_tile`, `parse_tile`,
`cert_names`, `CT.handle_tile`, `CT.run`.

### the big picture

```
 ┌─────────────────────────────┐
 │ CAs: let's encrypt, google, │   a judol site asks for a free https cert
 │ sectigo, …                  │
 └──────────────┬──────────────┘
                │ POST the cert (must be logged, or browsers reject it)
                ▼
 ┌──────────────────────────────────────────────┐
 │ log.sycamore.ct.letsencrypt.org/2027h1/      │   write side (submission_url)
 │ next entry number, signed receipt (sct)      │   only CAs talk to this
 └──────────────┬───────────────────────────────┘
                │ appends the entry
                ▼
 ┌──────────────────────────────────────────────┐
 │ the log itself: checkpoint + tiles           │   one dataset, ~1.5b entries
 └──────────────┬───────────────────────────────┘
                │ served as plain static files
                ▼
 ┌──────────────────────────────────────────────┐
 │ mon.sycamore.ct.letsencrypt.org/2027h1/      │   read side (monitoring_url)
 │ checkpoint · tile/data/… · issuer/…          │   everyone reads here, incl. us
 └──────────────┬───────────────────────────────┘
                │
                │        ┌───────────────────────────────────────────────┐
                │        │ www.gstatic.com/ct/log_list/v3/               │
                │        │ all_logs_list.json (chrome's list of logs)    │
                │        └──────────────────────┬────────────────────────┘
                │                               │ read once at ct start: pick_log()
                │                               │ let's encrypt + usable + covers now+75d
                │                               │ → its monitoring_url
                │                               │ (skipped if `mon` is set in config)
                ▼                               ▼
 ┌────────────────────────────────────────────────────────────────────────────┐
 │ jujurdongo ct                                                              │
 │                                                                            │
 │  1. GET checkpoint ────────────► size (line 2)                             │
 │  2. pos from data/state.json (or size − backfill tiles)                    │
 │  3. while pos < size:                                                      │
 │       GET tile/data/<tile_path(pos//256)>[.p/<width>]                      │
 │       parse_tile ─► (timestamp, cert der) × 256                            │
 │       cert_names ─► san + cn hostnames                                     │
 │       seen set ───► skip names already seen this session                   │
 │       score ──────► keywords + regex                                       │
 │       ≥ min_score and new ─► append data/candidates.csv                    │
 │       save pos ───► data/state.json                                        │
 │  4. sleep `interval`, back to 1                                            │
 └────────────────────────────────────┬───────────────────────────────────────┘
                                      ▼
                      pending → verify (httpx) → data/tracker.csv
```

### 1. why ct logs exist

every browser-trusted tls certificate has to be published in public, append-only **certificate transparency
logs** (rfc 6962). chrome and safari reject a cert unless it carries signed proof (an "sct") that it was
logged. the point is to let anyone spot certs that were issued wrongly.

for us the side effect is what matters: **every new https site shows up in a public feed within minutes,
before anyone links to it.** a judol site that gets a free let's encrypt cert at 20:31 is in the log at
20:31. each cert lists the hostnames its valid for, and those names are our candidates.

### how judol sites get their ssl cert with let's encrypt

a judol operator needs https: without it, chrome shows "not secure" and many in-app browsers and ad
networks wont load the page. let's encrypt is the easy choice: free, fully automated, no identity
check, and built into almost every hosting panel (cpanel, plesk, aapanel) and tool (certbot, acme.sh,
caddy). let's encrypt only proves you **control the domain**, not who you are. thats why a fresh
judol domain can have a valid cert minutes after its registered.

the flow is acme (rfc 8555), and it runs automatically, usually triggered by the hosting panel:

```
 judol operator                 let's encrypt (ca)                ct logs
 ──────────────                 ──────────────────                ───────
 registers slot-gacor88.xyz
 points dns at a server
        │
        │ 1. "i want a cert for slot-gacor88.xyz, www.slot-gacor88.xyz"
        │    (acme order, from certbot / the panel)
        ├──────────────────────────────►│
        │                               │
        │ 2. challenge: prove control   │
        │◄──────────────────────────────┤
        │   http-01: serve a token at
        │     http://slot-gacor88.xyz/.well-known/acme-challenge/<token>
        │   or dns-01: put a TXT record at _acme-challenge.slot-gacor88.xyz
        │   (dns-01 is the only way to get a wildcard *.slot-gacor88.xyz)
        │                               │
        │ 3. "ready"                    │
        ├──────────────────────────────►│ 4. checks the token / TXT record
        │                               │
        │                               │ 5. builds a PRECERTIFICATE
        │                               │    (same names, marked "poison" so
        │                               │     nobody can use it as a real cert)
        │                               ├──────────────────────────────►│ sycamore or willow
        │                               ├──────────────────────────────►│ + a log from another operator
        │                               │◄──────────────────────────────┤ 6. SCTs (signed receipts)
        │                               │
        │                               │ 7. signs the FINAL cert with the
        │                               │    SCTs embedded inside it
        │ 8. final cert, valid ~90 days │
        │◄──────────────────────────────┤ (often also logs the final cert)
        │                               │
 installs it, site is https
 auto-renews every ~60 days → a new cert, logged again
```

what this means for us:

- **step 5 is where we catch them.** the precert hits the log *before* the operator even has their cert.
  its in a public tile seconds later, so we can see the domain before the site has finished going live.
- every name on the cert is public: `www.`, `m.`, `api.`, `admin.`, alternate brand names. operators
  often put several brands on one cert, and thats a free pivot.
- wildcards (`*.slot-gacor88.xyz`) show up as `*.` names. `clean()` strips the `*.` so the base domain
  gets scored.
- renewals re-log the same names every ~60 days. the `seen` set and `candidates.csv` dedupe them.
- sites behind cloudflare usually get their edge cert from google trust services or let's encrypt via
  cloudflare. those may land in other logs, which is one of the coverage gaps in section 10.

### 2. what sycamore is

let's encrypt runs its own ct logs and names them after trees:

| name | what | in chrome's list as |
|---|---|---|
| **sycamore** | production log | `usable` / `qualified` |
| **willow** | production log, second one | `usable` / `qualified` |
| **twig** | test log, not trusted by browsers | `log_type: "test"` |

each log is split into **shards** by the cert's *expiry date*, half a year each (`2026h2`, `2027h1`, ...).
a cert lands in the shard whose `temporal_interval` contains its `notAfter`. that keeps every shard finite:
once all its certs have expired, the shard is frozen and eventually marked `rejected`.

real entries from chrome's log list (trimmed):

```
letsencrypt_sycamore2026h1  rejected   2025-12-18 → 2026-06-18
letsencrypt_sycamore2026h2  usable     2026-06-18 → 2026-12-17
letsencrypt_sycamore2027h1  usable     2026-12-17 → 2027-06-18   ← the one we read now
letsencrypt_sycamore2028h1  qualified  2027-12-16 → 2028-06-14
```

so `mon.sycamore.ct.letsencrypt.org/2027h1/` means: let's encrypt's sycamore log, the shard for certs that
expire in the first half of 2027.

these are **static-ct** logs (spec: c2sp.org/static-ct-api, also called "tiled" or "sunlight" logs).
the older rfc 6962 logs had a json api (`get-entries?start=&end=`) that was slow and expensive to run.
static-ct logs serve plain files instead, so theyre cheap to host, cacheable, and fast to read.

#### two urls per log

```
submission_url  https://log.sycamore.ct.letsencrypt.org/2027h1/   ← CAs post new certs here
monitoring_url  https://mon.sycamore.ct.letsencrypt.org/2027h1/   ← everyone else reads here
```

we only ever touch `mon.`, the read side. it has no index page, which is why opening it in a browser
shows nothing. you have to ask for exact file paths.

### 3. how jujurdongo picks the log (`pick_log`)

1. download chrome's list of every known ct log:
   `https://www.gstatic.com/ct/log_list/v3/all_logs_list.json`
2. look at `operators[].tiled_logs[]`. only static-ct logs live under that key.
3. keep logs whose operator name + description contain `log` from the config (default `let's encrypt`).
4. keep logs whose `state` is `usable` or `qualified`. that drops `rejected`, `retired` and test logs with no state.
5. keep the shard whose `temporal_interval` contains **now + 75 days**. a cert issued today expires
   in about 90 days, so now + 75 lands inside the shard that today's certs go to.
6. take the first match. today thats sycamore 2027h1. set `mon` in `config.toml` to pin a specific one.

### 4. the three files you can ask for

| path | what | format |
|---|---|---|
| `checkpoint` | how many entries the log has, signed | text |
| `tile/data/<path>` | 256 log entries (certs) | binary |
| `issuer/<sha256 hex>` | an intermediate cert, by fingerprint | der |

there are also `tile/<level>/<path>` hash tiles, used to verify merkle proofs. jujurdongo doesnt verify
proofs and doesnt fetch these.

#### 4.1 checkpoint

```fish
curl -s https://mon.sycamore.ct.letsencrypt.org/2027h1/checkpoint
```
```
log.sycamore.ct.letsencrypt.org/2027h1          ← origin: which log this is
1534823502                                      ← tree size: total entries so far
s1bXA7Aq9DPTcV66/cY7FY18gMh6GIEGmQYbY7PEWWo=    ← merkle root hash (base64)
                                                ← blank line
— log.sycamore.ct.letsencrypt.org/2027h1 26f7l5…  ← signatures (signed-note format)
— …
```

entries are numbered `0 … size-1`. `tree_size()` reads line 2 and nothing else. run it twice a few
seconds apart and you can watch the number climb: about 1.5 billion entries so far, and new ones arrive
every second.

#### 4.2 tile numbering

entries are grouped into **tiles of 256**:

```
tile 0 = entries 0–255,  tile 1 = 256–511, …
tile index  = entry // 256
first entry = tile index × 256
```

our saved position from `data/state.json` is 1,533,592,832. thats tile 1,533,592,832 // 256 = **5,990,597**.

#### 4.3 tile path encoding (`tile_path`)

a tile number becomes a url path by splitting it into 3-digit groups. every group **except the last**
gets an `x` prefix. that keeps any one directory at ≤ 1000 entries.

```
5         → 005
1234      → x001/234
1234567   → x001/x234/567
5990597   → x005/x990/597
```

so the full url is:

```
https://mon.sycamore.ct.letsencrypt.org/2027h1/tile/data/x005/x990/597
```

#### 4.4 partial tiles (`fetch_tile`)

the newest tile is usually still filling up. if the tree size is 1,534,825,764:

```
1534825764 // 256 = 5995413 full tiles  → tiles 0 … 5995412 are complete
1534825764 %  256 = 36                  → tile 5995413 has 36 entries so far
```

a partial tile has a `.p/<width>` suffix:

```
…/tile/data/x005/x995/413.p/36
```

`fetch_tile` works out `width = min(256, size − idx×256)` and adds `.p/<width>` when its under 256.
partial tiles are short-lived. once the tile fills, only the full path works, so always compute the
width from a fresh checkpoint. the server may gzip responses, and `http_get` unzips them when the first
two bytes are `1f 8b`.

### the parser, end to end

how one tile from sycamore becomes rows in `candidates.csv`:

```
 mon.sycamore.ct.letsencrypt.org/2027h1/
        │
        │  GET checkpoint
        ▼
 ┌───────────────────────────────────────┐
 │ log.sycamore.ct.letsencrypt.org/2027h1│
 │ 1534825764        ◄── tree_size()     │   size = 1,534,825,764 entries
 │ s1bXA7Aq9D…=                          │
 └───────────────────────────────────────┘
        │
        │  pos = 1534825472 (from state.json)
        │  idx = pos // 256 = 5995412          tile_path(5995412) = "x005/x995/412"
        │  width = min(256, size − idx×256) = 256 → full tile, no .p/ suffix
        │
        │  GET tile/data/x005/x995/412   (fetch_tile, gunzip if 1f 8b)
        ▼
 ┌───────────────────────────────────────────────────────────────────────────┐
 │ ~370 KB of raw bytes: 256 entries packed back to back                     │
 │                                                                           │
 │ [entry 0][entry 1][entry 2] … [entry 255]                                 │
 └───────────────────────────────────────────────────────────────────────────┘
        │
        │  parse_tile(): walk the bytes with a cursor i
        ▼
 ┌─ one entry ────────────────────────────────────────────────────────────────┐
 │                                                                            │
 │  u(8) timestamp     00 00 01 a2 27 80 9c e4  → 2026-11-29 20:31:09 WIB    │
 │  u(2) entry_type    00 00                    → 0 or 1                     │
 │                                                                            │
 │  type 0 (final cert)              type 1 (precert)                         │
 │  ───────────────────              ─────────────────                        │
 │  u(3) len → take: der   ◄─ keep   take(32)   issuer key hash  skip         │
 │  u(2) len → take: ext     skip    u(3) len → tbs              skip         │
 │  u(2) len → take: chain   skip    u(2) len → ext              skip         │
 │                                   u(3) len → pre_cert der     ◄─ keep      │
 │                                   u(2) len → chain            skip         │
 │                                                                            │
 │  any other type → ValueError (wed lose our place in the byte stream)       │
 │                                                                            │
 │  yield (timestamp, der)  → cursor is now at the next entry                 │
 └────────────────────────────────────────────────────────────────────────────┘
        │
        │  × 256
        ▼
 ┌─ handle_tile(), per (timestamp, der) ──────────────────────────────────────┐
 │                                                                            │
 │  k < pos − idx×256 ?  ──yes──► skip (already read before a restart)        │
 │        │ no                                                                │
 │        ▼                                                                   │
 │  cert_names(der)                                                           │
 │    x509.load_der_x509_certificate ──fail──► empty set, skip                │
 │    SAN DNSNames + subject CN                                               │
 │    clean(): lowercase, strip *. and www., drop junk                        │
 │        │                                                                   │
 │        ▼  e.g. {"baksana.lol"}                                             │
 │  name in seen?  ──yes──► skip   (seen is in memory, cleared past 2M)       │
 │        │ no → add to seen                                                  │
 │        ▼                                                                   │
 │  score(name)  strong +3 · weak +1 · noise → 0                              │
 │        │                                                                   │
 │        ▼                                                                   │
 │  score ≥ min_score  and  not already in candidates.csv ?                   │
 │        │ yes                                                               │
 │        ▼                                                                   │
 │  row: domain, score, keywords, cert_ts_wib, entry_index = idx×256 + k,     │
 │       found_at_wib, log                                                    │
 └────────────────────────────────────────────────────────────────────────────┘
        │
        │  after the whole tile:
        ▼
 append new rows → data/candidates.csv        (under LOCK)
 pos = idx×256 + width → data/state.json      (crash loses at most one tile)
        │
        ▼
 next tile, until pos == size → sleep `interval` → GET checkpoint again
```

### 5. inside a data tile (`parse_tile`)

a data tile is **entries packed back to back**, with no header and no separator. you can only find
entry 2 by fully parsing entry 1. everything is big-endian and length-prefixed (tls presentation
language: `<1..2^24-1>` means a 3-byte length, then that many bytes).

the real first 48 bytes of tile x005/x995/412:

```
00 00 01 a2 27 80 9c e4  00 00  00 03 d5  30 82 03 d1 30 82 03 57 a0 03 02 01 02 …
└──── timestamp ────────┘ └type┘ └ len ──┘ └── certificate (der) starts here ───────
```

| bytes | field | value |
|---|---|---|
| 8 | `timestamp` (ms since epoch) | `0x01a227809ce4` = 1795959069924 = 2026-11-29 20:31:09.924 WIB |
| 2 | `entry_type` | `0` = x509_entry (a final cert) |
| 3 | cert length | `0x0003d5` = 981 bytes |
| 981 | the certificate, der | starts `30 82 …`, an asn.1 sequence |

#### the two entry types

**`entry_type 0` — x509_entry**: a normal, final certificate.

```
uint64   timestamp
uint16   entry_type = 0
opaque   certificate<1..2^24-1>          ← 3-byte len + der        → we keep this
opaque   extensions<0..2^16-1>           ← 2-byte len + bytes      → skip
opaque   chain_fingerprints<0..2^16-1>   ← 2-byte len + n×32 bytes → skip
```

**`entry_type 1` — precert_entry**: a *precertificate*. the ca logs this right *before* issuing the real
cert, so it can embed the scts in the final cert. it has the same hostnames as the final cert.

```
uint64   timestamp
uint16   entry_type = 1
opaque   issuer_key_hash[32]             ← fixed 32 bytes          → skip
opaque   tbs_certificate<1..2^24-1>      ← 3-byte len              → skip
opaque   extensions<0..2^16-1>           ← 2-byte len              → skip
opaque   pre_certificate<1..2^24-1>      ← 3-byte len + der        → we keep this
opaque   chain_fingerprints<0..2^16-1>   ← 2-byte len              → skip
```

we keep `pre_certificate` and not `tbs_certificate` because its a complete, parseable x.509 cert.
the tbs is the unsigned inner part with the poison extension stripped, and `cryptography` cant load it
directly.

the `chain_fingerprints` are sha-256 hashes of the intermediates. youd fetch those from
`issuer/<hex>`. we dont need them, since the hostnames are in the leaf.

the parser is about 20 lines:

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

`u(k)` reads a k-byte big-endian int, and `take(k)` reads k raw bytes. a length field read with `u()`
is immediately used by `take()` to grab or skip that many bytes. an unknown type raises an error,
because wed lose our place in the byte stream, and every entry after it would be garbage.

a full tile is ~370 KB for 256 entries (~1.4 KB per cert).

### 6. cert → hostnames (`cert_names`)

each der blob is loaded with `cryptography.x509.load_der_x509_certificate`, and two places are read:

- **subjectAltName (san)**, the `DNSName` entries. this is where modern certs list their hostnames, and
  it can hold up to 100 of them.
- **subject common name (cn)**, the legacy field. its usually the same as the first san.

each name goes through `clean()`: lowercased, `*.` and `www.` dropped, junk rejected. a cert that fails to
parse returns an empty set and is skipped, never fatal.

the first six entries of that real tile:

```
proud-smoke-a7b8.workers.dev
baksana.lol
app.demo.staging.home.git.phpmyadmin.wordpress.1xbet-x-bet.ru
dev.iplockr.com
sc88technology.ph
broken-sea-4bc5.irsaonlineir.workers.dev, irsaonlineir.workers.dev
```

### 7. names → candidates (`CT.handle_tile`)

for each entry in the tile:

1. **skip already-read entries.** if we resumed at 1,533,592,832 mid-tile, the first `pos − idx×256`
   entries of that tile were read last time.
2. **dedupe in memory.** the `seen` set holds hostnames from this session, capped at 2M and then cleared.
   the same name shows up again and again: precert + final cert, renewals, multi-san certs.
3. **score** each new name with keywords + regex (`score()`). strong +3, weak +1, noise → 0.
4. if score ≥ `min_score` and the name isnt already in `candidates.csv`, append a row with
   `domain, score, keywords, cert_ts_wib, entry_index, found_at_wib, log`.
   `entry_index = idx×256 + k` is the exact position, so you can re-fetch that one cert later.
5. set `pos = idx×256 + width` and write `state.json`. state is saved after **every** tile, so a crash
   loses at most one tile.

### 8. the loop (`CT.run`)

```
setup:
  mon  = config mon  or  pick_log(log)
  size = checkpoint
  pos  = state.json pos, if state.json has the same mon and --from-tip isnt set
       = else (size // 256 − backfill) × 256                  # backfill=4 → ~1k certs back

forever:
  size = checkpoint
  while pos < size:
      idx = pos // 256
      fetch tile idx (partial if needed) → handle_tile → pos advances
  sleep interval seconds (default 10)
```

the log grows by a few hundred certs per second. one sequential reader keeps up: about 70 hits/min at
min-score 3 in a live test. if `ct status` shows the lag growing, thats when parallel fetching would help.

### 9. do it yourself with curl

all of these hit let's encrypt's log servers and google's static list, not target sites, so the no-browsing
rule isnt touched.

```fish
set M https://mon.sycamore.ct.letsencrypt.org/2027h1/

# size
curl -s {$M}checkpoint | sed -n 2p

# which tile is the newest full one, and its path
set SIZE (curl -s {$M}checkpoint | sed -n 2p)
set IDX (math "floor($SIZE / 256) - 1")
.venv/bin/python -c "import jujurdongo as j; print(j.tile_path($IDX))"

# raw bytes of that tile (youll see readable hostnames inside the der)
curl -s --compressed {$M}tile/data/x005/x995/412 | xxd | head -40
curl -s --compressed {$M}tile/data/x005/x995/412 | strings -n 8 | grep -E '\.[a-z]{2,}$' | head

# full decode, with jujurdongo's own parser
.venv/bin/python -c "
import jujurdongo as j
data = j.http_get('$M' + 'tile/data/x005/x995/412')
for ts, der in j.parse_tile(data):
    print(ts, *sorted(j.cert_names(der)))
" | head -20

# chrome's log list: every let's encrypt shard, its state and date range
curl -s https://www.gstatic.com/ct/log_list/v3/all_logs_list.json \
  | jq -r '.operators[].tiled_logs[]? | [.description, .monitoring_url, (.state // {} | keys[0] // "test"), .temporal_interval.start_inclusive, .temporal_interval.end_exclusive] | @tsv' \
  | grep -i "let's encrypt"
```

`strings` is a quick hack. it finds hostnames because der stores them as plain ascii, but youll also get
issuer names, urls and noise. use `parse_tile` for anything real.

### 10. gotchas and limits

- **coverage.** we read one shard of one log. a ca only needs scts from a couple of logs, so a given let's
  encrypt cert may be in willow and not sycamore, and a cert from another ca (google trust services,
  sectigo, zerossl) is in that ca's logs. we havent measured how much this misses. reading willow
  alongside sycamore is the obvious next step ("multiple ct logs" in the todo list).
- **shard choice drifts.** now + 75 days fits ~90-day certs. short-lived certs (let's encrypt offers
  6-day ones and is shortening the default) expire sooner, so near a shard boundary they land in the
  *previous* shard and we dont see them. pin `mon` if you notice a gap.
- **shard rollover.** when the picked shard changes (mid-december for 2027h1 → 2027h2 picks), `mon`
  changes, saved state no longer matches, and we restart from the tip with backfill. thats intended.
- **no history search.** entries are only addressable by number. "every `gacor` domain ever" means
  reading the whole log (1.5B entries, ~2 TB). use crt.sh for lookups and tiles for the live feed.
- **precert + final cert.** the same names usually appear twice. the `seen` set and `candidates.csv`
  handle that.
- **no proof checking.** we trust the server's bytes and dont verify the checkpoint signature or merkle
  inclusion. thats fine for finding candidates, but it isnt an audit.
- **timestamp ≠ issuance.** the 8-byte timestamp is when the *log* accepted the entry. its usually
  seconds after issuance, and its what `cert date` / `found at` use.

## httpx details

- it has to be projectdiscovery's httpx, checked with `-version`. the python `httpx` cli gets rejected. if httpx is missing it falls back to a basic urllib check.
- it always runs with `stdin=DEVNULL`, otherwise httpx hangs waiting on stdin.
- output is streamed (`Popen`), so the spinner shows `n/N` and the last finished domain. `-v` / `set verbose on` (on by default, `[httpx] verbose` in the config) prints the httpx command, per-domain detail, stderr and why a screenshot was skipped.
- statuses follow the final status code: `up <code>` (2xx), `redirected <code> → <host>` (ends up on another host), `forbidden 401/403`, `not-found 404/410`, `error <code>` (other 4xx/5xx), `down` (no answer), `filtered` (no result while `mc`/`ms` is set), `pending`. the `alive` filter = anything that answered.
- if httpx fails or times out, statuses are left as they were.
- screenshots (`ss`) are opt-in and run as a second httpx pass on the final urls of live domains. that pass runs without `-fr`, since with it every png comes out 0 bytes. it uses `-esb` and `-t 5`, because at the default 50 threads chrome produces almost nothing. only real pngs get kept. each one is saved to the tracker the moment it lands, and on ctrl+c the pngs already written are still kept. screenshots start only after the status pass, so for evidence use `recheck <q> -status +ss`.
- **safety:** the normal pass never runs page js. the screenshot pass renders in headless chrome, so site js does run there, but it stays inside the browser, and apks cant run on linux anyway. if you want more isolation, use firejail or a vm, `-system-chrome`, or `proxy`.

## enrich details

after every verify (and with `enrich [all] [filter]`), rows that answered get their blank fields filled. all sources are free and need no key:

- **asn** (`cymru`): team cymru's bulk whois (`whois.cymru.com:43`). one tcp connection for the whole batch (`begin / verbose / ips / end`), first ip of each row. gives `AS13335 CLOUDFLARENET - Cloudflare, Inc., US`. behind cloudflare thats all you get, which is why ns and tracking ids matter.
- **nameserver** (`doh_ns`): dns-over-https json (`[enrich] doh`, cloudflare by default, `https://dns.google/resolve` works too). subdomains usually have no ns record, so it walks up (`a.b.situs.com` → `b.situs.com` → `situs.com`), never asking the bare tld. cached per run.
- **registrar** (`enrich_rdap`): rdap is the json replacement for whois, run by the registries. iana's bootstrap file (cached in `data/rdap.json`, refreshed weekly) says which server handles each tld. it looks up the registrable domain (2 labels, or 3 for suffixes like `co.id`, see `SLD`) and stores `NameSilo, LLC · 2026-11-27` (registrar + creation date: a week-old domain is a strong judol sign). `rdap_delay` seconds between calls to the same server. a 404 or a tld with no server leaves it blank.
- **tracking ids**: no extra request. the normal httpx pass runs with `-er` for ga4 (`G-…`), ua (`UA-…`), gtm (`GTM-…`), fb pixel (`fb:<id>`) and yandex metrica (`ym:<id>`), and they come back in httpx's `extracts`. page bodies arent stored.

only blank fields get filled, so a lookup that found nothing gets tried again on the next manual `enrich`. `enrich all` redoes everything. a failing source prints one `!` line and leaves its column blank; the others still run. `set enrich off` / `[enrich] auto = false` turns off the auto run after verify.

progress: a header (`enrich: 1204 rows need lookups`), a spinner per source (`nameserver 412/1204 · domain → ns`, `registrar 88/1204 · rdap server · domain → result`, so a slow rdap stretch reads as throttling, not a hang), one `filled/N · time` line per source when its done, then the summary with the total time.

these columns work in every filter like any other: `ls asn=tencent`, `ls tracking_ids=G-7HQK2XP9LM`, `export nameserver=dnsowl and up`.

privacy: target ips go to team cymru, target domains go to the doh provider and the registries' rdap servers. nothing about you, and none of it touches the target sites.

## cluster details

`cluster` groups live rows into operators, the way the hackathon scores them (see `hackathon/submission.md`):

- the unit is the **registered domain** (`registrable()`): `a.situs.com` and `b.situs.com` are one. hosting suffixes like `pages.dev`, `github.io`, `workers.dev` count as public suffixes, so each `x.pages.dev` is its own site
- two domains link when they share a **strong signal**: a tracking id (`G-…`, `GTM-…`, `UA-` on the account part, `fb:`, `ym:`) or a favicon hash (httpx `-favicon`, mmh3). links chain (union-find): a shares a ga id with b, b shares a favicon with c → one cluster. template ids like `G-XXXXXXXXXX` are skipped
- shared non-cdn ip and ns pair are **weak** (class `infra`): shown as support, never a link by themselves
- only rows that answered count. 2+ registered domains = a cluster. ids `c1, c2…` by size, **renumbered every run**
- classes: tracker and favicon are both `konten` (like the official example), so the 2nd class comes from `infra`

```
  ID    DOMAINS  LIVE  LINKED BY                  ALSO SHARES (weak)
  c1         72    65  tracker ×4                 ip 151.246.1.105 ×11 · ns pair ×11
```

`cluster c1` shows the shared values and the member rows. export then adds `registrable`, `claims` (item codes a row can honestly back), the cluster info and `pick seed` (per cluster the judi row with the most claims) to `links-*.txt`, which is what `hackathon/submitdongo.py` reads.

rows verified before favicons existed have none: `recheck` fills them. dont run `cluster` while another process (a running enrich) is saving the tracker.

## submitdongo

`hackathon/submitdongo.py` only formats: no network, no decisions.

```
./hackathon/submitdongo.py links-<stamp>.txt                 build every seed
./hackathon/submitdongo.py links-<stamp>.txt --list          only list seeds and what they claim
./hackathon/submitdongo.py links-<stamp>.txt <seed> [seed…]  write submissions/<seed>/claims.json + .pdf
```

the pdf is the official example layout, 8 pages, in bahasa, built with pdflatex (texlive). pages are fixed so `evidence_page` is known (evid → 3, klaster → 4, ads → 6), and it refuses a pdf where a section moved. team + contact come from `config/submit.toml` (gitignored).

## tracker columns

`domain, category, discovery method, seed, ip, asn, nameserver, registrar, cert date, tracking ids, live status, evidence link, archive link, found at (WIB), submitted, cluster id, title, cname, score, match, favicon`

`asn`, `nameserver` and `registrar` come from enrich, `tracking ids` and `favicon` from the httpx pass, `cluster id` from `cluster`. `archive link` is still empty.

`score` and `match` are filled when a row is created (`verify` or `add`): the score from the current patterns, and which ones hit, e.g. `strong: slot, gacor · weak: 88`. they show in `show` and in links.md/txt. rows from before this have them blank: `kw rescore` fills those (rows that already have a score are left alone). filter with `export score>=6` (also `> < <= =`, spaces ok: `score > 2`), or `match=gacor`.

## tests

```
uv pip install --python .venv/bin/python -r requirements-dev.txt
.venv/bin/python -m pytest
```

it takes about 0.5s, with no network, httpx or chrome needed (cymru/doh/rdap are faked too). every test runs in its own temp folder, httpx is faked, and ct tiles are built from self-signed certs inside the test.

## todo

1. clusters: cert san as a 3rd signal class, reverse ip / ga lookups, `cluster=` filter alias, stable ids
2. archive links and urlscan evidence
3. more noise tuning, multiple ct logs, parallel tile fetching
4. submitdongo: ticket ids, archive / urlscan links entered by hand
