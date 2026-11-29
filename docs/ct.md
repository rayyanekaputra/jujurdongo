# ct logs, from zero

how jujurdongo turns a certificate transparency log into a list of domains. this covers what a ct log is,
what sycamore is, how to query one with curl, and exactly how the binary tiles get parsed. every example
below is real output from `mon.sycamore.ct.letsencrypt.org/2027h1/`, taken on 2026-11-29.

code lives in `jujurdongo.py`: `pick_log`, `tree_size`, `tile_path`, `fetch_tile`, `parse_tile`,
`cert_names`, `CT.handle_tile`, `CT.run`.

## 1. why ct logs exist

every browser-trusted tls certificate has to be published in public, append-only **certificate transparency
logs** (rfc 6962). chrome and safari reject a cert unless it carries signed proof (an "sct") that it was
logged. the point is to let anyone spot certs that were issued wrongly.

for us the side effect is what matters: **every new https site shows up in a public feed within minutes,
before anyone links to it.** a judol site that gets a free let's encrypt cert at 20:31 is in the log at
20:31. each cert lists the hostnames it's valid for, and those names are our candidates.

## 2. what sycamore is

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
static-ct logs serve plain files instead, so they're cheap to host, cacheable, and fast to read.

### two urls per log

```
submission_url  https://log.sycamore.ct.letsencrypt.org/2027h1/   ← CAs post new certs here
monitoring_url  https://mon.sycamore.ct.letsencrypt.org/2027h1/   ← everyone else reads here
```

we only ever touch `mon.`, the read side. it has no index page, which is why opening it in a browser
shows nothing. you have to ask for exact file paths.

## 3. how jujurdongo picks the log (`pick_log`)

1. download chrome's list of every known ct log:
   `https://www.gstatic.com/ct/log_list/v3/all_logs_list.json`
2. look at `operators[].tiled_logs[]`. only static-ct logs live under that key.
3. keep logs whose operator name + description contain `log` from the config (default `let's encrypt`).
4. keep logs whose `state` is `usable` or `qualified`. that drops `rejected`, `retired` and test logs with no state.
5. keep the shard whose `temporal_interval` contains **now + 75 days**. a cert issued today expires
   in about 90 days, so now + 75 lands inside the shard that today's certs go to.
6. take the first match. today that's sycamore 2027h1. set `mon` in `config.toml` to pin a specific one.

## 4. the three files you can ask for

| path | what | format |
|---|---|---|
| `checkpoint` | how many entries the log has, signed | text |
| `tile/data/<path>` | 256 log entries (certs) | binary |
| `issuer/<sha256 hex>` | an intermediate cert, by fingerprint | der |

there are also `tile/<level>/<path>` hash tiles, used to verify merkle proofs. jujurdongo doesn't verify
proofs and doesn't fetch these.

### 4.1 checkpoint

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

### 4.2 tile numbering

entries are grouped into **tiles of 256**:

```
tile 0 = entries 0–255,  tile 1 = 256–511, …
tile index  = entry // 256
first entry = tile index × 256
```

our saved position from `data/state.json` is 1,533,592,832. that's tile 1,533,592,832 // 256 = **5,990,597**.

### 4.3 tile path encoding (`tile_path`)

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

### 4.4 partial tiles (`fetch_tile`)

the newest tile is usually still filling up. if the tree size is 1,534,825,764:

```
1534825764 // 256 = 5995413 full tiles  → tiles 0 … 5995412 are complete
1534825764 %  256 = 36                  → tile 5995413 has 36 entries so far
```

a partial tile has a `.p/<width>` suffix:

```
…/tile/data/x005/x995/413.p/36
```

`fetch_tile` works out `width = min(256, size − idx×256)` and adds `.p/<width>` when it's under 256.
partial tiles are short-lived. once the tile fills, only the full path works, so always compute the
width from a fresh checkpoint. the server may gzip responses, and `http_get` unzips them when the first
two bytes are `1f 8b`.

## 5. inside a data tile (`parse_tile`)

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

### the two entry types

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

we keep `pre_certificate` and not `tbs_certificate` because it's a complete, parseable x.509 cert.
the tbs is the unsigned inner part with the poison extension stripped, and `cryptography` can't load it
directly.

the `chain_fingerprints` are sha-256 hashes of the intermediates. you'd fetch those from
`issuer/<hex>`. we don't need them, since the hostnames are in the leaf.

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
because we'd lose our place in the byte stream, and every entry after it would be garbage.

a full tile is ~370 KB for 256 entries (~1.4 KB per cert).

## 6. cert → hostnames (`cert_names`)

each der blob is loaded with `cryptography.x509.load_der_x509_certificate`, and two places are read:

- **subjectAltName (san)**, the `DNSName` entries. this is where modern certs list their hostnames, and
  it can hold up to 100 of them.
- **subject common name (cn)**, the legacy field. it's usually the same as the first san.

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

## 7. names → candidates (`CT.handle_tile`)

for each entry in the tile:

1. **skip already-read entries.** if we resumed at 1,533,592,832 mid-tile, the first `pos − idx×256`
   entries of that tile were read last time.
2. **dedupe in memory.** the `seen` set holds hostnames from this session, capped at 2M and then cleared.
   the same name shows up again and again: precert + final cert, renewals, multi-san certs.
3. **score** each new name with keywords + regex (`score()`). strong +3, weak +1, noise → 0.
4. if score ≥ `min_score` and the name isn't already in `candidates.csv`, append a row with
   `domain, score, keywords, cert_ts_wib, entry_index, found_at_wib, log`.
   `entry_index = idx×256 + k` is the exact position, so you can re-fetch that one cert later.
5. set `pos = idx×256 + width` and write `state.json`. state is saved after **every** tile, so a crash
   loses at most one tile.

## 8. the loop (`CT.run`)

```
setup:
  mon  = config mon  or  pick_log(log)
  size = checkpoint
  pos  = state.json pos, if state.json has the same mon and --from-tip isn't set
       = else (size // 256 − backfill) × 256                  # backfill=4 → ~1k certs back

forever:
  size = checkpoint
  while pos < size:
      idx = pos // 256
      fetch tile idx (partial if needed) → handle_tile → pos advances
  sleep interval seconds (default 10)
```

the log grows by a few hundred certs per second. one sequential reader keeps up: about 70 hits/min at
min-score 3 in a live test. if `ct status` shows the lag growing, that's when parallel fetching would help.

## 9. do it yourself with curl

all of these hit let's encrypt's log servers and google's static list, not target sites, so the no-browsing
rule isn't touched.

```fish
set M https://mon.sycamore.ct.letsencrypt.org/2027h1/

# size
curl -s {$M}checkpoint | sed -n 2p

# which tile is the newest full one, and its path
set SIZE (curl -s {$M}checkpoint | sed -n 2p)
set IDX (math "floor($SIZE / 256) - 1")
.venv/bin/python -c "import jujurdongo as j; print(j.tile_path($IDX))"

# raw bytes of that tile (you'll see readable hostnames inside the der)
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

`strings` is a quick hack. it finds hostnames because der stores them as plain ascii, but you'll also get
issuer names, urls and noise. use `parse_tile` for anything real.

## 10. gotchas and limits

- **coverage.** we read one shard of one log. a ca only needs scts from a couple of logs, so a given let's
  encrypt cert may be in willow and not sycamore, and a cert from another ca (google trust services,
  sectigo, zerossl) is in that ca's logs. we haven't measured how much this misses. reading willow
  alongside sycamore is the obvious next step ("multiple ct logs" in the todo list).
- **shard choice drifts.** now + 75 days fits ~90-day certs. short-lived certs (let's encrypt offers
  6-day ones and is shortening the default) expire sooner, so near a shard boundary they land in the
  *previous* shard and we don't see them. pin `mon` if you notice a gap.
- **shard rollover.** when the picked shard changes (mid-december for 2027h1 → 2027h2 picks), `mon`
  changes, saved state no longer matches, and we restart from the tip with backfill. that's intended.
- **no history search.** entries are only addressable by number. "every `gacor` domain ever" means
  reading the whole log (1.5B entries, ~2 TB). use crt.sh for lookups and tiles for the live feed.
- **precert + final cert.** the same names usually appear twice. the `seen` set and `candidates.csv`
  handle that.
- **no proof checking.** we trust the server's bytes and don't verify the checkpoint signature or merkle
  inclusion. that's fine for finding candidates, but it isn't an audit.
- **timestamp ≠ issuance.** the 8-byte timestamp is when the *log* accepted the entry. it's usually
  seconds after issuance, and it's what `cert date` / `found at` use.
