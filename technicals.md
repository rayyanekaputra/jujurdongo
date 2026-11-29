# technicals

the nerdy bits. for the short version see [README.md](README.md).

## how it works

1. **ct:** reads new certificates from a static-ct tiled log (c2sp.org/static-ct-api). crt.sh keeps going down and censys/merklemap cost money, so this goes straight to the logs (full breakdown: [docs/ct.md](docs/ct.md)). by default it picks the let's encrypt shard that covers now + 75 days from chrome's log list, since that's where fresh certs land.
2. **scoring:** every hostname in a cert gets a score from keyword and regex matches. anything at or above `min_score` goes into `data/candidates.csv`.
3. **verify:** pending candidates go through projectdiscovery httpx. you get the status code, the redirect target, ip, cname and page title.
4. **tracker:** results go into `data/tracker.csv`, which is the source of truth. `links.md`, `links.txt` and `submission.txt` get regenerated from it on every write.

it's all one file, `jujurdongo.py`. runtime deps are just the stdlib, `cryptography` and the httpx binary.

## commands

```
./jujurdongo.py                      interactive shell (banner, deps + config check, prompt)
./jujurdongo.py run                  ct + verify batches together
./jujurdongo.py ct                   only watch ct logs
./jujurdongo.py pending [n]          candidates waiting for verify
./jujurdongo.py verify               httpx on all pending
./jujurdongo.py add <domain...>      add + verify by hand (urls are fine, they get cleaned)
./jujurdongo.py recheck [filter]     re-verify tracked domains, e.g. recheck down
./jujurdongo.py ls [filter]          up | down | filtered | pending | new | unsubmitted | submitted | <text>
./jujurdongo.py show <domain>        every column for one domain
./jujurdongo.py mark / unmark <d...> flag as submitted
./jujurdongo.py md [mode]            rebuild links.md / links.txt / submission.txt
./jujurdongo.py config [...]         show | check | save | reset [toml|kw|re] [-y]
./jujurdongo.py kw [...]             show | add | rm | re | test | save | reset
./jujurdongo.py deps | about
./jujurdongo.py clear [all|tracker|cands|state|shots] [-y]   delete local data (config/ kept)
```

in the shell you can also paste domains straight in, use `ct start` / `ct stop` / `ct status` to run ct in the background, and use `set <key> <value>` for session settings. tab completion works.

## files

| path | what |
|---|---|
| `config/config.toml` | settings |
| `config/keywords.txt` | plain keywords with weights |
| `config/regex.txt` | regex patterns |
| `data/tracker.csv` | the tracker, source of truth |
| `data/candidates.csv` | ct hits, append only |
| `data/state.json` | which ct log and where it stopped, so restarts resume |
| `data/screenshots/` | `<domain>.png` + `<domain>.txt` (raw http response) |
| `links.md` / `links.txt` | readable tables, generated, don't edit |
| `submission.txt` | hostnames only, one per line |

`data/` and the generated files are gitignored. `config/` is committed.

## config

`config/config.toml` has four sections: `[ct]`, `[httpx]`, `[scoring]`, `[output]`. every field has commented alternatives in the file itself.

later ones win: built-in defaults, then `config.toml`, then cli flags, then `set` in the shell. `config` shows where each value came from.

- `config save` writes the current settings back and keeps the comments and alignment.
- `config reset` asks first, copies the old files to `config/*.bak`, then writes the defaults. `-y` skips the question. you can reset one file with `config reset toml`, `kw` or `re`.
- a config check runs on every start. the shell shows a box under the deps check. other commands only print warnings and errors. bad keys or lines get skipped with a warning. a toml file that doesn't parse stops the script, except for `config` itself so you can still reset.

## scoring

- strong match: +3, weak match: +1, noise match: score becomes 0.
- `keywords.txt` lines are `<weight> <word>`: 3 is strong, 1 is weak, 0 is noise. words are plain substrings, case insensitive.
- `regex.txt` lines are `<kind> <pattern>`, where the kind is `strong`, `weak`, `noise` or `title`. title patterns match the page title, and a match sets the category to `judi`.
- if a file exists it replaces the built-in defaults instead of adding to them, so deleting a line really removes that pattern. a missing file falls back to the defaults.
- `kw add/rm/re` edit in memory and take effect straight away, even with ct running in the background. `kw save` writes them to disk. `kw test <domain>` shows the score and which patterns hit.
- `--kw`, `--kw-weak` and `--kw-file` add extras for one run.
- changing patterns doesn't rescore old candidates.
- known false positives: `hototools.jp` (toto), `slot-manager.com`, `.rtp.` dev subdomains, `*.chatgpt.site` (sloth).

## ct details

- tiles hold 256 entries. a partial tile is fetched as `.p/<width>`. fetching is sequential, which kept up at about 70 hits/min in a live test.
- `backfill` (default 4 tiles) is only used on the very first run. after that it resumes from `data/state.json`. `--from-tip` jumps to the end of the log.
- names it has already seen are kept in memory only, capped at 2m. `candidates.csv` handles dedupe across restarts.
- a candidate counts as pending if it's in `candidates.csv`, scores at least `min_score`, and isn't in the tracker yet.

## httpx details

- it has to be projectdiscovery's httpx, checked with `-version`. the python `httpx` cli gets rejected. if httpx is missing it falls back to a basic urllib check.
- it always runs with `stdin=DEVNULL`, otherwise httpx hangs waiting on stdin.
- output is streamed (`Popen`), so the spinner shows `n/N` and the last finished domain. `-v` / `set verbose on` prints the httpx command, per-domain detail, stderr and why a screenshot was skipped.
- statuses: `up <code>`, `up <code> → <host>` (redirects to another host), `down`, `filtered` (no result while `mc`/`ms` is set), `pending`.
- if httpx fails or times out, statuses are left as they were.
- screenshots (`ss`) are opt-in and run as a second httpx pass on the final urls of live domains. that pass runs without `-fr`, since with it every png comes out 0 bytes. it uses `-esb` and `-t 5`, because at the default 50 threads chrome produces almost nothing. only real pngs get kept.
- **safety:** the normal pass never runs page js. the screenshot pass renders in headless chrome, so site js does run there, but it stays inside the browser, and apks can't run on linux anyway. if you want more isolation, use firejail or a vm, `-system-chrome`, or `proxy`.

## tracker columns

`domain, category, discovery method, seed, ip, asn, nameserver, registrar, cert date, tracking ids, live status, evidence link, archive link, found at (WIB), submitted, cluster id, title, cname`

`asn`, `nameserver`, `registrar`, `tracking ids`, `archive link` and `cluster id` are still empty. they're for later stages.

## tests

```
uv pip install --python .venv/bin/python -r requirements-dev.txt
.venv/bin/python -m pytest
```

it takes about 0.3s, with no network, httpx or chrome needed. every test runs in its own temp folder, httpx is faked, and ct tiles are built from self-signed certs inside the test.

## todo

1. enrich: asn, ns, registrar, tracking ids (ga/gtm/fb pixel)
2. pivot: reverse ip, shared ns/tracking ids → cluster id
3. archive links and urlscan evidence
4. more noise tuning, multiple ct logs, parallel tile fetching
5. export in the hackathon's submission format
