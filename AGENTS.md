# AGENTS.md — jujurdongo

Context for any agent/session picking this repo up.

## What this is
Tooling for the **anti-judol hackathon (IMPHNEN)**: 1 point per valid, non-duplicate report of an
online gambling (judol) / fraud site. **jujurdongo** ("jujur dongo" = bahasa for "don't lie, idiot")
finds candidate domains in Certificate Transparency logs, verifies them with httpx, and keeps a tracker.

Workflow: `CT logs (static-ct) → keyword scoring → httpx (projectdiscovery) → enrich (cymru/DoH/RDAP) → tracker → links.md / links.txt / submission.txt` (country is derived from the title at display time)

## Hard rules (hackathon)
- Never register, deposit, log in, or download APKs on target sites.
- No manual browsing of targets. Verification goes through httpx (and urlscan) only.

## How the user works
- Quick drafts and iteration. Make minimal changes. Don't refactor just for its own sake.
- **Don't add dependencies without asking.** The current runtime deps are the stdlib, `cryptography`, and the external `httpx` binary. `pytest` is the one approved **dev-only** dep (tests only; the tool never imports it).
- An analogy ("kinda like suricata rules") describes the concept, not a spec. Plan the smallest change that keeps the existing formats.
- For bigger changes, plan first and wait for the user's OK before implementing. Clear approval ("looks great", "yeah do that", "go") counts. Don't keep asking them to type "go", and don't interrupt while they're still listing things to add.
- A bare "let's go" with no plan on the table is ambiguous. Ask what they mean, don't jump to the next backlog item.
- When a feature adds data, say **where the user can see it** (which command/view). If it's only in `show`, say so up front: they expect new fields in `ls` and were surprised when enrich data wasn't there.
- When work is done, say plainly that it's built and committed (list the commits) and remind them that an open `./jujurdongo.py` shell still runs the old code until restarted. They can miss that the changes already landed.
- Commit one commit per logical phase, on local `main`. Don't push unless asked.

## Files
| path | what |
|---|---|
| `jujurdongo.py` | **the tool**: a single file, all phases |
| `config/config.toml` | settings (committed). Load order: defaults < toml < CLI flags < `set` |
| `config/keywords/*.txt` | plain words `<weight> <word>`: 3 strong, 1 weak, 0 noise. one file per batch, all merged |
| `config/regex/*.txt` | raw regex `<kind> <pattern>`: strong, weak, noise, title (page title → `judi`). same folder idea |
| `config/country/*.txt` | raw regex `<cc> <pattern>` on the page title → country the site serves. `base.txt` = `DEFAULT_CC`, `chatgpt.txt` = big generated list (cleaned) |
| `data/tracker.csv` | source of truth (see columns below) |
| `data/candidates.csv` | CT hits, append-only |
| `data/state.json` | CT log + position (resume) |
| `data/rdap.json` | IANA RDAP bootstrap cache (tld → server), refreshed after 7 days |
| `data/screenshots/` | `<domain>.png` + `<domain>.txt` (raw HTTP response), flat |
| `data/.history` | interactive readline history |
| `links-<stamp>.md` | generated readable table (stamp = WIB `YYYY-MM-DD_HH-MM`). Never edit by hand |
| `links-<stamp>.txt` | the same table as plain text, space-aligned |
| `submission-<stamp>.txt` | what gets submitted to IMPHNEN: hostnames only (domains + subdomains, no paths/queries), one per line |
| `tests/` | pytest suite; `conftest.py` isolates every test in a tmp ROOT |
| `pytest.ini` | `testpaths = tests`, `pythonpath = .` |
| `requirements.txt` / `requirements-dev.txt` | `cryptography` / + `pytest` |
| `README.md` / `README.id.md` | very brief user docs, english (main) / bahasa. all lowercase, casual, no emojis |
| `docs/demo.tape` → `docs/demo.gif` | readme header gif. rebuild with `vhs docs/demo.tape` from the repo root (runs on a temp copy, no network). keep it ≤30s |
| `technicals.md` / `technicals.id.md` | technical details, english / bahasa (casual, same style as the readmes). update both when the design changes. `## ct details` has the full ct breakdown (sycamore/shards, checkpoint, tile paths, binary parsing, curl examples); update it if the CT code changes |
| `ct_poc.py`, `judol.py` | old proofs of concept, kept for reference. jujurdongo does **not** read or import them |

All of `data/`, plus `links*.md`, `links*.txt` and `submission*.txt`, is **gitignored**: it's local data and generated output, never committed.

Tracker columns (in order): `domain, category, discovery method, seed, ip, asn, nameserver, registrar,
cert date, tracking ids, live status, evidence link, archive link, found at (WIB), submitted, cluster id, title, cname, score, match`.
`asn`, `nameserver`, `registrar` are filled by enrich, `tracking ids` by the httpx pass (see Enrich below). `archive link` and `cluster id` are still empty (future pivot stage). `score` + `match` are set in `new_row()` via `score_parts()` / `match_text()` (`strong: slot, gacor · weak: 88`, regex hits show the matched text) from the patterns current at row creation; they're never rescored automatically. Old trackers load with them blank; `kw rescore` fills only blank rows.

## Running
Use the project venv. System python has no `cryptography`. The venv was made by `uv` and has **no pip**:
install with `uv pip install --python .venv/bin/python -r requirements-dev.txt`.
```
source .venv/bin/activate.fish        # user's login shell is fish
./jujurdongo.py                       # interactive (banner, deps box, quick guide, yellow prompt)
./jujurdongo.py run                   # CT + verify every 60s
./jujurdongo.py ct | verify | pending | add <d…> | recheck [q] | enrich [all] [q] | ls [q] | show <d>   # q = export query
./jujurdongo.py mark/unmark <d…> | export [filter] (md = alias; no args in the shell = export mode) | deps | about
./jujurdongo.py clear [all|tracker|cands|state|shots] [-y]   # deletes local data, keeps config/ + history
./jujurdongo.py config [show|check|save|reset [toml|kw|re|country] [-y]]   # no args in the shell = config mode
./jujurdongo.py kw [show|add <strong|weak|noise> w…|rm w…|re <kind> <pat>|test <d…>|save|reset|rescore]
```
Flags: httpx `--ss --st --mc --ms --proxy --rl --timeout --httpx-args --httpx PATH`; CT `--log --mon --backfill
--from-tip --min-score --kw --kw-weak --kw-file --all --interval --verify-every`; general `--no-color -q -v --submission`.

## Design notes / gotchas
- **Config:** `config/config.toml` is read with stdlib `tomllib`. `save_toml()` writes values in place and keeps comments and alignment. `DEFAULT_TOML` in the script is the reset template; reset backs up to `config/*.bak` (gitignored). `SRC` tracks where each setting came from (default/toml/flag/set). A config check runs on every start: interactive shows a box under deps, subcommands print only `!`/`✗` to stderr. A TOML parse error is fatal (except for the `config` command itself); bad keys or types are warned and skipped. `--st` has no argparse default so it doesn't clobber the toml.
- **CT:** static-ct tiled logs (c2sp.org/static-ct-api), because crt.sh is down and censys/merklemap are paid. It auto-picks the Let's Encrypt shard covering now+75 days from Chrome's log list. Tiles are 256 entries, and partial tiles are fetched as `.p/<width>`. Fetching is sequential. That kept up during a live test (about 70 hits/min at min-score 3).
- **Seen set:** names already seen are kept **in memory only** (capped at 2M). `candidates.csv` dedupes hits across restarts. There's no `seen.txt` (it would be about 40M lines/day).
- **Pending:** a candidate is pending if it's in candidates.csv, has score ≥ min-score, and is **not in tracker.csv**. There's no verified flag, so candidates.csv stays append-only and `ct` + `verify` can run as separate processes.
- **Scoring:** STRONG keywords are +3, WEAK keywords +1, and a NOISE match makes the score 0. Patterns come from the folders `config/keywords/` + `config/regex/` (paths set in `[scoring]`, a single file also works): every `*.txt` is loaded in name order and merged, duplicates skipped, and `FROM` remembers which file each entry came from. If there are any files, they **replace** the built-in `DEFAULT_KW`/`DEFAULT_RE`; an empty or missing folder falls back to the defaults. An old `config/keywords.txt`/`regex.txt` is moved to `<folder>/base.txt` once (`scoring_path()`). `kw` edits are in memory until `kw save`, which writes only `base.txt` (`base_file()`) and leaves entries from other files there; `config reset kw|re` resets `base.txt` only. `_VER` invalidates the `_SCORE` cache so a running CT thread picks changes up. Changing patterns doesn't rescore existing candidates. In the shell, `kw` lines skip `shlex` so regex backslashes survive. `--kw`/`--kw-weak`/`--kw-file` still add on top for one run. `--kw-file` lines are `<weight> <word>` (weight ≥ 3 makes it strong) or a bare `<word>` (strong). Known noisy matches: `hototools.jp` (toto), `slot-manager.com`, `.rtp.` dev subdomains, `*.chatgpt.site` (sloth).
- **httpx:** this must be **ProjectDiscovery's** httpx, checked via `-version`. Python's `httpx` CLI is rejected. On this machine it's at `~/go/bin/httpx` (v1.12.0). `find_httpx()` checks PATH, `~/go/bin`, `~/.local/share/go/bin`.
  - Run it with `stdin=DEVNULL`, or it hangs waiting on a non-terminal stdin.
  - Both passes go through `run_hx()` (`Popen`, streams `-j` lines as they arrive, a `Timer` kills it on timeout → `TimeoutExpired`). The spinner shows `n/N · <last finished domain> <status>`; httpx only emits when a domain is done, so the in-flight one isn't knowable.
  - Verbose (`[httpx] verbose`, default **on**; `-v` / `set verbose on|off`): `vlog()` prints the httpx command, per-domain chain/final url/ip/cname/tech/title, misses, stderr tail and per-screenshot reasons.
  - JSON fields used: `input`, `status_code`, `chain_status_codes`, `final_url`, `host_ip` (the IP; `host` is the hostname), `title`, `cname`, `screenshot_path`, `extracts` (`{pattern: [matches]}` from `-er`, verified on v1.12.0).
  - Screenshots run as a **separate httpx pass** (`shoot()`) on the final URLs of `up` + `redirected` domains, **without `-fr`**: `-ss` with `-fr` writes 0-byte PNGs for every site. It always uses `-esb` (otherwise about 3MB of base64 per row) and `-t 5` (at the default 50 threads, headless Chrome yields ~0 PNGs). `-st` defaults to 20s.
  - httpx writes to a temp `data/.tmp-*` dir. Only valid PNGs (checked by the `\x89PNG` signature) are moved to `data/screenshots/<domain>.png/.txt`. Otherwise `evidence link` keeps its old value. Some sites still fail (Cloudflare 403s, JS redirect loops).
  - **Safety:** the plain httpx pass never runs JS. The `-ss` pass renders in headless Chrome, so **site JS does run** there, though it stays inside the browser. APKs can't run on Linux. Keep `ss` opt-in. Hardening ideas: firejail or a VM, `-system-chrome` (kept up to date), `--proxy`.
  - `migrate_shots()` runs at startup and converts the old `screenshot/<host>/<sha>.png` layout.
  - Statuses (`status_word()`, from the **final** code in the chain): `up <code>` (2xx), `redirected <first code> → <final host>` (a different host), `forbidden 401|403`, `not-found 404|410`, `error <code>` (other 4xx/5xx: the server replied with an error), `down` (no result), `filtered` (no result while `-mc`/`-ms` is set), `pending`. `ANSWERED` = up/redirected/forbidden/not-found/error; the `alive` filter matches any of them (what `up` used to mean). `load()` converts old `up <code>` rows through `upgrade_status()`. `submission = "up"` now means 2xx only. Screenshots run for up + redirected. The urllib fallback uses the same words.
  - If httpx fails or times out, statuses are left unchanged.
  - If httpx is missing, it falls back to a basic urllib check.
- **Enrich** (`enrich()`, after `verify_domains()` saves when `S["enrich"]`; also `enrich [all] [q]`): only rows whose status is in `ANSWERED` and that have a blank `ENRICH_COLS` field. Free sources, stdlib only:
  - `asn`: `cymru_raw()` = Team Cymru bulk whois over one TCP socket (`begin/verbose/…/end`), first IP of the row → `AS13335 CLOUDFLARENET - Cloudflare, Inc., US` (`parse_cymru()`).
  - `nameserver`: `doh_ns()` via `net_json()` against `[enrich] doh` (Cloudflare JSON API, Google works), walking up labels from the subdomain, never the bare TLD, cached per run. Gives up after 3 failures with nothing filled.
  - `registrar`: `rdap_servers()` (IANA `dns.json`, cached in `RDAP_BOOT`, stale copy used if a refresh fails) → `enrich_rdap()` looks up `registrable()` (2 labels, 3 for `SLD` suffixes like `co.id`; no public-suffix dep) → `parse_rdap()` = `Registrar · YYYY-MM-DD` (creation date). `rdap_delay` seconds between calls to the same server. 404 / no server → blank.
  - `tracking ids`: not an enrich lookup. `httpx_cmd()` adds `-er` per `TRACKERS` pattern (RE2 syntax), `tracking_ids()` turns `extracts` into `G-…, UA-…, GTM-…, fb:<id>, ym:<id>`. Bodies are never stored.
  - Each source fails independently: one `!` line, column left blank. Blank results get retried on the next manual `enrich` (no "looked, found nothing" marker). Summary line: `enrich: N rows · asn x/N · nameserver … · registrar … · tracking …`; per-row detail via `vlog()`.
  - Config `[enrich]`: `auto` (`S["enrich"]`, also `set enrich on|off`), `timeout`, `doh`, `rdap_delay` (all ints/strings: `load_config` type-checks strictly).
  - Privacy: target IPs go to Cymru, target domains to the DoH provider and RDAP registries. Never the target sites.
- **Country** (`country(r)`, `country_votes()`): who a site **serves**, not where it's hosted. `config/country/*.txt` (`[scoring] country`, loaded in `load_scoring()` with `parse_cc`, merged like regex, fallback `DEFAULT_CC`, `config reset country` writes `cc_text()` to `base.txt`; a test asserts the shipped `base.txt == cc_text()`). One vote per matching **line** (so long lists don't win by length; the generated `chatgpt.txt` packs words into one alternation per signal type), +1 for a cc TLD not in `GENERIC_TLD` (`co.id` → id). Most votes wins, tie → `ID/MY`, none → `''`/`·`. Computed on the fly (compiled rules cached on `_VER` in `_CC`), **not a tracker column**: rule edits apply to every row at once, and rows get it as soon as verify stores a title. Filter `country=id|id,my|none` (`key_col` maps it to a virtual column; a tie matches either; quotes are stripped). Seen in `ls` (COUNTRY after DOMAIN, `country_cell()`), the export tables (`VIEW`, `cell()`), `show` (`country_why()`: which words/tld voted), `kw test` (tld only for untracked names), export mode's **country** row (`countries()` = codes present), `help export`, tab completion, the argparse epilog. `tests/test_country.py` pins 14 example titles against the shipped rules.
- The category is set to `judi` automatically when the page title matches gambling words. Otherwise it's left blank for a human.
- **Export is manual:** `save()` only writes tracker.csv. `export` / `md` (`cmd_export`) writes links.md/txt + submission.txt from rows matching a query: `parse_query()` → OR-groups of AND terms (AND before OR, no operator = AND, `only` is filler, no parens/NOT). Terms: a keyword (`match_filter` words, else category) or `key=value` (`mc` = status code list, `cat` = category exact, `score` numeric with `> >= < <= =`, any column = contains, e.g. `match=gacor`). `join_ops()` drops spaces around operators (`score > 2` → `score>2`); a word with an operator is never a category (bad key/op/number → error). No match or bad query → nothing written. `submission` mode still applies on top for submission.txt. Files are stamped via `export_paths()` (`with_name` on `LINKS_*`/`SUBMISSION`); `exported_files()` globs them for `clear tracker`. `pre_warnings()` / `post_warnings()` flag an empty tracker / nothing verified / which file came out empty. Hints: `export_completions()` (live cats/codes), `export_help()` for `help export`, tip/format lines after a plain CLI `export` or an error, argparse epilog.
- New shell modes follow the export/config mode pattern (`Shell.xmode`/`cmode`, routed in `dispatch()`, block shown on entry + `help`, `q`/Ctrl+C to leave).
- **Config mode (shell):** `config` with no args → `Shell.cmode` (snapshot of `S` on entry; `c_changed()` = keys that differ + `kw`/`re` edits → prompt `config (N unsaved)>`). `dispatch()` routes to `config_step()`. On entry it shows `health_box()` (one row per CHECK file, worst level wins, plus python/cryptography/httpx from `deps_check()`, footer `all good` green or `N problems` red) and then `cmode_block()`. Views: `health` · `settings` (`settings_box()`, grouped by toml section, ● = changed) · `rules` (`rules_box()`, per file from CHECK) · `warnings` (`warnings_box()`). `set` reuses `do_set` and reprints health; `unset` restores the entry value; `check` reloads from disk (asks if unsaved, keeps CLI flags); `save`/`reset` go through `cmd_config`; `kw …` passes through raw. `q`/Ctrl+C leave (unsaved values stay for the session). `config <args>` is still the one-liner.
- **Export mode (shell):** `export` with no args → `Shell.xmode` (token list, `OR` tokens between groups, implicit AND). `dispatch()` routes to `export_step()` while it's set; prompt is `export (N)>`. `mode_block()` shows on entry and on `help` only, with rows **filter** (`KEYWORDS`: status words incl. `alive`/`forbidden`/`not-found`/`redirected`/`error` + `mc=<real codes>`), **category** (real categories from the tracker, kept apart from the built-in words, "or filter by any category you set yourself"), **strength** (`score>=6` red · `score>=3` yellow · `score=N` · `match=<top_keyword()>`, or a "no scores yet · kw rescore" hint), **combine** (`and` · `or`, AND is the default), **utilities** (`ls` `undo` `reset` `help`), **finish** (`go` · `q`), then **examples** (basic `up → go`, advanced `judi and mc=200 or pending → go`, strength `up and score>=6 → go`). Typeable words are bold, explanations dim. `help` adds an advanced `key=` + `score>=` row. Colors: `score_color()` (red ≥6, yellow ≥3), `color_match()` in `show` (strong red, weak yellow, words bold). `export_choices()` feeds tab completion. Several words on one line work (`and`/`only` are skipped). `ls` previews 5 rows via `print_rows()` (`ls all` shows every row). `go` refuses at 0 rows or a dangling `or`. `q` / Ctrl+C leave without writing. `export <args>` in the shell still runs the one-liner.
- **ls / recheck** use the export query via `filter_rows()` (`loose=True`: a bare unknown word matches the category **or** part of the domain, so `ls gacor` still searches). `print_rows()` has a score column (`color_score()`: red ≥6, yellow ≥3, gray `·` when blank) and a keywords column (`kw_cell()`: just the words from `match` via `match_words()`, deduped, strong red / weak yellow, capped at 24 cols with `…`, `—` when none); an infra column (`infra_cell()`/`infra_parts()`: short ASN name · registrar · domain age (`domain_age()`, also shown after the registrar in `show`) from the RDAP creation date, red under 30 days via `today_wib()`, `—` when nothing is enriched, capped at 32 cols); a dim header row (STATUS SCORE DOMAIN COUNTRY KEYWORDS IP INFRA TITLE); export mode's `ls` preview gets all of it.
- All data writes are atomic (temp file + `os.replace`). `LOCK` guards the files when CT runs in a thread.
- **clear:** `CLEAR` maps targets to paths (`data/rdap.json` is a cache and is never cleared); asks via `confirm()` (`-y` skips). The shell refuses while the ct thread runs.
- **Interactive mode:**
  - `out()` routes output through `Shell.emit`, which redraws the prompt so background `[ct] +` lines don't mangle typed input.
  - Prompt colors are wrapped in `\001`/`\002` for readline.
  - Colors turn off when output isn't a terminal, with `NO_COLOR`, or with `--no-color`.

## Testing
- Run `.venv/bin/python -m pytest` (about 0.5s). **Run it before every commit**, and add or adjust a test with each change or fix. You shouldn't need to launch the app to check your work.
- Isolation: the autouse `iso` fixture in `tests/conftest.py` points `ROOT`, `DATA`, `TRACKER`, `CANDS`, `STATE`, `SHOTS`, `LINKS_*`, `SUBMISSION`, `CONF`, `CONF_TOML` at `tmp_path` and resets `S`/`SRC`/`KW`/`RX`/caches. A new module-level path global must be added to `PATHS` there, or tests will write into the real repo.
- No network: conftest replaces `cymru_raw` and `net_json` with a function that fails the test, and sets `S["enrich"] = False` so verify tests don't enrich. `test_enrich.py` installs fakes (Cymru text, DoH/IANA/RDAP JSON incl. a 404). New enrich network calls must go through those two functions or get a conftest stub.
- No httpx, no Chrome: httpx is faked by monkeypatching `subprocess.Popen` (`hx` fixture in `test_verify.py`, which also asserts `stdin=DEVNULL`). CT tiles are built in-test from self-signed certs (`test_ct.py`). The `no_httpx` fixture stubs the urllib fallback.
- Helpers: `conftest.row(domain, live_status=..., found_at_wib=...)` builds a tracker row (underscores → spaces; it asserts the column exists).
- Found a real bug while writing a test? Don't fix it in the same pass: mark the test `@pytest.mark.xfail(reason="BUG: ...", strict=True)` and report it. Open ones: `test_shell.py::test_python_minimum_matches_tomllib`.
- Known false positives are pinned as current behaviour in `test_scoring.py` (`hototools.jp`, `slot-manager.com`). If noise tuning fixes them, update those cases.
- Still manual (rare): real httpx/Chrome screenshots, live CT logs, readline redraw. Use a scratchpad copy and `script -qec "... jujurdongo.py" /dev/null` for interactive mode.

## Not done yet (rough priority)
1. **Parked (user: not needed for now):** Pivot → `cluster id`. Leaning toward *chaining* (union-find): shared tracking ID or dedicated (non-CDN) IP links two rows and links chain; NS pair + registrar + same-day registration is too coincidental to link, show it only as an "also shares" hint. Alternative was priority (each row joins by its strongest signal only), which can split one operator. Group UA IDs on the account part (`UA-12345678`, drop `-1`). Watch for template-leftover GA IDs making giant mixed clusters. Then reverse IP / GA-ID lookups (publicwww/BuiltWith-style) to find mirrors CT missed. Extras: filter aliases (`ns=`, `ga=`, `cluster=`) in export mode help; a `clusters` view. Mockup drafted: lean = list `ID SIZE LIVE LINKED BY` (e.g. `tracking ×2 · ip ×1`), detail = `ls cluster=c1`; open: stable IDs vs renumber by size. Maybe: a "looked, found nothing" marker so manual `enrich` stops retrying blanks.
2. Archive links (e.g. web.archive.org save) and urlscan evidence
3. More noise tuning; multiple CT logs; parallel tile fetching if lag grows
4. Export in the user's tracker submission format. Open question: should `submission = "up"` also include `redirected` (judol mirrors)? Currently 2xx only
5. **Very end:** go beyond judol to any scam site (phishing, fake shops, investment fraud…): more keyword sets/categories, not just gambling
6. **Far future idea:** an MCP server so cheap agents (Haiku, Gemma 2B, …) can generate keywords/regex in a loop: propose buzzwords, `kw test` them against real hits/noise, add the ones that work

The user cares a lot about UX in the shell. For new interactive features, show an ASCII mockup of the output first and iterate on it before coding.
