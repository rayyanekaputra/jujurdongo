# jujurdongo

![jujurdongo overview](docs/overview.gif)

[bahasa indonesia](README.id.md) · [technical details](technicals.md)

"jujur dongo" is bahasa for "dont lie, idiot". its a small tool for the imphnen anti-judol hackathon. it digs judol (online gambling) domains out of certificate transparency logs, checks if theyre still up with httpx, and keeps a tracker you can submit straight from.

```
ct logs → keyword scoring → httpx → enrich → cluster → tracker → links.md / links.txt → submitdongo
```

## setup

needs [uv](https://docs.astral.sh/uv/) (python 3.11+) and [projectdiscovery httpx](https://github.com/projectdiscovery/httpx).

```
git clone <this repo> && cd jujurdongo
uv sync
go install github.com/projectdiscovery/httpx/cmd/httpx@latest
```

it has to be **projectdiscovery** httpx (the go one). `pip install httpx` gives you a python http client with the same name, jujurdongo checks and refuses it. no go? grab a release binary from their github. without httpx it falls back to a basic urllib check.

its one file, so you can also just download `jujurdongo.py` and run `./jujurdongo.py`: uv installs `cryptography` by itself. no uv? `pip install cryptography` and `python3 jujurdongo.py`. it makes `data/` and `config/` next to itself.

## use

same commands either way: type them in the shell, or put them after `./jujurdongo.py`. nothing gets written until you export.

### interactive mode

```
./jujurdongo.py          # banner, quick guide, prompt. type help
jujurdongo> ct start     # watch ct logs in the background
jujurdongo> verify       # httpx on what ct found
jujurdongo> ls up
jujurdongo> export       # export mode
jujurdongo> q
```

plain `export` opens export mode: add filters one word at a time (`up`, `judi`, `mc=200`, `or`…), `ls` to peek, `go` to write. `config` and `recheck` have their own modes too. tab completes, `help <cmd>` explains.

### inline mode

one command, then back to your shell. handy for scripts and cron.

![usage](docs/usage.gif)

```
./jujurdongo.py run      # watch ct logs + verify every 60s
./jujurdongo.py add situs.com
./jujurdongo.py ls up
./jujurdongo.py export only up
./jujurdongo.py export cat=judi AND mc=200
```

![export](docs/export.gif)

files go in `exports/` with a wib timestamp: `submission-2026-11-30_14-05.txt` is what you submit to imphnen (hostnames only). `links-….md` is a readable table, `links-….txt` has one block per domain with every field (asn, registrar, tracking ids, screenshot…). export only reads the tracker, so re-exporting never reverifies: run `enrich` first to fill blanks, `recheck` only for missing tracking ids or screenshots (`recheck <q> -status +ss` = screenshots only, or plain `recheck` in the shell for recheck mode). verify first, or they come out empty (it warns you). settings are in `config/`. type `config` in the shell for config mode (health, settings, rules, warnings). keywords and regex are folders: drop a new `.txt` in `config/keywords/` or `config/regex/` per batch.

after each verify, live rows get asn, nameservers, registrar + creation date and tracking ids (ga/gtm/fb pixel) filled in. all from free sources (team cymru, dns-over-https, rdap), no api keys. `enrich` redoes the blanks by hand, `show <domain>` shows them, and you can filter on them: `ls asn=tencent`.

`cluster` groups live sites into operators: different domains sharing a tracking id or favicon. shared ip / nameservers only back it up, they never link alone (thats the hackathon rule). run it after enrich, `cluster c1` shows one. then `export alive` and `./hackathon/submitdongo.py exports/links-….txt` builds every seed (`--list` only lists them, or name seeds to build just those) into `submissions/<seed>/claims.json` + the dossier pdf (bahasa, needs texlive).

`summary` gives a colored overview of the tracker. `summary kw`, `infra`, `country`, `ct`, `domain`, `ip` and `status` go deeper, and all take a filter like `ls` (`summary ip judi`).

`ls` and the exported tables also have a country column: who the site is aimed at (not where its hosted), guessed from the page title and a country tld (`.id`, `.th`…). filter on it: `ls up and score>3 and country=id`. rules are in `config/country/`, one `<cc> <regex>` per line, same drop-a-`.txt` idea.

## rules

dont sign up, deposit, log in, or download apks on target sites. dont open them in a browser either, everything goes through httpx.

## safety

the normal httpx pass never runs javascript. screenshots (`ss`, off by default) are different: they render the target page in headless chrome, so **the sites javascript runs on your machine** (inside the browser). judol sites are sketchy. keep `ss` for a filtered set, keep chrome updated, and if you care, run it in a vm or firejail or behind `--proxy`.

enrich sends target ips to team cymru and target domains to your dns-over-https provider and rdap registries. never to the targets themselves.

## hackathon

built for hackathon 303 (imphnen, anti-judol, dec 2026), solo as team `rayyan.`, placed #136. everything only that hackathon needed lives in `hackathon/`: `submitdongo.py` turns an export into the official `claims.json` + dossier pdf, `submission.md` sums up the rules, `officials/` has the organizer docs. the tool itself doesnt need any of it. `poc/` has the scripts from before the hackathon.

## license

mit, see [LICENSE](LICENSE). the files in `hackathon/officials/` are the organizers docs, not covered by it.
