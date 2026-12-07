# jujurdongo

![jujurdongo demo](docs/demo.gif)

[bahasa indonesia](README.id.md) · [technical details](technicals.md)

"jujur dongo" is bahasa for "dont lie, idiot". its a small tool for the imphnen anti-judol hackathon. it digs judol (online gambling) domains out of certificate transparency logs, checks if theyre still up with httpx, and keeps a tracker you can submit straight from.

```
ct logs → keyword scoring → httpx → enrich → cluster → tracker → links.md / links.txt → submitdongo
```

## setup

needs python 3.11+ and [projectdiscovery httpx](https://github.com/projectdiscovery/httpx).

```
uv venv && uv pip install -r requirements.txt
go install github.com/projectdiscovery/httpx/cmd/httpx@latest
```

## use

```
./jujurdongo.py          # interactive mode, type help
./jujurdongo.py run      # watch ct logs + verify every 60s
./jujurdongo.py add situs.com
```

nothing gets written until you export. in interactive mode type `export`: you get export mode, add filters one word at a time (`up`, `judi`, `mc=200`, `or`…), `ls` to peek, `go` to write. one-liner if you know what you want:

```
./jujurdongo.py export only up
./jujurdongo.py export cat=judi AND mc=200
```

files get a wib timestamp: `submission-2026-11-30_14-05.txt` is what you submit to imphnen (hostnames only). `links-….md` is a readable table, `links-….txt` has one block per domain with every field (asn, registrar, tracking ids, screenshot…). export only reads the tracker, so re-exporting never reverifies: run `enrich` first to fill blanks, `recheck` only for missing tracking ids or screenshots (`recheck <q> -status +ss` = screenshots only, or plain `recheck` in the shell for recheck mode). verify first, or they come out empty (it warns you). settings are in `config/`. type `config` in the shell for config mode (health, settings, rules, warnings). keywords and regex are folders: drop a new `.txt` in `config/keywords/` or `config/regex/` per batch.

after each verify, live rows get asn, nameservers, registrar + creation date and tracking ids (ga/gtm/fb pixel) filled in. all from free sources (team cymru, dns-over-https, rdap), no api keys. `enrich` redoes the blanks by hand, `show <domain>` shows them, and you can filter on them: `ls asn=tencent`.

`cluster` groups live sites into operators: different domains sharing a tracking id or favicon. shared ip / nameservers only back it up, they never link alone (thats the hackathon rule). run it after enrich, `cluster c1` shows one. then `export alive` and `./hackathon/submitdongo.py links-….txt` builds every seed (`--list` only lists them, or name seeds to build just those) into `submissions/<seed>/claims.json` + the dossier pdf (bahasa, needs texlive).

`summary` gives a colored overview of the tracker. `summary kw`, `infra`, `country`, `ct`, `domain`, `ip` and `status` go deeper, and all take a filter like `ls` (`summary ip judi`).

`ls` and the exported tables also have a country column: who the site is aimed at (not where its hosted), guessed from the page title and a country tld (`.id`, `.th`…). filter on it: `ls up and score>3 and country=id`. rules are in `config/country/`, one `<cc> <regex>` per line, same drop-a-`.txt` idea.

## rules

dont sign up, deposit, log in, or download apks on target sites. dont open them in a browser either, everything goes through httpx.
