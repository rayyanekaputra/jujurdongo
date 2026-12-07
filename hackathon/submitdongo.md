# submitdongo guide

how to go from your tracker to the files you upload to imphnen (`claims.json` + dossier pdf).
submitdongo only formats. all the deciding (clusters, claims, which seed) happens in jujurdongo.
see `hackathon/submission.md` for the official rules.

## once

1. latex: `sudo apt install -y texlive-latex-recommended texlive-fonts-recommended lmodern`
2. make `config/submit.toml` (gitignored, never committed):
   ```toml
   team = "rayyan."
   members = 1
   contact = "your email"
   ```
   without it, team is `rayyan.` and contact is `[PUT CONTACT EMAIL HERE]`.

## every submit

dont run these while an enrich (or any other jujurdongo process) is still saving the tracker.

**1. group the operators**
```
./jujurdongo.py cluster          # list clusters, writes cluster id
./jujurdongo.py cluster c2       # look inside one
```

**2. export and list the seeds**
```
./jujurdongo.py export alive
./hackathon/submitdongo.py exports/links-<newest>.txt --list
```
you get one seed per cluster (the judi row with the most claims), with points and whether it has a screenshot:
```
  SEED                        CLUSTER  LIVE  PTS  SHOT  CLAIMS
  gmi88.net                        72    65   14   ·    EVID_KEYWORD EVID_FINGERPRINT ADS_AUDIT KLASTER_SIG1 ...
```

**3. screenshot the seeds you want** (no screenshot = no `EVID_BASIC`, and `found_at` comes from the screenshot time)
```
./jujurdongo.py recheck gmi88.net or 4dslotv.fit or birutotoy.com -status +ss
```
`-status` skips the httpx status pass, so the screenshots start right away (the rows must already be up or redirected). each screenshot is saved the moment it lands, so stopping halfway keeps the ones already done. drop `-status` if you also want fresh status + favicons.
this also fills favicons, so run step 1 and 2 again after it (cluster ids can change, seeds dont care).

**4. build**
```
./hackathon/submitdongo.py exports/links-<newest>.txt
```
builds every seed on its own: each `pick=seed` row whose cluster has live domains and that claims something (biggest cluster first). to build only some, name them: `./hackathon/submitdongo.py exports/links-<newest>.txt gmi88.net 4dslotv.fit`.
writes per seed into `submissions/<seed>/`:
- `claims.json` (upload this)
- `<seed>.pdf` (upload this)
- `<seed>.tex` (the source, for hand edits)

it stops with `✗` if the seed isnt `judi` (that would cost -2) or if a section moved off its page
(then `evidence_page` would lie).

**5. hand edits (optional)**
the integritas list on page 1 already says `deepseek-v4.1-flash dipakai buat formatting.`. to change any text, edit `submissions/<seed>/<seed>.tex`,
then rebuild only the pdf:
```
cd submissions/<seed> && pdflatex <seed>.tex
```
dont run submitdongo again for that seed after editing, it overwrites the `.tex`.
if you change something that moves text a lot, check the sections are still on their pages (list below).

**6. check before uploading**
- open the pdf: 8 pages, screenshot on page 3, cluster table on page 4
- title + keywords on page 3 really look judol (a brand-only keyword is weak)
- `found_at` in claims.json is within 24h of now. if not, redo step 3
- one seed per registered domain, and dont submit two seeds from the same cluster
- upload at `imphnen.dev/hackaton-anti-judol/submit`, read the preview (no "Diabaikan" box), submit
- 5 min cooldown between submits, max 5 updates per seed (same seed exactly)

## what the pdf looks like

fixed 8 pages, bahasa, same order as `officials/contoh-submission.pdf`:

| page | sections | items pointing here |
|---|---|---|
| 1 | cover: info, ringkasan, claim table, integritas | |
| 2 | 1. claims.json (copied exactly) | |
| 3 | 2. bukti situs aktif · 3. elemen judol | EVID_* |
| 4 | 4. klaster operator | KLASTER_* |
| 5 | 5. pembayaran (tidak diperiksa) | |
| 6 | 6. iklan + pelacak · 7. redirect · 8. legal | ADS_AUDIT |
| 7 | 9. pemeriksaan lebih dalam (tidak dilakukan) | |
| 8 | 10. laporan · 11. status efek · 12. penutup | |

## what we claim (and dont)

| item | pts | when |
|---|---|---|
| EVID_BASIC | 1 | up + screenshot + title |
| EVID_ACTIVE | 1 | needs an archive link, we dont have those yet |
| EVID_KEYWORD | 1 | up + category judi |
| EVID_FINGERPRINT | 1 | asn + nameserver + registrar |
| ADS_AUDIT | 3 | has tracking ids |
| KLASTER_SIG1 / SIG2 / 3 / 10 | 1 / 2 / 3 / 3 | in a cluster / 2 classes / 3+ domains / 10+ live |

never: `PAY_*` (needs the deposit page), `DEEP_*` (unauthorized access), `ACT_*` without a real ticket number.
cap is 20 per cluster, best 4 clusters count fully, so 4 good seeds is the goal.

## troubleshooting

- `old links file (no claims)`: export again with the current jujurdongo
- `no seeds in this file`: run `cluster`, then `export alive`
- `pdflatex missing`: you get claims.json + .tex only, install latex (see once)
- `pdflatex failed`: the last log lines are printed, usually a weird character in a title. tell claude
- `layout broke`: a page overflowed (very long title or header). shorten it in the `.tex` or tell claude
