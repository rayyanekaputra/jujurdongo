# submission.md: how to submit (the correct method)

this is **the** submission method for hackathon 303 (IMPHNEN, "berantas web ilegal di indo").
it replaces the old "1 point per domain, list of hostnames" idea. `submission-<stamp>.txt` is just
a list of candidates, it is **not** what gets submitted.

sources (in `officials/`): `handbook-hackathon-303.pdf` (v1.0, 3 dec, wins on conflicts),
`playbook-peserta-hackathon-303-langkah.pdf` (5 dec, step by step on the site),
`contoh-claims.json` + `contoh-submission.pdf` (example that scores 10/10 items).

## dates (WIB)
| when | what |
|---|---|
| 5 dec 00:00 – 6 dec 00:00 | submit window (24h). no extension |
| 6 – 14 dec | audit of the top 50 (+ wildcards). answer organizer messages within 2×24h or risk DQ |
| 14 dec 00:00 | results |
| results + 3×24h | top 20: tools list, write-up 500–1500 words, feedback |

## one submission = one seed domain + 2 files
submit at `imphnen.dev/hackaton-anti-judol/submit`, both files every time.

1. **`seed_domain`**: lowercase, no `www`, no path, no port
2. **`claims.json`**: max 64 KB, max 40 items
3. **dossier PDF**: 1 file, max 25 MB, **must have a text layer**. no other attachments

### claims.json
```json
{
  "seed_domain": "contoh-slot123.xyz",
  "category_claim": "judol",
  "found_at": "2026-12-05T14:20:00+07:00",
  "claims": [
    { "item_code": "EVID_BASIC", "evidence_page": 3 },
    { "item_code": "ACT_TICKET", "evidence_page": 7, "ref_id": "HS-2291-XYZ" }
  ],
  "cluster_claim": ["slot123-login.com", "slot123-rtp.net"],
  "tools_used": ["jujurdongo", "httpx", "static-ct logs", "team cymru", "rdap"],
  "ai_used": ["deepseek-v4.1-flash", "claude-opus-5-5"],
  "contact": "<team lead email>"
}
```
- `category_claim`: `judol` / `penipuan` / `ilegal_lain` / `tidak_yakin` (not sure? say `tidak_yakin`, dont force it)
- `found_at`: ISO 8601 with timezone, **max 24h before submit time**
- `evidence_page`: the **physical** PDF page (first page = 1), not a chapter number
- `ACT_*` items need `ref_id` (ticket number, exactly as given)
- `ai_used` **must contain "deepseek"** or the whole submission is 0. ours is always `["deepseek-v4.1-flash", "claude-opus-5-5"]` (user already did the deepseek part, 2026-12-06)
- `submission_id` / `team` show up in the example but arent required
- unknown item codes score nothing. badly formatted items get skipped (shown under "Diabaikan" in the preview), not rejected

### dossier pdf (suggested page order, lampiran D)
1. cover: seed, category, found at, submit time, summary, claim table, integrity statement
2. the claims.json, copied exactly
3. live proof: http headers, dns, whois/rdap, archive permalink, main screenshot (url bar + time visible)
4. judol elements: keywords, rtp, deposit/wd, pasaran
5. cluster: domain table, signals per class, SAN, method notes
6. payment
7. ads: ad network, trackers, redirect chain
8. deeper access (we dont do this one, see below)
9. actions: abuse tickets, aduan numbers, status at submit time
10. closing + contact

- one page = one topic. evidence as **selectable text** (urls, ids, numbers). screenshots are extra
- the organizers AI reads the page you point to plus one before and one after. a page with almost no text → "waiting for organizers", not in the live score
- a "Metode" part saying what deepseek did (handbook 4.2). submitdongo writes `[PUT WHAT DEEPSEEK DO HERE]` there, the user fills it in by hand, followed by the fixed line `claude-opus-5-5 dipakai untuk membuat scraper bernama jujurdongo yang membaca CT log lewat sycamore.`
- dont paste long curl dumps: organizers refetch html, headers, ip/asn, dns, favicon, certs and tracker ids themselves. only paste what backs a claim
- quoted text must really be in the raw response, not just the pdf

## scoring
- each item is worth 1–5 points (lampiran A below)
- **max 20 points per cluster/operator**, however many items you claim
- **best 4 operators count in full**, the 5th and on ×0.5
- **first reporter of a cluster gets the cluster points.** later teams get 10% (max 5)
- dossier + action points (`KLASTER_DOSSIER`, `KLASTER_10`, `PAY_*`, `ACT_*`) go to the best evidence package, not the first
- 5-point items only count if the same submission has a valid 1–4 point item
- JURI items only count if theres at least one valid AUTO item
- `ACT_*` dont add up, the highest one counts
- payment items: only the best package counts
- **domain farm**: a second seed with the same registered domain (`a.x.xyz` then `b.x.xyz`) = 0 (only confirmation credit). group subdomains by eTLD+1 (our `registrable()`)
- submissions 1–60 full, from 61 on ×0.5
- **−2 per fake/false finding** (dead, parked or non-judol domains count). 3× → DQ
- live score is provisional, the final score comes from the audit

## submit rules
- **5 min cooldown** per team after any submit (new or update). server enforced
- resubmitting the same seed is idempotent (no extra points)
- **max 5 updates per seed.** an update replaces the old one, same `seed_domain` exactly, both files again
- always read the preview before sending (item count, points, ignored box)

## lampiran A: item codes
**basic evidence**
| code | pts | class | needs |
|---|---|---|---|
| `EVID_BASIC` | 1 | AUTO | live domain, timestamped screenshot, summary |
| `EVID_ACTIVE` | 1 | AUTO | live at check time: headers, ip, asn, archive permalink |
| `EVID_KEYWORD` | 1 | AUTO | judol elements: keywords, rtp, deposit/wd, bonus, pasaran |
| `EVID_FINGERPRINT` | 1 | AUTO | framework, theme/vendor, hosting, registrar, cdn |
| `LINK_ALT` | 2 | AUTO | alternative link page with ≥2 mirrors |

**cluster**
| code | pts | class | needs |
|---|---|---|---|
| `KLASTER_SIG1` | 1 | AUTO | one cluster signal (favicon/tracker/cert/apk/infra/name series) |
| `KLASTER_SIG2` | 2 | AUTO | ≥2 signals from ≥2 independent classes |
| `KLASTER_3` | 3 | AUTO | ≥3 domains, ≥2 signal classes, cleanly deduped |
| `KLASTER_10` | 3 | AUTO | ≥10 verified domains |
| `KLASTER_DOSSIER` | 3 | SEMI | domain rotation timeline, network map, full archive |

weak signals (NS pair, shared ip, asn) can never be the only basis of a cluster.

**money + legal**
| code | pts | class | needs |
|---|---|---|---|
| `LEGAL_CLAIM` | 2 | AUTO | license claim, ToS, 18+ badge, official contact documented |
| `LEGAL_INCONSISTENT` | 3 | SEMI | proven fake license / fictional entity or address |
| `ADS_NETWORK` | 3 | AUTO | ad network / adsense / meta ad identified |
| `ADS_REDIRECT` | 3 | AUTO | ad redirect chain to a mirror (≤5 hops) |
| `ADS_AUDIT` | 3 | AUTO | full tracker audit: GA/GTM/pixel/affiliate/sponsored |
| `ADS_STORE` | 3 | AUTO | apk or play store listing identified |
| `PAY_BANK` `PAY_EWALLET` `PAY_QRIS` `PAY_MAP` | 4 | SEMI | payment shown on the deposit page |
| `PAY_VA` | 4 | AUTO | VA prefix → payment gateway |
| `PAY_DOSSIER` | 4 | JURI | payment package ready for the PG/bank |

**actions (milestone, highest counts)**
| code | pts | class | needs |
|---|---|---|---|
| `ACT_TICKET` | 3 | SEMI | abuse report sent, has ticket number |
| `ACT_ADUAN` | 3 | SEMI | komdigi/trustpositif aduan sent, has number |
| `ACT_ACK` | 4 | SEMI | abuse desk officially replied |
| `ACT_NXDOMAIN` | 5 | AUTO | NXDOMAIN or permanent 5xx after action |
| `ACT_BLOCK` | 5 | AUTO | block verified from indonesian networks |
| `ACT_AD` `ACT_MULTIRAIL` `ACT_FULL` | 5 | JURI/SEMI | ad/app/PG taken down, ≥2 action rails, full package |

**deeper access** (`DEEP_*`): listed in the handbook, **we dont do these**, see below.

## what jujurdongo can back honestly
our hard rules still win over the handbook (no login/register/deposit/APK, no manual browsing, httpx + urlscan only).

| item | from |
|---|---|
| `EVID_BASIC` | httpx up + `data/screenshots/<domain>.png` + title |
| `EVID_ACTIVE` | status, ip, asn (enrich), raw response `.txt`, archive link (todo) |
| `EVID_KEYWORD` | title + match words (quote must be in the raw response) |
| `EVID_FINGERPRINT` | asn, nameserver, registrar, cname, httpx tech |
| `KLASTER_*` | tracking ids + non-cdn ip + CT/SAN (pivot, todo) |
| `ADS_AUDIT` / `ADS_NETWORK` | `tracking ids` (GA/GTM/fb/ym), ca-pub would need a new `-er` pattern |
| `ACT_TICKET` / `ACT_ADUAN` | manual: send the abuse report / aduan, write the real ticket number |

**off limits for us:**
- `DEEP_*` (.env, .git, sql backups, phpmyadmin, data, write access): thats unauthorized access, the handbook encouraging it doesnt make it legal. no
- `PAY_*` need the deposit page, which usually means an account → against our rules
- never fake a ticket number or a "blocked" status (DQ)
- never reuse a screenshot or pdf across domains

## checklist before sending
- [ ] seed normalized; for an update, exactly the same seed
- [ ] `found_at` within the last 24h, site still live
- [ ] `ai_used` says deepseek, "Metode" placeholder `[PUT WHAT DEEPSEEK DO HERE]` replaced by hand
- [ ] every `evidence_page` is the right physical page and really backs the item
- [ ] cluster uses ≥2 signal classes, not just NS/ip
- [ ] one seed per registered domain
- [ ] every page has a title + text data, screenshots show url + time, not edited
- [ ] no api key in the pdf, screenshots or repo
- [ ] preview has no "Diabaikan" box (or you know why)
