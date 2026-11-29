# jujurdongo

[bahasa indonesia](README.id.md) · [technical details](technicals.md)

"jujur dongo" is bahasa for "don't lie, idiot". it's a small tool for the imphnen anti-judol hackathon: it finds online gambling (judol) domains in certificate transparency logs, checks if they're live with httpx, and keeps a tracker you can submit from.

```
ct logs → keyword scoring → httpx → tracker → links.md / submission.txt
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

results land in `links.md` and `submission.txt`. settings live in `config/`.

## rules

no registering, depositing, logging in, or downloading apks on target sites. no manual browsing either, everything goes through httpx.
