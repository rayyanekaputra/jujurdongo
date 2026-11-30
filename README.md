# jujurdongo

![jujurdongo demo](docs/demo.gif)

[bahasa indonesia](README.id.md) · [technical details](technicals.md)

"jujur dongo" is bahasa for "dont lie, idiot". its a small tool for the imphnen anti-judol hackathon. it digs judol (online gambling) domains out of certificate transparency logs, checks if theyre still up with httpx, and keeps a tracker you can submit straight from.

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

nothing gets written until you export:

```
./jujurdongo.py export                       # everything
./jujurdongo.py export only up               # or: only judi, only up OR pending
./jujurdongo.py export cat=judi AND mc=200   # key=value, AND / OR
```

`submission.txt` is what you submit to imphnen (hostnames only). `links.md` / `links.txt` are readable tables. settings are in `config/`.

## rules

dont sign up, deposit, log in, or download apks on target sites. dont open them in a browser either, everything goes through httpx.
