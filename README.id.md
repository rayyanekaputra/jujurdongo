# jujurdongo

[english](README.md) · [detail teknis (english)](technicals.md)

tool kecil buat hackathon anti-judol imphnen. nyari domain judol dari certificate transparency log, ngecek masih hidup atau nggak pakai httpx, terus nyimpen semuanya di tracker yang siap buat disubmit.

```
ct log → skor keyword → httpx → tracker → links.md / submission.txt
```

## setup

butuh python 3.11+ dan [httpx dari projectdiscovery](https://github.com/projectdiscovery/httpx).

```
uv venv && uv pip install -r requirements.txt
go install github.com/projectdiscovery/httpx/cmd/httpx@latest
```

## cara pakai

```
./jujurdongo.py          # mode interaktif, ketik help
./jujurdongo.py run      # pantau ct log + verify tiap 60 detik
./jujurdongo.py add situs.com
```

hasilnya ada di `links.md` dan `submission.txt`. setting ada di folder `config/`.

## aturan

jangan daftar, deposit, login, atau download apk di situs target. jangan buka situsnya manual juga, semua lewat httpx.
