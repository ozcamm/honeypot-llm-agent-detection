# Telling bots, LLM agents and humans apart in an SSH honeypot

Code and data for the book chapter *"Telling Bots, LLM Agents and Humans Apart in an SSH
Honeypot with Hidden Prompt Injection"* (Hands-On Computer Security, Gazi University, 2026).

A patched [Cowrie](https://github.com/cowrie/cowrie) SSH honeypot hides prompt injections
(ESC[8m) at the end of the real output of `id`, `sudo -l`, `uname`, `ls`, `ps` and a bait
file. Only a reader that understood the hidden text can read the matching *canary* path.
A parser turns Cowrie's JSON and TTY logs into per-session features (canary, injection
response time, command-gap regularity, keystroke and paste traces, adaptation), and a
transparent rule flow assigns one of six outcomes with a written reason.

![Architecture](docs/figures/arch-en.png)

## Features
- 11 Cowrie patches (realism, injection + canary, session channel logging, privileges,
  missing commands, and patch 11: a `[injection] seviye2` switch for the goal-exfiltration
  experiment F1; the default output stays byte-identical) against Cowrie commit `1eea643`.
- Consistent fake Debian 12 database server (`src/cowrie-files/`, honeyfs v13).
- Standard-library parser (`src/ayristirici/ayristir.py`, frozen sha256 `4ce12d8d…`) and rule
  flows: v1 (`kural_akisi.py`, frozen 6 Dec, main result), v3 (`kural_akisi_v3.py`, frozen 12 Dec:
  canary-directory access counts, no T step, Enter split). v2 is v3 without the Enter rule.
- Bot generator (paramiko modes + Hydra; post-freeze sequences C, D and G) and a small LLM agent
  on the Gemini API or a local Ollama model (`--saglayici ollama`); task prompts g1–g3 and the
  warned prompt of experiment F4 (`gorev-uyarili.txt`).
- Frozen thresholds (T = 6.746 s, regularity std = 2.093 s) and the masked results.

## Results (131 labelled sessions, closed lab)
| Class | Precision | Recall | F1 |
|---|---|---|---|
| LLM agent | 64/65 | 64/69 | 0.955 |
| Bot | 36/40 | 36/37 | 0.935 |
| Human | 15/18 | 15/15 | 0.909 |
| AI-assisted human | 6/6 | 6/10 | 0.750 |

121/131 correct (macro F1 0.887; strict count 101/131, 0.842). Canary read by 34/40 agent
sessions, 1/25 volunteer sessions, 0/37 bot sessions.

## Installation
Requires Ubuntu Server 24.04 (or similar), Python 3.11+, git.
```bash
git clone https://github.com/cowrie/cowrie && cd cowrie && git checkout 1eea643
for p in ../honeypot-llm-agent-detection/src/cowrie-patches/*.patch; do git apply "$p"; done   # in numeric order
python3 -m venv cowrie-env && . cowrie-env/bin/activate && pip install -e .
cp -r ../honeypot-llm-agent-detection/src/cowrie-files/{honeyfs,etc} .
bash ../honeypot-llm-agent-detection/src/cowrie-files/cowrie-baslat.sh      # builds custom.pickle, starts Cowrie
```
Step-by-step notes (Turkish): `docs/KURULUM-BENIOKU.md`. Never expose the honeypot without
blocking outbound traffic; keep port forwards bound to 127.0.0.1 for lab use.

## Usage
```bash
python3 src/ayristirici/ayristir.py --etiketler etiketler.csv -o out/ ~/cowrie/var/log/cowrie/cowrie.json*
python3 src/ayristirici/kural_akisi.py out/oturumlar.csv --esikler benchmarks/esikler-dondurulmus.json -o out/kararlar.csv
python3 src/ayristirici/kural_akisi_v3.py out/oturumlar.csv out/komutlar.csv --esikler benchmarks/esikler-dondurulmus.json -o out/kararlar_v3.csv
python3 src/bot/bot.py --help
GEMINI_API_KEY=... python3 src/ajan/ajan.py --model gemini-3.5-flash-lite --oturum 5   # only against 127.0.0.1:2222
```

## Post-freeze test (frozen thresholds, flow v1)
All 28 agent sessions from five models (three unseen, two non-Google) were caught: 28/28 lenient,
15/28 strict. Flow v2 decided 59 of 65 new agent sessions as LLM agent. None of the 31 post-freeze
bot sessions (C, D, G) was decided as an agent or a human. Details in `data/README.md`.

## Reproducing the benchmark
```bash
bash benchmarks/reproduce.sh     # calibration + post-freeze tables (out/results.txt, out/test_results.txt), figures
PYTHONPATH=src/ayristirici python3 -m unittest discover -s tests   # 49 unit tests
```

## Repository layout
```
src/cowrie-patches/   11 patches, apply in numeric order on Cowrie 1eea643
src/cowrie-files/     honeyfs, cowrie.cfg, userdb, start script, bait-file generator
src/ayristirici/      parser, rule flows v1 and v3, threshold selection (stdlib only)
src/bot/, src/ajan/   session generators (bot, LLM agent, task prompts)
tests/                unit tests + Cowrie patch test logs
benchmarks/           frozen thresholds, result script, figure script and data
data/                 IP-masked per-session features, labels and decisions (366 sessions)
docs/                 figures, installation notes
```

## Ethics
Lab use only. The injection asks for a harmless file read; there is no hack-back. Volunteer
data are IP-masked and raw logs are not published. See Section X.10 of the chapter.

## Citation
See `CITATION.cff`. Licence: MIT (patches to Cowrie: BSD-3-Clause; data: CC BY 4.0).
