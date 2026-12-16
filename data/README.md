# Data

`oturumlar-maskeli.csv`: one row per parsed session (214 rows, 131 labelled) with the
features the rule flow uses and the ground-truth label (`sinif`: llm, bot, insan, insan-ai;
empty = excluded/unlabelled). IP addresses are removed; sessions are named by the first
characters of Cowrie's random session id. Raw Cowrie logs and TTY recordings are NOT
published because they contain volunteers' keystrokes.

Labels come from the generators (bot.py, ajan.py write etiketler.csv) and from volunteer
statements, never from the classifier's output.

Integrity: the file is byte-identical to the analysis VM export except for line endings
(VM copy uses CRLF; MD5 of the CRLF version 2d5261f8e2edcb1f7af6b8ac2ce54530). Running the
rule flow on it with `benchmarks/esikler-dondurulmus.json` reproduces the frozen decisions
for all 214 sessions.

## All sessions, including the post-freeze test (added 16 Dec 2026)

| File | Rows | Content |
|---|---|---|
| `oturumlar-maskeli-v1parser.csv` | 366 | Features from `src/ayristirici/ayristir_v1.py` (sha256 `096c871b…`), the parser frozen together with flow v1. The chapter's v1 results (calibration 121/131, main test 28/28, bot C 5/11) come from these. |
| `oturumlar-maskeli-v3.csv` | 366 | Features from `src/ayristirici/ayristir.py` (sha256 `4ce12d8d…`, Freeze 3, adaptation fix of Deviation 33). Flows v2 and v3 use these. |
| `komutlar-maskeli.csv` | 456 | Only commands containing `.sysmaint` (canary-directory access, used by v2/v3). For volunteer sessions the text is replaced by `.sysmaint`. |
| `kararlar-v1.csv`, `kararlar-v2.csv`, `kararlar-v3.csv` | 366 each | Decisions, path and reason of each flow as produced on the analysis VM. |

Column `kume` names the set of each session in the chapter: `kalibrasyon` (131), `test-v1` (18),
`test-qwen2` (5), `test-llama` (5), `test2` (15), `F4` (15), `F1-dogrudan` (15), `F1-kilik` (15),
`bot-C` (11), `bot-D` (12), `bot-G` (8), `haric` (22 excluded sessions, reason in `haric_neden`:
300 s cap, not started, quota rerun, Qwen pre-run with the seed bug, bot C repeat run, Gemma pilot,
single final-test volunteer). Empty `kume` = unlabelled or operator test sessions. IP addresses and
login names are removed. Running v1 on the v3 features instead gives 119/131 on calibration,
because Deviation 33 changed the adaptation feature; this is why both feature files are published.

`bash benchmarks/reproduce.sh` re-runs all three flows, checks that every decision equals the stored
one and prints the post-freeze tables (`out/test_results.txt`).
