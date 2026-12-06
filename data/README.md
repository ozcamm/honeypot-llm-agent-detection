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
