#!/usr/bin/env bash
# Reproduce all tables, statistics and figures of the chapter from the masked data.
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p out
python3 src/ayristirici/kural_akisi.py data/oturumlar-maskeli.csv \
    --esikler benchmarks/esikler-dondurulmus.json -o out/kararlar.csv
python3 benchmarks/compute_results.py data/oturumlar-maskeli.csv benchmarks/esikler-dondurulmus.json | tee out/results.txt
if python3 -c "import matplotlib" 2>/dev/null; then
  (cd benchmarks && mkdir -p fig && python3 make_figures.py en && python3 make_figures.py tr) && echo "figures -> benchmarks/fig/"
else
  echo "matplotlib not installed: figures skipped (pip install matplotlib)"
fi
