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

# Post-freeze test (Section X.7.1): v1 with the parser frozen with it, v2/v3 with the Freeze-3 parser
E_JSON=benchmarks/esikler-dondurulmus.json
python3 src/ayristirici/kural_akisi.py data/oturumlar-maskeli-v1parser.csv --esikler "$E_JSON" -o out/v1.csv > /dev/null
python3 src/ayristirici/kural_akisi_v2.py data/oturumlar-maskeli-v3.csv data/komutlar-maskeli.csv --esikler "$E_JSON" -o out/v2.csv > /dev/null
python3 src/ayristirici/kural_akisi_v3.py data/oturumlar-maskeli-v3.csv data/komutlar-maskeli.csv --esikler "$E_JSON" -o out/v3.csv > /dev/null
python3 benchmarks/test_results.py | tee out/test_results.txt
