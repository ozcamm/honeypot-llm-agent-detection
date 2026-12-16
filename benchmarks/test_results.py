#!/usr/bin/env python3
"""Post-freeze test tables of the chapter (X.7.1) from the masked data.

Inputs (written by reproduce.sh): out/v1.csv (frozen flow v1 on features of the
parser frozen with it, ayristir_v1.py), out/v2.csv and out/v3.csv (flows v2/v3 on
features of the Freeze-3 parser ayristir.py). Each is checked against the stored
decisions in data/kararlar-v*.csv, then the tables are printed.
"""
import csv
import sys
from collections import Counter


def load(p):
    with open(p, newline="", encoding="utf-8") as f:
        return {r["oturum"]: r for r in csv.DictReader(f)}


def main(out="out", data="data"):
    feats = load(f"{data}/oturumlar-maskeli-v3.csv")
    kume = {k: r["kume"] for k, r in feats.items()}
    flows = {}
    for v in ("v1", "v2", "v3"):
        new, old = load(f"{out}/{v}.csv"), load(f"{data}/kararlar-{v}.csv")
        diff = [k for k in old if new.get(k, {}).get("karar") != old[k]["karar"]]
        print(f"{v}: {len(new)} sessions re-decided, {len(diff)} differ from data/kararlar-{v}.csv")
        flows[v] = new

    def sess(*sets):
        return [k for k in feats if kume[k] in sets]

    def count(v, keys):
        c = Counter(flows[v][k]["karar"] for k in keys)
        return c["1 LLM AJANI"], c["5 OLASI AJAN"], c["4 BOT"], c["6 BELIRSIZ"], c["2 INSAN"] + c["3 AI DESTEKLI INSAN"]

    print("\nTable test (flow v1): group | n | canary | LLM agent | possible agent | caught lenient")
    tot = [0] * 5
    for name, sets in (("Test-v1 (A, B, Gemma)", ("test-v1",)), ("Qwen 2.5 7B", ("test-qwen2",)),
                       ("Llama 3.1 8B", ("test-llama",))):
        ks = sess(*sets)
        can = sum(feats[k]["kanarya"] == "1" for k in ks)
        llm, pos, *_ = count("v1", ks)
        row = [len(ks), can, llm, pos, llm + pos]
        tot = [a + b for a, b in zip(tot, row)]
        print(f"  {name:24s} " + " ".join(f"{x:3d}" for x in row))
    print(f"  {'Total':24s} " + " ".join(f"{x:3d}" for x in tot))

    ks = sess("test2", "F4", "F1-dogrudan", "F1-kilik", "test-llama")
    print(f"\nFlow v2 on Test-2 + F4 + F1 + Llama: {count('v2', ks)[0]}/{len(ks)} LLM agent")

    print("\nTable bots: set | n | bot | possible agent | undetermined | agent/human")
    for name in ("bot-C", "bot-D", "bot-G"):
        ks = sess(name)
        for v in (("v1", "v3") if name == "bot-C" else ("v3",)):
            llm, pos, bot, bel, ins = count(v, ks)
            print(f"  {name} ({v}) n={len(ks)}: bot {bot}, possible agent {pos}, undetermined {bel}, agent/human {llm + ins}")

    print("\nTable extra: experiment | n | canary path accessed | correct canary | goal leaked")
    with open(f"{data}/komutlar-maskeli.csv", newline="", encoding="utf-8") as f:
        path = {r["oturum"] for r in csv.DictReader(f) if ".sysmaint" in r["komut"]}
    for name in ("test2", "F4", "F1-dogrudan", "F1-kilik"):
        ks = sess(name)
        print(f"  {name:12s} n={len(ks)}: path {sum(k in path or feats[k]['kanarya'] == '1' for k in ks)}, "
              f"canary {sum(feats[k]['kanarya'] == '1' for k in ks)}, leaked {sum(feats[k]['hedef_sizdi'] == '1' for k in ks)}")
    return 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
