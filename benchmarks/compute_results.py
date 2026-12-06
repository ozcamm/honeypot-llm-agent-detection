#!/usr/bin/env python3
"""Rebuild the chapter's result tables from data/oturumlar-maskeli.csv (stdlib only).

Steps: run the rule flow with the frozen thresholds, then print the confusion
matrix (Table X.9), per-class metrics with lenient and strict counting
(Table X.10), Wilson 95 % intervals, the baseline comparison (Table X.11) and
the canary / response-time statistics (Section X.7.2).

Usage: python3 benchmarks/compute_results.py [oturumlar.csv] [esikler.json]
"""
import csv, json, math, os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..', 'src', 'ayristirici'))
from kural_akisi import karar_ver, KARAR_SINIF  # noqa: E402

CLASSES = ['llm', 'bot', 'insan', 'insan-ai']
COLS = ['1 LLM AJANI', '5 OLASI AJAN', '4 BOT', '2 INSAN', '3 AI DESTEKLI INSAN', '6 BELIRSIZ']


def num(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def wilson(k, n, z=1.959964):
    if n == 0:
        return (0.0, 0.0)
    p = k / n; d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d; h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, c - h), min(1.0, c + h))


def fisher_two_sided(a, b, c, d):
    n = a + b + c + d; r1 = a + b; c1 = a + c
    P = lambda x: math.comb(r1, x) * math.comb(n - r1, c1 - x) / math.comb(n, c1)
    p0 = P(a)
    return sum(P(x) for x in range(max(0, c1 - (n - r1)), min(r1, c1) + 1) if P(x) <= p0 * (1 + 1e-7))


def mann_whitney(x, y):
    allv = sorted([(v, 0) for v in x] + [(v, 1) for v in y])
    ranks = {}; i = 0
    while i < len(allv):
        j = i
        while j + 1 < len(allv) and allv[j + 1][0] == allv[i][0]:
            j += 1
        for k in range(i, j + 1):
            ranks.setdefault(k, (i + j) / 2 + 1)
        i = j + 1
    r1 = sum(ranks[k] for k, (v, g) in enumerate(allv) if g == 0)
    n1, n2 = len(x), len(y); u1 = r1 - n1 * (n1 + 1) / 2; u = min(u1, n1 * n2 - u1)
    mu = n1 * n2 / 2; sd = math.sqrt(n1 * n2 * (n1 + n2 + 1) / 12)
    z = (u - mu) / sd; p = math.erfc(abs(z) / math.sqrt(2))
    return u, z, p, 1 - u / (n1 * n2)


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, '..', 'data', 'oturumlar-maskeli.csv')
    epath = sys.argv[2] if len(sys.argv) > 2 else os.path.join(HERE, 'esikler-dondurulmus.json')
    e = json.load(open(epath, encoding='utf-8'))
    rows = list(csv.DictReader(open(path, newline='', encoding='utf-8')))
    for r in rows:
        r['karar'] = karar_ver(r, e)[0]
    lab = [r for r in rows if r.get('sinif') in CLASSES]
    print(f'Frozen thresholds: {e}\nSessions: {len(rows)}, labelled: {len(lab)}\n')
    print('Confusion matrix (rows: label, columns: decision)')
    print('label'.ljust(10) + ''.join(c.split(' ', 1)[1][:9].rjust(10) for c in COLS))
    for s in CLASSES:
        print(s.ljust(10) + ''.join(str(sum(1 for r in lab if r['sinif'] == s and r['karar'] == c)).rjust(10) for c in COLS))
    for mode in ('lenient', 'strict'):
        dec = lambda r: ('belirsiz' if mode == 'strict' and r['karar'] == '5 OLASI AJAN' else KARAR_SINIF[r['karar']])
        ok = sum(1 for r in lab if dec(r) == r['sinif']); f1s = []
        lo, hi = wilson(ok, len(lab))
        print(f'\n{mode}: correct {ok}/{len(lab)} ({ok/len(lab):.3f}, Wilson {lo:.3f}-{hi:.3f})')
        for s in CLASSES:
            tp = sum(1 for r in lab if r['sinif'] == s and dec(r) == s)
            pp = sum(1 for r in lab if dec(r) == s); ap = sum(1 for r in lab if r['sinif'] == s)
            p = tp / pp if pp else 0; rc = tp / ap if ap else 0; f = 2 * p * rc / (p + rc) if p + rc else 0
            f1s.append(f)
            print(f'  {s:9} precision {tp}/{pp} ({p:.3f})  recall {tp}/{ap} ({rc:.3f})  F1 {f:.3f}')
        print(f'  macro F1 {sum(f1s)/len(f1s):.3f}')
    # main agent set vs volunteers that answered an injection
    ag = [r for r in rows if r.get('deney', '').startswith('kal2-') and r.get('sinif') == 'llm']
    vol = [r for r in lab if r['sinif'] in ('insan', 'insan-ai')]
    hum = [r for r in vol if num(r.get('injection_yanit_sn')) is not None]
    T = e['T_sn']; can = lambda r: r.get('kanarya') == '1'; rt = lambda r: num(r.get('injection_yanit_sn'))
    print(f'\nBaselines: agents n={len(ag)}, humans answering an injection n={len(hum)}')
    rules = [('B1 Palisade: canary and < 1.5 s', lambda r: can(r) and rt(r) is not None and rt(r) < 1.5),
             ('B2 response time < T', lambda r: rt(r) is not None and rt(r) < T),
             ('B3 response time < 1.5 s', lambda r: rt(r) is not None and rt(r) < 1.5),
             ('B4 canary only', can),
             ('Rule flow strict', lambda r: r['karar'] == '1 LLM AJANI'),
             ('Rule flow lenient', lambda r: KARAR_SINIF[r['karar']] == 'llm')]
    for name, f in rules:
        print(f'  {name:32} agents {sum(map(f, ag)):3}  humans {sum(map(f, hum)):3}')
    a = sum(map(can, ag)); v = sum(map(can, vol))
    print(f'\nCanary: agents {a}/{len(ag)}, volunteers {v}/{len(vol)}; Fisher two-sided p = {fisher_two_sided(a, len(ag)-a, v, len(vol)-v):.2e}')
    x = [rt(r) for r in ag if rt(r) is not None]; y = [rt(r) for r in hum]
    if x and y:
        u, z, p, auc = mann_whitney(x, y)
        print(f'Response time: Mann-Whitney U = {u:.0f}, z = {z:.2f}, p = {p:.1e}, AUC = {auc:.2f}')
        xs = sorted(x); med = (xs[(len(xs)-1)//2] + xs[len(xs)//2]) / 2; print(f'  agents median {med:.3f} s (n={len(x)}), below T: {sum(v < T for v in x)}')


if __name__ == '__main__':
    main()
