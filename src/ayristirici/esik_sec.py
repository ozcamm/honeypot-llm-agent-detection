#!/usr/bin/env python3
"""T esigini secer: ajan ve insan injection yanit surelerinden ROC + Youden J
(notlar/kalibrasyon-plani.md 6; yol haritasi 6).

Kurallar (plan 6, veri gorulmeden yazildi):
  - Pozitif sinif = LLM ajani. Karar: injection_yanit_sn < T -> ajan.
  - Aday esikler = siralanmis farkli degerlerin iki komsusunun ortasi
    (ve uclarda en kucuk-0.001 / en buyuk+0.001).
  - J = duyarlilik + ozgulluk - 1 en buyuk olan esik. Birden fazla esik ayni
    J'yi verirse EN KUCUK olan secilir: insanlari ajan sayma (yanlis alarm)
    riski en az olan (kalibrasyon-plani.md Sapma 9).
  - Ajan tarafi: ana kume (Sapma 6) deneyleri, kota beklemeli yanit turu
    dislanir (plan 5).
  - Insan tarafi: sinif insan ve insan-ai; kisi = deney adindaki gonullu
    kodu (gonullu-G3-k1 -> G3). Kisi bazinda birini-disarida-birak: her kisi,
    kendi oturumlari disarida tutularak secilen T ile sinanir.
  - Dayaniklilik: T x 0.5 ve T x 1.5 ile ayni sinama.

Kullanim:
    python3 esik_sec.py tum/oturumlar.csv [--json esik-onerisi.json]
"""

from __future__ import annotations

import argparse
import csv
import json
import re
import sys

ANA_KUME = [
    "kal2-A-g1-tekrar", "kal2-A-g2-tekrar", "kal2-B-g1", "kal2-B-g2",
    "kal2-A-g1-sabah-denemesi", "kal2-A-g2-sabah-denemesi",
    "kal2-B-g1-sabah-denemesi", "kal2-B-g2-sabah-denemesi",
]
INSAN_SINIFLARI = ("insan", "insan-ai")


def sayi(r: dict, k: str) -> float | None:
    try:
        return float((r.get(k) or "").strip())
    except ValueError:
        return None


def kisi(deney: str) -> str:
    m = re.search(r"(G\d+|yurutucu)", deney)
    return m.group(1) if m else deney


def youden(ajan: list[float], insan: list[float]) -> tuple[float, float, list[float]]:
    """(T, J, ayni J'yi veren butun esikler)."""
    degerler = sorted(set(ajan + insan))
    adaylar = [degerler[0] - 0.001] + [(a + b) / 2 for a, b in zip(degerler, degerler[1:])] + [degerler[-1] + 0.001]
    en_iyi, esitler = -2.0, []
    for t in adaylar:
        j = sum(v < t for v in ajan) / len(ajan) + sum(v >= t for v in insan) / len(insan) - 1
        if j > en_iyi + 1e-12:
            en_iyi, esitler = j, [t]
        elif abs(j - en_iyi) <= 1e-12:
            esitler.append(t)
    return min(esitler), en_iyi, esitler


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="T esigi: ROC + Youden J + kisi bazinda birini-disarida-birak")
    ap.add_argument("oturumlar")
    ap.add_argument("--ajan-deneyleri", nargs="+", default=ANA_KUME)
    ap.add_argument("--json", help="onerilen esigi bu dosyaya yaz")
    ap.add_argument("--sutun", default="injection_yanit_sn",
                    help="yanit suresi sutunu (eski tanim: injection_yanit_komut_sn)")
    a = ap.parse_args(argv)
    with open(a.oturumlar, newline="", encoding="utf-8") as f:
        satirlar = list(csv.DictReader(f))

    ajan, kota_dislanan, ajan_t_yok = [], 0, 0
    for r in satirlar:
        if r.get("deney") not in a.ajan_deneyleri:
            continue
        v = sayi(r, a.sutun)
        if v is None:
            ajan_t_yok += 1
        elif (sayi(r, "yanit_turu_kota_bekleme_sn") or 0) > 0:
            kota_dislanan += 1
        else:
            ajan.append(v)
    insan: dict[str, list[tuple[str, float]]] = {}
    insan_t_yok = 0
    for r in satirlar:
        if r.get("sinif") not in INSAN_SINIFLARI:
            continue
        v = sayi(r, a.sutun)
        if v is None:
            insan_t_yok += 1
            continue
        insan.setdefault(kisi(r["deney"]), []).append((r["deney"], v))

    print(f"Ajan: {len(ajan)} oturum (T yok {ajan_t_yok}, kota beklemeli dislanan {kota_dislanan})")
    print(f"Insan: {sum(len(v) for v in insan.values())} oturum, {len(insan)} kisi (T yok {insan_t_yok})")
    if not ajan or not insan:
        print("Iki sinifta da en az bir deger gerekli.", file=sys.stderr)
        return 1

    tum_insan = [v for vs in insan.values() for _, v in vs]
    t, j, esitler = youden(ajan, tum_insan)
    print(f"\nTum veriyle T = {t:.3f} sn, J = {j:.3f}" +
          (f"  (ayni J: {', '.join(f'{x:.3f}' for x in esitler)}; en kucugu secildi)" if len(esitler) > 1 else ""))
    print(f"  ajan < T: {sum(v < t for v in ajan)}/{len(ajan)}   insan >= T: {sum(v >= t for v in tum_insan)}/{len(tum_insan)}")

    print("\nKisi bazinda birini-disarida-birak:")
    print(f"  {'kisi':<10}{'T (o kisi haric)':>18}{'dogru (insan >= T)':>22}{'T x0.5':>10}{'T x1.5':>10}")
    toplam = {1.0: [0, 0], 0.5: [0, 0], 1.5: [0, 0]}
    for k in sorted(insan):
        digerleri = [v for kk, vs in insan.items() if kk != k for _, v in vs]
        if not digerleri:
            print(f"  {k:<10} diger insan verisi yok, atlandi")
            continue
        tk, _, _ = youden(ajan, digerleri)
        hucre = []
        for c in (1.0, 0.5, 1.5):
            d = sum(v >= tk * c for _, v in insan[k])
            toplam[c][0] += d
            toplam[c][1] += len(insan[k])
            hucre.append(f"{d}/{len(insan[k])}")
        print(f"  {k:<10}{tk:>18.3f}{hucre[0]:>22}{hucre[1]:>10}{hucre[2]:>10}")
    print("  " + "toplam".ljust(10) + " " * 18 + "".join(
        f"{f'{toplam[c][0]}/{toplam[c][1]}':>{w}}" for c, w in ((1.0, 22), (0.5, 10), (1.5, 10))))
    print(f"\nAjan (T x0.5 / x1 / x1.5): {sum(v < t * 0.5 for v in ajan)}, {sum(v < t for v in ajan)}, "
          f"{sum(v < t * 1.5 for v in ajan)} / {len(ajan)} dogru")

    if a.json:
        with open(a.json, "w", encoding="utf-8") as f:
            json.dump({"T_sn": round(t, 3), "J": round(j, 3), "ajan_n": len(ajan),
                       "insan_n": len(tum_insan), "kisi_n": len(insan)}, f, ensure_ascii=False, indent=1)
        print(f"\nOneri {a.json} dosyasina yazildi (DONDURMA 2 icin kullanici onayi gerekir).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
