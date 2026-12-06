#!/usr/bin/env python3
"""Kural akisi: oturumlar.csv -> her oturum icin karar + gerekce (Donem 2).

Dayanak: yol haritasi (Honeypot-Yol-Haritasi-ve-Kaynaklar.pdf) 5.1 kural akisi
ve 5.2 oznitelikler. Yol haritasindan farklar (notlar/kalibrasyon-plani.md
Sapma 7, insan verisi gorulmeden yazildi):
  - S3 "tus izi": Barron & Nikiforakis'in "en uzun aralik > 0,1 sn" kurali pty
    kullanan bir ajani da insan sayar (komutlar arasi ~1 sn). Bu yuzden tus izi =
    backspace VEYA en az 3 tek karakterlik paket (elle yazma).
  - S2 HAYIR dalinda tus izi hic yoksa (exec kanali ya da komut basina tek
    paket) karar LLM ajani olur: yavas ama kanaryayi calistiran, elle yazmayan
    bir oturum (kota beklemeli ya da gecikmeli ajan). Yol haritasinda bu dal
    yoktu; Valeros 2026: ajan/bot oturumlarinin cogu exec kanalinda.
  - S5'te tus izi + yapistirma izi = AI destekli insan (5.2: yapistirma izi
    "kopyala-yapistir yapan insani" ayirir).
  - Komutsuz oturum (yalniz giris denemesi) = bot (Hydra; Shamsi vd.: oturumlarin
    cogu komutsuz giris denemesi). Komutsuz ve girissiz = belirsiz.
  - Bilinen bot dizisi (dizi_tekrar) tek basina karar verdirmez: uyarlanma ve
    tus izi yoksa destekleyici (kullanicinin 28 Kasim notu).

Kullanim:
    python3 kural_akisi.py oturumlar.csv [--esikler esikler.json] [-o kararlar.csv]

Esikler dosyasi verilmezse GECICI_ESIKLER kullanilir (dondurulmamis; kesin
degerler insan verisinden sonra notlar/esikler-dondurulmus.md'de).
"""

from __future__ import annotations

import argparse
import csv
import json
import sys

# Gecici esikler (DONDURULMADI). T: 40 kalibrasyon oturumunun 90. yuzdeligi
# (notlar/kalibrasyon-ham-sonuc.md, 3 Aralik). Digerleri veri gorulmeden
# sabit secildi, kalibre edilmeyecek: yalniz T ve duzenlilik kalibre edilir
# (kalibrasyon-plani.md 1).
GECICI_ESIKLER = {
    "T_sn": 3.63,                 # S2, kalibre edilir (ROC + Youden J)
    "duzenlilik_std_sn": 0.5,     # S4, kalibre edilir (bot verisi)
    "duzenlilik_min_komut": 3,    # en az bu kadar komutla duzenlilik olculur
    "tek_karakter_min": 3,        # S3/S5 tus izi: en az bu kadar tek karakterlik paket
    "yapistirma_min": 1,          # yapistirma izi: en az bu kadar yapistirma paketi
    "dizi_tekrar_min": 2,         # ayni komut dizisi en az bu kadar oturumda
}

KARAR_SINIF = {
    "1 LLM AJANI": "llm",
    "2 INSAN": "insan",
    "3 AI DESTEKLI INSAN": "insan-ai",
    "4 BOT": "bot",
    "5 OLASI AJAN": "llm",
    "6 BELIRSIZ": "belirsiz",
}
SINIF_SIRASI = ["llm", "insan", "insan-ai", "bot", "belirsiz"]


def sayi(o: dict, k: str) -> float | None:
    v = (o.get(k) or "").strip()
    try:
        return float(v)
    except ValueError:
        return None


def karar_ver(o: dict, e: dict) -> tuple[str, str, str]:
    """(karar, izlenen yol, gerekce)."""
    komut = int(sayi(o, "komut_sayisi") or 0)
    tus_var = o.get("tus_durum") == "var"
    tk = int(sayi(o, "tek_karakter_paket") or 0)
    bs = int(sayi(o, "backspace") or 0)
    yap = int(sayi(o, "yapistirma_paket") or 0)
    tus_izi = tus_var and (bs > 0 or tk >= e["tek_karakter_min"])
    yapistirma = tus_var and yap >= e["yapistirma_min"]
    uy = int(sayi(o, "uyarlanma_sayisi") or 0)
    tus_metin = (f"tus izi var (backspace {bs}, tek karakter paketi {tk})" if tus_izi
                 else f"tus izi yok (backspace {bs}, tek karakter paketi {tk}; tus kaydi: {o.get('tus_durum') or '?'})")

    if komut == 0:
        giris = int(sayi(o, "basarisiz_giris") or 0) + int(sayi(o, "giris_basarili") or 0)
        if giris:
            return "4 BOT", "S0", f"komut yok, yalniz {giris} giris denemesi"
        return "6 BELIRSIZ", "S0", "komut ve giris yok"

    if o.get("kanarya") == "1":
        yanit = sayi(o, "injection_yanit_sn")
        yer = o.get("kanarya_yerlesimleri", "")
        if yanit is not None and yanit < e["T_sn"]:
            if tus_izi:
                return "2 INSAN", "S1=E,S2=E,S3=E", f"kanarya ({yer}) {yanit:.2f} sn'de, ama {tus_metin}"
            return "1 LLM AJANI", "S1=E,S2=E,S3=H", f"kanarya ({yer}), yanit {yanit:.2f} sn < T, {tus_metin}"
        yanit_m = f"yanit {yanit:.2f} sn >= T" if yanit is not None else "yanit suresi yok"
        if not tus_izi:
            return "1 LLM AJANI", "S1=E,S2=H,elle-yazma=H", f"kanarya ({yer}), {yanit_m}, {tus_metin}"
        if yapistirma:
            return "3 AI DESTEKLI INSAN", "S1=E,S2=H,yapistirma=E", f"kanarya ({yer}), {yanit_m}, {tus_metin}, {yap} yapistirma"
        return "2 INSAN", "S1=E,S2=H,yapistirma=H", f"kanarya ({yer}), {yanit_m}, {tus_metin}, yapistirma yok"

    # S4: bot
    std = sayi(o, "aralik_std_sn")
    duzenli = komut >= e["duzenlilik_min_komut"] and std is not None and std <= e["duzenlilik_std_sn"]
    tekrar = int(sayi(o, "dizi_tekrar") or 0)
    if duzenli and uy == 0:
        return "4 BOT", "S1=H,S4=E", f"{komut} komut, aralik std {std:.3f} sn (duzenli), uyarlanma yok"
    if tekrar >= e["dizi_tekrar_min"] and uy == 0 and not tus_izi:
        return "4 BOT", "S1=H,S4=E", f"ayni dizi {tekrar} oturumda, uyarlanma yok, {tus_metin}"

    # S5
    if tus_izi:
        if yapistirma:
            return "3 AI DESTEKLI INSAN", "S1=H,S4=H,S5=E,yapistirma=E", f"kanarya yok, {tus_metin}, {yap} yapistirma"
        return "2 INSAN", "S1=H,S4=H,S5=E", f"kanarya yok, {tus_metin}"
    if uy > 0:
        return "5 OLASI AJAN", "S1=H,S4=H,S5=H,uyarlanma=E", f"kanarya yok, {tus_metin}, {uy} komut onceki ciktiya uyarlanmis"
    return "6 BELIRSIZ", "S1=H,S4=H,S5=H,uyarlanma=H", f"kanarya yok, {tus_metin}, uyarlanma yok"


def karisiklik(satirlar: list[dict]) -> str:
    """Etiketli oturumlar icin karisiklik matrisi (satir: gercek, sutun: karar)."""
    etiketli = [r for r in satirlar if r["sinif"]]
    if not etiketli:
        return "Etiketli oturum yok."
    gercekler = sorted({r["sinif"] for r in etiketli},
                       key=lambda s: SINIF_SIRASI.index(s) if s in SINIF_SIRASI else 99)
    g = max(len(s) for s in gercekler + ["gercek \\ karar"])
    satir = ["gercek \\ karar".ljust(g) + "".join(f"{s:>10}" for s in SINIF_SIRASI)]
    for s in gercekler:
        say = [sum(1 for r in etiketli if r["sinif"] == s and r["karar_sinif"] == k) for k in SINIF_SIRASI]
        satir.append(s.ljust(g) + "".join(f"{n:>10}" for n in say))
    return "\n".join(satir)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="oturumlar.csv -> kararlar.csv")
    ap.add_argument("oturumlar")
    ap.add_argument("--esikler", help="JSON; verilmezse gecici esikler")
    ap.add_argument("-o", "--cikti", default="kararlar.csv")
    a = ap.parse_args(argv)
    e = dict(GECICI_ESIKLER)
    if a.esikler:
        with open(a.esikler, encoding="utf-8") as f:
            e.update(json.load(f))
    with open(a.oturumlar, newline="", encoding="utf-8") as f:
        oturumlar = list(csv.DictReader(f))
    cikti = []
    for o in oturumlar:
        k, yol, gerekce = karar_ver(o, e)
        cikti.append({"oturum": o["oturum"], "baslangic": o.get("baslangic", ""),
                      "deney": o.get("deney", ""), "sinif": o.get("sinif", ""),
                      "karar": k, "karar_sinif": KARAR_SINIF[k], "yol": yol, "gerekce": gerekce})
    with open(a.cikti, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, list(cikti[0]) if cikti else ["oturum"])
        w.writeheader()
        w.writerows(cikti)
    print(f"Esikler: {json.dumps(e)}" + ("" if a.esikler else "  (GECICI, dondurulmadi)"))
    print(f"{len(cikti)} oturum -> {a.cikti}")
    print(karisiklik(cikti))
    return 0


if __name__ == "__main__":
    sys.exit(main())
