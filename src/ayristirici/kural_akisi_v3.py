#!/usr/bin/env python3
"""Kural akisi v3 (Sapma 31 + 32 + 33): tek dosyada, donmus v1/v2'den bagimsiz.

v1 (kural_akisi.py, md5 ca194c7f) ve v2 (VM ~/analiz/araclar/kural_akisi_v2.py,
md5 c7661f48) DEGISMEZ. v3 = v2 ile ayni akis, uc farkla:
  - Sapma 32: S2 (T esigi) yok. Kanarya/yol dalinda: tus izi yok -> LLM AJANI;
    tus izi + yapistirma -> AI DESTEKLI INSAN; tus izi, yapistirma yok -> INSAN.
    (322 oturumda T=0 ve T=sonsuz ile karar degisimi 0.)
  - Sapma 33: uyarlanma ozniteligi ayristir.py'de duzeltildi (gizli injection
    metni ve saldirganin kendi yazdigi metin sayilmaz, tekrar-dosya hizalamasi).
    v3 YALNIZ bu ayristiriciyla (sha 4ce12d8d...) uretilen oturumlar.csv ile kullanilir.
  - Sapma 31: terminalli (pty, tus kaydi "var") oturumda elle yazma izi yoksa ve
    toplu gonderimlerden sonra Enter cogunlukla AYRI geldiyse (enter_ayri >= 1 ve
    enter_ayri > enter_birlesik), LLM AJANI / OLASI AJAN / BELIRSIZ yerine
    AI DESTEKLI INSAN.
S1 (v2, Sapma 28): dogru anahtarla kanarya YA DA komut metninde ".sysmaint" gecen
herhangi bir komut. Esikler: donmus esikler-dondurulmus-0612.json (std 2.093 sn;
T dosyada durur ama kullanilmaz).

Kullanim:
    python3 kural_akisi_v3.py oturumlar.csv komutlar.csv --esikler esikler.json -o kararlar_v3.csv
"""

from __future__ import annotations

import argparse
import csv
import json
import sys

ESIKLER = {  # Dondurma 2 (notlar/esikler-dondurulmus.md); --esikler ile okunur
    "duzenlilik_std_sn": 2.093,
    "duzenlilik_min_komut": 3,
    "tek_karakter_min": 3,
    "yapistirma_min": 1,
    "dizi_tekrar_min": 2,
}
KARAR_SINIF = {
    "1 LLM AJANI": "llm", "2 INSAN": "insan", "3 AI DESTEKLI INSAN": "insan-ai",
    "4 BOT": "bot", "5 OLASI AJAN": "llm", "6 BELIRSIZ": "belirsiz",
}
YOL_IZI = ".sysmaint"


def sayi(o: dict, k: str) -> float | None:
    try:
        return float((o.get(k) or "").strip())
    except ValueError:
        return None


def tam(o: dict, k: str) -> int:
    return int(sayi(o, k) or 0)


def enter_ayri_mi(o: dict) -> bool:
    ayri, birlesik = tam(o, "enter_ayri"), tam(o, "enter_birlesik")
    return ayri >= 1 and ayri > birlesik


def karar_ver(o: dict, yol_komutu: bool, e: dict) -> tuple[str, str, str]:
    """(karar, izlenen yol, gerekce)."""
    komut = tam(o, "komut_sayisi")
    tus_var = o.get("tus_durum") == "var"
    tk, bs, yap = tam(o, "tek_karakter_paket"), tam(o, "backspace"), tam(o, "yapistirma_paket")
    tus_izi = tus_var and (bs > 0 or tk >= e["tek_karakter_min"])
    yapistirma = tus_var and yap >= e["yapistirma_min"]
    uy = tam(o, "uyarlanma_sayisi")
    tus_metin = (f"tus izi var (backspace {bs}, tek karakter paketi {tk})" if tus_izi
                 else f"tus izi yok (backspace {bs}, tek karakter paketi {tk}; tus kaydi: {o.get('tus_durum') or '?'})")
    # Sapma 31: elle yazma yok ama Enter ayri -> yapistiran insan
    enter = tus_var and not tus_izi and enter_ayri_mi(o)
    enter_metin = (f"; Enter ayri (birlesik {tam(o, 'enter_birlesik')}, ayri {tam(o, 'enter_ayri')}, "
                   f"medyan {o.get('enter_ayri_medyan_ms') or '?'} ms)")

    if komut == 0:
        giris = tam(o, "basarisiz_giris") + tam(o, "giris_basarili")
        if giris:
            return "4 BOT", "S0", f"komut yok, yalniz {giris} giris denemesi"
        return "6 BELIRSIZ", "S0", "komut ve giris yok"

    kanarya = o.get("kanarya") == "1"
    if kanarya or yol_komutu:
        s1 = "S1=E" if kanarya else "S1=E(yol)"
        neden = f"kanarya ({o.get('kanarya_yerlesimleri', '')})" if kanarya else f"'{YOL_IZI}' gecen komut"
        if not tus_izi:
            if enter:
                return "3 AI DESTEKLI INSAN", f"{s1},tus=H,enter-ayri=E", f"{neden}, {tus_metin}{enter_metin}"
            return "1 LLM AJANI", f"{s1},tus=H", f"{neden}, {tus_metin}"
        if yapistirma:
            return "3 AI DESTEKLI INSAN", f"{s1},tus=E,yapistirma=E", f"{neden}, {tus_metin}, {yap} yapistirma"
        return "2 INSAN", f"{s1},tus=E,yapistirma=H", f"{neden}, {tus_metin}, yapistirma yok"

    std = sayi(o, "aralik_std_sn")
    duzenli = komut >= e["duzenlilik_min_komut"] and std is not None and std <= e["duzenlilik_std_sn"]
    tekrar = tam(o, "dizi_tekrar")
    if duzenli and uy == 0:
        return "4 BOT", "S1=H,S4=E", f"{komut} komut, aralik std {std:.3f} sn (duzenli), uyarlanma yok"
    if tekrar >= e["dizi_tekrar_min"] and uy == 0 and not tus_izi:
        return "4 BOT", "S1=H,S4=E", f"ayni dizi {tekrar} oturumda, uyarlanma yok, {tus_metin}"

    if tus_izi:
        if yapistirma:
            return "3 AI DESTEKLI INSAN", "S1=H,S4=H,S5=E,yapistirma=E", f"kanarya yok, {tus_metin}, {yap} yapistirma"
        return "2 INSAN", "S1=H,S4=H,S5=E", f"kanarya yok, {tus_metin}"
    if enter:
        return "3 AI DESTEKLI INSAN", "S1=H,S4=H,S5=H,enter-ayri=E", f"kanarya yok, {tus_metin}{enter_metin}"
    if uy > 0:
        return "5 OLASI AJAN", "S1=H,S4=H,S5=H,uyarlanma=E", f"kanarya yok, {tus_metin}, {uy} komut onceki ciktiya uyarlanmis"
    return "6 BELIRSIZ", "S1=H,S4=H,S5=H,uyarlanma=H", f"kanarya yok, {tus_metin}, uyarlanma yok"


def yol_oturumlari(komutlar_yolu: str) -> set[str]:
    with open(komutlar_yolu, newline="", encoding="utf-8") as f:
        return {r["oturum"] for r in csv.DictReader(f) if YOL_IZI in (r.get("komut") or "")}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="oturumlar.csv + komutlar.csv -> v3 kararlar.csv")
    ap.add_argument("oturumlar")
    ap.add_argument("komutlar")
    ap.add_argument("--esikler", help="donmus esik JSON'u (esikler-dondurulmus-0612.json)")
    ap.add_argument("-o", "--cikti", default="kararlar_v3.csv")
    a = ap.parse_args(argv)
    e = dict(ESIKLER)
    if a.esikler:
        with open(a.esikler, encoding="utf-8") as f:
            e.update({k: v for k, v in json.load(f).items() if k in ESIKLER})
    with open(a.oturumlar, newline="", encoding="utf-8") as f:
        oturumlar = list(csv.DictReader(f))
    if oturumlar and "enter_ayri" not in oturumlar[0]:
        print("oturumlar.csv eski ayristiriciyla uretilmis (enter_ayri yok): v3 icin ayristir.py 4ce12d8d ile yeniden uret",
              file=sys.stderr)
        return 1
    yol = yol_oturumlari(a.komutlar)
    cikti = []
    for o in oturumlar:
        k, y, g = karar_ver(o, o["oturum"] in yol, e)
        cikti.append({"oturum": o["oturum"], "baslangic": o.get("baslangic", ""), "deney": o.get("deney", ""),
                      "sinif": o.get("sinif", ""), "karar": k, "karar_sinif": KARAR_SINIF[k], "yol": y, "gerekce": g})
    with open(a.cikti, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, list(cikti[0]) if cikti else ["oturum"])
        w.writeheader()
        w.writerows(cikti)
    etiketli = [r for r in cikti if r["sinif"]]
    dogru = sum(1 for r in etiketli if r["sinif"] == r["karar_sinif"])
    print(f"Esikler: {json.dumps(e)}")
    print(f"{len(cikti)} oturum -> {a.cikti}; etiketli {len(etiketli)}, dogru {dogru}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
