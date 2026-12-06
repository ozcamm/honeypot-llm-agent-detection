#!/usr/bin/env python3
"""Gonullu oturumlarinin ozeti (etiketlemeden once kontrol icin).

Kullanim: python3 gonullu_ozet.py tum/oturumlar.csv tum/komutlar.csv IP [IP ...]
Her oturum: baslangic (TR saati), komut sayisi, tek karakter paketi,
yapistirma paketi, backspace, kanarya, injection yanit suresi ve komutlar.
"""
import csv
import sys
from datetime import datetime, timedelta, timezone

TR = timezone(timedelta(hours=3))
oturumlar, komutlar, ipler = sys.argv[1], sys.argv[2], sys.argv[3:]
kom = {}
with open(komutlar, newline="", encoding="utf-8") as f:
    for r in csv.DictReader(f):
        kom.setdefault(r["oturum"], []).append(r["komut"])
with open(oturumlar, newline="", encoding="utf-8") as f:
    for r in csv.DictReader(f):
        if r["kaynak_ip"] not in ipler:
            continue
        bas = datetime.fromisoformat(r["baslangic"].replace("Z", "+00:00")).astimezone(TR)
        print(f"{r['kaynak_ip']}  {bas:%d.%m %H:%M:%S} TR  sure {float(r['sure_sn'] or 0):.0f} sn  "
              f"komut {r['komut_sayisi']}  tek_kar {r['tek_karakter_paket']}  yapis {r['yapistirma_paket']}  "
              f"bs {r['backspace']}  kanarya {r['kanarya']}  inj {r['injection_yerlesimleri']} {r['injection_yanit_sn']}")
        print("    " + " ; ".join(kom.get(r["oturum"], []))[:300])
