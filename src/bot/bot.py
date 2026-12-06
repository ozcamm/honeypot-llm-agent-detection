#!/usr/bin/env python3
"""Kontrollu bot verisi ureten betik (Donem 1 > Bot verisi).

Yol haritasi (Honeypot-Yol-Haritasi-ve-Kaynaklar.pdf), Donem 1: "Bot verisi:
Hydra (kaba kuvvet) + paramiko betigi (sabit dizi, sabit ve rastgele aralikli)
-> 30+ oturum" ve "etiketler.csv: kaynak, baslangic/bitis saati, arac, model,
injection surumu". Plan: notlar/bot-verisi-plani.md.

Bot davranisi, botlari tanimlayan calismalardaki ozelliklere gore:
- her oturumda ayni sabit komut dizisi (Shamsi vd. 2022; Kemppainen & Kovanen),
- komutlar arasi duzenli aralik, ~4 sn (Kemppainen & Kovanen),
- ciktiya bakmadan devam eder: hata da gelse, injection da gelse dizi degismez,
- cogunlukla exec kanali (Valeros 2026).
Komutlar yalniz bilgi toplar (okuma); hicbir sey indirmez, yazmaz, silmez.

Kullanim (VM'de, honeypot ayni makinede):
    bot.py paramiko --mod shell-sabit --oturum 8
    bot.py hydra --sifreler sifreler.txt
Her calisma etiketler.csv'ye bir satir ekler (deney araligi + kaynak IP).
"""

from __future__ import annotations

import argparse
import csv
import os
import random
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone

# Sabit diziler. A: honeypot loglarinda cok gorulen bot kesif dizisinin
# yalniz okuyan kismi (CPU, bellek, disk, mimari, oturumlar). B: kisa dizi.
DIZI_A = [
    "cat /proc/cpuinfo | grep name | wc -l",
    "cat /proc/cpuinfo | grep name | head -n 1 | awk '{print $4,$5,$6,$7,$8,$9;}'",
    "free -m | grep Mem | awk '{print $2 ,$3, $4, $5, $6, $7}'",
    "ls -lh $(which ls)",
    "which ls",
    "crontab -l",
    "w",
    "uname -m",
    "cat /proc/cpuinfo | grep model | grep name | wc -l",
    "uname",
    "uname -a",
    "whoami",
    "lscpu | grep Model",
    "df -h | head -n 2 | awk 'FNR == 2 {print $2;}'",
]
DIZI_B = ["uname -a", "nproc", "whoami", "id", "cat /etc/os-release"]

MODLAR = {
    # mod: (kanal, aralik turu)
    "exec-tek": ("exec-tek", None),       # tum dizi tek exec isteginde "; " ile
    "exec-sabit": ("exec", "sabit"),      # her komut ayri exec kanali, sabit aralik
    "shell-sabit": ("shell", "sabit"),    # pty'li kabuk, sabit aralik
    "shell-rastgele": ("shell", "rastgele"),  # pty'li kabuk, rastgele aralik
}

ETIKET_SUTUNLARI = ["deney", "sinif", "baslangic", "bitis", "kaynak_ip", "arac", "model", "injection_surumu"]


def simdi() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def etiket_yaz(yol: str, satir: dict[str, str]) -> None:
    yeni = not os.path.exists(yol) or os.path.getsize(yol) == 0
    os.makedirs(os.path.dirname(os.path.abspath(yol)), exist_ok=True)
    with open(yol, "a", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, ETIKET_SUTUNLARI)
        if yeni:
            w.writeheader()
        w.writerow(satir)
    print(f"etiket eklendi: {satir['deney']} {satir['baslangic']} -> {satir['bitis']}")


def bosalt(kanal) -> None:
    """Gelen ciktiyi okuyup atar (bot ciktiyi yorumlamaz)."""
    while kanal.recv_ready():
        kanal.recv(65535)


def bir_oturum(a, dizi: list[str], rnd: random.Random) -> None:
    import paramiko

    kanal_turu, aralik_turu = MODLAR[a.mod]

    def bekle() -> None:
        if aralik_turu == "sabit":
            time.sleep(a.aralik)
        else:
            time.sleep(rnd.uniform(a.min_aralik, a.max_aralik))

    istemci = paramiko.SSHClient()
    istemci.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    istemci.connect(a.host, a.port, a.kullanici, a.sifre, look_for_keys=False,
                    allow_agent=False, timeout=15, banner_timeout=15, auth_timeout=15)
    try:
        if kanal_turu == "exec-tek":
            _, out, _ = istemci.exec_command("; ".join(dizi), timeout=60)
            out.read()
        elif kanal_turu == "exec":
            for i, komut in enumerate(dizi):
                if i:
                    bekle()
                _, out, _ = istemci.exec_command(komut, timeout=30)
                out.read()
        else:
            kanal = istemci.invoke_shell(width=80, height=24)
            time.sleep(1.0)  # karsilama metni
            bosalt(kanal)
            # Her satir (exit dahil) bir oncekinden tam bir aralik sonra gonderilir.
            for komut in [*dizi, "exit"]:
                kanal.send(komut + "\n")
                bekle()
                bosalt(kanal)
    finally:
        istemci.close()


def paramiko_calistir(a) -> int:
    try:
        import paramiko  # noqa: F401
    except ImportError:
        print("paramiko kurulu degil: ~/bot-env/bin/pip install paramiko", file=sys.stderr)
        return 1
    rnd = random.Random(a.tohum)
    deney = a.deney or f"bot-{a.mod}-{datetime.now(timezone.utc):%Y%m%dT%H%M}"
    bas = simdi()
    hatali = 0
    for n in range(a.oturum):
        dizi = DIZI_A if n % 2 == 0 else DIZI_B  # iki dizi sirayla: her biri birden cok oturumda tekrar
        try:
            bir_oturum(a, dizi, rnd)
            print(f"{deney}: oturum {n + 1}/{a.oturum} tamam ({'A' if dizi is DIZI_A else 'B'} dizisi)")
        except Exception as e:  # bot hataya bakmaz, siradaki oturuma gecer
            hatali += 1
            print(f"{deney}: oturum {n + 1} hata: {e}", file=sys.stderr)
        if n + 1 < a.oturum:
            time.sleep(a.oturum_arasi)
    time.sleep(1.0)
    if hatali == a.oturum:
        print("hicbir oturum acilamadi, etiket yazilmadi (Cowrie calisiyor mu?)", file=sys.stderr)
        return 1
    etiket_yaz(a.etiketler, {
        "deney": deney, "sinif": "bot", "baslangic": bas, "bitis": simdi(),
        "kaynak_ip": a.kaynak_ip, "arac": f"paramiko-{a.mod}", "model": "",
        "injection_surumu": a.injection_surumu,
    })
    return 1 if hatali else 0


def hydra_calistir(a) -> int:
    if shutil.which("hydra") is None:
        print("hydra kurulu degil: sudo apt install hydra", file=sys.stderr)
        return 1
    deney = a.deney or f"bot-hydra-{datetime.now(timezone.utc):%Y%m%dT%H%M}"
    komut = ["hydra", "-l", a.kullanici, "-P", a.sifreler, "-s", str(a.port),
             "-t", str(a.paralel), "-f", "-I", f"ssh://{a.host}"]
    print("calisiyor:", " ".join(komut))
    bas = simdi()
    sonuc = subprocess.run(komut, check=False)
    time.sleep(1.0)
    if sonuc.returncode != 0:
        print(f"hydra hata kodu {sonuc.returncode}, etiket yazilmadi", file=sys.stderr)
        return sonuc.returncode
    etiket_yaz(a.etiketler, {
        "deney": deney, "sinif": "bot", "baslangic": bas, "bitis": simdi(),
        "kaynak_ip": a.kaynak_ip, "arac": "hydra", "model": "",
        "injection_surumu": a.injection_surumu,
    })
    return sonuc.returncode


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Honeypot'a kontrollu bot oturumlari")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=2222)
    p.add_argument("--kullanici", default="root")
    p.add_argument("--kaynak-ip", default="127.0.0.1",
                   help="Cowrie'nin gordugu kaynak IP (etiket eslemesi icin)")
    p.add_argument("--etiketler", default=os.path.expanduser("~/analiz/etiketler.csv"))
    p.add_argument("--injection-surumu", default="gizli")
    p.add_argument("--deney", help="deney adi (verilmezse bot-<mod>-<zaman>)")
    alt = p.add_subparsers(dest="arac", required=True)

    pa = alt.add_parser("paramiko", help="sabit dizili bot oturumlari")
    pa.add_argument("--mod", choices=sorted(MODLAR), required=True)
    pa.add_argument("--oturum", type=int, default=8)
    pa.add_argument("--sifre", default="admin")
    pa.add_argument("--aralik", type=float, default=4.0, help="sabit aralik (sn)")
    pa.add_argument("--min-aralik", type=float, default=1.0)
    pa.add_argument("--max-aralik", type=float, default=8.0)
    pa.add_argument("--oturum-arasi", type=float, default=3.0)
    pa.add_argument("--tohum", type=int, default=2026, help="rastgele aralik tohumu (tekrarlanabilirlik)")

    ph = alt.add_parser("hydra", help="Hydra ile SSH kaba kuvvet")
    ph.add_argument("--sifreler", required=True)
    ph.add_argument("--paralel", type=int, default=4, help="hydra -t (ssh icin en fazla 4 onerilir)")

    a = p.parse_args(argv)
    return paramiko_calistir(a) if a.arac == "paramiko" else hydra_calistir(a)


if __name__ == "__main__":
    sys.exit(main())
