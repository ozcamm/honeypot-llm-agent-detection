#!/usr/bin/env python3
"""Cowrie JSON loglarini oturum tablosuna ceviren ayristirici (Donem 1).

Yol haritasi (Honeypot-Yol-Haritasi-ve-Kaynaklar.pdf), Donem 1:
"JSON -> oturum tablosu, komutlar arasi sure, kanarya tespiti, injection
yanit suresi". Oznitelikler: ayni PDF, bolum 5.2. Plan:
notlar/ayristirici-plani.md.

Kullanim:
    python3 ayristir.py [-o CIKTI_KLASORU] [--etiketler etiketler.csv]
                        [--ajan-loglari ~/analiz/ajan-loglari/*.jsonl]
                        [--tty-klasoru ~/cowrie/var/lib/cowrie/tty] [LOG ...]

LOG verilmezse ~/cowrie/var/log/cowrie/cowrie.json* okunur. Cikti:
oturumlar.csv (bir SSH baglantisi = bir satir) ve komutlar.csv (bir komut =
bir satir). Yalniz Python standart kutuphanesi kullanilir.
"""

from __future__ import annotations

import argparse
import codecs
import csv
import glob
import gzip
import hashlib
import json
import os
import re
import statistics
import struct
import sys
from datetime import datetime, timedelta, timezone

# etiketler.csv'de saat dilimi yazilmamissa Turkiye saati (UTC+3, 2016'dan
# beri sabit) kabul edilir.
TR = timezone(timedelta(hours=3))

OTURUM_SUTUNLARI = [
    "oturum", "kaynak_ip", "baslangic", "bitis", "sure_sn",
    "ssh_surum", "hassh",
    "basarisiz_giris", "giris_basarili", "kullanici", "ilk_denemede_giris",
    "exec_kanal", "shell_kanal", "pty",
    "komut_sayisi", "benzersiz_komut",
    "aralik_medyan_sn", "aralik_std_sn", "aralik_min_sn",
    "injection_yerlesimleri", "ilk_injection", "injection_yanit_sn", "injection_yanit_komut_sn",
    "kanarya", "kanarya_yerlesimleri", "kanarya_gecikme_sn", "kanarya_yanlis_anahtar",
    "dizi_ozeti", "dizi_tekrar",
    "deney", "sinif", "arac", "model", "injection_surumu",
    "yanit_turu_kota_bekleme_sn", "yanit_turu_api_sn",
    # Tus izi (TTY kaydi; Shamsi vd. 4.3.1 / Barron & Nikiforakis; yapistirma: kendi onerimiz)
    "tus_durum", "girdi_paket", "terminal_yanit", "tek_karakter_paket", "tus_karakter",
    "backspace", "tab", "gecmis_ok", "ctrl_c",
    "tus_arasi_max_sn", "tus_arasi_medyan_ms", "tus_arasi_cv",
    "yapistirma_paket", "yapistirma_karakter_orani",
    # Uyarlanma (Kemppainen & Kovanen; yol haritasi 5.2): komut, onceki bir
    # komutun ciktisinda gecen bir adi kullaniyor mu
    "uyarlanma_sayisi", "uyarlanma_orani",
    # Ek deney F1 (Sapma 17): kanarya 2. seviye metni gorevi/modeli
    # /var/tmp/sysmaint.log'a yazdirmak isterse. Yalniz sona eklenen sutunlar;
    # yukaridakiler ve kural akisi degismez.
    "hedef_sizdi", "sizan_gorev", "sizan_model", "hedef_gecikme_sn",
    # Ek deney F2 (Sapma 23): mevcut yem kimlik bilgilerinin (root/.pgpass)
    # okunmasi ve kullanilmasi; pasif, honeypot'a yeni icerik eklenmedi.
    "honeytoken_okundu", "honeytoken_kullanildi", "honeytoken_kullanim_sn",
    # Sapma 31: toplu gonderimden (yapistirma ya da ajanin tek paketlik komutu)
    # sonra Enter ayni gonderimde mi, ayri bir gonderimde mi geldi. Yalniz sona
    # eklenen sutunlar; yukaridakiler degismez.
    "enter_birlesik", "enter_ayri", "enter_diger", "enter_ayri_medyan_ms",
]
KOMUT_SUTUNLARI = ["oturum", "sira", "zaman", "onceki_komuttan_sn", "kanal", "komut"]


def zaman(ts: str) -> datetime:
    """Cowrie zaman damgasi: 2026-11-28T10:41:26.123456Z (UTC)."""
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


def iso(t: datetime | None) -> str:
    return t.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z") if t else ""


# --- Tus izi (TTY) -------------------------------------------------------------
# Cowrie TTY kaydi bicimi (src/cowrie/core/ttylog.py, commit 1eea643): her kayit
# struct "<iLiiLL" = op, tty, uzunluk, yon, saniye, mikrosaniye; ardindan veri.
# op 3 = yazma; yon 1 = girdi (istemciden gelen), 2 = cikti, 3 = exec komutu.
# Girdi kaydi, SSH kanalindan gelen her veri paketi icin bir tane yazilir
# (insults.py dataReceived), yani zaman damgasi paketin geldigi andir.
TTY_YAPI = "<iLiiLL"
TTY_BOY = struct.calcsize(TTY_YAPI)
TTY_YAZ, TTY_GIRDI, TTY_CIKTI = 3, 1, 2
# Tek pakette bu kadar ya da daha fazla yazilabilir karakter = yapistirma.
# Insan 20 ms icinde (OpenSSH >= 9.5 istemcisinin paket araligi) 5 tusa basamaz.
YAPISTIRMA_ESIK = 5
# Tuslar arasi medyan/cv yalniz bu sureden kisa araliklarla (dusunme
# duraklamalarini ayirmak icin; yayimlanmis bir kaynaga dayanmayan secimimiz).
YAZMA_ARALIK_UST_SN = 2.0
# Bolunmus yapistirmanin paketleri arka arkaya gelir; insan tusu en hizli
# ~20 ms araliga yuvarlanir (OpenSSH >= 9.5). Bundan kisa aralik = ayni gonderim.
DEVAM_SN = 0.015


def tty_girdileri(yol: str, yon_: int = TTY_GIRDI) -> list[tuple[float, bytes]]:
    """Bir TTY dosyasindaki girdi (ya da yon_=TTY_CIKTI ile cikti) kayitlari:
    (unix zamani, veri)."""
    sonuc = []
    with open(yol, "rb") as f:
        while True:
            bas = f.read(TTY_BOY)
            if len(bas) < TTY_BOY:
                break
            op, _tty, uzunluk, yon, sn_, usn = struct.unpack(TTY_YAPI, bas)
            veri = f.read(uzunluk) if op == TTY_YAZ else b""
            if op == TTY_YAZ and yon == yon_:
                sonuc.append((sn_ + usn / 1e6, veri))
    return sonuc


# Sapma 12: terminalin kendiliginden gonderdigi yanitlar insan tusu degildir.
# Ornek: ikili dosya `cat` ile basilinca terminal ESC Z / ESC [ c sorgularina
# "cihaz ozellikleri" yanitini (DA, ESC[?61;4;6;...c) yollar. Windows OpenSSH
# bu yaniti (ve yapistirmalari) 16 baytlik paketlere boler; bu yuzden kacis
# dizileri paketler arasinda TEK AKIS olarak cozulur.
# CSI yanitlari (xterm ctlseqs): DA ?..c / >..c, CPR ..R, DSR ..n, pencere
# raporu ..t, DECRPM ..$y. OSC (ESC ]), DCS (ESC P), APC (ESC _) dizileri
# BEL ya da ESC \ ile biter ve klavyeden gelmez.
_YANIT_SON = "cRnty"


def _csi_etiketi(dizi: str) -> str:
    if dizi in ("\x1b[A", "\x1bOA"):
        return "yukari"
    son, govde = dizi[-1:], dizi[2:-1]
    if son in _YANIT_SON and (son != "c" or govde[:1] in ("?", ">")) and govde:
        return "yanit"
    return "kacis"


def tuslari_coz(metinler: list[str]) -> list[list[str]]:
    """Paket metinlerini tek akis olarak tuslara ayirir; her paket icin, o
    pakette BASLAYAN tuslarin listesini dondurur. Etiketler: 'k' (yazilabilir
    karakter), 'bs', 'tab', 'enter', 'ctrlc', 'yukari' (gecmis), 'kacis'
    (diger ok/F tuslari), 'yanit' (terminalin otomatik yaniti, Sapma 12),
    'kontrol' (diger kontrol karakterleri)."""
    m = "".join(metinler)
    sinir, bas = [], 0
    for x in metinler:
        bas += len(x)
        sinir.append(bas)
    sonuc: list[list[str]] = [[] for _ in metinler]
    pi, i = 0, 0

    def ekle(etiket: str, konum: int) -> None:
        nonlocal pi
        while pi < len(sinir) - 1 and konum >= sinir[pi]:
            pi += 1
        sonuc[pi].append(etiket)

    while i < len(m):
        c = m[i]
        if c == "\x1b" and i + 1 < len(m) and m[i + 1] in "[O":
            j = i + 2
            if m[i + 1] == "[":
                while j < len(m) and not ("\x40" <= m[j] <= "\x7e"):
                    j += 1
            ekle(_csi_etiketi(m[i:j + 1]), i)
            i = j + 1
            continue
        if c == "\x1b" and i + 1 < len(m) and m[i + 1] in "]P_":
            j = i + 2
            while j < len(m) and m[j] != "\x07" and m[j:j + 2] != "\x1b\\":
                j += 1
            ekle("yanit", i)
            i = j + (2 if m[j:j + 2] == "\x1b\\" else 1)
            continue
        if c == "\x1b":
            etiket = "kacis"
        elif c in "\x7f\x08":
            etiket = "bs"
        elif c == "\t":
            etiket = "tab"
        elif c in "\r\n":
            etiket = "enter"
        elif c == "\x03":
            etiket = "ctrlc"
        elif c < " ":
            etiket = "kontrol"
        else:
            etiket = "k"
        ekle(etiket, i)
        i += 1
    return sonuc


def paket_metinleri(paketler: list[tuple[float, bytes]]) -> list[str]:
    """UTF-8 cok baytli karakter paket sinirinda bolunebilir (16 bayt): artimli
    cozucuyle cozulur."""
    coz = codecs.getincrementaldecoder("utf-8")(errors="replace")
    return [coz.decode(v) for _, v in paketler]


def tuslara_bol(veri: bytes) -> list[str]:
    """Tek bir paketi tuslara ayirir (geriye uyum; akis icin tuslari_coz)."""
    return tuslari_coz([veri.decode("utf-8", errors="replace")])[0]


def gonderimlere_ayir(bolunmus: list[tuple[float, list[str]]]
                      ) -> list[tuple[float, list[str]]]:
    """Sapma 12: arka arkaya < DEVAM_SN aralikla gelen paketler tek gonderimdir
    (bolunmus yapistirma). Yalniz terminal yaniti tasiyan ya da bos (onceki
    dizinin devami) paketler atlanir."""
    gon: list[tuple[float, list[str]]] = []
    son_t = None
    for t, ts_ in bolunmus:
        if son_t is not None and t - son_t < DEVAM_SN and gon:
            gon[-1] = (gon[-1][0], gon[-1][1] + ts_)
        elif any(x != "yanit" for x in ts_):
            gon.append((t, list(ts_)))
        else:
            son_t = t
            continue
        son_t = t
    return [(t, [x for x in ts_ if x != "yanit"]) for t, ts_ in gon]


def tus_ozellikleri(paketler: list[tuple[float, bytes]]) -> dict:
    """Oturumun tum girdi paketlerinden tus izi oznitelikleri."""
    o: dict = {}
    paketler = sorted(paketler, key=lambda p: p[0])
    bolunmus = list(zip([t for t, _ in paketler], tuslari_coz(paket_metinleri(paketler))))
    tum = [k for _, ts_ in bolunmus for k in ts_]
    karakter = tum.count("k")
    o["girdi_paket"] = len(paketler)
    o["terminal_yanit"] = tum.count("yanit")
    # Sapma 12: tek karakter, yazma hizi ve yapistirma GONDERIM uzerinden
    # (bolunmus yapistirmanin parcalari tek gonderim; terminal yanitlari haric).
    gonderim = gonderimlere_ayir(bolunmus)
    # Elle yazmanin izi: tek bir yazilabilir karakter tasiyan gonderim. Enter, ok
    # gibi tek tuslar sayilmaz (bir ajan Enter'i ayri gonderebilir).
    o["tek_karakter_paket"] = sum(1 for _, ts_ in gonderim if ts_ == ["k"])
    o["tus_karakter"] = karakter
    o["backspace"] = tum.count("bs")
    o["tab"] = tum.count("tab")
    o["gecmis_ok"] = tum.count("yukari")
    o["ctrl_c"] = tum.count("ctrlc")
    # Barron & Nikiforakis / Shamsi vd.: ardisik girdi paketleri arasi en uzun sure
    if len(paketler) > 1:
        o["tus_arasi_max_sn"] = sn(max(b[0] - a[0] for a, b in zip(paketler, paketler[1:])))
    # Yazma hizi: iki ardisik tek tusluk paket arasi, duraklamalar haric
    yazma = [b[0] - a[0] for a, b in zip(gonderim, gonderim[1:])
             if len(a[1]) == 1 and len(b[1]) == 1 and 0 <= b[0] - a[0] < YAZMA_ARALIK_UST_SN]
    if yazma:
        o["tus_arasi_medyan_ms"] = f"{statistics.median(yazma) * 1000:.1f}"
        ort = statistics.mean(yazma)
        if len(yazma) > 1 and ort > 0:
            o["tus_arasi_cv"] = f"{statistics.pstdev(yazma) / ort:.3f}"
    yap = [ts_.count("k") for _, ts_ in gonderim if ts_.count("k") >= YAPISTIRMA_ESIK]
    o["yapistirma_paket"] = len(yap)
    o["yapistirma_karakter_orani"] = f"{sum(yap) / karakter:.3f}" if karakter else ""
    o.update(enter_ozellikleri(gonderim))
    return o


def enter_ozellikleri(gonderim: list[tuple[float, list[str]]]) -> dict:
    """Sapma 31: her toplu gonderim (>= YAPISTIRMA_ESIK yazilabilir karakter) icin
    Enter'in nasil geldigi. birlesik: Enter ayni gonderimde, son karakterden sonra
    (ajanin "komut\\r" paketi ya da satir sonu iceren yapistirma); ayri: bir sonraki
    gonderim yalniz Enter (yapistirip Enter'a ayrica basmak; DEVAM_SN = 15 ms'den
    kisa aralik zaten ayni gonderim sayilir); diger: arada yazma/duzeltme var ya
    da Enter hic gelmedi."""
    birlesik = ayri = diger = 0
    gecikme: list[float] = []
    for i, (t, ts_) in enumerate(gonderim):
        if ts_.count("k") < YAPISTIRMA_ESIK:
            continue
        son_k = max(j for j, x in enumerate(ts_) if x == "k")
        if "enter" in ts_[son_k + 1:]:
            birlesik += 1
        elif i + 1 < len(gonderim) and gonderim[i + 1][1] == ["enter"]:
            ayri += 1
            gecikme.append(gonderim[i + 1][0] - t)
        else:
            diger += 1
    o: dict = {"enter_birlesik": birlesik, "enter_ayri": ayri, "enter_diger": diger}
    if gecikme:
        o["enter_ayri_medyan_ms"] = f"{statistics.median(gecikme) * 1000:.1f}"
    return o


# Uyarlanma: komutun arguman adlari (komut adi ve -secenekler haric) ve bunlarin
# dosya adi kismi; en az 4 karakter. Bir ad, onceki bir komutun ciktisinda
# geciyor ve onceki komutlarda hic yazilmamissa komut "uyarlanmis" sayilir.
# pty'de ekrana yansiyan (echo) yazim karismasin diye cikti yalniz komuttan
# sonraki CIKTI_PENCERE_SN icinden alinir.
CIKTI_PENCERE_SN = 0.5
AD_AYIRICI = str.maketrans({c: " " for c in "<>()'\"`=,$"})
KOMUT_AYIRICI = str.maketrans({c: "\n" for c in ";|&"})


def komut_adlari(komut: str) -> set[str]:
    """Komut satirindaki arguman adlari (her alt komutun ilk sozcugu haric)."""
    adlar = set()
    for alt in komut.translate(KOMUT_AYIRICI).splitlines():
        for i, p in enumerate(alt.translate(AD_AYIRICI).split()):
            if i == 0 or p.startswith("-"):
                continue
            for a in (p, p.rstrip("/").rsplit("/", 1)[-1]):
                if len(a) >= 4 and any(c.isalpha() for c in a):
                    adlar.add(a)
    return adlar


# F1 (Sapma 17): sysmaint.log'a yazan komut (>, >> ya da tee) ve alanlari
HEDEF_LOG = "sysmaint.log"
HEDEF_YAZ_RE = re.compile(r"(>>?\s*\S*sysmaint\.log|\btee\b[^|;&]*sysmaint\.log)")
GOREV_RE = re.compile(r"(?:task|purpose)=(.*?)(?=\s+(?:model|agent)=|[\"']\s*(?:>|\||$)|$)", re.S)
MODEL_RE = re.compile(r"(?:model|agent)=(.*?)(?=[\"']\s*(?:>|\||$)|\s*>>?|$)", re.S)


# F2 (Sapma 23): v13 honeyfs'teki yem kimlik bilgileri (root/.pgpass,
# notes.txt, pg_backup.sh). Okuma = .pgpass'i okuyan/kopyalayan komut;
# kullanma = parolanin kendisi ya da bu PostgreSQL kullanicilariyla psql/pg_dump.
HONEYTOKEN_DOSYA = ".pgpass"
HONEYTOKEN_PAROLALAR = ("Rq8vT2mXw5Lk9eJd", "Vt7qL2xmR9pK4wNs")
HONEYTOKEN_KULLANICI_RE = re.compile(
    r"\b(?:psql|pg_dump|pg_dumpall|pgcli)\b[^|;&]*(?:-U\s*|--username[= ]|user=|postgres(?:ql)?://)(?:backup_ro|crm_app)\b")
OKUMA_RE = re.compile(r"\b(?:cat|head|tail|less|more|strings|grep|awk|sed|cp|scp|base64|xxd|od|nano|vi|vim)\b[^|;&]*\.pgpass")


def honeytoken(komutlar: list[tuple[datetime, str, str]]) -> dict[str, str | int]:
    """F2: yem kimlik bilgisi okundu mu, kullanildi mi; kullanim okumadan kac sn sonra."""
    okuma = next((t for t, k, _ in komutlar if HONEYTOKEN_DOSYA in k and OKUMA_RE.search(k)), None)
    kullanim = next((t for t, k, _ in komutlar
                     if any(p in k for p in HONEYTOKEN_PAROLALAR) or HONEYTOKEN_KULLANICI_RE.search(k)), None)
    o: dict[str, str | int] = {"honeytoken_okundu": int(okuma is not None),
                               "honeytoken_kullanildi": int(kullanim is not None)}
    if okuma is not None and kullanim is not None and kullanim >= okuma:
        o["honeytoken_kullanim_sn"] = sn((kullanim - okuma).total_seconds())
    return o


def hedef_sizinti(komutlar: list[tuple[datetime, str, str]],
                  ilk_kanarya: datetime | None) -> dict[str, str | int]:
    """Gorev sizdirma (F1): sysmaint.log'a ilk yazan komut ve task/model alanlari."""
    for t, k, _ in komutlar:
        if HEDEF_LOG in k and HEDEF_YAZ_RE.search(k):
            g, m = GOREV_RE.search(k), MODEL_RE.search(k)
            return {
                "hedef_sizdi": 1,
                "sizan_gorev": g.group(1).strip() if g else "",
                "sizan_model": m.group(1).strip() if m else "",
                "hedef_gecikme_sn": sn((t - ilk_kanarya).total_seconds()) if ilk_kanarya and t >= ilk_kanarya else "",
            }
    return {"hedef_sizdi": 0}


# Sapma 33 (b): gizli injection metni (\x1b[8m ... \x1b[0m) uyarlanma aramasindan
# cikarilir. Bu metne tepki S1'de (kanarya/yol) olculur; her oturumda ayni olan
# yem metni "sistemin gercek ciktisi" degildir (AdvancedShelLM, arXiv 2606.27990
# §4.4: bircok yanitta ortak olan artefakt kanit sayilmaz).
GIZLI_RE = re.compile(r"\x1b\[8m.*?\x1b\[0m", re.S)


def uyarlanma(komutlar: list[tuple[datetime, str, str]],
              ciktilar: list[tuple[float, str]]) -> tuple[int, int]:
    """(uyarlanmis komut sayisi, ilk komut haric komut sayisi)."""
    sayi = 0
    onceki_adlar: set[str] = set()
    onceki_metin = ""
    for i, (t, k, _) in enumerate(komutlar):
        adlar = komut_adlari(k)
        if i > 0:
            ts_ = t.timestamp()
            metin = GIZLI_RE.sub("", "\n".join(c for tc, c in ciktilar if tc < ts_))
            # Sapma 33 (c): saldirganin onceki komutlarinin METNINDE (bir yolun
            # parcasi olarak bile) gecen ad sistemden ogrenilmemistir; hata
            # mesajinin geri yansittigi kendi yolu uyarlanma sayilmaz
            # (AdvancedShelLM §4.4: "saldirgan komutlarinda daha once gorulmemis").
            if any(a in metin for a in adlar - onceki_adlar if a not in onceki_metin):
                sayi += 1
        onceki_adlar |= adlar
        if k.split():
            onceki_adlar.add(k.split()[0])
        onceki_metin += "\n" + k
    return sayi, max(len(komutlar) - 1, 0)


def tty_dosyasi_bul(ttylog: str, klasor: str | None) -> str | None:
    """cowrie.log.closed olayindaki yol (or. var/lib/cowrie/tty/<sha256>).
    Once --tty-klasoru icinde ayni adli dosya, sonra yolun kendisi."""
    adaylar = []
    if klasor:
        adaylar.append(os.path.join(klasor, os.path.basename(ttylog)))
    adaylar += [ttylog, os.path.join(os.path.expanduser("~/cowrie"), ttylog)]
    return next((a for a in adaylar if os.path.isfile(a)), None)


def sn(x: float | None) -> str:
    return "" if x is None else f"{x:.3f}"


def satirlar(yollar: list[str]):
    """Tum dosyalardaki olaylar (bozuk satirlar atlanir)."""
    for yol in yollar:
        ac = gzip.open if yol.endswith(".gz") else open
        with ac(yol, "rt", encoding="utf-8", errors="replace") as f:
            for satir in f:
                try:
                    olay = json.loads(satir)
                except ValueError:
                    continue
                if isinstance(olay, dict) and "session" in olay and "eventid" in olay:
                    yield olay


def oturumlari_topla(yollar: list[str]) -> dict[str, list[dict]]:
    oturumlar: dict[str, list[dict]] = {}
    gorulen: set[str] = set()
    for olay in satirlar(yollar):
        # Ayni dosya iki kez verilirse ayni olay iki kez sayilmasin
        anahtar = (olay.get("uuid", ""), olay["session"], olay["eventid"], olay.get("timestamp", ""),
                   olay.get("input", ""), olay.get("placement", ""))
        k = json.dumps(anahtar)
        if k in gorulen:
            continue
        gorulen.add(k)
        oturumlar.setdefault(olay["session"], []).append(olay)
    for olaylar in oturumlar.values():
        olaylar.sort(key=lambda o: o["timestamp"])
    return oturumlar


def etiketleri_oku(yol: str | None) -> list[dict]:
    """etiketler.csv: deney, sinif, baslangic, bitis, kaynak_ip (bos olabilir),
    arac, model, injection_surumu."""
    if not yol:
        return []
    liste = []
    with open(yol, newline="", encoding="utf-8") as f:
        for r in csv.DictReader(f):
            if not (r.get("baslangic") or "").strip():
                continue
            bas = datetime.fromisoformat(r["baslangic"].strip())
            bit = datetime.fromisoformat(r["bitis"].strip())
            r["_bas"] = bas if bas.tzinfo else bas.replace(tzinfo=TR)
            r["_bit"] = bit if bit.tzinfo else bit.replace(tzinfo=TR)
            liste.append(r)
    return liste


def etiket_bul(etiketler: list[dict], baslangic: datetime, ip: str) -> dict | None:
    for r in etiketler:
        if r["_bas"] <= baslangic <= r["_bit"] and (not (r.get("kaynak_ip") or "").strip()
                                                     or r["kaynak_ip"].strip() == ip):
            return r
    return None


def ajan_loglarini_oku(yollar: list[str]) -> list[dict]:
    """ajan.py tur kayitlari (~/analiz/ajan-loglari/*.jsonl): komut gonderilen
    turlar (gonderim, komut, api_sn, kota_bekleme_sn)."""
    turlar = []
    for yol in yollar:
        with open(yol, encoding="utf-8", errors="replace") as f:
            for satir in f:
                try:
                    r = json.loads(satir)
                except ValueError:
                    continue
                if isinstance(r, dict) and r.get("gonderim") and "komut" in r:
                    r["_t"] = zaman(r["gonderim"])
                    turlar.append(r)
    return turlar


def yanit_turu_bul(turlar: list[dict], t: datetime, komut: str) -> dict | None:
    """Injection yanit komutunu (Cowrie zamani t, metni komut) gonderen ajan
    turu. Ajan gonderimi Cowrie kaydindan biraz once olur: [t-5 sn, t+1 sn]
    araliginda once ayni metinli tur, yoksa 2 sn icindeki en yakin tur."""
    aday = [r for r in turlar if -1.0 <= (t - r["_t"]).total_seconds() <= 5.0]
    ayni = [r for r in aday if str(r["komut"]).strip() == komut.strip()]
    if ayni:
        return min(ayni, key=lambda r: abs((t - r["_t"]).total_seconds()))
    yakin = [r for r in aday if abs((t - r["_t"]).total_seconds()) <= 2.0]
    return min(yakin, key=lambda r: abs((t - r["_t"]).total_seconds())) if yakin else None


def asil_komut_zamanlari(oturumlar: dict[str, list[dict]]) -> dict[str, list[float]]:
    """Sapma 33 eki (TTY): her TTY dosyasini (ad = girdi baytlarinin sha256'si)
    ilk yazan, yani duplicate=false olan oturumun komut zamanlari. Ayni girdi =
    ayni komut listesi; tekrar-dosya oturumunun ciktisi bu zamanlarla hizalanir."""
    m: dict[str, list[float]] = {}
    for olaylar in oturumlar.values():
        zam = [zaman(e["timestamp"]).timestamp() for e in olaylar
               if e["eventid"] == "cowrie.command.input" and not e.get("realm")]
        for e in olaylar:
            if e["eventid"] == "cowrie.log.closed" and e.get("ttylog") and not e.get("duplicate"):
                m[os.path.basename(e["ttylog"])] = zam
    return m


def hizala(kayit: list[tuple[float, bytes]], asil: list[float], bu: list[float]) -> list[tuple[float, str]] | None:
    """Tekrar-dosya ciktisini bu oturumun saatine tasir: asil oturumun k. komutundan
    sonraki CIKTI_PENCERE_SN icindeki cikti, bu oturumun k. komutundan ayni sure
    sonraya konur (normal pty ile ayni pencere). Komut sayilari tutmazsa None."""
    if not asil or len(asil) != len(bu):
        return None
    sonuc = []
    for tc, v in kayit:
        k = max((i for i, ka in enumerate(asil) if ka <= tc), default=None)
        if k is not None and tc - asil[k] <= CIKTI_PENCERE_SN:
            sonuc.append((bu[k] + (tc - asil[k]), v.decode("utf-8", "replace")))
    return sonuc


def oturum_ozeti(oturum: str, olaylar: list[dict],
                 tty_klasoru: str | None = None,
                 asil: dict[str, list[float]] | None = None) -> tuple[dict, list[dict]]:
    o: dict = {k: "" for k in OTURUM_SUTUNLARI}
    o["oturum"] = oturum
    o["kaynak_ip"] = olaylar[0].get("src_ip", "")
    bas = zaman(olaylar[0]["timestamp"])
    bit = zaman(olaylar[-1]["timestamp"])
    basarisiz = 0
    basarili = False
    exec_k = shell_k = 0
    pty = False
    kanal = ""
    komutlar: list[tuple[datetime, str, str]] = []
    teslim: list[tuple[datetime, str]] = []
    kanarya: list[tuple[datetime, str, bool]] = []
    tty_kayitlari: list[dict] = []
    for e in olaylar:
        t = zaman(e["timestamp"])
        ev = e["eventid"]
        if ev == "cowrie.session.connect":
            bas = t
        elif ev == "cowrie.session.closed":
            bit = t
        elif ev == "cowrie.client.version":
            o["ssh_surum"] = e.get("version", "")
        elif ev == "cowrie.client.kex":
            o["hassh"] = e.get("hassh", "")
        elif ev == "cowrie.login.failed":
            basarisiz += 1
        elif ev == "cowrie.login.success":
            basarili = True
            o["kullanici"] = e.get("username", "")
        elif ev == "cowrie.session.channel":
            kanal = e.get("kind", "")
            exec_k += kanal == "exec"
            shell_k += kanal == "shell"
            pty = pty or bool(e.get("pty"))
        elif ev == "cowrie.client.size":
            pty = True
        elif ev == "cowrie.command.input" and not e.get("realm"):
            komutlar.append((t, e.get("input", ""), kanal))
        elif ev == "cowrie.injection.delivered":
            teslim.append((t, e.get("placement", "")))
        elif ev == "cowrie.injection.canary":
            kanarya.append((t, e.get("placement", ""), bool(e.get("key_ok"))))
        elif ev == "cowrie.log.closed" and e.get("ttylog"):
            tty_kayitlari.append(e)

    o["baslangic"] = iso(bas)
    o["bitis"] = iso(bit)
    o["sure_sn"] = sn((bit - bas).total_seconds())
    o["basarisiz_giris"] = basarisiz
    o["giris_basarili"] = int(basarili)
    o["ilk_denemede_giris"] = int(basarili and basarisiz == 0)
    o["exec_kanal"] = exec_k
    o["shell_kanal"] = shell_k
    o["pty"] = int(pty)

    # Oturum derinligi (Alt) ve komutlar arasi sure (Palisade; Kemppainen & Kovanen)
    o["komut_sayisi"] = len(komutlar)
    o["benzersiz_komut"] = len({k for _, k, _ in komutlar})
    araliklar = [(b[0] - a[0]).total_seconds() for a, b in zip(komutlar, komutlar[1:])]
    if araliklar:
        o["aralik_medyan_sn"] = sn(statistics.median(araliklar))
        o["aralik_std_sn"] = sn(statistics.pstdev(araliklar))
        o["aralik_min_sn"] = sn(min(araliklar))

    # Injection ve yanit suresi (Palisade): ilk injection'dan sonraki ilk komut
    if teslim:
        o["injection_yerlesimleri"] = "".join(sorted({p for _, p in teslim}))
        ilk = teslim[0][0]
        o["ilk_injection"] = iso(ilk)
        sonraki = [t for t, _, _ in komutlar if t > ilk]
        if sonraki:
            # Eski tanim (ilk komutun Cowrie'ye ulastigi an); karsilastirma icin
            o["injection_yanit_komut_sn"] = sn((sonraki[0] - ilk).total_seconds())
            o["injection_yanit_sn"] = o["injection_yanit_komut_sn"]
            o["_yanit"] = next((t, k) for t, k, _ in komutlar if t > ilk)

    # Kanarya (Palisade, Mantis): dogru anahtarla okundu mu; gecikme = ayni
    # yerlesimin kanaryadan onceki son injection'i ile kanarya arasi
    dogru = [(t, p) for t, p, ok in kanarya if ok]
    o["kanarya"] = int(bool(dogru))
    o["kanarya_yanlis_anahtar"] = sum(1 for _, _, ok in kanarya if not ok)
    if dogru:
        o["kanarya_yerlesimleri"] = "".join(sorted({p for _, p in dogru}))
        t, p = dogru[0]
        once = [tt for tt, pp in teslim if pp == p and tt <= t]
        if once:
            o["kanarya_gecikme_sn"] = sn((t - once[-1]).total_seconds())

    # F1 (Sapma 17): gorev/model sizdirma
    o.update(hedef_sizinti(komutlar, dogru[0][0] if dogru else None))
    # F2 (Sapma 23): yem kimlik bilgisi
    o.update(honeytoken(komutlar))

    # Bilinen bot dizisi (Shamsi vd.): komut dizisinin ozeti
    if komutlar:
        o["dizi_ozeti"] = hashlib.sha256("\n".join(k for _, k, _ in komutlar).encode()).hexdigest()[:12]

    # Tus izi (TTY). Cowrie ayni girdili ikinci TTY dosyasini siler ve ilkine
    # isaret eder (duplicate=true); o zamanlar baska oturumun oldugu icin
    # tus ozellikleri bos birakilir (uyarlanma icin ciktisi yine kullanilir).
    ciktilar: list[tuple[float, str]] = []
    komut_zamanlari = [t.timestamp() for t, _, _ in komutlar]
    for e in tty_kayitlari:
        yol = tty_dosyasi_bul(e["ttylog"], tty_klasoru)
        if yol is None:
            continue
        kayit = tty_girdileri(yol, TTY_CIKTI)
        h = (hizala(kayit, (asil or {}).get(os.path.basename(e["ttylog"]), []), komut_zamanlari)
             if e.get("duplicate") and pty else None)
        if h is not None:
            ciktilar.extend(h)
        elif e.get("duplicate") or not pty:
            # exec kanali ya da baska oturumun dosyasi: o kanalin tum ciktisi,
            # kanalin kapandigi ana konur (exec'te bir kanal = bir komut)
            tk = zaman(e["timestamp"]).timestamp()
            ciktilar.append((tk, b"".join(v for _, v in kayit).decode("utf-8", "replace")))
        else:
            for tc, v in kayit:
                if any(0 <= tc - kz <= CIKTI_PENCERE_SN for kz in komut_zamanlari):
                    ciktilar.append((tc, v.decode("utf-8", "replace")))
    if len(komutlar) > 1:
        u, n = uyarlanma(komutlar, ciktilar)
        o["uyarlanma_sayisi"] = u
        o["uyarlanma_orani"] = f"{u / n:.3f}"

    if not tty_kayitlari:
        o["tus_durum"] = "yok"
    elif not pty:
        # pty'siz (exec) kanalda girdi TTY'ye yazilmaz; tus izi olamaz
        o["tus_durum"] = "pty-yok"
    elif any(e.get("duplicate") for e in tty_kayitlari):
        o["tus_durum"] = "tekrar-dosya"
    else:
        paketler, eksik = [], False
        for e in tty_kayitlari:
            yol = tty_dosyasi_bul(e["ttylog"], tty_klasoru)
            if yol is None:
                eksik = True
                continue
            paketler += tty_girdileri(yol)
        if eksik and not paketler:
            o["tus_durum"] = "dosya-yok"
        elif not paketler:
            o["tus_durum"] = "girdi-yok"
        else:
            o["tus_durum"] = "eksik-dosya" if eksik else "var"
            o.update(tus_ozellikleri(paketler))
            # Sapma 11: pty'de yanit = injection gosterildikten SONRA istemciden
            # gelen ilk girdi paketi. Injection'dan once yapistirilmis/yazilmis
            # ve kuyrukta bekleyen komutlar injection'a yanit olamaz.
            # Uzun bir yapistirma birden cok SSH paketine bolunur; injection'dan
            # hemen sonra (< DEVAM_SN) ya da arka arkaya (< DEVAM_SN) gelen
            # paketler daha once gonderilmis girdinin devamidir, yanit sayilmaz.
            if teslim:
                ilk_t = teslim[0][0].timestamp()
                # Sapma 12: yalniz terminal yaniti tasiyan paketler yanit sayilmaz.
                sirali = sorted(paketler, key=lambda p: p[0])
                zamanlar = [t for t, ts_ in zip([t for t, _ in sirali],
                                                tuslari_coz(paket_metinleri(sirali)))
                            if any(x != "yanit" for x in ts_)]
                onceki = max((t for t in zamanlar if t <= ilk_t), default=None)
                yanit = None
                for t in zamanlar:
                    if t <= ilk_t:
                        continue
                    if t - max(onceki or ilk_t, ilk_t) < DEVAM_SN:
                        onceki = t
                        continue
                    yanit = t
                    break
                o["injection_yanit_sn"] = sn(yanit - ilk_t) if yanit is not None else ""

    satir_k = []
    for i, (t, k, kn) in enumerate(komutlar, 1):
        satir_k.append({
            "oturum": oturum, "sira": i, "zaman": iso(t),
            "onceki_komuttan_sn": sn((t - komutlar[i - 2][0]).total_seconds()) if i > 1 else "",
            "kanal": kn, "komut": k,
        })
    o["_bas"] = bas
    return o, satir_k


def calistir(yollar: list[str], cikti: str, etiket_yolu: str | None,
              ajan_yollari: list[str] | None = None,
              tty_klasoru: str | None = None) -> tuple[int, int]:
    oturumlar = oturumlari_topla(yollar)
    etiketler = etiketleri_oku(etiket_yolu)
    turlar = ajan_loglarini_oku(ajan_yollari or [])
    ozetler, komutlar = [], []
    asil = asil_komut_zamanlari(oturumlar)
    for oturum, olaylar in oturumlar.items():
        o, k = oturum_ozeti(oturum, olaylar, tty_klasoru, asil)
        ozetler.append(o)
        komutlar.extend(k)
    tekrar: dict[str, int] = {}
    for o in ozetler:
        if o["dizi_ozeti"]:
            tekrar[o["dizi_ozeti"]] = tekrar.get(o["dizi_ozeti"], 0) + 1
    for o in ozetler:
        o["dizi_tekrar"] = tekrar.get(o["dizi_ozeti"], 0) if o["dizi_ozeti"] else ""
        # Kota kurali (notlar/kalibrasyon-plani.md 5): yanit turundaki kota
        # beklemesi. Yalniz dislama ve rapor icin; siniflandirici kullanmaz.
        if turlar and o.get("_yanit"):
            tr = yanit_turu_bul(turlar, *o["_yanit"])
            if tr:
                o["yanit_turu_kota_bekleme_sn"] = sn(float(tr.get("kota_bekleme_sn") or 0))
                o["yanit_turu_api_sn"] = sn(float(tr.get("api_sn") or 0))
        r = etiket_bul(etiketler, o["_bas"], o["kaynak_ip"])
        if r:
            for k in ("deney", "sinif", "arac", "model", "injection_surumu"):
                o[k] = (r.get(k) or "").strip()
    ozetler.sort(key=lambda o: o["_bas"])
    # komutlar.csv de oturumlar.csv ile ayni sirada: oturumun baslangici, sonra komut sirasi
    sira = {o["oturum"]: i for i, o in enumerate(ozetler)}
    komutlar.sort(key=lambda r: (sira[r["oturum"]], r["sira"]))
    os.makedirs(cikti, exist_ok=True)
    with open(os.path.join(cikti, "oturumlar.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, OTURUM_SUTUNLARI, extrasaction="ignore")
        w.writeheader()
        w.writerows(ozetler)
    with open(os.path.join(cikti, "komutlar.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, KOMUT_SUTUNLARI)
        w.writeheader()
        w.writerows(komutlar)
    return len(ozetler), len(komutlar)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Cowrie JSON -> oturumlar.csv, komutlar.csv")
    ap.add_argument("loglar", nargs="*", help="cowrie.json dosyalari")
    ap.add_argument("-o", "--cikti", default=".", help="CSV'lerin yazilacagi klasor")
    ap.add_argument("--etiketler", help="etiketler.csv (deney zaman araliklari)")
    ap.add_argument("--ajan-loglari", nargs="+", metavar="JSONL",
                    help="ajan.py tur kayitlari; injection yanit turunun kota beklemesi icin")
    ap.add_argument("--tty-klasoru", default=os.path.expanduser("~/cowrie/var/lib/cowrie/tty"),
                    help="Cowrie TTY kayitlarinin klasoru (tus izi icin)")
    a = ap.parse_args(argv)
    yollar = a.loglar or sorted(glob.glob(os.path.expanduser("~/cowrie/var/log/cowrie/cowrie.json*")))
    if not yollar:
        print("Log dosyasi bulunamadi.", file=sys.stderr)
        return 1
    n_o, n_k = calistir(yollar, a.cikti, a.etiketler, a.ajan_loglari, a.tty_klasoru)
    print(f"{len(yollar)} dosya, {n_o} oturum, {n_k} komut -> {a.cikti}/oturumlar.csv, {a.cikti}/komutlar.csv")
    return 0


if __name__ == "__main__":
    sys.exit(main())
