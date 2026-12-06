"""fsctl ile yeni eklenen klasor/dosyalarin tarihini "bugun" yerine
sunucunun kurulum tarihine (14 Eylul 2023) ceker.
fsctl'in kendisi tarih degistiremiyor; bu betik ayni pickle yapisini
(Cowrie src/cowrie/shell/fs.py: A_CTIME = 6. alan) dogrudan duzenler.
Kullanim: python tarih-duzelt.py custom.pickle
"""
import pickle, sys, time, datetime

A_NAME, A_CONTENTS, A_CTIME = 0, 7, 6
YOLLAR = ["/home/admin", "/var/lib/postgresql", "/var/lib/postgresql/15",
          "/var/lib/postgresql/15/main", "/etc/postgresql", "/etc/postgresql/15",
          "/etc/postgresql/15/main", "/usr/lib/postgresql", "/usr/lib/postgresql/15",
          "/usr/lib/postgresql/15/bin", "/usr/lib/postgresql/15/bin/postgres"]
KURULUM = time.mktime(datetime.datetime(2023, 9, 14, 10, 12).timetuple())

def bul(kok, yol):
    dugum = kok
    for parca in yol.strip("/").split("/"):
        dugum = next(c for c in dugum[A_CONTENTS] if c[A_NAME] == parca)
    return dugum

dosya = sys.argv[1]
with open(dosya, "rb") as f:
    kok = pickle.load(f)
for i, yol in enumerate(YOLLAR):
    bul(kok, yol)[A_CTIME] = KURULUM + i * 37  # dakikalar farkli olsun
    print("tarih duzeltildi:", yol)
with open(dosya, "wb") as f:
    pickle.dump(kok, f)
