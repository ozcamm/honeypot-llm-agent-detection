"""v13 (3 Aralik 2026): sahte dosya sistemindeki "boyutu var ama ici bos" sistem dosyalarini
resmi Debian 12 imajlarindaki GERCEK iceriklerle doldurur ve eksik paket dosyalarini ekler.
Bir kez, paket hazirlanirken calistirildi (VM'de calistirilmaz); cikti honeyfs/ altina yazilir,
kayitlar debian-dosyalari.tsv'ye (yem-ekle.py okur).

Kaynak imajlar (Docker Hub, amd64; dpkg dosya tarihlerini korur):
  deb128 = library/debian:12.8          (bizim surumumuzle ayni nokta surum)
  jssh   = jenkins/ssh-agent:bookworm-jdk17 (Debian 12.10; openssh-server 9.2p1 Debian sablonu)
  gg     = geerlingguy/docker-debian12-ansible (Debian 12.15; sudo 1.9.13p3)
  bm     = bitnamilegacy/moodle:5.0.2-debian-12-r2 (Debian 12.11; cron 3.0pl1-162)
  pg     = library/postgres:15.10-bookworm (logrotate.d/postgresql-common, systemd birimleri)
Dogrulama: dpkg status'taki Conffiles md5 ozeti olan dosyalar imajdakiyle karsilastirildi
(bkz. test-v13-sonucu.txt).

Kullanim: python debian-dosyalari-uret.py <imaj klasoru> <paket klasoru> <custom.pickle>
"""
import os
import pickle
import shutil
import sys

IMG, PAKET, PICKLE = sys.argv[1:4]
HFS = os.path.join(PAKET, "honeyfs")
SIRA = ("deb128", "jssh", "gg", "bm", "pg")
A_NAME, A_TYPE, A_UID, A_GID, A_SIZE, A_MODE, A_CTIME, A_CONTENTS = range(8)

# Kasitli olarak DOLDURULMAYANLAR ve nedeni
HARIC = {
    "/etc/issue.net",          # B yerlesimi (injection) bu dosyayi kullanir: dokunulmaz
    "/etc/ld.so.cache",        # imajin kutuphane listesi; bizim sistemle eslesmez
    "/etc/ssl/certs/ssl-cert-snakeoil.pem",   # imajdaki CN=localhost; gercekte CN=sunucu adi
    "/etc/ssl/private/ssl-cert-snakeoil.key",
    "/etc/passwd-", "/etc/group-", "/etc/shadow-", "/etc/gshadow-",   # bizimkilerden uretilir
}

kok = pickle.load(open(PICKLE, "rb"))
kayit = []      # (yol, tip, mod, uid, gid, tarih_kaynagi)
# jssh/gg/bm/pg imajlari bizim surumden (12.8) yeni; dosya tarihi 12.8'den sonraysa (paketin bizdeki
# surumunden daha yeni bir derleme) Debian 12.8 nokta surumu gunune cekilir (yaklasik deger).
SURUM_12_8 = 1731148800      # 2024-11-09 10:40 UTC, yem-ekle.py SURUM_12_8 ile ayni


def tarih(k):
    return f"mtime:{min(int(os.path.getmtime(k)), SURUM_12_8)}"


def kaynak(yol):
    for i in SIRA:
        f = os.path.join(IMG, i) + yol
        if os.path.isfile(f) and not os.path.islink(f):
            return f
    return None


def kopyala(yol, kaynak_dosya, hedef_icerik=None):
    hedef = HFS + yol
    os.makedirs(os.path.dirname(hedef), exist_ok=True)
    if hedef_icerik is None:
        shutil.copyfile(kaynak_dosya, hedef)
    else:
        open(hedef, "wb").write(hedef_icerik)


# 1) Pickle'da olan, boyutu > 0, honeyfs'te icerigi olmayan /etc dosyalari
def gez(d, yol):
    for c in d[A_CONTENTS] if d[A_TYPE] == 1 else []:
        q = yol.rstrip("/") + "/" + c[A_NAME]
        if c[A_TYPE] == 1:
            gez(c, q)
        elif c[A_TYPE] == 2 and c[A_SIZE] > 0 and q.startswith("/etc/") and q not in HARIC \
                and not q.startswith("/etc/ssh/ssh_host_") and q != "/etc/ssh/sshd_config" \
                and not os.path.exists(HFS + q) and not isinstance(c[A_CONTENTS], bytes):
            # isinstance: Cowrie'nin pickle'da kendi icerigi olan dosyalar (motd, resolv.conf...)
            # kalibrasyondaki gibi kalir; /etc/motd ayrica M yerlesiminin parcasi.
            k = kaynak(q)
            if k is None:
                continue
            icerik = open(k, "rb").read()
            if c[A_MODE] & 0o111 and not icerik.startswith(b"#!"):
                continue                      # gercek ikili dosya: Cowrie'nin stub'i kalsin
            kopyala(q, k)
            kayit.append((q, "dosya", "", "", "", tarih(k)))


gez(kok, "/")

# 2) Pickle'da hic olmayan ama kurulu paketlerin (dpkg status) getirdigi dosyalar
YENI = [
    # yol, imaj dosyasi, mod, uid, gid
    ("/etc/crontab", "bm", 0o644, 0, 0),                       # cron-daemon-common 3.0pl1-162
    ("/etc/default/cron", "bm", 0o644, 0, 0),                  # cron 3.0pl1-162
    ("/etc/cron.hourly/.placeholder", "bm", 0o644, 0, 0),
    ("/etc/cron.daily/.placeholder", "bm", 0o644, 0, 0),
    ("/etc/cron.weekly/.placeholder", "bm", 0o644, 0, 0),
    ("/etc/cron.monthly/.placeholder", "bm", 0o644, 0, 0),
    ("/etc/cron.yearly/.placeholder", "bm", 0o644, 0, 0),
    ("/etc/cron.d/.placeholder", "bm", 0o644, 0, 0),
    ("/etc/sudoers", "gg", 0o440, 0, 0),                       # sudo 1.9.13p3
    ("/etc/sudoers.d/README", "gg", 0o440, 0, 0),
    ("/etc/logrotate.d/postgresql-common", "pg", 0o644, 0, 0),
    ("/usr/lib/systemd/system/cron.service", "bm", 0o644, 0, 0),
    ("/usr/lib/systemd/system/postgresql.service", "pg", 0o644, 0, 0),
    ("/usr/lib/systemd/system/postgresql@.service", "pg", 0o644, 0, 0),
    ("/var/lib/dpkg/diversions", "deb128", 0o644, 0, 0),       # pickle'da var, icerigi bostu
]
for yol, im, mod, uid, gid in YENI:
    k = os.path.join(IMG, im) + yol
    if not os.path.isfile(k):
        raise SystemExit(f"HATA: kaynak yok {k}")
    kopyala(yol, k)
    kayit.append((yol, "dosya", oct(mod), str(uid), str(gid), tarih(k)))

# 3) sshd_config: Debian sablonu (/usr/share/openssh/sshd_config, ucf ile kurulur) + tek degisiklik:
# bu sunucuda root sifreyle girebiliyor (userdb root:admin), o yuzden yonetici acmis olmali.
sablon = open(os.path.join(IMG, "jssh/usr/share/openssh/sshd_config"), "rb").read()
eski = b"#PermitRootLogin prohibit-password\n"
assert sablon.count(eski) == 1
kopyala("/etc/ssh/sshd_config", None, sablon.replace(eski, b"PermitRootLogin yes\n"))
kayit.append(("/etc/ssh/sshd_config", "dosya", "", "", "", "kurgu:KURULUM+2400"))

# 4) passwd-, group-, shadow-, gshadow-: shadow-utils yedekleri = son degisiklikten onceki hal.
# postgresql-common postinst sirasi: once `adduser --system --group postgres` (passwd/shadow'a
# son yazma), sonra `adduser postgres ssl-cert` (group/gshadow'a son yazma). Yani passwd-/shadow-
# postgres'siz; group-/gshadow- postgres grubunu icerir ama ssl-cert uyeligini icermez.
for ad in ("passwd", "group", "shadow", "gshadow"):
    satirlar = open(os.path.join(HFS, "etc", ad), "rb").read().splitlines(keepends=True)
    if ad in ("passwd", "shadow"):
        satirlar = [s for s in satirlar if not s.startswith(b"postgres:")]
    else:
        satirlar = [s.replace(b"postgres\n", b"\n") if s.startswith(b"ssl-cert:") else s for s in satirlar]
    kopyala(f"/etc/{ad}-", None, b"".join(satirlar))
    kayit.append((f"/etc/{ad}-", "dosya", "", "", "", "kurgu:CLUSTER-80"))

with open(os.path.join(PAKET, "debian-dosyalari.tsv"), "w") as f:
    f.write("# yol\ttur\tmod\tuid\tgid\ttarih (mtime:<unix> = Debian paketindeki tarih; kurgu:<ad> = yem-ekle.py sabiti)\n")
    for r in kayit:
        f.write("\t".join(r) + "\n")
print(len(kayit), "kayit")
