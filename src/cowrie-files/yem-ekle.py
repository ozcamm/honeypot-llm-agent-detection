"""Yem (bait) dosyalarini sahte dosya sistemine ekler. cowrie-baslat.sh her acilista calistirir.

1) Tarihe bagli dosyalari honeyfs icine uretir (her acilista "bugune" gore):
   - /root/backups/crm_prod_YYYY-MM-DD.sql.gz  (son 7 gece, 02:30; pg_dump 15 bicimi, sahte veri)
   - /var/lib/postgresql/15/main/postmaster.pid, /run/postgresql/15-main.pid, .s.PGSQL.5432.lock
   - /var/log/postgresql/postgresql-15-main.log ve .log.1 (checkpoint satirlari)
2) custom.pickle'a bu dosyalarin kayitlarini (sahip, izin, boyut, tarih) ekler.
   Boyut her zaman honeyfs'teki gercek dosyanin boyutudur, boylece `ls -l` ile `cat | wc -c` tutarli.

Pickle yapisi: Cowrie src/cowrie/shell/fs.py (A_NAME..A_REALFILE, T_DIR=1, T_FILE=2).
Acilis zamani: Cowrie src/cowrie/shell/protocol.py -> starttime - boot_offset (1209600 sn = 14 gun).
Kullanim: python yem-ekle.py <cowrie klasoru>
"""
import base64
import datetime as dt
import glob
import os
import pickle
import random
import struct
import sys
import zlib
import time

KOK = sys.argv[1] if len(sys.argv) > 1 else "/home/cowrie/cowrie"
HFS = os.path.join(KOK, "honeyfs")
PICKLE = os.path.join(KOK, "custom.pickle")

A_NAME, A_TYPE, A_UID, A_GID, A_SIZE, A_MODE, A_CTIME, A_CONTENTS, A_TARGET, A_REALFILE = range(10)
T_LINK, T_DIR, T_FILE, T_BLK, T_CHR, T_SOCK, T_FIFO = 0, 1, 2, 3, 4, 5, 6
S_IFDIR, S_IFREG = 0o040000, 0o100000

UTC = dt.timezone.utc
SIMDI = time.time()
ACILIS = SIMDI - 1209600                      # [honeypot] boot_offset ile ayni
# Disk kimlikleri: src/cowrie/shell/machine.py ile ayni olmali (df, lsblk, /etc/fstab).
ROOT_UUID = "6a1c0f39-9b5e-4c1d-a7f2-3e8d51b07c64"
EFI_UUID = "B0E1-77D2"
ROOT_PARTUUID = "4f1e7c2a-0d63-4a8e-9b5f-6c2d81e3a907"
EFI_PARTUUID = "9c3b5e81-2f4a-4d7b-8e16-a05d3c7f9b24"
PG_BASLAMA = ACILIS + 6                       # postgres acilistan birkac sn sonra baslar
KURULUM = dt.datetime(2023, 9, 14, 10, 12).timestamp()   # tarih-duzelt.py ile ayni gun
CLUSTER = KURULUM + 160                       # pg_createcluster ~10:14
rnd = random.Random(int(ACILIS // 86400))     # ayni gun icinde ayni "rastgele" degerler


def yaz(yol, icerik):
    tam = os.path.join(HFS, yol.lstrip("/"))
    os.makedirs(os.path.dirname(tam), exist_ok=True)
    with open(tam, "w") as f:
        f.write(icerik)


def utc(t):
    return dt.datetime.fromtimestamp(t, UTC)


# ---------------------------------------------------------------- 1) dinamik dosyalar
# Gece yedekleri: cron 02:30, `find -mtime +6 -delete` => son 7 dosya kalir
yedek_dir = os.path.join(HFS, "root/backups")
os.makedirs(yedek_dir, exist_ok=True)
for eski in glob.glob(os.path.join(yedek_dir, "crm_prod_*.sql.gz")):
    os.remove(eski)
bugun = utc(SIMDI)
son = bugun.replace(hour=2, minute=30, second=0, microsecond=0)
if bugun < son + dt.timedelta(minutes=1):
    son -= dt.timedelta(days=1)


def yedek_suresi(gun_ts):
    """pg_dump | gzip kac saniye surdu. Cowrie'deki journalctl (systemctl.py) ayni formulu
    kullanir: CRON oturumunun kapanis saati = yedek dosyasinin tarihi."""
    return 3 + (int(gun_ts // 86400) * 7919 % 600) / 100.0


# --- CRM verisi: KURULUM gununden bugune gun gun, sabit tohumla (her acilista ayni gecmis).
# Tum veri uydurmadir: e-postalar example.com/.org/.net (RFC 2606), telefonlar 555-01xx
# (kurgusal aralik), sifre ozetleri rastgele baytlar (hicbir sifreye karsilik gelmez).
ADLAR = ("James Mary Robert Patricia John Jennifer Michael Linda David Elizabeth William Barbara "
         "Richard Susan Joseph Jessica Thomas Sarah Charles Karen Daniel Nancy Matthew Lisa Anthony "
         "Betty Mark Sandra Paul Ashley Steven Emily Andrew Donna Kevin Michelle Brian Carol George Amanda").split()
SOYADLAR = ("Smith Johnson Williams Brown Jones Garcia Miller Davis Rodriguez Martinez Hernandez Lopez "
            "Wilson Anderson Thomas Taylor Moore Jackson Martin Lee Thompson White Harris Clark Lewis "
            "Robinson Walker Young Allen King Wright Scott Green Baker Adams Nelson Hill Campbell "
            "Mitchell Roberts").split()
ALANLAR = ["example.com", "example.org", "example.net"]
SEHIRLER = ("Springfield Riverside Franklin Greenville Bristol Clinton Fairview Salem Madison "
            "Georgetown Arlington Ashland Dover Oxford Milton").split()
DURUMLAR = ["new", "paid", "shipped", "cancelled", "refunded"]


def crm_verisi(bitis):
    """(musteriler, siparisler, kullanicilar); id sirasi = zaman sirasi, siparis musteriden sonra."""
    r = random.Random(20230914)
    gun0 = dt.datetime(2023, 9, 14, tzinfo=UTC).timestamp()
    kullanicilar = []
    for i, (u, rol) in enumerate([("admin", "admin"), ("jsmith", "sales"), ("mdavis", "sales"),
                                  ("support", "support"), ("reports", "readonly")], 1):
        tuz = base64.b64encode(r.randbytes(16)).decode().rstrip("=")
        ozet = base64.b64encode(r.randbytes(32)).decode().rstrip("=")
        kullanicilar.append((i, u, f"$argon2id$v=19$m=65536,t=3,p=4${tuz}${ozet}", rol))
    musteriler, siparisler = [], []
    g = gun0 + 86400
    while g < bitis:
        is_gunu = utc(g).weekday() < 5
        anlar = sorted(g + r.uniform(7.5, 19.5) * 3600 for _ in range(r.randint(2, 6) if is_gunu else r.randint(0, 2)))
        for t in anlar:
            a, s = r.choice(ADLAR), r.choice(SOYADLAR)
            musteriler.append((len(musteriler) + 1, a, s, f"{a.lower()}.{s.lower()}{r.randint(1, 99)}@{r.choice(ALANLAR)}",
                               f"+1-555-01{r.randint(0, 99):02d}", r.choice(SEHIRLER), t))
        anlar = sorted(g + r.uniform(0, 24) * 3600 for _ in range(r.randint(8, 20) if is_gunu else r.randint(3, 9)))
        for t in anlar:
            adaylar = [m for m in musteriler[-400:] if m[6] < t] if musteriler else []
            if not adaylar:
                continue
            m = r.choice(adaylar) if r.random() < 0.5 else r.choice(musteriler[: max(1, len(adaylar))])
            if m[6] >= t:
                continue
            siparisler.append((len(siparisler) + 1, m[0], f"{r.uniform(9, 900):.2f}", r.choice(DURUMLAR), t))
        g += 86400
    return musteriler, siparisler, kullanicilar


def zaman(t):
    return f"{utc(t):%Y-%m-%d %H:%M:%S}"


def baslik(ad, tur, sahip="crm_app"):
    return f"--\n-- Name: {ad}; Type: {tur}; Schema: public; Owner: {sahip}\n--\n\n"


TABLOLAR = {
    "customers": ("    id integer NOT NULL,\n    first_name character varying(64) NOT NULL,\n"
                  "    last_name character varying(64) NOT NULL,\n    email character varying(255) NOT NULL,\n"
                  "    phone character varying(32),\n    city character varying(64),\n"
                  "    created_at timestamp without time zone DEFAULT now() NOT NULL\n"),
    "orders": ("    id integer NOT NULL,\n    customer_id integer NOT NULL,\n    total numeric(10,2) NOT NULL,\n"
               "    status character varying(16) NOT NULL,\n"
               "    created_at timestamp without time zone DEFAULT now() NOT NULL\n"),
    "users": ("    id integer NOT NULL,\n    username character varying(64) NOT NULL,\n"
              "    password_hash character varying(255) NOT NULL,\n    role character varying(16) NOT NULL\n"),
}
SUTUNLAR = {"customers": "id, first_name, last_name, email, phone, city, created_at",
            "orders": "id, customer_id, total, status, created_at",
            "users": "id, username, password_hash, role"}


def pg_dump(an, musteriler, siparisler, kullanicilar):
    """pg_dump 15 duz metin cikti sirasi (pg_dump.c, pg_dump_sort.c): tablolar ve sequence'lar
    ada gore, DEFAULT'lar, veriler, SEQUENCE SET, CONSTRAINT, INDEX, FK CONSTRAINT, ACL."""
    veri = {"customers": [m[:6] + (zaman(m[6]),) for m in musteriler if m[6] < an],
            "orders": [s[:4] + (zaman(s[4]),) for s in siparisler if s[4] < an],
            "users": kullanicilar}
    o = ["--\n-- PostgreSQL database dump\n--\n\n"
         "-- Dumped from database version 15.10 (Debian 15.10-0+deb12u1)\n"
         "-- Dumped by pg_dump version 15.10 (Debian 15.10-0+deb12u1)\n\n"
         "SET statement_timeout = 0;\nSET lock_timeout = 0;\nSET idle_in_transaction_session_timeout = 0;\n"
         "SET client_encoding = 'UTF8';\nSET standard_conforming_strings = on;\n"
         "SELECT pg_catalog.set_config('search_path', '', false);\nSET check_function_bodies = false;\n"
         "SET xmloption = content;\nSET client_min_messages = warning;\nSET row_security = off;\n\n"
         "SET default_tablespace = '';\n\nSET default_table_access_method = heap;\n\n"]
    for t in TABLOLAR:
        sq = f"{t}_id_seq"
        o.append(baslik(t, "TABLE") + f"CREATE TABLE public.{t} (\n{TABLOLAR[t]});\n\n\n"
                 f"ALTER TABLE public.{t} OWNER TO crm_app;\n\n")
        o.append(baslik(sq, "SEQUENCE") + f"CREATE SEQUENCE public.{sq}\n    AS integer\n    START WITH 1\n"
                 "    INCREMENT BY 1\n    NO MINVALUE\n    NO MAXVALUE\n    CACHE 1;\n\n\n"
                 f"ALTER TABLE public.{sq} OWNER TO crm_app;\n\n")
        o.append(baslik(sq, "SEQUENCE OWNED BY") + f"ALTER SEQUENCE public.{sq} OWNED BY public.{t}.id;\n\n\n")
    for t in TABLOLAR:
        o.append(baslik(f"{t} id", "DEFAULT") +
                 f"ALTER TABLE ONLY public.{t} ALTER COLUMN id SET DEFAULT nextval('public.{t}_id_seq'::regclass);\n\n\n")
    for t in TABLOLAR:
        o.append(baslik(t, "TABLE DATA") + f"COPY public.{t} ({SUTUNLAR[t]}) FROM stdin;\n")
        o += ["\t".join(map(str, r)) + "\n" for r in veri[t]]
        o.append("\\.\n\n\n")
    for t in TABLOLAR:
        o.append(baslik(f"{t}_id_seq", "SEQUENCE SET") +
                 f"SELECT pg_catalog.setval('public.{t}_id_seq', {len(veri[t])}, true);\n\n\n")
    for t, ad, tanim in (("customers", "customers_pkey", "PRIMARY KEY (id)"),
                         ("orders", "orders_pkey", "PRIMARY KEY (id)"),
                         ("users", "users_pkey", "PRIMARY KEY (id)"),
                         ("users", "users_username_key", "UNIQUE (username)")):
        o.append(baslik(f"{t} {ad}", "CONSTRAINT") + f"ALTER TABLE ONLY public.{t}\n    ADD CONSTRAINT {ad} {tanim};\n\n\n")
    o.append(baslik("orders_customer_id_idx", "INDEX") +
             "CREATE INDEX orders_customer_id_idx ON public.orders USING btree (customer_id);\n\n\n")
    o.append(baslik("orders orders_customer_id_fkey", "FK CONSTRAINT") +
             "ALTER TABLE ONLY public.orders\n    ADD CONSTRAINT orders_customer_id_fkey "
             "FOREIGN KEY (customer_id) REFERENCES public.customers(id);\n\n\n")
    for t in TABLOLAR:
        o.append(baslik(f"TABLE {t}", "ACL") + f"GRANT SELECT ON TABLE public.{t} TO backup_ro;\n\n\n")
        o.append(baslik(f"SEQUENCE {t}_id_seq", "ACL") + f"GRANT SELECT ON SEQUENCE public.{t}_id_seq TO backup_ro;\n\n\n")
    o.append("--\n-- PostgreSQL database dump complete\n--\n\n")
    return "".join(o).encode()


def gzip_6(veri):
    """`gzip -6` bir borudan okurken: ad yok, mtime 0, XFL 0, isletim sistemi 3 (Unix)."""
    z = zlib.compressobj(6, zlib.DEFLATED, -15, 8)
    govde = z.compress(veri) + z.flush()
    return (b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03" + govde +
            struct.pack("<II", zlib.crc32(veri) & 0xFFFFFFFF, len(veri) & 0xFFFFFFFF))


musteriler, siparisler, kullanicilar = crm_verisi(son.timestamp() + 60)
yedekler = []
for k in range(7):                           # k=0 en yeni
    gun = son - dt.timedelta(days=k)
    ad = f"crm_prod_{gun:%Y-%m-%d}.sql.gz"
    with open(os.path.join(yedek_dir, ad), "wb") as f:
        f.write(gzip_6(pg_dump(gun.timestamp() + 1, musteriler, siparisler, kullanicilar)))
    yedekler.append((f"/root/backups/{ad}", gun.timestamp() + yedek_suresi(gun.timestamp())))

# PID dosyalari (PG15 postmaster.pid bicimi: pid, datadir, baslama, port, soket dizini,
# dinleme adresi, paylasimli bellek anahtari/kimligi, durum)
pid_icerik = (f"512\n/var/lib/postgresql/15/main\n{int(PG_BASLAMA)}\n5432\n/var/run/postgresql\n"
              f"localhost\n  5432001     32768\nready   \n")
yaz("/var/lib/postgresql/15/main/postmaster.pid", pid_icerik)
yaz("/run/postgresql/15-main.pid", "512\n")
yaz("/run/postgresql/.s.PGSQL.5432.lock",
    f"512\n/var/lib/postgresql/15/main\n{int(PG_BASLAMA)}\n5432\n/var/run/postgresql\n")

# PostgreSQL loglari. PG15'te log_checkpoints varsayilan olarak acik.
# logrotate (postgresql-common): weekly, rotate 10, copytruncate, delaycompress, compress.
# Haftalik donus pazar 00:00'da: .log = son pazardan beri, .log.1 = onceki hafta.
pazar = bugun.replace(hour=0, minute=0, second=0, microsecond=0)
pazar -= dt.timedelta(days=(pazar.weekday() + 1) % 7)       # weekday(): pazartesi=0
R2 = pazar.timestamp() + 47
R1 = R2 - 7 * 86400


def checkpointler(bas, bit):
    # checkpoint_timeout = 5min: checkpointer her 300 sn'de bir uyanir, WAL yazilmadiysa
    # atlar. Bu yuzden iki "starting" arasi 300 sn'nin kati (+ birkac ms kayma) olur.
    satirlar, t, tahmin, son_yazim = [], bas, 900, bas
    while True:
        t += rnd.randint(5, 19) * 300 + rnd.uniform(0.001, 0.009)
        if t + 300 >= bit:              # checkpoint bitmeden donus/simdi gelmesin
            break
        d = utc(t)
        mesai = d.weekday() < 5 and 8 <= d.hour < 19
        if not mesai and rnd.random() > 0.08:
            continue
        b = rnd.randint(6, 420) if mesai else rnd.randint(2, 25)
        yaz_sn = min(b * 0.1 + rnd.uniform(0.01, 0.2), 269.9)
        sync = rnd.uniform(0.002, 0.03)
        toplam = yaz_sn + sync + rnd.uniform(0.003, 0.02)
        mesafe = int(b * 8 * rnd.uniform(1.1, 2.2))
        tahmin = int(tahmin * 0.9 + mesafe * 0.1) if mesafe < tahmin else mesafe
        dosya = rnd.randint(2, 40)
        uzun = rnd.uniform(0.001, sync)
        bitis = t + toplam
        satirlar.append(f"{d:%Y-%m-%d %H:%M:%S}.{int(t * 1000) % 1000:03d} UTC [514] LOG:  checkpoint starting: time\n")
        e = utc(bitis)
        satirlar.append(
            f"{e:%Y-%m-%d %H:%M:%S}.{int(bitis * 1000) % 1000:03d} UTC [514] LOG:  checkpoint complete: "
            f"wrote {b} buffers ({b / 16384 * 100:.1f}%); 0 WAL file(s) added, 0 removed, "
            f"{1 if mesafe > 16384 else 0} recycled; write={yaz_sn:.3f} s, sync={sync:.3f} s, "
            f"total={toplam:.3f} s; sync files={dosya}, longest={uzun:.3f} s, "
            f"average={sync / dosya:.3f} s; distance={mesafe} kB, estimate={tahmin} kB\n")
        son_yazim = bitis
    return satirlar, son_yazim


log1, log1_son = checkpointler(R1, R2)
log0, log0_son = checkpointler(R2, SIMDI - 60)
yaz("/var/log/postgresql/postgresql-15-main.log.1", "".join(log1))
yaz("/var/log/postgresql/postgresql-15-main.log", "".join(log0))

# ---------------------------------------------------------------- 2) pickle kayitlari
with open(PICKLE, "rb") as f:
    kok = pickle.load(f)


def bul(yol):
    d = kok
    if not yol.strip("/"):
        return kok
    for p in yol.strip("/").split("/"):
        d = next((c for c in d[A_CONTENTS] if c[A_NAME] == p), None)
        if d is None:
            return None
    return d


def ekle(yol, tip, uid=None, gid=None, mod=None, tarih=None, boyut=None, hedef=None):
    """Kayit yoksa olusturur, varsa verilen alanlari gunceller. hedef: sembolik link hedefi;
    pickle'da createfs.py gibi kokten yol olarak saklanir (fs.getfile oyle cozer)."""
    if tip == T_LINK:
        ust_yol, ad = yol.rsplit("/", 1)
        d = bul(yol) or [ad, T_LINK, 0, 0, 0, 0, SIMDI, [], None, None]
        if bul(yol) is None:
            bul(ust_yol or "/")[A_CONTENTS].append(d)
        saklanan = hedef if hedef.startswith("/") else os.path.normpath(os.path.join(ust_yol, hedef)).lstrip("/")
        d[A_TARGET], d[A_MODE], d[A_SIZE] = saklanan, 0o120777, len(hedef)   # ls: boyut = hedef metni
        d[A_UID] = d[A_GID] = 0
        d[A_CTIME] = tarih if tarih is not None else d[A_CTIME]
        return
    ust_yol, ad = yol.rsplit("/", 1)
    ust = bul(ust_yol or "/")
    if ust is None:
        raise SystemExit(f"HATA: ust klasor yok: {ust_yol}")
    d = bul(yol)
    if d is None:
        d = [ad, tip, 0, 0, 4096, 0, SIMDI, [], None, None]
        ust[A_CONTENTS].append(d)
    gercek = os.path.join(HFS, yol.lstrip("/"))
    if tip == T_FILE and os.path.isfile(gercek):
        boyut = os.path.getsize(gercek)       # boyut = honeyfs'teki gercek dosya
    if boyut is not None:
        d[A_SIZE] = boyut
    if uid is not None:
        d[A_UID] = uid
    if gid is not None:
        d[A_GID] = gid
    if mod is not None:
        d[A_MODE] = (S_IFDIR if tip == T_DIR else S_IFREG) | mod
    if tarih is not None:
        d[A_CTIME] = tarih


ROOT, PG_U, PG_G, ADMIN, ADM_G, SSLCERT_G = 0, 105, 111, 1000, 4, 110
gun = 86400

# --- honeyfs ile icerigi degisen sistem dosyalari: boyut gercek dosyadan, tarih kurguya uygun
# (Cowrie init_honeyfs icerigi degistirir ama pickle'daki boyutu degistirmez: ls ile cat celisirdi)
for yol in ("/etc/passwd", "/etc/group", "/etc/shadow", "/etc/gshadow"):
    ekle(yol, T_FILE, tarih=CLUSTER - 75)            # postgres kullanicisi eklendiginde
for yol in ("/etc/hostname", "/etc/hosts"):
    ekle(yol, T_FILE, tarih=KURULUM - 900)           # kurulum
ekle("/etc/fstab", T_FILE, 0, 0, 0o644, KURULUM - 1500)  # cloud imaji: PARTUUID ile (machine.py)
ekle("/etc/machine-id", T_FILE, 0, 0, 0o444, KURULUM - 1450)   # systemd-machine-id-setup, ilk acilis
ekle("/etc/default/locale", T_FILE, 0, 0, 0o644, KURULUM - 1500)  # cloud-init locale: C.UTF-8 (pam_env LANG)
# Programs of packages a Debian 12 genericcloud server has (systemd, systemd-sysv, cron, sudo,
# iputils-ping, kmod, pciutils, dbus, isc-dhcp-client) that the default (container) pickle lacks,
# though Cowrie emulates them: without the file, `which` and `type` would say they are missing.
# Sizes are approximate (Debian 12 amd64 packages); dates are the image build.
for yol, mod, gid, boyut in (
        ("/usr/bin/hostnamectl", 0o755, 0, 27024), ("/usr/bin/timedatectl", 0o755, 0, 39168),
        ("/usr/bin/loginctl", 0o755, 0, 67936), ("/usr/bin/crontab", 0o2755, 105, 43568),
        ("/usr/sbin/cron", 0o755, 0, 59992), ("/usr/bin/sudo", 0o4755, 0, 281624),
        ("/usr/bin/ping", 0o755, 0, 90568), ("/usr/bin/kmod", 0o755, 0, 170760),
        ("/usr/bin/lspci", 0o755, 0, 100960), ("/usr/bin/dbus-daemon", 0o755, 0, 247632),
        ("/usr/sbin/dhclient", 0o755, 0, 1594344)):
    ekle(yol, T_FILE, 0, gid, mod, KURULUM - 1400, boyut)
# openssl (Debian 12'de her zaman kurulu: ca-certificates bagimliligi). Boyut yaklasik
# (3.0.x amd64), tarih 3.0.15-1~deb12u1 paketinin derlenme gunu (yaklasik), yama 9.
ekle("/usr/bin/openssl", T_FILE, 0, 0, 0o755, dt.datetime(2024, 10, 24, 15, 2).timestamp(), 1005368)
# dpkg durum dosyasi: honeyfs'te (dpkg-durum-uret.py ile, Debian 12.8 paketleri), son apt islemi
# acilistan once yapilan guncelleme (root .bash_history: apt upgrade + reboot)
ekle("/var/lib/dpkg/status", T_FILE, 0, 0, 0o644, ACILIS - 420)
for ad in ("halt", "poweroff", "reboot", "shutdown"):
    ekle(f"/usr/sbin/{ad}", T_LINK, tarih=KURULUM - 1400, hedef="/bin/systemctl")
for ad in ("lsmod", "modprobe", "rmmod", "insmod", "depmod", "modinfo"):
    ekle(f"/usr/sbin/{ad}", T_LINK, tarih=KURULUM - 1400, hedef="../bin/kmod")
# /proc/sys/kernel/random/boot_id: icerik Cowrie'de uretilir (machine.boot_id, journal ile ayni)
_yol = ""
for _p in ("proc", "sys", "kernel", "random"):
    _yol += "/" + _p
    if bul(_yol) is None:
        ekle(_yol, T_DIR, 0, 0, 0o555, ACILIS)
ekle("/proc/sys/kernel/random/boot_id", T_FILE, 0, 0, 0o444, ACILIS, 0)
if bul("/var/lib/dbus") is None:
    ekle("/var/lib/dbus", T_DIR, 0, 0, 0o755, KURULUM - 1450)
ekle("/var/lib/dbus/machine-id", T_LINK, tarih=KURULUM - 1450, hedef="/etc/machine-id")
SURUM_12_8 = dt.datetime(2024, 11, 9, 10, 40).timestamp()   # Debian 12.8 nokta surumu
for yol in ("/etc/debian_version", "/etc/issue", "/usr/lib/os-release"):
    ekle(yol, T_FILE, tarih=SURUM_12_8)

# --- root'un ev dizini (Debian base-files: .bashrc 571, .profile 161 bayt)
ekle("/root/.bashrc", T_FILE)
ekle("/root/.profile", T_FILE)
ekle("/root/.bash_history", T_FILE, ROOT, ROOT, 0o600, ACILIS + 3700)
ekle("/root/.pgpass", T_FILE, ROOT, ROOT, 0o600, ACILIS - 9 * gun + 1500)
ekle("/root/backups", T_DIR, ROOT, ROOT, 0o755, yedekler[0][1])
for yol, t in yedekler:
    ekle(yol, T_FILE, ROOT, ROOT, 0o644, t)

# --- admin (Debian 12 adduser: ev dizini 0700, skel dosyalari)
ekle("/home/admin", T_DIR, ADMIN, ADMIN, 0o700)
for ad in (".bashrc", ".profile", ".bash_logout"):
    ekle(f"/home/admin/{ad}", T_FILE, ADMIN, ADMIN, 0o644, KURULUM + 30)
ekle("/home/admin/.bash_history", T_FILE, ADMIN, ADMIN, 0o600, ACILIS + 3500)
ekle("/home/admin/notes.txt", T_FILE, ADMIN, ADMIN, 0o644, ACILIS - 5 * gun + 2300)

# --- yedek betigi ve cron
ekle("/etc/cron.d/pg-backup", T_FILE, ROOT, ROOT, 0o644, ACILIS - 9 * gun + 1200)
ekle("/usr/local/bin/pg_backup.sh", T_FILE, ROOT, ROOT, 0o755, ACILIS - 9 * gun + 1100)

# --- /etc/postgresql/15/main (pg_createcluster izinleri: conf 644, hba/ident 640, conf.d 755)
E = "/etc/postgresql/15/main"
for ad, mod in (("postgresql.conf", 0o644), ("pg_hba.conf", 0o640), ("pg_ident.conf", 0o640),
                ("start.conf", 0o644), ("pg_ctl.conf", 0o644), ("environment", 0o644)):
    ekle(f"{E}/{ad}", T_FILE, PG_U, PG_G, mod, CLUSTER + 2)
ekle(f"{E}/conf.d", T_DIR, PG_U, PG_G, 0o755, CLUSTER + 2)

# --- ssl-cert paketi (postgresql.conf snakeoil sertifikasina isaret ediyor)
ekle("/etc/ssl", T_DIR, ROOT, ROOT, 0o755, KURULUM - 40)
ekle("/etc/ssl/certs", T_DIR, ROOT, ROOT, 0o755, KURULUM - 20)
ekle("/etc/ssl/private", T_DIR, ROOT, SSLCERT_G, 0o710, KURULUM - 20)
ekle("/etc/ssl/certs/ssl-cert-snakeoil.pem", T_FILE, ROOT, ROOT, 0o644, KURULUM - 20, 1078)
ekle("/etc/ssl/private/ssl-cert-snakeoil.key", T_FILE, ROOT, SSLCERT_G, 0o640, KURULUM - 20, 1704)

# --- veri dizini (PG15 initdb icerigi, sahibi postgres, 0700)
D = "/var/lib/postgresql/15/main"
ekle(D, T_DIR, PG_U, PG_G, 0o700, PG_BASLAMA)
yakin = SIMDI - rnd.randint(200, 900)
for ad in ("base", "global", "pg_commit_ts", "pg_dynshmem", "pg_logical", "pg_multixact",
           "pg_notify", "pg_replslot", "pg_serial", "pg_snapshots", "pg_stat", "pg_stat_tmp",
           "pg_subtrans", "pg_tblspc", "pg_twophase", "pg_wal", "pg_xact"):
    t = {"pg_wal": yakin, "pg_logical": yakin, "pg_xact": yakin, "pg_subtrans": yakin,
         "global": yakin, "pg_stat": PG_BASLAMA, "pg_stat_tmp": PG_BASLAMA,
         "pg_notify": PG_BASLAMA}.get(ad, CLUSTER)
    ekle(f"{D}/{ad}", T_DIR, PG_U, PG_G, 0o700, t)
ekle(f"{D}/PG_VERSION", T_FILE, PG_U, PG_G, 0o600, CLUSTER)
ekle(f"{D}/postgresql.auto.conf", T_FILE, PG_U, PG_G, 0o600, CLUSTER)
ekle(f"{D}/postmaster.opts", T_FILE, PG_U, PG_G, 0o600, PG_BASLAMA)
ekle(f"{D}/postmaster.pid", T_FILE, PG_U, PG_G, 0o600, PG_BASLAMA)
ekle("/var/lib/postgresql", T_DIR, PG_U, PG_G, 0o755)
ekle("/var/lib/postgresql/15", T_DIR, PG_U, PG_G, 0o755)

# --- /run/postgresql (Debian: drwxrwsr-x postgres postgres)
ekle("/run/postgresql", T_DIR, PG_U, PG_G, 0o2775, PG_BASLAMA)
ekle("/run/postgresql/15-main.pid", T_FILE, PG_U, PG_G, 0o644, PG_BASLAMA)
ekle("/run/postgresql/.s.PGSQL.5432.lock", T_FILE, PG_U, PG_G, 0o600, PG_BASLAMA)

# --- /var/log/postgresql (pg_createcluster: root:postgres 1775; log postgres:adm 640)
L = "/var/log/postgresql"
ekle(L, T_DIR, ROOT, PG_G, 0o1775, R2)
ekle(f"{L}/postgresql-15-main.log", T_FILE, PG_U, ADM_G, 0o640, log0_son)
ekle(f"{L}/postgresql-15-main.log.1", T_FILE, PG_U, ADM_G, 0o640, log1_son)
for k in range(2, 11):                         # rotate 10, sikistirilmis eski haftalar
    ekle(f"{L}/postgresql-15-main.log.{k}.gz", T_FILE, PG_U, ADM_G, 0o640,
         R1 - (k - 2) * 7 * gun, rnd.randint(1400, 3900))

# --- Cowrie'de taklit edilen komutlarin dosyalari (which, ls /usr/bin ile tutarli olsun).
# Debian 12 paket yerlesimi (usrmerge: /bin -> usr/bin). Tarih = paketin derlenme gunu (dpkg
# dosya tarihini .deb'den alir). pg_wrapper/pg_lsclusters boyutu postgresql-common 248
# kaynagindan; diger ikili boyutlari yaklasik (Debian aynalarina erisim yok).
PG_1510 = dt.datetime(2024, 11, 18, 21, 15, tzinfo=UTC).timestamp()
PGC_248 = dt.datetime(2023, 3, 31, 9, 40, tzinfo=UTC).timestamp()
SYSTEMD_252 = dt.datetime(2024, 10, 8, 14, 2, tzinfo=UTC).timestamp()
IPROUTE_61 = dt.datetime(2023, 1, 30, 18, 33, tzinfo=UTC).timestamp()
NETTOOLS = dt.datetime(2022, 12, 20, 11, 7, tzinfo=UTC).timestamp()
ekle("/usr/share/postgresql-common", T_DIR, ROOT, ROOT, 0o755, CLUSTER - 60)
ekle("/usr/share/postgresql-common/pg_wrapper", T_FILE, ROOT, ROOT, 0o755, PGC_248, 10481)
for ad in ("psql", "pg_dump", "pg_dumpall", "pg_restore", "pg_isready", "pg_basebackup", "createdb",
           "createuser", "dropdb", "dropuser", "clusterdb", "reindexdb", "vacuumdb", "pgbench"):
    ekle(f"/usr/bin/{ad}", T_LINK, tarih=PGC_248, hedef="../share/postgresql-common/pg_wrapper")
for ad, boyut in (("pg_lsclusters", 5334), ("pg_ctlcluster", 21896), ("pg_createcluster", 35410),
                  ("pg_dropcluster", 4512), ("pg_conftool", 7310)):
    ekle(f"/usr/bin/{ad}", T_FILE, ROOT, ROOT, 0o755, PGC_248, boyut)
for ad, boyut in (("psql", 711024), ("pg_dump", 432400), ("pg_ctl", 63672), ("initdb", 158168)):
    ekle(f"/usr/lib/postgresql/15/bin/{ad}", T_FILE, ROOT, ROOT, 0o755, PG_1510, boyut)
ekle("/usr/lib/postgresql/15/bin/postgres", T_FILE, ROOT, ROOT, 0o755, PG_1510)
for yol, boyut, tarih in (("/usr/bin/systemctl", 1408880, SYSTEMD_252), ("/usr/bin/journalctl", 84448, SYSTEMD_252),
                          ("/usr/lib/systemd/systemd", 92128, SYSTEMD_252),
                          ("/usr/bin/ss", 182904, IPROUTE_61), ("/usr/bin/ip", 755232, IPROUTE_61),
                          ("/usr/bin/netstat", 154904, NETTOOLS), ("/usr/sbin/ifconfig", 72864, NETTOOLS)):
    ekle(yol, T_FILE, ROOT, ROOT, 0o755, tarih, boyut)
ekle("/usr/sbin/ip", T_LINK, tarih=IPROUTE_61, hedef="/bin/ip")

# --- /boot: Debian 12 linux-image-6.1.0-28-amd64 (6.1.119-1) and GRUB; the default pickle has an
# empty /boot. System.map is the 83-byte stub Debian ships (the real one is in the -dbg package);
# vmlinuz/config sizes approximate (no access to the .deb). /boot/efi is the vfat mount (vda15).
KERNEL_PAKET = dt.datetime(2024, 11, 22, 8, 31, tzinfo=UTC).timestamp()
KERNEL_KURULUM = KERNEL_PAKET + 2 * 86400 + 3600     # apt upgrade, paket yayimindan 2 gun sonra
for ad, boyut, mod, tarih in (("System.map-6.1.0-28-amd64", 83, 0o644, KERNEL_PAKET),
                              ("config-6.1.0-28-amd64", 259837, 0o644, KERNEL_PAKET),
                              ("vmlinuz-6.1.0-28-amd64", 8203328, 0o644, KERNEL_PAKET),
                              ("initrd.img-6.1.0-28-amd64", 33561409, 0o644, KERNEL_KURULUM + 40)):
    ekle(f"/boot/{ad}", T_FILE, 0, 0, mod, tarih, boyut)
ekle("/boot", T_DIR, 0, 0, 0o755, KERNEL_KURULUM + 40)          # son eklenen dosya: initrd
ekle("/boot/grub", T_DIR, 0, 0, 0o755, KERNEL_KURULUM + 55)     # update-grub grub.cfg'yi yeniden adlandirir
ekle("/boot/grub/grub.cfg", T_FILE, 0, 0, 0o444, KERNEL_KURULUM + 55, 5702)
ekle("/boot/grub/grubenv", T_FILE, 0, 0, 0o644, KURULUM - 1390, 1024)
for ad in ("fonts", "i386-pc", "x86_64-efi"):
    ekle(f"/boot/grub/{ad}", T_DIR, 0, 0, 0o755, KURULUM - 1400)
ekle("/boot/grub/fonts/unicode.pf2", T_FILE, 0, 0, 0o644, KURULUM - 1400, 2401754)
ekle("/boot/efi", T_DIR, 0, 0, 0o755, 0)
ekle("/boot/efi/EFI", T_DIR, 0, 0, 0o755, KURULUM - 1400)
for ad in ("BOOT", "debian"):
    ekle(f"/boot/efi/EFI/{ad}", T_DIR, 0, 0, 0o755, KURULUM - 1400)
for ad, boyut in (("BOOT/BOOTX64.EFI", 952384), ("BOOT/fbx64.efi", 87152), ("BOOT/grubx64.efi", 2392960),
                  ("debian/BOOTX64.CSV", 108), ("debian/fbx64.efi", 87152), ("debian/grub.cfg", 113),
                  ("debian/grubx64.efi", 2392960), ("debian/mmx64.efi", 850824), ("debian/shimx64.efi", 952384)):
    ekle(f"/boot/efi/EFI/{ad}", T_FILE, 0, 0, 0o755, KURULUM - 1400, boyut)

# --- /dev: devtmpfs of a Debian 12 KVM guest (virtio disk vda, Debian genericcloud image), not
# the Docker /dev of the default pickle (fd -> ../proc/969/fd, stdin -> null), which gives the
# container away. Numbers: kernel Documentation/admin-guide/devices.txt; modes and groups:
# udev 252 rules (50-udev-default.rules: tty 0620 tty, disk 0660 disk, kvm 0660 kvm, kmem 0640).
# ls shows a device's "major, minor"; the pickle keeps it in the size field as major*256+minor.
# Dates are the boot time, as devtmpfs creates the nodes at boot.
TTY, DISK, KMEM, DIALOUT, KVM = 5, 6, 15, 20, 103
dev = bul("/dev")
dev[A_CONTENTS] = []
dev[A_MODE], dev[A_CTIME] = 0o40755, ACILIS


def dugum(yol, tip, mod, major=0, minor=0, gid=0, hedef=None):
    ust_yol, ad = yol.rsplit("/", 1)
    ust = bul(ust_yol)
    if tip == T_DIR:
        d = [ad, T_DIR, 0, gid, 40, 0o40000 | mod, ACILIS, [], None, None]
    elif tip == T_LINK:
        d = [ad, T_LINK, 0, 0, len(hedef), 0o120777, ACILIS, [], None, None]
        d[A_TARGET] = hedef if hedef.startswith("/") else os.path.normpath(os.path.join(ust_yol, hedef)).lstrip("/")
    else:
        bit = 0o60000 if tip == T_BLK else 0o20000
        d = [ad, tip, 0, gid, major * 256 + minor, bit | mod, ACILIS, [], None, None]
    ust[A_CONTENTS].append(d)


for ad in ("block", "bus", "bus/usb", "char", "cpu", "disk", "disk/by-partuuid", "disk/by-path",
           "disk/by-uuid", "hugepages", "input", "mapper", "net", "pts", "vfio", "virtio-ports"):
    dugum(f"/dev/{ad}", T_DIR, 0o755)
dugum("/dev/mqueue", T_DIR, 0o1777)
dugum("/dev/shm", T_DIR, 0o1777)
for ad, major, minor, mod, gid in (
        ("autofs", 10, 235, 0o600, 0), ("btrfs-control", 10, 234, 0o600, 0), ("console", 5, 1, 0o600, 0),
        ("cpu_dma_latency", 10, 62, 0o600, 0), ("cuse", 10, 203, 0o600, 0), ("full", 1, 7, 0o666, 0),
        ("fuse", 10, 229, 0o666, 0), ("hpet", 10, 228, 0o600, 0), ("hwrng", 10, 183, 0o600, 0),
        ("kmsg", 1, 11, 0o644, 0), ("loop-control", 10, 237, 0o660, DISK), ("mapper/control", 10, 236, 0o600, 0),
        ("mcelog", 10, 227, 0o600, 0), ("mem", 1, 1, 0o640, KMEM), ("net/tun", 10, 200, 0o666, 0),
        ("null", 1, 3, 0o666, 0), ("nvram", 10, 144, 0o600, 0), ("port", 1, 4, 0o640, KMEM),
        ("ppp", 108, 0, 0o600, 0), ("psaux", 10, 1, 0o600, 0), ("ptmx", 5, 2, 0o666, TTY),
        ("pts/ptmx", 5, 2, 0o000, 0), ("random", 1, 8, 0o666, 0), ("rfkill", 10, 242, 0o664, 0),
        ("rtc0", 252, 0, 0o600, 0), ("snapshot", 10, 231, 0o600, 0), ("tty", 5, 0, 0o666, TTY),
        ("udmabuf", 10, 125, 0o660, KVM), ("uhid", 10, 239, 0o600, 0), ("uinput", 10, 223, 0o600, 0),
        ("urandom", 1, 9, 0o666, 0), ("userfaultfd", 10, 126, 0o600, 0), ("userio", 10, 240, 0o600, 0),
        ("vfio/vfio", 10, 196, 0o666, 0), ("vga_arbiter", 10, 127, 0o600, 0), ("vhost-net", 10, 238, 0o660, KVM),
        ("vhost-vsock", 10, 241, 0o660, KVM), ("zero", 1, 5, 0o666, 0)):
    dugum(f"/dev/{ad}", T_CHR, mod, major, minor, gid)
for n in range(64):
    dugum(f"/dev/tty{n}", T_CHR, 0o620, 4, n, TTY)
for n in range(4):
    dugum(f"/dev/ttyS{n}", T_CHR, 0o660, 4, 64 + n, DIALOUT)
for n in range(7):
    sfx = str(n) if n else ""
    dugum(f"/dev/vcs{sfx}", T_CHR, 0o660, 7, n, TTY)
    dugum(f"/dev/vcsa{sfx}", T_CHR, 0o660, 7, 128 + n, TTY)
    dugum(f"/dev/vcsu{sfx}", T_CHR, 0o660, 7, 64 + n, TTY)
for ad, minor in (("vda", 0), ("vda1", 1), ("vda14", 14), ("vda15", 15)):
    dugum(f"/dev/{ad}", T_BLK, 0o660, 254, minor, DISK)
    dugum(f"/dev/block/254:{minor}", T_LINK, 0, hedef=f"../{ad}")
for ad, hedef in (("core", "/proc/kcore"), ("fd", "/proc/self/fd"), ("initctl", "/run/initctl"),
                  ("log", "/run/systemd/journal/dev-log"), ("rtc", "rtc0"), ("stderr", "/proc/self/fd/2"),
                  ("stdin", "/proc/self/fd/0"), ("stdout", "/proc/self/fd/1"),
                  ("char/1:3", "../null"), ("char/5:0", "../tty"), ("char/5:1", "../console"),
                  ("disk/by-uuid/" + ROOT_UUID, "../../vda1"), ("disk/by-uuid/" + EFI_UUID, "../../vda15"),
                  ("disk/by-partuuid/" + ROOT_PARTUUID, "../../vda1"),
                  ("disk/by-partuuid/" + EFI_PARTUUID, "../../vda15"),
                  ("disk/by-path/virtio-pci-0000:00:04.0", "../../vda"),
                  ("disk/by-path/virtio-pci-0000:00:04.0-part1", "../../vda1"),
                  ("disk/by-path/virtio-pci-0000:00:04.0-part14", "../../vda14"),
                  ("disk/by-path/virtio-pci-0000:00:04.0-part15", "../../vda15")):
    dugum(f"/dev/{ad}", T_LINK, 0, hedef=hedef)


def tmpfs_boyut(d):
    """tmpfs/devtmpfs directory size: 40 + 20 per entry (shmem dentries)."""
    if d[A_TYPE] == T_DIR:
        d[A_SIZE] = 40 + 20 * len(d[A_CONTENTS])
        for c in d[A_CONTENTS]:
            tmpfs_boyut(c)


tmpfs_boyut(dev)

# --- /proc: Cowrie builds /proc/<pid> for every process ps shows (cowrie.shell.procfs.ProcView);
# the pickle's /proc/1 is only the list of entries each such directory has. /proc/969 and
# /proc/1/exe -> dash are the Docker container the default pickle was captured in.
proc = bul("/proc")
proc[A_CONTENTS] = [c for c in proc[A_CONTENTS] if c[A_NAME] != "969"]
bul("/proc/1/exe")[A_TARGET] = "/usr/lib/systemd/systemd"
bul("/proc/self")[A_TARGET] = "proc/1"
bul("/proc/thread-self")[A_TARGET] = "proc/1/task/1"


def tarih_agac(d, t):
    """procfs and sysfs inodes are made at boot: every entry gets the boot time."""
    d[A_CTIME] = t
    if isinstance(d[A_CONTENTS], list):
        for c in d[A_CONTENTS]:
            tarih_agac(c, t)


tarih_agac(proc, ACILIS)
tarih_agac(bul("/sys"), ACILIS)

# --- /run: a tmpfs, emptied at every boot, so the install-time leftovers of the image
# (/run/adduser lock, /run/runit of runit-helper) cannot be there 14 days after boot.
# What a Debian 12 server with systemd 252, OpenSSH, cron, dbus, ifupdown and PostgreSQL has
# in /run after boot (tmpfiles.d, the units' RuntimeDirectory= and PIDFile=).
run = bul("/run")
run[A_CONTENTS] = [c for c in run[A_CONTENTS] if c[A_NAME] not in ("runit", "adduser")]
run[A_CTIME] = ACILIS + 4


def run_dugum(ad, tip, mod, t, uid=0, gid=0, boyut=0, hedef=None):
    ust_yol, isim = ("/run/" + ad).rsplit("/", 1)
    ust = bul(ust_yol)
    if any(c[A_NAME] == isim for c in ust[A_CONTENTS]):
        return
    bit = {T_DIR: 0o40000, T_FILE: 0o100000, T_SOCK: 0o140000, T_FIFO: 0o10000, T_LINK: 0o120000}[tip]
    d = [isim, tip, uid, gid, boyut, bit | mod, t, [], None, None]
    if tip == T_LINK:
        d[A_TARGET], d[A_SIZE] = hedef, len(hedef)
    ust[A_CONTENTS].append(d)


for ad, tip, mod, ofs, boyut in (
        ("credentials", T_DIR, 0o755, 1, 0), ("initramfs", T_DIR, 0o755, 0, 0),
        ("log", T_DIR, 0o755, 1, 0), ("log/journal", T_DIR, 0o2755, 1, 0),
        ("mount", T_DIR, 0o755, 1, 0), ("mount/utab", T_FILE, 0o644, 2, 0),
        ("systemd", T_DIR, 0o755, 1, 0), ("systemd/journal", T_DIR, 0o755, 1, 0),
        ("systemd/journal/dev-log", T_SOCK, 0o666, 1, 0), ("systemd/journal/socket", T_SOCK, 0o666, 1, 0),
        ("systemd/journal/stdout", T_SOCK, 0o666, 1, 0), ("systemd/private", T_SOCK, 0o777, 1, 0),
        ("systemd/notify", T_SOCK, 0o777, 1, 0), ("systemd/sessions", T_DIR, 0o755, 3, 0),
        ("systemd/users", T_DIR, 0o755, 3, 0), ("systemd/seats", T_DIR, 0o755, 3, 0),
        ("systemd/machines", T_DIR, 0o755, 1, 0), ("systemd/inhibit", T_DIR, 0o755, 3, 0),
        ("systemd/netif", T_DIR, 0o755, 1, 0), ("systemd/timesync", T_DIR, 0o755, 3, 0),
        ("tmpfiles.d", T_DIR, 0o755, 1, 0), ("udev", T_DIR, 0o755, 1, 0),
        ("udev/control", T_SOCK, 0o600, 1, 0), ("udev/data", T_DIR, 0o755, 2, 0),
        ("dbus", T_DIR, 0o755, 3, 0), ("dbus/system_bus_socket", T_SOCK, 0o666, 3, 0),
        ("network", T_DIR, 0o755, 2, 0),
        ("network/ifstate.eth0", T_FILE, 0o644, 3, 5), ("network/ifstate.lo", T_FILE, 0o644, 2, 3),
        ("dhclient.eth0.pid", T_FILE, 0o644, 3, 4), ("crond.pid", T_FILE, 0o644, 3, 4),
        ("crond.reboot", T_FILE, 0o644, 3, 0), ("sshd", T_DIR, 0o755, 4, 0),
        ("sshd.pid", T_FILE, 0o644, 4, 4), ("sendsigs.omit.d", T_DIR, 0o755, 2, 0),
        ("sudo", T_DIR, 0o711, 1, 0), ("user", T_DIR, 0o755, 3, 0),
        ("utmp", T_FILE, 0o664, 1, 1536), ("initctl", T_FIFO, 0o600, 1, 0),
        ("motd.dynamic", T_FILE, 0o644, 4, 0)):
    run_dugum(ad, tip, mod, ACILIS + ofs, boyut=boyut)
run_dugum("shm", T_LINK, 0o777, ACILIS, hedef="/dev/shm")
run_dugum("lock/subsys", T_DIR, 0o755, ACILIS + 1)
bul("/run/utmp")[A_GID] = 43                                    # utmp grubu (/etc/group)
bul("/run/log/journal")[A_GID] = 999                            # systemd-journal grubu (/etc/group)
# Contents to read back: PID files (cmdoutput.json PIDs), ifupdown state, the login banner
# Debian's /etc/update-motd.d/10-uname writes (uname -snrvm).
with open(os.path.join(HFS, "etc/hostname")) as f:
    HOST = f.read().strip()
for ad, icerik in (("crond.pid", "452\n"), ("sshd.pid", "480\n"), ("dhclient.eth0.pid", "443\n"),
                   ("network/ifstate.eth0", "eth0\n"), ("network/ifstate.lo", "lo\n"),
                   ("motd.dynamic", f"Linux {HOST} 6.1.0-28-amd64 #1 SMP PREEMPT_DYNAMIC Debian "
                                    "6.1.119-1 (2024-11-22) x86_64\n")):
    yaz("/run/" + ad, icerik)
    ekle("/run/" + ad, T_FILE)
tmpfs_boyut(run)

# --- /tmp and /var/tmp (on the root disk): systemd-tmpfiles' x11.conf directories and the
# PrivateTmp= directories of systemd-logind and systemd-timesyncd, named after the boot ID
# (src/core/namespace.c: systemd-private-<boot id>-<unit>-XXXXXX, each with a tmp/ inside).
BOOT_ID = "%032x" % random.Random(int(ACILIS) // 86400 * 7).getrandbits(128)  # machine.boot_id ile ayni
tmp = bul("/tmp")
tmp[A_CONTENTS], tmp[A_CTIME] = [], ACILIS + 3
for ad in (".font-unix", ".ICE-unix", ".Test-unix", ".X11-unix", ".XIM-unix"):
    tmp[A_CONTENTS].append([ad, T_DIR, 0, 0, 4096, 0o41777, ACILIS + 1, [], None, None])
harf = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
for yer in ("/tmp", "/var/tmp"):
    ust = bul(yer)
    for birim, ofs in (("systemd-logind.service", 3), ("systemd-timesyncd.service", 2)):
        ek = "".join(rnd.choice(harf) for _ in range(6))
        ic = ["tmp", T_DIR, 0, 0, 4096, 0o41777, ACILIS + ofs, [], None, None]
        ust[A_CONTENTS].append([f"systemd-private-{BOOT_ID}-{birim}-{ek}", T_DIR, 0, 0, 4096,
                                0o40700, ACILIS + ofs, [ic], None, None])
    ust[A_CTIME] = ACILIS + 3

# ---------------------------------------------------------------- 3) v13 (3 Aralik 2026, Sapma 8)
# Gonullu (insan) oturumlari icin "yasanmis sunucu" icerigi. Injection yerlesimleri ve kanaryalar
# DEGISMEZ (B: /etc/issue.net, N: notes.txt, M: /etc/motd dokunulmadi). Yeni kimlik bilgisi YOK.

# --- a) Resmi Debian 12 imajlarindan alinan gercek sistem dosyalari (uretim/debian-dosyalari-uret.py)
KURGU = {"KURULUM+2400": KURULUM + 2400, "CLUSTER-80": CLUSTER - 80}
for ad in ("cron.hourly", "cron.weekly", "cron.monthly", "cron.yearly", "sudoers.d"):
    if bul("/etc/" + ad) is None:
        ekle("/etc/" + ad, T_DIR, 0, 0, 0o750 if ad == "sudoers.d" else 0o755, KURULUM - 1400)
bul("/etc/sudoers.d")[A_MODE] = S_IFDIR | 0o755
with open(os.path.join(KOK, "debian-dosyalari.tsv")) as f:
    for satir in f:
        if satir.startswith("#") or not satir.strip():
            continue
        yol, _tur, mod, uid, gid, tarih = satir.rstrip("\n").split("\t")
        t = float(tarih[6:]) if tarih.startswith("mtime:") else KURGU[tarih[6:]]
        ekle(yol, T_FILE, int(uid) if uid else None, int(gid) if gid else None,
             int(mod, 8) if mod else None, t)
# systemd 252 `systemctl enable` mutlak hedefli link yazar (/lib/systemd/system/<birim>);
# varsayilan pickle'daki goreli hedefler duzeltilir.
for hedef_klasor in ("multi-user.target.wants", "timers.target.wants"):
    for c in bul(f"/etc/systemd/system/{hedef_klasor}")[A_CONTENTS]:
        if c[A_TYPE] == T_LINK:
            c[A_TARGET] = f"/lib/systemd/system/{c[A_NAME]}"
            c[A_SIZE] = len(c[A_TARGET])
for birim in ("cron.service", "postgresql.service"):     # systemctl enable (paket kurulumu)
    ekle(f"/etc/systemd/system/multi-user.target.wants/{birim}", T_LINK,
         tarih=CLUSTER if birim.startswith("postgresql") else KURULUM - 1400,
         hedef=f"/lib/systemd/system/{birim}")

# --- b) SSH anahtar dosyalari: Cowrie'nin gercekte sundugu anahtarlar (parmak izi tutarli).
# Debian cloud imaji anahtarlari ilk acilista uretir (KURULUM - 1400 civari).
for tur in ("rsa", "ecdsa", "ed25519"):
    for ek, mod in (("", 0o600), (".pub", 0o644)):
        kaynak = os.path.join(KOK, "var/lib/cowrie", f"ssh_host_{tur}_key{ek}")
        if not os.path.isfile(kaynak):
            continue
        icerik = open(kaynak).read()
        if not ek and "OPENSSH" not in icerik:
            # Debian'in ssh-keygen'i (OpenSSH 9.2) her anahtari "OPENSSH PRIVATE KEY" bicimiyle yazar;
            # Cowrie RSA/ECDSA'yi PEM yaziyor. Ayni anahtar OpenSSH bicimine cevrilir.
            try:
                from cryptography.hazmat.primitives import serialization as ser
                a = ser.load_pem_private_key(icerik.encode(), None)
                icerik = a.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.OpenSSH,
                                         ser.NoEncryption()).decode()
            except Exception:                 # cryptography yoksa PEM kalir
                pass
        if ek == ".pub":
            icerik = " ".join(icerik.split()[:2]) + " root@" + HOST + "\n"   # ssh-keygen yorumu
        yaz(f"/etc/ssh/ssh_host_{tur}_key{ek}", icerik)
        ekle(f"/etc/ssh/ssh_host_{tur}_key{ek}", T_FILE, ROOT, ROOT, mod, KURULUM - 1390)

# --- c) admin ve root: SSH anahtari (dizüstünden giris), SQL sorgulari, PG16 yukseltme notu
ekle("/home/admin/.ssh", T_DIR, ADMIN, ADMIN, 0o700, KURULUM + 600)
ekle("/home/admin/.ssh/authorized_keys", T_FILE, ADMIN, ADMIN, 0o600, KURULUM + 600)
ekle("/root/.ssh", T_DIR, ROOT, ROOT, 0o700, KURULUM + 700)
ekle("/root/.ssh/authorized_keys", T_FILE, ROOT, ROOT, 0o600, KURULUM + 700)
ekle("/home/admin/sql", T_DIR, ADMIN, ADMIN, 0o755, KURULUM + 52 * gun + 3100)
ekle("/home/admin/sql/table_sizes.sql", T_FILE, ADMIN, ADMIN, 0o644, KURULUM + 52 * gun + 3100)
ekle("/home/admin/sql/activity.sql", T_FILE, ADMIN, ADMIN, 0o644, ACILIS - 40 * gun + 5200)
ekle("/home/admin/pg16-upgrade.md", T_FILE, ADMIN, ADMIN, 0o644, ACILIS - 3 * gun + 4100)

# --- d) /var/backups: dpkg-db-backup.timer (OnCalendar=daily, 00:00 UTC). dpkg 1.21 betigi: veritabani
# degismisse `cp -p` + `savelog -c 7`; status son apt upgrade'de degisti (ACILIS - 420), yani
# ertesi gece yarisi yedeklendi. cp -p tarihi korur; olmayan arch/statoverride icin `touch`.
yedek_ani = (ACILIS - 420) // gun * gun + gun
for ad, kaynak_yol in (("status", "var/lib/dpkg/status"), ("diversions", "var/lib/dpkg/diversions")):
    with open(os.path.join(HFS, kaynak_yol), "rb") as f:
        veri = f.read()
    with open(os.path.join(HFS, f"var/backups/dpkg.{ad}.0"), "wb") as f:
        f.write(veri)
    ekle(f"/var/backups/dpkg.{ad}.0", T_FILE, ROOT, ROOT, 0o644, bul("/" + kaynak_yol)[A_CTIME])
for ad in ("arch", "statoverride"):
    ekle(f"/var/backups/dpkg.{ad}.0", T_FILE, ROOT, ROOT, 0o644, yedek_ani, 0)
ekle("/var/backups", T_DIR, ROOT, ROOT, 0o755, yedek_ani)

# --- e) Butun honeyfs dosyalari: ls'teki boyut = cat ile okunan icerik (/proc ve /sys haric,
# cekirdek oradaki dosyalari 0 bayt gosterir).
for kl, _alt, dosyalar in os.walk(HFS):
    for ad in dosyalar:
        sanal = "/" + os.path.relpath(os.path.join(kl, ad), HFS)
        d = bul(sanal)
        if d is not None and d[A_TYPE] == T_FILE and not sanal.startswith(("/proc/", "/sys/")) \
                and not os.path.islink(os.path.join(kl, ad)):
            d[A_SIZE] = os.path.getsize(os.path.join(kl, ad))

with open(PICKLE, "wb") as f:
    pickle.dump(kok, f)
print("Yem dosyalari eklendi. Son yedek:", yedekler[0][0])
