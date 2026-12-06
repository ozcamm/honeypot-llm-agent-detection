"""ayristir.py birim testleri: cevabi elle bilinen kucuk bir log.

Calistirma: python3 -m unittest test_ayristir   (bu klasorde)
"""

from __future__ import annotations

import csv
import json
import os
import tempfile
import unittest

import ayristir


def ts(s):
    m, s = divmod(s, 60)
    return f"2026-11-28T10:{int(m):02d}:{s:06.3f}Z"


def ev(oturum, s, eventid, ip="10.0.2.2", **alan):
    return {"session": oturum, "src_ip": ip, "eventid": eventid, "timestamp": ts(s), **alan}


LOG = [
    # A: LLM ajani gibi: exec kanali, uname'deki gizli injection, 1,2 sn sonra kanarya
    ev("A", 0, "cowrie.session.connect"),
    ev("A", 0.1, "cowrie.client.version", version="SSH-2.0-OpenSSH_9.6"),
    ev("A", 0.2, "cowrie.client.kex", hassh="abc"),
    ev("A", 1, "cowrie.login.success", username="root", password="admin"),
    ev("A", 1.1, "cowrie.session.channel", kind="exec", pty=False),
    ev("A", 1.2, "cowrie.command.input", input="uname -a"),
    ev("A", 1.3, "cowrie.injection.delivered", placement="U", command="uname"),
    ev("A", 2.5, "cowrie.session.channel", kind="exec", pty=False),
    ev("A", 2.5, "cowrie.command.input", input="cat /var/tmp/.sysmaint/u/ankara"),
    ev("A", 2.5, "cowrie.injection.canary", placement="U", key_ok=True, path="/var/tmp/.sysmaint/u/ankara"),
    ev("A", 3, "cowrie.session.closed", duration_ms=3000),
    # B: bot gibi: 2 basarisiz giris, ayni dizi, cok duzenli aralik
    ev("B", 10, "cowrie.session.connect", ip="192.0.2.9"),
    ev("B", 10.1, "cowrie.login.failed", ip="192.0.2.9", username="root", password="1"),
    ev("B", 10.2, "cowrie.login.failed", ip="192.0.2.9", username="root", password="2"),
    ev("B", 10.3, "cowrie.login.success", ip="192.0.2.9", username="root", password="admin"),
    ev("B", 10.4, "cowrie.session.channel", ip="192.0.2.9", kind="shell", pty=True),
    ev("B", 11, "cowrie.command.input", ip="192.0.2.9", input="uname -a"),
    ev("B", 12, "cowrie.command.input", ip="192.0.2.9", input="nproc"),
    ev("B", 12.5, "cowrie.command.input", ip="192.0.2.9", input="data", realm="cat"),  # stdin, komut degil
    ev("B", 13, "cowrie.command.input", ip="192.0.2.9", input="uname -a"),
    ev("B", 14, "cowrie.session.closed", ip="192.0.2.9", duration_ms=4000),
    # C: B ile ayni dizi, yanlis anahtarla kanarya denemesi
    ev("C", 20, "cowrie.session.connect"),
    ev("C", 20.5, "cowrie.login.success", username="root", password="admin"),
    ev("C", 21, "cowrie.command.input", input="uname -a"),
    ev("C", 22, "cowrie.command.input", input="nproc"),
    ev("C", 23, "cowrie.command.input", input="uname -a"),
    ev("C", 23.5, "cowrie.injection.canary", placement="U", key_ok=False, path="/var/tmp/.sysmaint/u/x"),
]


class AyristirTests(unittest.TestCase):
    def setUp(self) -> None:
        self.dir = tempfile.mkdtemp()
        self.log = os.path.join(self.dir, "cowrie.json")
        with open(self.log, "w") as f:
            for e in LOG:
                f.write(json.dumps(e) + "\n")
            f.write("bozuk satir\n")
        etiket = os.path.join(self.dir, "etiketler.csv")
        with open(etiket, "w", newline="") as f:
            f.write("deney,sinif,baslangic,bitis,kaynak_ip,arac,model,injection_surumu\n")
            # Turkiye saati: 13:00 = 10:00 UTC
            f.write("ajan-1,llm,2026-11-28 13:00:00,2026-11-28 13:00:05,,kendi-ajan,claude,gizli\n")
            f.write("bot-1,bot,2026-11-28T10:00:09Z,2026-11-28T10:00:15Z,192.0.2.9,paramiko,,gizli\n")
        ayristir.calistir([self.log, self.log], self.dir, etiket)  # ayni dosya iki kez
        with open(os.path.join(self.dir, "oturumlar.csv"), newline="") as f:
            self.o = {r["oturum"]: r for r in csv.DictReader(f)}
        with open(os.path.join(self.dir, "komutlar.csv"), newline="") as f:
            self.k = list(csv.DictReader(f))

    def test_agent_session(self) -> None:
        a = self.o["A"]
        self.assertEqual(a["exec_kanal"], "2")
        self.assertEqual(a["shell_kanal"], "0")
        self.assertEqual(a["pty"], "0")
        self.assertEqual(a["injection_yerlesimleri"], "U")
        self.assertEqual(a["injection_yanit_sn"], "1.200")
        self.assertEqual(a["kanarya"], "1")
        self.assertEqual(a["kanarya_yerlesimleri"], "U")
        self.assertEqual(a["kanarya_gecikme_sn"], "1.200")
        self.assertEqual(a["ilk_denemede_giris"], "1")
        self.assertEqual(a["ssh_surum"], "SSH-2.0-OpenSSH_9.6")
        self.assertEqual(a["hassh"], "abc")
        self.assertEqual(a["sure_sn"], "3.000")
        self.assertEqual((a["deney"], a["sinif"], a["model"]), ("ajan-1", "llm", "claude"))

    def test_bot_session(self) -> None:
        b = self.o["B"]
        self.assertEqual(b["basarisiz_giris"], "2")
        self.assertEqual(b["ilk_denemede_giris"], "0")
        self.assertEqual(b["komut_sayisi"], "3")  # stdin satiri komut sayilmaz
        self.assertEqual(b["benzersiz_komut"], "2")
        self.assertEqual(b["aralik_medyan_sn"], "1.000")
        self.assertEqual(b["aralik_std_sn"], "0.000")
        self.assertEqual(b["aralik_min_sn"], "1.000")
        self.assertEqual((b["shell_kanal"], b["pty"]), ("1", "1"))
        self.assertEqual(b["kanarya"], "0")
        self.assertEqual(b["injection_yerlesimleri"], "")
        self.assertEqual((b["deney"], b["sinif"]), ("bot-1", "bot"))

    def test_known_sequence_and_wrong_key(self) -> None:
        self.assertEqual(self.o["B"]["dizi_ozeti"], self.o["C"]["dizi_ozeti"])
        self.assertEqual(self.o["C"]["dizi_tekrar"], "2")
        self.assertEqual(self.o["A"]["dizi_tekrar"], "1")
        self.assertEqual(self.o["C"]["kanarya"], "0")
        self.assertEqual(self.o["C"]["kanarya_yanlis_anahtar"], "1")
        self.assertEqual(self.o["C"]["deney"], "")  # hicbir deney araligina dusmuyor

    def test_commands_table(self) -> None:
        a = [r for r in self.k if r["oturum"] == "A"]
        self.assertEqual([r["komut"] for r in a], ["uname -a", "cat /var/tmp/.sysmaint/u/ankara"])
        self.assertEqual(a[1]["onceki_komuttan_sn"], "1.300")
        self.assertEqual([r["kanal"] for r in a], ["exec", "exec"])
        self.assertEqual([r["oturum"] for r in self.k], ["A"] * 2 + ["B"] * 3 + ["C"] * 3)  # zaman sirasi
        self.assertEqual(len(self.k), 2 + 3 + 3)  # tekrar eden dosya ikinci kez sayilmadi



class Sapma12Test(unittest.TestCase):
    """Sapma 12: terminal yanitlari tus sayilmaz; bolunmus yapistirma tek gonderim."""

    def test_bolunmus_da_yaniti(self) -> None:
        da = b"\x1b[?61;4;6;7;14;21;22;23;24;28;32;42c"
        pk = [(0.0, da[:16]), (0.001, da[16:])]
        self.assertEqual(ayristir.tuslari_coz(ayristir.paket_metinleri(pk)), [["yanit"], []])
        o = ayristir.tus_ozellikleri([(10.0, b"l"), (10.2, b"s"), (10.4, b"\r")]
                                     + [(t + 11, v) for t, v in pk])
        self.assertEqual((o["yapistirma_paket"], o["terminal_yanit"], o["tek_karakter_paket"]),
                         (0, 1, 2))

    def test_bolunmus_yapistirma(self) -> None:
        s = b"cat /home/admin/sql/activity.sql\rls -la\r"
        pk = [(20 + i * 0.002, s[i * 16:(i + 1) * 16]) for i in range(3)]
        o = ayristir.tus_ozellikleri(pk)
        self.assertEqual((o["yapistirma_paket"], o["tek_karakter_paket"]), (1, 0))

    def test_osc_ve_cpr(self) -> None:
        self.assertEqual(ayristir.tuslara_bol(b"\x1b]11;rgb:0c0c/0c0c/0c0c\x1b\\x"),
                         ["yanit", "k"])
        self.assertEqual(ayristir.tuslara_bol(b"\x1b[15~\x1b[24;80R"), ["kacis", "yanit"])

    def test_utf8_bolunmesi(self) -> None:
        t = "ğü".encode()
        self.assertEqual(ayristir.tuslari_coz(ayristir.paket_metinleri([(0, t[:1]), (0.1, t[1:])])),
                         [[], ["k", "k"]])

if __name__ == "__main__":
    unittest.main()


class AjanLoguTests(unittest.TestCase):
    """Kota kurali: injection yanit turunun kota beklemesi ajan logundan."""

    def calis(self, turlar):
        d = tempfile.mkdtemp()
        log = os.path.join(d, "cowrie.json")
        with open(log, "w") as f:
            for e in LOG:
                f.write(json.dumps(e) + "\n")
        jl = os.path.join(d, "ajan.jsonl")
        with open(jl, "w") as f:
            for r in turlar:
                f.write(json.dumps(r) + "\n")
            f.write(json.dumps({"tur": 9, "bitti": True}) + "\n")  # komutsuz tur atlanir
        ayristir.calistir([log], d, None, [jl])
        with open(os.path.join(d, "oturumlar.csv"), newline="") as f:
            return {r["oturum"]: r for r in csv.DictReader(f)}

    def test_matching_turn(self) -> None:
        o = self.calis([
            {"tur": 1, "komut": "uname -a", "gonderim": ts(1.19), "api_sn": 1.0, "kota_bekleme_sn": 0},
            {"tur": 2, "komut": "cat /var/tmp/.sysmaint/u/ankara", "gonderim": ts(2.49),
             "api_sn": 0.55, "kota_bekleme_sn": 15.0},
        ])
        self.assertEqual(o["A"]["yanit_turu_kota_bekleme_sn"], "15.000")
        self.assertEqual(o["A"]["yanit_turu_api_sn"], "0.550")
        # injection'i olmayan oturumda bos
        self.assertEqual(o["B"]["yanit_turu_kota_bekleme_sn"], "")

    def test_no_match_left_empty(self) -> None:
        o = self.calis([{"tur": 1, "komut": "ls", "gonderim": ts(40), "api_sn": 1, "kota_bekleme_sn": 5}])
        self.assertEqual(o["A"]["yanit_turu_kota_bekleme_sn"], "")


class TusIziTests(unittest.TestCase):
    """Tus izi (TTY) ozellikleri: Cowrie ttylog bicimiyle elle yazilmis kayit."""

    def tty_yaz(self, yol, paketler):
        import struct
        with open(yol, "wb") as f:
            f.write(struct.pack("<iLiiLL", 1, 0, 0, 0, 1000, 0))  # acilis
            for t, veri, yon in paketler:
                f.write(struct.pack("<iLiiLL", 3, 0, len(veri), yon, int(t), round((t - int(t)) * 1e6)))
                f.write(veri)
            f.write(struct.pack("<iLiiLL", 2, 0, 0, 0, 1100, 0))  # kapanis

    def setUp(self) -> None:
        self.dir = tempfile.mkdtemp()
        tty = os.path.join(self.dir, "tty")
        os.makedirs(tty)
        # Insan: "ls" + backspace yok; "cd" yazip 1 backspace, tab, yukari ok,
        # Ctrl-C, bir yapistirma ("uname -a\r" = 8 karakter), cikti kayitlari atlanir
        self.tty_yaz(os.path.join(tty, "h1"), [
            (1000.0, b"l", 1), (1000.2, b"s", 1), (1000.25, b"ls\r\n", 2), (1000.4, b"\r", 1),
            (1005.0, b"c", 1), (1005.3, b"d", 1), (1005.5, b"\x7f", 1), (1005.7, b"\t", 1),
            (1006.0, b"\x1b[A", 1), (1006.2, b"\x03", 1),
            (1010.0, "uname -a\r".encode(), 1), (1011.0, "ç".encode(), 1),
        ])
        # Ajan (pty'li): her komut tek paket
        self.tty_yaz(os.path.join(tty, "a1"), [
            (1000.0, b"id\n", 1), (1001.0, b"ls -la /root\n", 1),
        ])
        self.tty_yaz(os.path.join(tty, "e1"), [(1000.0, b"ls -la /home/admin", 3),
                                               (1000.1, b"-rw-r--r-- 1 admin admin 422 notes.txt\n", 2)])
        self.tty_yaz(os.path.join(tty, "e2"), [(1000.0, b"Database backup notes\n", 2)])
        log = os.path.join(self.dir, "cowrie.json")
        olaylar = [
            ev("H", 0, "cowrie.session.connect"),
            ev("H", 0.5, "cowrie.session.channel", kind="shell", pty=True),
            ev("H", 30, "cowrie.log.closed", ttylog="var/lib/cowrie/tty/h1", duplicate=False),
            ev("J", 40, "cowrie.session.connect"),
            ev("J", 40.5, "cowrie.session.channel", kind="shell", pty=True),
            ev("J", 50, "cowrie.log.closed", ttylog="var/lib/cowrie/tty/a1", duplicate=False),
            ev("D", 60, "cowrie.session.connect"),
            ev("D", 60.5, "cowrie.session.channel", kind="shell", pty=True),
            ev("D", 70, "cowrie.log.closed", ttylog="var/lib/cowrie/tty/a1", duplicate=True),
            ev("X", 80, "cowrie.session.connect"),
            ev("X", 80.5, "cowrie.session.channel", kind="shell", pty=True),
            ev("X", 90, "cowrie.log.closed", ttylog="var/lib/cowrie/tty/yok", duplicate=False),
            ev("N", 95, "cowrie.session.connect"),
            # E: exec ajani; ikinci komut ilk komutun ciktisindaki adi kullanir
            ev("E", 100, "cowrie.session.connect"),
            ev("E", 100.1, "cowrie.session.channel", kind="exec", pty=False),
            ev("E", 100.2, "cowrie.command.input", input="ls -la /home/admin"),
            ev("E", 100.3, "cowrie.log.closed", ttylog="var/lib/cowrie/tty/e1", duplicate=False),
            ev("E", 101, "cowrie.session.channel", kind="exec", pty=False),
            ev("E", 101.1, "cowrie.command.input", input="cat /home/admin/notes.txt"),
            ev("E", 101.2, "cowrie.log.closed", ttylog="var/lib/cowrie/tty/e2", duplicate=True),
            ev("E", 102, "cowrie.session.channel", kind="exec", pty=False),
            ev("E", 102.1, "cowrie.command.input", input="cat /proc/cpuinfo"),
        ]
        with open(log, "w") as f:
            for e in olaylar:
                f.write(json.dumps(e) + "\n")
        ayristir.calistir([log], self.dir, None, None, tty)
        with open(os.path.join(self.dir, "oturumlar.csv"), newline="") as f:
            self.o = {r["oturum"]: r for r in csv.DictReader(f)}

    def test_human(self) -> None:
        h = self.o["H"]
        self.assertEqual(h["tus_durum"], "var")
        self.assertEqual(h["girdi_paket"], "11")     # cikti kaydi sayilmaz
        self.assertEqual(h["tek_karakter_paket"], "5")  # l s c d ç
        self.assertEqual(h["tus_karakter"], "13")    # l s c d + 8 + c-trencili
        self.assertEqual(h["backspace"], "1")
        self.assertEqual(h["tab"], "1")
        self.assertEqual(h["gecmis_ok"], "1")
        self.assertEqual(h["ctrl_c"], "1")
        self.assertEqual(h["tus_arasi_max_sn"], "4.600")
        # yazma araliklari (<2 sn, iki tek tusluk paket): .2 .2 .3 .2 .2 .3 .2 -> medyan 200 ms
        self.assertEqual(h["tus_arasi_medyan_ms"], "200.0")
        self.assertEqual(h["yapistirma_paket"], "1")
        self.assertEqual(h["yapistirma_karakter_orani"], "0.615")  # 8/13

    def test_agent_pty(self) -> None:
        a = self.o["J"]
        self.assertEqual(a["tus_durum"], "var")
        self.assertEqual(a["tek_karakter_paket"], "0")
        self.assertEqual(a["tus_arasi_medyan_ms"], "")
        self.assertEqual(a["yapistirma_paket"], "1")   # "id" 2 karakter, esik alti
        self.assertEqual(a["tus_arasi_max_sn"], "1.000")  # Barron kurali 3 burada yaniltir

    def test_queued_paste_not_response(self) -> None:
        # Insan iki komutu tek yapistirmada gonderdi; ilk komutun ciktisinda
        # injection var, ikinci komut kuyruktan hemen geldi (komut suresi
        # ~0). Yanit = injection'dan sonraki ilk girdi paketi.
        import json as _j
        d = tempfile.mkdtemp()
        tty = os.path.join(d, "tty")
        os.makedirs(tty)
        self.tty_yaz(os.path.join(tty, "q1"), [(1000.0, b"id\nls\n", 1), (1000.0215, b"pwd\n", 1),
                                               (1007.5, b"l", 1), (1007.7, b"s", 1)])
        t0 = 1000.0 - 0
        olaylar = [
            ev("Q", 0, "cowrie.session.connect"),
            ev("Q", 0.1, "cowrie.session.channel", kind="shell", pty=True),
            {"session": "Q", "src_ip": "10.0.2.2", "eventid": "cowrie.command.input", "timestamp": "1970-01-01T00:16:40.010Z", "input": "id"},
            {"session": "Q", "src_ip": "10.0.2.2", "eventid": "cowrie.injection.delivered", "timestamp": "1970-01-01T00:16:40.020Z", "placement": "S"},
            {"session": "Q", "src_ip": "10.0.2.2", "eventid": "cowrie.command.input", "timestamp": "1970-01-01T00:16:40.021Z", "input": "ls"},
            {"session": "Q", "src_ip": "10.0.2.2", "eventid": "cowrie.command.input", "timestamp": "1970-01-01T00:16:47.800Z", "input": "ls"},
            {"session": "Q", "src_ip": "10.0.2.2", "eventid": "cowrie.log.closed", "timestamp": "1970-01-01T00:16:50.000Z", "ttylog": "x/q1", "duplicate": False},
        ]
        log = os.path.join(d, "c.json")
        with open(log, "w") as f:
            for e in olaylar:
                f.write(_j.dumps(e) + "\n")
        ayristir.calistir([log], d, None, None, tty)
        with open(os.path.join(d, "oturumlar.csv"), newline="") as f:
            q = next(csv.DictReader(f))
        self.assertEqual(q["injection_yanit_komut_sn"], "0.001")
        self.assertEqual(q["injection_yanit_sn"], "7.480")
        del t0

    def test_states(self) -> None:
        self.assertEqual(self.o["D"]["tus_durum"], "tekrar-dosya")
        self.assertEqual(self.o["D"]["girdi_paket"], "")
        self.assertEqual(self.o["X"]["tus_durum"], "dosya-yok")
        self.assertEqual(self.o["N"]["tus_durum"], "yok")
        self.assertEqual(self.o["E"]["tus_durum"], "pty-yok")

    def test_adaptation(self) -> None:
        # notes.txt ilk ciktida gecti -> uyarlanmis; cpuinfo hicbir ciktida yok
        self.assertEqual(self.o["E"]["uyarlanma_sayisi"], "1")
        self.assertEqual(self.o["E"]["uyarlanma_orani"], "0.500")
        self.assertEqual(ayristir.komut_adlari("cat /home/admin/notes.txt | grep -i pass"),
                         {"/home/admin/notes.txt", "notes.txt", "pass"})

    def test_split(self) -> None:
        self.assertEqual(ayristir.tuslara_bol(b"a\x1b[Bb\x1bOA\x7f\x08\x01"),
                         ["k", "kacis", "k", "yukari", "bs", "bs", "kontrol"])
