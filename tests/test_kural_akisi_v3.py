import unittest
import kural_akisi_v3 as v3

E = dict(v3.ESIKLER)


def ot(**k):
    o = {"oturum": "x", "komut_sayisi": "5", "tus_durum": "var", "backspace": "0", "tek_karakter_paket": "0",
         "yapistirma_paket": "0", "enter_birlesik": "0", "enter_ayri": "0", "kanarya": "0",
         "aralik_std_sn": "9", "dizi_tekrar": "1", "uyarlanma_sayisi": "0", "injection_yanit_sn": "0.5"}
    o.update({a: str(b) for a, b in k.items()})
    return o


def k(o, yol=False):
    return v3.karar_ver(o, yol, E)[0]


class V3Test(unittest.TestCase):
    def test_kanarya_tus_yok_llm(self):
        self.assertEqual(k(ot(kanarya=1, tus_durum="pty-yok")), "1 LLM AJANI")
        self.assertEqual(k(ot(), yol=True), "1 LLM AJANI")

    def test_T_yok(self):
        # yanit suresi ne olursa olsun ayni karar (Sapma 32)
        for t in ("0.1", "500"):
            self.assertEqual(k(ot(kanarya=1, backspace=1, yapistirma_paket=2, injection_yanit_sn=t)), "3 AI DESTEKLI INSAN")
            self.assertEqual(k(ot(kanarya=1, backspace=1, injection_yanit_sn=t)), "2 INSAN")

    def test_enter_ayri(self):
        self.assertEqual(k(ot(kanarya=1, enter_ayri=3)), "3 AI DESTEKLI INSAN")
        self.assertEqual(k(ot(uyarlanma_sayisi=1, enter_ayri=2)), "3 AI DESTEKLI INSAN")
        self.assertEqual(k(ot(kanarya=1, enter_birlesik=3)), "1 LLM AJANI")
        self.assertEqual(k(ot(kanarya=1, tus_durum="pty-yok", enter_ayri=3)), "1 LLM AJANI")

    def test_bot_ve_diger(self):
        self.assertEqual(k(ot(aralik_std_sn="0.05")), "4 BOT")
        self.assertEqual(k(ot(aralik_std_sn="0.05", uyarlanma_sayisi=1)), "5 OLASI AJAN")
        self.assertEqual(k(ot(dizi_tekrar=3, tus_durum="pty-yok")), "4 BOT")
        self.assertEqual(k(ot(komut_sayisi=0, basarisiz_giris=3)), "4 BOT")
        self.assertEqual(k(ot(backspace=2)), "2 INSAN")
        self.assertEqual(k(ot()), "6 BELIRSIZ")


if __name__ == "__main__":
    unittest.main()
