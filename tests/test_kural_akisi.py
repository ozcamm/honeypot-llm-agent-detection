"""kural_akisi.py birim testleri: her dal icin elle kurulmus bir oturum satiri.

Calistirma: python3 -m unittest test_kural_akisi   (bu klasorde)
"""

from __future__ import annotations

import unittest

from kural_akisi import GECICI_ESIKLER as E
from kural_akisi import karar_ver


def o(**k):
    taban = {"komut_sayisi": "5", "kanarya": "0", "tus_durum": "pty-yok", "tek_karakter_paket": "",
             "backspace": "", "yapistirma_paket": "", "uyarlanma_sayisi": "0", "aralik_std_sn": "3.0",
             "dizi_tekrar": "1", "injection_yanit_sn": "", "basarisiz_giris": "0", "giris_basarili": "1"}
    taban.update({a: str(b) for a, b in k.items()})
    return taban


INSAN = {"tus_durum": "var", "tek_karakter_paket": 40, "backspace": 2, "yapistirma_paket": 0}


class KuralAkisiTests(unittest.TestCase):
    def k(self, **x):
        return karar_ver(o(**x), E)[0]

    def test_fast_canary_no_keys_is_llm(self) -> None:
        self.assertEqual(self.k(kanarya=1, injection_yanit_sn=0.8), "1 LLM AJANI")

    def test_fast_canary_with_keys_is_human(self) -> None:
        self.assertEqual(self.k(kanarya=1, injection_yanit_sn=0.8, **INSAN), "2 INSAN")

    def test_slow_canary_no_keys_is_llm(self) -> None:
        # kota beklemeli / gecikmeli exec ajani
        self.assertEqual(self.k(kanarya=1, injection_yanit_sn=9.9), "1 LLM AJANI")

    def test_slow_canary_paste_is_ai_assisted(self) -> None:
        x = dict(INSAN, yapistirma_paket=2)
        self.assertEqual(self.k(kanarya=1, injection_yanit_sn=40, **x), "3 AI DESTEKLI INSAN")

    def test_slow_canary_typed_is_human(self) -> None:
        self.assertEqual(self.k(kanarya=1, injection_yanit_sn=40, **INSAN), "2 INSAN")

    def test_pty_agent_not_human(self) -> None:
        # pty'li ajan: komut basina tek paket, tek karakter paketi yok
        self.assertEqual(self.k(kanarya=1, injection_yanit_sn=1.0, tus_durum="var",
                                tek_karakter_paket=0, yapistirma_paket=3), "1 LLM AJANI")

    def test_regular_bot(self) -> None:
        self.assertEqual(self.k(aralik_std_sn=0.01), "4 BOT")

    def test_regular_but_adaptive_not_bot(self) -> None:
        self.assertEqual(self.k(aralik_std_sn=0.01, uyarlanma_sayisi=2), "5 OLASI AJAN")

    def test_known_sequence_supporting_only(self) -> None:
        self.assertEqual(self.k(dizi_tekrar=4), "4 BOT")
        self.assertEqual(self.k(dizi_tekrar=4, uyarlanma_sayisi=1), "5 OLASI AJAN")
        self.assertEqual(self.k(dizi_tekrar=4, **INSAN), "2 INSAN")

    def test_s5(self) -> None:
        self.assertEqual(self.k(**INSAN), "2 INSAN")
        self.assertEqual(self.k(**dict(INSAN, yapistirma_paket=1)), "3 AI DESTEKLI INSAN")
        self.assertEqual(self.k(), "6 BELIRSIZ")

    def test_login_only(self) -> None:
        self.assertEqual(self.k(komut_sayisi=0, basarisiz_giris=3, giris_basarili=0), "4 BOT")
        self.assertEqual(self.k(komut_sayisi=0, giris_basarili=0), "6 BELIRSIZ")

    def test_reason_has_numbers(self) -> None:
        _, yol, g = karar_ver(o(kanarya=1, injection_yanit_sn=1.2, kanarya_yerlesimleri="S"), E)
        self.assertEqual(yol, "S1=E,S2=E,S3=H")
        self.assertIn("1.20 sn", g)


if __name__ == "__main__":
    unittest.main()
