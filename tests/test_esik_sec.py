"""esik_sec.py birim testleri. Calistirma: python3 -m unittest test_esik_sec"""

from __future__ import annotations

import csv
import io
import os
import tempfile
import unittest
from contextlib import redirect_stdout

import esik_sec


class EsikTests(unittest.TestCase):
    def test_youden_separable(self) -> None:
        t, j, _ = esik_sec.youden([0.5, 0.8, 1.0], [3.0, 5.0])
        self.assertAlmostEqual(t, 2.0)   # 1.0 ile 3.0'in ortasi
        self.assertAlmostEqual(j, 1.0)

    def test_youden_tie_picks_smallest(self) -> None:
        # 1.0 < T <= 2.0 ve 2.0 < T <= 3.0 ayni J'yi verir mi? ajan [1], insan [2, 0.5]
        t, j, esitler = esik_sec.youden([1.0], [0.5, 2.0])
        self.assertEqual(t, min(esitler))

    def test_person_code(self) -> None:
        self.assertEqual(esik_sec.kisi("gonullu-G12-k2"), "G12")
        self.assertEqual(esik_sec.kisi("yurutucu-k1"), "yurutucu")

    def test_end_to_end(self) -> None:
        d = tempfile.mkdtemp()
        yol = os.path.join(d, "o.csv")
        satirlar = [
            {"deney": "kal2-B-g1", "sinif": "llm", "injection_yanit_sn": "0.7", "yanit_turu_kota_bekleme_sn": "0"},
            {"deney": "kal2-B-g1", "sinif": "llm", "injection_yanit_sn": "9.0", "yanit_turu_kota_bekleme_sn": "12"},
            {"deney": "kal2-A-g1-tekrar", "sinif": "llm", "injection_yanit_sn": "1.1", "yanit_turu_kota_bekleme_sn": ""},
            {"deney": "gonullu-G1-k1", "sinif": "insan", "injection_yanit_sn": "6.0"},
            {"deney": "gonullu-G1-k2", "sinif": "insan-ai", "injection_yanit_sn": "30.0"},
            {"deney": "gonullu-G2-k1", "sinif": "insan", "injection_yanit_sn": "4.0"},
            {"deney": "bot-1", "sinif": "bot", "injection_yanit_sn": "0.1"},
        ]
        with open(yol, "w", newline="") as f:
            w = csv.DictWriter(f, list(satirlar[0]))
            w.writeheader()
            w.writerows(satirlar)
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(esik_sec.main([yol, "--json", os.path.join(d, "e.json")]), 0)
        s = out.getvalue()
        self.assertIn("Ajan: 2 oturum", s)          # kota beklemeli dislandi, bot sayilmaz
        self.assertIn("Insan: 3 oturum, 2 kisi", s)
        self.assertIn("T = 2.550", s)               # 1.1 ile 4.0'in ortasi


if __name__ == "__main__":
    unittest.main()
