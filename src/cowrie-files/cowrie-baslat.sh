#!/bin/bash
# Cowrie'yi tutarli tarihlerle baslatir. Her acilista:
#  1) saat dilimini UTC yapar (sunucu loglari ve ls tarihleri ayni saati gostersin)
#  2) sahte ps'teki baslangic tarihini 14 gun once yapar (boot_offset = 14 gun)
#  3) sahte dosya sistemini (custom.pickle) sifirdan kurar ve yem dosyalarini bugune gore ekler
#  4) Cowrie'yi yeniden baslatir
cd /home/cowrie/cowrie || exit 1
export TZ=Etc/UTC
BOOT=$(LC_ALL=C date -d '14 days ago' +%b%d)
sed -i -E "s/\"START\": \"[A-Za-z]{3}[0-9]{2}\"|\"START\": \"BOOTDATE\"/\"START\": \"$BOOT\"/g" etc/cmdoutput.json
source cowrie-env/bin/activate
bash pickle-duzenle.sh > /dev/null || { echo "pickle-duzenle.sh HATA"; exit 1; }
python tarih-duzelt.py custom.pickle > /dev/null || { echo "tarih-duzelt.py HATA"; exit 1; }
python yem-ekle.py /home/cowrie/cowrie || { echo "yem-ekle.py HATA"; exit 1; }
cowrie restart
cowrie status
echo "Sahte acilis tarihi: $BOOT"
