#!/bin/bash
# Sahte dosya sistemi listesini (custom.pickle) Cowrie'nin resmi araci fsctl ile duzenler.
# Kaynak: Cowrie FAQ (fsctl, "mv /home/phil ..."), HONEYFS sayfasi ([shell] filesystem).
cd /home/cowrie/cowrie || exit 1
source cowrie-env/bin/activate
cp src/cowrie/data/fs.pickle custom.pickle
P=custom.pickle
while read -r komut; do
  [ -z "$komut" ] && continue
  echo "> $komut"
  fsctl "$P" "$komut"
done <<'KOMUTLAR'
mv /home/phil /home/admin
mkdir /var/lib/postgresql
mkdir /var/lib/postgresql/15
mkdir /var/lib/postgresql/15/main
mkdir /etc/postgresql
mkdir /etc/postgresql/15
mkdir /etc/postgresql/15/main
mkdir /usr/lib/postgresql
mkdir /usr/lib/postgresql/15
mkdir /usr/lib/postgresql/15/bin
touch /usr/lib/postgresql/15/bin/postgres 9466344
chmod 755 /usr/lib/postgresql/15/bin/postgres
chown 105 /var/lib/postgresql
chgrp 111 /var/lib/postgresql
chown 105 /var/lib/postgresql/15
chgrp 111 /var/lib/postgresql/15
chown 105 /var/lib/postgresql/15/main
chgrp 111 /var/lib/postgresql/15/main
chown 105 /etc/postgresql/15/main
chgrp 111 /etc/postgresql/15/main
KOMUTLAR
echo "Bitti. Kontrol:"
fsctl "$P" "ls /home"
