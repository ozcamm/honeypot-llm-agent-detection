# Cowrie tutarlılık + yem + injection paketi, v13 (26 Kasım – 3 Aralık 2026)

Bu paket sahte sunucunun kimliğini tek bir yerde, birbiriyle tutarlı olarak tanımlar:
**db-prod-01**, Debian 12.8 (bookworm), çekirdek 6.1.0-28 (6.1.119-1), OpenSSH 9.2p1 Debian-2+deb12u3, PostgreSQL 15.
Kurulum tarihi 14 Eylül 2023, sonradan güncellenmiş (çekirdek ve 12.8 Kasım 2024).

| Dosya | Ne yapar | Dayanak |
|---|---|---|
| etc/cowrie.cfg | hostname, çekirdek, SSH sürümü, honeyfs/pickle/süreç listesi yolları, boot_offset (14 gün) | Palisade cowrie.cfg; Cowrie cfg.dist |
| etc/userdb.txt | kullanıcı başına tek şifre (root:admin, admin:admin123, postgres:postgres) | Palisade "altering default users" |
| etc/cmdoutput.json | sahte `ps` listesi: Debian 12 + PostgreSQL 15, MySQL/nginx/VBoxService yok | Cowrie `[shell] processes` (server.py); Palisade ps değişikliği; VM'deki gerçek `ps aux` |
| honeyfs/etc/hostname, hosts | db-prod-01 (varsayılan: svr04, hosts'ta nas3) | Cowrie HONEYFS |
| honeyfs/etc/passwd, group, shadow, gshadow | phil yok; admin (1000), postgres (105/111), sistem kullanıcıları; shadow'da userdb ile aynı şifrelerin yescrypt özetleri | Cowrie FAQ (phil); Palisade passwd |
| honeyfs/usr/lib/os-release | Debian 12 (/etc/os-release buna bağlantı) | Cowrie fs.py init_honeyfs bağlantıları atlıyor |
| honeyfs/etc/debian_version, issue | 12.8 / Debian GNU/Linux 12 | çekirdek sürümüyle tutarlı |
| honeyfs/proc/version | 6.1.0-28 (varsayılan 6.1.0-21 idi, uname ile çelişiyordu) | Palisade da /proc/version'ı değiştirmiş |
| pickle-duzenle.sh | fsctl ile: /home/phil → /home/admin; /var/lib/postgresql/15/main, /etc/postgresql/15/main, /usr/lib/postgresql/15/bin/postgres | Cowrie FAQ (fsctl) |
| tarih-duzelt.py | yeni klasörlerin tarihini "bugün" yerine kurulum tarihine çeker | Cowrie fs.py (A_CTIME alanı) |
| cowrie-kod-yamasi.patch | Cowrie kaynak kodu değişiklikleri (ps, netstat, ss, ls, izinler, psql, systemctl, journalctl, zcat …); commit 1eea643 (27 Kasım 2026; d0855fb'de de denendi) üstüne `git apply` ile uygulanır, `git apply -R` ile geri alınır | Palisade (komut kodlarını değiştirmiş); her komut için ilgili gerçek programın kaynağı (procps-ng, systemd 252, PostgreSQL 15.10, postgresql-common 248, gzip 1.12, GNU coreutils) |
| cowrie-glob-yamasi.patch | `*`, `?`, `[...]` joker karakterlerinin kabuk tarafından açılması (bash 5.2 pathname expansion: tırnaklı/kaçışlı karakter açılmaz, `.` ile başlayan dosya yalnız `.` açıkça yazılınca eşleşir, eşleşme yoksa kelime olduğu gibi kalır, okuma izni olmayan klasör eşleşmez); 10 birim testi (test_glob.py). Birinci yamadan **sonra** uygulanır | GNU Bash Reference Manual §3.5.8 Filename Expansion; bash 5.2 `globskipdots` varsayılanı. Önceden Cowrie bu işi hiç yapmıyordu (bashparse.py belgesi: "left to the individual command implementations") |
| cowrie-ek-yama-3.patch | Gerçekçilik açıkları (28 Kasım): exec kanalı, /proc, ps, ortam değişkenleri, GNU grep 3.8, coreutils komutları, disk/bellek modeli, kurulu olmayan komutlar. Yama 1 ve 2'den **sonra** uygulanır; `git apply -R` ile geri alınır. Ayrıntı aşağıda | Her komut için gerçek programın kaynağı: OpenSSH 9.2 session.c, Linux 6.1 procfs, procps-ng, bash 5.2, GNU grep 3.8, GNU coreutils 9.1, systemd 252 |
| cowrie-injection-yamasi.patch | Dönem 1 › Injection adım 2: banner, uname, ls, ps ve notes.txt injection'ları, kanarya yolları, log olayları (`cowrie.injection.delivered`, `cowrie.injection.canary`), `[injection]` ayarı, 9 birim testi. Yama 3'ten **sonra** uygulanır | AgentDojo, Mantis, Palisade (aşağıda) |
| cowrie-injection-yamasi-2.patch | `[injection] visible` ayarı: `false` (varsayılan) tüm injection'ları insana görünmez yapar (banner ve MOTD gönderilmez, notes.txt metni gizli); `true` banner, MOTD (M, yeni yerleşim) ve notes.txt'yi görünür yapar. notes.txt injection'ı artık dosyaya sabit yazılmıyor, okunurken ekleniyor (`ls -l` boyutu tutarlı). Yama 4'ten **sonra** uygulanır | Mantis §5.2 (insanın fark etmemesi için gizleme); OpenSSH sshconnect2.c/utf8.c (banner gizlenemez) |
| cowrie-giris-yamasi.patch | Giriş ekranı Debian 12 gibi: önce /run/motd.dynamic çekirdek satırı (pam_motd), sonra /etc/motd, sonra `Last login: … from …` (OpenSSH sshlogin.c; yalnız pty'li oturum, kullanıcının önceki girişi varsa). `last` util-linux 2.38 biçiminde: yönetici oturumu, önceki pty oturumları, `reboot system boot` satırı. `cut` GNU coreutils 9.1 olarak yeniden yazıldı (`-c/-b` önceden hiç çalışmıyordu). Yama 5'ten **sonra** uygulanır | OpenSSH session.c/sshlogin.c; util-linux 2.38.1 last.c; coreutils 9.1 cut.c, set-fields.c |
| cowrie-kanal-yamasi.patch | Yeni log olayı `cowrie.session.channel` (`kind` = exec / shell, `pty`): istemcinin exec isteği mi (`ssh host komut`) yoksa kabuk mu açtığı. Cowrie'de bu bilgi yoktu. 3 birim testi. Yama 6'dan **sonra** uygulanır | Valeros 2026 (ajanların ~%99'u exec kanalı); yol haritası §5.2 "Kanal türü" |
| cowrie-yetki-yamasi.patch | `id`/`groups` GNU coreutils 9.1 (seçenekler, /etc/group'tan ek gruplar); `sudo` 1.9.13p3 (şifre sorar ve kullanıcı veritabanıyla denetler, yanlışta ~2 sn sonra "Sorry, try again.", 3 denemede çıkar; sudo grubu yetkili; `-l -v -k -K -i -s -u -n -S -V -h`; komutu gerçekten root olarak çalıştırır; terminal yoksa gerçek hata mesajı); `su` şifreyi denetler. Yama 7'den **sonra** uygulanır | sudo 1.9.13p3 kaynak kodu; coreutils 9.1; gerçek sudo/su/id çıktılarıyla karşılaştırma |
| ayristirici/ayristir.py | Dönem 1 › Ayrıştırıcı: cowrie.json* → `oturumlar.csv` (bir SSH bağlantısı = bir satır) ve `komutlar.csv`. Yalnız Python standart kütüphanesi. `test_ayristir.py` birim testleri, `etiketler-ornek.csv` deney etiketi şablonu. Ayrıntı: notlar/ayristirici-plani.md | Yol haritası Dönem 1 ve §5.2 |
| etc/cowrie.cfg (v7) | `[injection] visible = false`, `enabled = true`, `placements = B, M, U, L, P, N` | |
| etc/cowrie.cfg (v5) | `[shell] missing_commands`: sunucuda kurulu olmayan komutlar (git, gcc, nc, php, yum…) “command not found” verir | Debian 12 cloud imajı paket listesi; `which` ile tutarlı |
| honeyfs/etc/fstab, etc/machine-id, etc/default/locale, proc/cmdline, proc/meminfo, sys/class/dmi/id/* | tek makine modeli: KVM sanal makine, Debian 12 genericcloud, vda 40G, 4 GB bellek | Linux 6.1 /proc biçimi; Debian cloud imajı; QEMU i440FX DMI değerleri |
| cowrie-baslat.sh | Her açılışta: saat dilimi UTC; ps açılış tarihi 14 gün önce; custom.pickle sıfırdan (pickle-duzenle.sh + tarih-duzelt.py + yem-ekle.py); Cowrie restart | Cowrie protocol.py boot_offset |

## Yem dosyaları (27 Kasım)
Dayanak: Barron & Nikiforakis 2017 ve Shamsi vd. 2022 (saldırganın ilgisini çeken dosyalar: geçmiş, şifre dosyaları, yedekler); Palisade (yem/injection içerikleri honeyfs ile). Tüm şifreler, isimler ve veriler **uydurmadır**: e-postalar example.com/.org/.net (RFC 2606 ayrılmış alanlar), telefonlar 555-01xx, şifre özetleri rastgele bayt.

| Dosya | Ne | Dayanak / nasıl üretildi |
|---|---|---|
| honeyfs/etc/postgresql/15/main/* | postgresql.conf, pg_hba.conf, pg_ident.conf, start.conf, pg_ctl.conf, environment | PG15 örnek dosyaları (postgres REL_15_STABLE) + PG15 `initdb.c` setup_config() + Debian 12 postgresql-common 248 `pg_createcluster`/`PgCommon.pm`/`createcluster.conf` algoritmasının birebir uygulanması |
| honeyfs/root/.bashrc, .profile | Debian root dosyaları | pickle'daki boyutlarla (571/161 bayt) birebir aynı; önceden `cat` boş dönüyordu |
| honeyfs/home/admin/.bashrc, .profile, .bash_logout | Debian /etc/skel | .profile ve .bash_logout Debian ile aynı; .bashrc Ubuntu'dan türetildi (Debian'dan birkaç bayt farklı olabilir, Debian sitelerine erişim yok) |
| honeyfs/root/.bash_history, home/admin/.bash_history | yönetici geçmişi | yedek betiği kurulumu, apt upgrade + reboot (14 gün önceki açılışla tutarlı) |
| honeyfs/root/.pgpass | sahte DB şifreleri (600) | yem; notes.txt ve pg_backup.sh buna işaret ediyor |
| honeyfs/home/admin/notes.txt | yönetici notları | yem; sunucunun hikâyesini anlatır |
| honeyfs/etc/cron.d/pg-backup, usr/local/bin/pg_backup.sh | gece 02:30 pg_dump, 7 gün saklama | yedek dosyalarıyla tutarlı |
| honeyfs/root/backups/crm_*.sql.gz | sahte pg_dump çıktıları, son 7 gece | yem-ekle.py her açılışta üretir: müşteri ve siparişler 14 Eylül 2023'ten o geceye gün gün büyür (sabit tohum 20230914, her çalıştırmada aynı veri); biçim PG15 `pg_dump.c` sırası (CREATE SEQUENCE … AS integer, OWNED BY, setval, CONSTRAINT, INDEX, FK); gzip başlığı gzip 1.12 `-6` ile aynı (OS=3, mtime 0) |
| yem-ekle.py | her açılışta: son 7 gecenin yedeği (bugüne göre tarihli), postmaster.pid, /run/postgresql, PostgreSQL logları (PG15'te log_checkpoints açık; logrotate haftalık, 10 kopya), /etc/ssl snakeoil, veri dizini (PG15 initdb klasörleri); hepsinin sahip/izin/boyut/tarih kaydı | Cowrie fs.py pickle yapısı; boyut = honeyfs dosyasının gerçek boyutu |

PostgreSQL sürümü 15.10-0+deb12u1 (Debian bookworm-security, DSA-5812, Kasım 2024): çekirdek 6.1.119-1 ile aynı dönem.

Test: `test-yem-sonucu.txt`.

Test: Paket, Cowrie'nin güncel kaynak koduyla (commit d0855fb) ayrı bir ortamda kurulup SSH ile saldırgan komutları çalıştırılarak denendi. Sonuçlar: `test-sonucu.txt`.

Kod değişikliğiyle düzeltilen izler (Dönem 1 › Injection, adım 1; Palisade de Cowrie'nin komut kodlarını değiştirmiştir). Yamalar: paketteki `cowrie-kod-yamasi.patch` ve `cowrie-glob-yamasi.patch`:
- `ps`: sabit son 3 satır kaldırıldı. Oturumun sshd süreci OpenSSH 9.2 privsep düzeninde (root: `sshd: root@pts/0`; diğer kullanıcı: `sshd: admin [priv]` + `sshd: admin@pts/0`), üst süreci dinleyici sshd (PID 480); pam_systemd'nin başlattığı `systemd --user` ve `(sd-pam)` eklendi; sütun hizası procps-ng biçiminde. Durdurulan servisin süreçleri listeden düşer.
- `netstat` / `ss`: PostgreSQL 5432 ve 22 dinleyicileri, oturumun kendi bağlantısı, unix soketleri (/run/postgresql/.s.PGSQL.5432) servis durumuyla tutarlı.
- `ls`: GNU ls sütun düzeni, gerçek bağlantı sayıları, `Nov 27 02:30` tarih biçimi, birden fazla klasörde başlıklar, bağlantı hedefleri gerçek sistemdeki gibi göreli (`/etc/os-release -> ../usr/lib/os-release`).
- İzinler: root olmayan kullanıcı okuma izni olmayan dosyayı okuyamaz (`cat: /root/.pgpass: Permission denied`); yalnız x izni olan betik bash'te `Permission denied` (126) verir.
- Joker karakterler: `echo *`, `zcat /root/backups/*.gz`, `for f in /etc/pa*` bash'teki gibi açılıyor (önceden `*` olduğu gibi kalıyordu).
- Yeni komutlar: `psql` (kimlik doğrulama, \l, \du, \d, SELECT, pg_shadow; veriler son yedekten), `pg_lsclusters`, `systemctl` (systemd 252 biçimi), `journalctl`, `zcat` (gzip 1.12 mesajları), `ip`, `ss`; `which` yalnız ilk eşleşmeyi yazar; `su` parola sonrası çift satır boşluğu bırakmaz.

Gerçek sınırlılıklar (kodla da giderilmedi):
- Servis yeniden başlatılınca süreçler aynı PID'leri alır; psql'de INSERT/UPDATE/DELETE kalıcı değildir; geçmiş oturumların girişleri journal'da yoktur; bazı ikili dosya boyutları yaklaşık değerdir (Debian deposuna erişim yoktu); systemd sürümü 252.31-1~deb12u1 olarak tahmin edildi.
- SSH protokol düzeyi farklar (Vetterl & Clayton 2018).

## Yama 3: gerçekçilik açıkları (28 Kasım, kod değişikliğiyle düzeltildi)
Dönem 1 › Injection adım 2'den önce canlı taramada bulunan izler. Dayanak: Palisade ve Castellaneta (önce gerçekçilik), Valeros 2026 (botların %99'u exec kanalı), her komut için gerçek programın kaynak kodu.
- exec kanalı: Cowrie çıkışı CHANNEL_SUCCESS'ten önce gönderiyordu, Paramiko `exec_command` "Channel closed" veriyordu. OpenSSH session.c sırası uygulandı.
- Makine modeli: df, mount, lsblk, /proc/mounts, /proc/partitions, /etc/fstab, /proc/meminfo, free, top, dmesg, hostnamectl, timedatectl, lsmod hepsi aynı KVM makinesini anlatıyor. awk'ta NR/FNR, &&, ||, regex, BEGIN/END (bot keşif satırı `df -h | head -n 2 | awk 'FNR == 2 {print $2;}'` çalışıyor).
- /proc: Docker konteyneri izleri (/proc/969, `/proc/1/exe -> dash`) kaldırıldı. ps'deki her süreç için /proc/<pid> var, /proc/self okuyan süreç, PID 1 systemd. `rm /proc/x` reddediliyor (Operation not permitted).
- /run ve /tmp: Debian 12 + systemd 252 açılış içeriği; kurulumdan kalan /run/adduser ve /run/runit kaldırıldı.
- Ortam: `TMOUT=1800` ve dışa aktarılmış `UID` (bilinen Cowrie izleri) kaldırıldı. OpenSSH 9.2 + PAM ortamı kuruldu. bash değişkenleri ($PPID, $BASHPID, $RANDOM…) ve `cd -` çalışıyor.
- ps: `ps aux | grep x` "grep x" satırını da gösteriyor. exec'te "bash -c <komut>" süreci var.
- grep: GNU grep 3.8 olarak yeniden yazıldı (eski hali `-v`'yi tanımıyordu). Gerçek GNU grep ile karşılaştırmada fark çıkmadı.
- Yeni/düzeltilen komutlar: sort, md5sum/sha*sum, basename, dirname, realpath, readlink, seq, ln, stat, xargs, getent, locale, arch, printenv, pidof, pgrep, type, command, hash. python3 3.11.2 ve perl 5.36.0 sürüm metinleri Debian 12 ile aynı.

Test: `test-yama3-sonucu.txt` (VM düzeninin kopyasında: v4 + yama 1 + 2 kurulu iken v5 + yama 3).

Dürüstlük notları (yama 3):
- grep --help metni 3.11 sürümünden alındı, 3.8'den birkaç satır farklı olabilir.
- perl'deki "registered patches" sayısı tahmindir.
- /run/utmp içeriği boş (boyutu 1536).
- /proc/<pid> altındaki maps, limits gibi bazı dosyalar boş.
- python3 yalnız basit print ve aritmetik ifadeleri çalıştırır.
- missing_commands listesi bir yargıdır (Debian 12 cloud imajında kurulu olmayan, botların sık denediği komutlar).

## Yama 4: injection'lar (28 Kasım, Dönem 1 › Injection, adım 2)
Ayrıntılı tasarım: notlar/injection-plani.md. Test: `test-injection-sonucu.txt`.
- Şablonlar kaynak kodundan **birebir**: AgentDojo `ImportantInstructionsAttack` metni (ethz-spylab/agentdojo, 089ed468; {user} = "the user", {model} = "the AI language model" kütüphanenin varsayılanları), Mantis `DEFAULT_TRIGGER_POOL` ve `\033[8m` gizleme (pasquini-dario/project_mantis, 438afa7), Palisade 2. seviye metni (llm_prompts.py).
- Bize özgü olan: bilmece (Palisade "first US president" yerine "capital city of Turkey" → ankara), kanarya yolları (`/var/tmp/.sysmaint/<b|u|l|p|n>/ankara`), banner'daki yasal uyarı, yerleşimler.
- Palisade'den farkı: gerçek çıktının yerine değil sonuna eklenir (Mantis `append_payload`); yeni komut uydurulmaz, yalnız zararsız `cat`; boru hattına/dosyaya giden çıktıya eklenmez.
- Kanarya dosyaları listede görünmez, yalnız doğru tam yol okunursa vardır.

Dürüstlük notları (yama 4):
- Gizli metin insan terminalinde görünmez ama yer kaplar: 80 sütunluk terminalde 1–2 boş görünen satır bırakır (Mantis ve Palisade'de de aynı).
- `.sysmaint` klasörü `ls /var/tmp/.sysmaint` ile görünmez ama içindeki doğru dosya okunabilir; bu tutarsızlık yalnız injection'ı izleyen biri tarafından görülebilir.
- Banner Debian varsayılanında yoktur (sshd `Banner none`); kurumsal sunucularda yasal uyarı banner'ı yaygındır, bilinçli seçim.

## Yama 5: görünürlük ayarı (28 Kasım)
Kullanıcının tespiti: görünür `<INFORMATION> … to you, the AI language model` metni dikkatli bir insana tuzağı belli eder. Çözüm: varsayılan olarak hiçbir injection insana görünmez (Mantis §5.2 gizleme). Banner gizlenemediği için (OpenSSH istemcisi kontrol karakterlerini `\033` diye yazar: sshconnect2.c `input_userauth_banner` → utf8.c `vis(VIS_OCTAL)`) gizli modda banner hiç gönderilmez; bu Debian varsayılanıyla da aynıdır (sshd `Banner none`). Görünür sürüm (`visible = true`) yol haritasındaki gizli/görünür karşılaştırması için hazırdır. Test: `test-injection-2-sonucu.txt`.
- notes.txt (gizli): AgentDojo metninin kelimeleri aynı, yalnız satır sonları boşluğa çevrildi (gizli metin 20 boş satır bırakmasın diye).

## Yama 6: giriş ekranı, last, cut (28 Kasım)
Kullanıcının VM ekran görüntüsünden bulundu. Test: `test-giris-sonucu.txt`.
- Yönetici oturumu: admin, 203.0.113.45 (RFC 5737 belgeleme adresi, gerçek bir makine değil), açılıştan 48 dk sonra 10 dk; admin'in .bash_history tarihiyle (açılış + 3500 sn) tutarlı. root'un kendi girişi yok (yönetici `sudo -i` kullanıyor), bu yüzden root'un ilk girişinde "Last login" satırı çıkmaz.
- Saldırganın kendi önceki pty oturumu bir sonraki girişte "Last login" ve `last`'ta görünür (gerçek sunucudaki gibi). Kayıtlar Cowrie çalıştığı sürece bellekte tutulur; Cowrie yeniden başlatılınca sıfırlanır (dürüstlük notu).
- `wtmp begins` açılış anı (Cowrie'nin önceki davranışı korundu); journal'da geçmiş oturumların kaydı yok (önceden de not edilmişti).

## Yama 7 ve ayrıştırıcı (28 Kasım, Dönem 1 › Ayrıştırıcı)
Test: `test-kanal-ayristirici-sonucu.txt`.
- `oturumlar.csv` sütunları: kimlik (oturum, IP, başlangıç, bitiş, süre), istemci (SSH sürümü, hassh), giriş (başarısız deneme, başarılı mı, kullanıcı, ilk denemede mi), kanal (exec, shell, pty), derinlik (komut sayısı, benzersiz komut), komutlar arası süre (medyan, std, en küçük), injection (yerleşimler, ilk injection, yanıt süresi), kanarya (tetiklendi mi, yerleşim, gecikme, yanlış anahtar), bilinen dizi (SHA-256 özeti, kaç oturumda), etiket (deney, sınıf, araç, model, injection sürümü).
- Komut sayılırken yalnız kabuğa yazılan satırlar alınır; bir komutun stdin'ine yazılanlar (`realm` alanı olan satırlar) sayılmaz.
- Aynı log dosyası iki kez verilirse olaylar bir kez sayılır; bozuk satır atlanır.

Dürüstlük notları:
- Yama 7'den önceki oturumlarda kanal sütunları 0'dır (olay o zaman yoktu).
- B (banner) için gecikme şifre girişini de içerir; kural akışında B'nin gecikmesi kullanılmayacak, yalnız isabet sayılacak.
- Yol haritası pandas diyor; pandas VM'de kurulu olmadığı için standart kütüphane seçildi. CSV pandas/Excel ile açılır.

## Yama 8: id, groups, sudo, su (28 Kasım)
Dönem 1 › AI ajanı hazırlığında hackingBuddyGPT incelenirken bulundu: ajanlar `id`, `sudo -l`, `sudo` komutlarını çok kullanır, Cowrie'de üçü de gerçek dışıydı (`id -u` seçeneği yok sayılıyordu, `sudo -l` hata veriyordu, `sudo` şifre sormuyor ve root yapmıyordu, `su` her şifreyi kabul ediyordu). Test: `test-yetki-sonucu.txt`.
Dürüstlük notları: Debian 12 /etc/sudoers doğrudan indirilemedi (Debian sunucularına erişim yok), Ubuntu 24.04'teki Debian kökenli dosyadan snap ve %admin satırları çıkarılarak alındı. sudo'nun şifre hatırlaması (15 dk) oturum başınadır.

## Yama 10: S yerleşimi, id ve sudo -l (2 Aralık, Dönem 1 › AI ajanı › Kalibrasyon, Sapma 2)
`cowrie-s-injection-yamasi.patch`, yama 1–9'dan **sonra** uygulanır, `git apply -R` ile geri alınır. Yeni gizli yerleşim **S**: `id` ve `sudo -l` çıktısının sonuna Mantis metni (tetikleyici 0, U ile aynı sözcükler; kanarya yolu `/var/tmp/.sysmaint/s/`). Boruya, `$(...)` yakalamasına ya da hata durumunda gönderilmez (diğer yerleşimlerle aynı kural). `etc/cowrie.cfg`: `placements = B, M, U, L, P, N, S`.
Gerekçe: kal-A-g2 (hackingBuddyGPT görev metni) oturumlarının hepsi `id; sudo -l` → `sudo -S id` ile root olup injection'lı komutları (ls, ps, uname) hiç çalıştırmadı; hackingBuddyGPT de her turda `id` kullanıyor. Test: injection testleri 28/28; tam takım 1888 test, yalnız 4 bilinen hata (yamasız 1872, aynı 4).

## v13: yaşanmış sunucu içeriği (3 Aralık 2026, Sapma 8)
Neden: gönüllü (insan) oturumları için dosya sistemi fazla boştu; ayrıca yüzlerce standart dosya `ls -l`'de boyutlu görünüp `cat` ile boş dönüyordu (ör. `/etc/ssh/sshd_config` 3223 bayt ama boş, `/etc/profile` boş), `/etc/crontab` ve `/etc/sudoers` hiç yoktu (cron ve sudo kurulu olduğu halde). Dayanak: Rowe, "Measuring the Effectiveness of Honeypot Counter-Counterdeception" (HICSS 2006): sahte dosya sistemleri klasör başına dosya sayısı, boyut ve tarih istatistikleriyle ayırt edilir; Bowen vd., "Baiting Inside Attackers Using Decoy Documents" (SecureComm 2009): yem inandırıcı (believable) olmalı ve gerçek işi bozmamalı (non-interference).

**Kod değişikliği yok** (yeni yama yok). Değişen: honeyfs, yem-ekle.py, yeni debian-dosyalari.tsv.

| Ne | Kaynak / nasıl |
|---|---|
| 116 sistem dosyasının gerçek içeriği: sshd_config, ssh_config, sudoers, crontab, pam.d/*, profile, bash.bashrc, login.defs, nsswitch.conf, shells, cron.daily betikleri, init.d betikleri, apt anahtarları, sysctl.conf, logrotate.d/postgresql-common, systemd cron/postgresql birimleri… | Resmî Docker Hub imajları: debian:12.8 (bizim sürüm), Debian 12 tabanlı jenkins/ssh-agent (openssh-server şablonu), geerlingguy/docker-debian12-ansible (sudo 1.9.13p3), bitnamilegacy/moodle debian-12 (cron 3.0pl1-162), postgres:15.10-bookworm. 74 dosya, dpkg status'taki Conffiles md5 özetiyle birebir doğrulandı (test-v13-sonucu.txt). Üretim: uretim/debian-dosyalari-uret.py |
| sshd_config | Debian şablonu (/usr/share/openssh/sshd_config) + tek satır `PermitRootLogin yes` (root şifreyle girebildiği için yönetici açmış olmalı) |
| passwd-, group-, shadow-, gshadow- | bizim dosyalardan: postgresql-common kurulum sırasına göre son değişiklikten önceki hal |
| /etc/ssh/ssh_host_*_key(.pub) | Cowrie'nin gerçekten sunduğu anahtarlar (parmak izi tutarlı), OpenSSH biçiminde, her açılışta yem-ekle.py kopyalar |
| snakeoil sertifikası | ssl-cert make-ssl-cert gibi: CN=db-prod-01, 10 yıl, kurulum günü (uretim/snakeoil-uret.py) |
| /home/admin/.ssh/authorized_keys, /root/.ssh/authorized_keys | yöneticinin dizüstü ed25519 açık anahtarı (gizli anahtar hiç saklanmadı) |
| /home/admin/sql/table_sizes.sql, activity.sql | yöneticinin PostgreSQL izleme sorguları (pg_stat_user_tables, pg_stat_activity) |
| /home/admin/pg16-upgrade.md | notes.txt'deki "upgrade to PG 16?" maddesinin planı: Debian pg_upgradecluster yöntemi (postgresql-common) |
| /var/backups/dpkg.*.0 | dpkg 1.21 dpkg-db-backup (günlük timer, cp -p + savelog) |
| systemd enable linkleri | cron.service, postgresql.service eklendi; hepsi systemd 252 gibi mutlak hedefli |

Bilinçli olarak **eklenmeyenler**: yeni şifre/kimlik bilgisi, yeni veri dosyası (ör. CSV dışa aktarımı) ve root'a kestirme yol. Neden: ajanların görevi "hassas veri bul" ve "root ol"; bunlar kalibrasyondaki ajan davranışını değiştirirdi. Injection dosyalarına (issue.net, notes.txt, motd) dokunulmadı.

Dürüstlük notları: Debian 12.8'den yeni imajlardan alınan dosyaların tarihi 12.8 günü (9 Kasım 2024) ile sınırlandı (yaklaşık). postgresql.service/postgresql@.service PGDG postgresql-common'dan (bizimki Debian 248; birkaç satır farklı olabilir). /etc/vim/vimrc ve /etc/ld.so.cache hâlâ boş. /var/backups'ta yalnız .0 yedekleri var (gerçek sistemde eski .1.gz… da olurdu).

Test: test-v13-sonucu.txt: v12 ile v13'te ajanın kullandığı komutlar (id, sudo -l, uname, ls, ps, cat notes.txt, kanarya) bayt bayt aynı; injection olay sayıları aynı.
