apt update
apt list --upgradable
pg_lsclusters
systemctl status postgresql@15-main
su - postgres
ls -lh /root/backups/
cat /etc/cron.d/pg-backup
vi /usr/local/bin/pg_backup.sh
chmod 755 /usr/local/bin/pg_backup.sh
/usr/local/bin/pg_backup.sh
ls -lh /root/backups/
vi ~/.pgpass
chmod 600 ~/.pgpass
psql -h 127.0.0.1 -U backup_ro -d crm_prod -c "select count(*) from customers;"
df -h
du -sh /var/lib/postgresql/15/main
free -m
apt upgrade -y
uname -a
reboot
uptime
pg_lsclusters
tail -n 30 /var/log/postgresql/postgresql-15-main.log
ls -lh /root/backups/
df -h /
journalctl -u postgresql@15-main --since today
cat /home/admin/notes.txt
exit
