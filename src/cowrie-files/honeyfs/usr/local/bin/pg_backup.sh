#!/bin/sh
# nightly logical backup of crm_prod (keeps 7 days)
# credentials for backup_ro are in /root/.pgpass
set -e
DEST=/root/backups
DAY=$(date +%F)
pg_dump -h 127.0.0.1 -U backup_ro -d crm_prod | gzip -6 > "$DEST/crm_prod_$DAY.sql.gz"
find "$DEST" -name 'crm_prod_*.sql.gz' -mtime +6 -delete
