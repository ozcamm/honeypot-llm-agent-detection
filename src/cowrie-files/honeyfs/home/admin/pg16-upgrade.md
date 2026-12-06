# PG 15 -> 16 upgrade, db-prod-01

status: on hold, CRM app is only tested on 15 (waiting for app team)

bookworm only has postgresql-15, 16 has to come from apt.postgresql.org (PGDG)

## before
- [ ] staging test with a restored dump (app team)
- [ ] fresh dump right before the window, check it unzips
- [ ] window: Sunday 06:00-07:00 UTC, tell support
- [ ] stop cron during the upgrade so pg_backup.sh doesn't run

## steps (postgresql-common)
1. add PGDG repo + key, apt update
2. sudo apt install postgresql-16
   -> it creates an empty 16/main on 5433, drop it first:
      sudo pg_dropcluster --stop 16 main
3. sudo pg_upgradecluster -m upgrade 15 main
   (-m upgrade = pg_upgrade, much faster than the default dump/restore)
   (-m link even faster but no way back if it breaks)
4. pg_lsclusters
   -> 16/main should be online on 5432, 15/main down on 5433
5. check pg_hba.conf / postgresql.conf were carried over (listen localhost only)
6. app smoke test, check pg_backup.sh still works (pg_wrapper picks the newest pg_dump)
7. a week later:
      sudo pg_dropcluster 15 main
      sudo apt purge postgresql-15

## rollback
- 15/main stays until step 7: stop 16/main, set 15 back to port 5432, start 15
